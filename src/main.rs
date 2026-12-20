use std::io::{IsTerminal, Read, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Parser, Subcommand};

use fax::modem::{Mode, Modulator};
use fax::reception::End;
use fax::transfer::{CHUNK, Event, MAX_FILE, Offer, hash_grouped, sanitize_name};
use fax::wire::{Header, Packet};
use fax::{Heard, Outcome};

/// The mode `fax send` uses unless told otherwise.
const DEFAULT_MODE: &str = "fast";
/// ggwave's loudness, 1 to 100.
const VOLUME: u8 = 50;

/// Send or receive a small file over a speaker and a microphone (ggwave), one way.
///
/// There is no encryption: anyone in earshot can receive the file. Both ends print the file's
/// BLAKE2b-256; compare them by eye or by voice.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Play FILE (or stdin, given -) through the speaker.
    Send {
        /// The file to send, or - for stdin.
        file: PathBuf,
        /// The name to send with the file (default: its file name, or "stdin").
        #[arg(long)]
        name: Option<String>,
        /// How to sound: normal is slowest and sturdiest, fastest the most fragile.
        #[arg(long, value_enum, default_value = DEFAULT_MODE)]
        mode: Mode,
    },
    /// Listen for one file and save it as FILE, - for stdout, or by default under the
    /// sender's name in the current directory.
    Recv {
        /// Where to save the file, or - for stdout.
        file: Option<PathBuf>,
        /// Overwrite the file if it exists.
        #[arg(long)]
        force: bool,
        /// Listen only for this mode (default: any).
        #[arg(long, value_enum)]
        mode: Option<Mode>,
    },
}

fn main() -> ExitCode {
    let ui = Ui::new();
    let result = match Cli::parse().command {
        Command::Send { file, name, mode } => send(&ui, &file, name, mode),
        Command::Recv { file, force, mode } => recv(&ui, file, force, mode),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui.line(&format!("fax: {}", ui.red(&e)));
            ExitCode::FAILURE
        }
    }
}

/// Writes to stderr: one progress line rewritten in place on a terminal, color only on a
/// terminal and only without NO_COLOR.
struct Ui {
    tty: bool,
    color: bool,
    progress: AtomicBool,
}

impl Ui {
    fn new() -> Ui {
        let tty = std::io::stderr().is_terminal();
        let color = tty
            && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
            && std::env::var("TERM").is_ok_and(|t| t != "dumb");
        Ui {
            tty,
            color,
            progress: AtomicBool::new(false),
        }
    }

    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    fn red(&self, s: &str) -> String {
        self.paint("31", s)
    }

    fn green(&self, s: &str) -> String {
        self.paint("32", s)
    }

    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }

    /// Replace the progress line (on a terminal; elsewhere, print it as a line).
    fn progress(&self, s: &str) {
        if self.tty {
            eprint!("\r\x1b[K{s}");
            let _ = std::io::stderr().flush();
            self.progress.store(true, Ordering::Relaxed);
        } else {
            eprintln!("{s}");
        }
    }

    /// A line of its own, below any progress line.
    fn line(&self, s: &str) {
        if self.progress.swap(false, Ordering::Relaxed) {
            eprintln!();
        }
        eprintln!("{s}");
    }

    fn hash(&self, hash: &[u8; 32]) {
        let g = hash_grouped(hash);
        let (a, b) = g.split_at(8 * 5);
        self.line(&format!(
            "fax: BLAKE2b-256 {}\n                 {}",
            self.bold(a.trim_end()),
            self.bold(b)
        ));
    }
}

fn left(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 90 {
        format!("~{}m {:02}s left", s / 60, s % 60)
    } else {
        format!("~{s} s left")
    }
}

/// A name from the air, safe to print.
fn shown(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn send(ui: &Ui, path: &Path, name: Option<String>, mode: Mode) -> Result<(), String> {
    let (data, default_name) = if path == Path::new("-") {
        let mut data = Vec::new();
        std::io::stdin()
            .take(MAX_FILE as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|e| format!("stdin: {e}"))?;
        if data.len() > MAX_FILE {
            return Err(format!(
                "stdin: more than {} KiB, the most fax sends",
                MAX_FILE / 1024
            ));
        }
        (data, "stdin".to_string())
    } else {
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        (
            data,
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        )
    };
    let offer = Offer::new(&name.unwrap_or(default_name), data, CHUNK)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let packets = offer.schedule();
    let h = offer.header();

    let mut speaker = fax::audio::speaker()?;
    let modulator = Modulator::new(mode, VOLUME, speaker.rate())?;
    ui.line(&format!(
        "fax: {} ({} bytes, {} chunks, mode {})",
        ui.bold(&shown(&h.name)),
        h.size,
        h.chunks(),
        mode.name()
    ));

    let mut done = 0;
    fax::send(
        &packets,
        &modulator,
        &mut *speaker,
        &AtomicBool::new(false),
        |n, rest| {
            if matches!(packets[n], Packet::Data { .. }) {
                done += 1;
            }
            ui.progress(&format!(
                "sending {}  {done}/{} chunks  {}",
                shown(&h.name),
                h.chunks(),
                left(rest)
            ));
        },
    )?;
    ui.line(&format!("fax: {}", ui.green("sent")));
    ui.hash(&h.hash);
    ui.line("fax: check that the receiver shows the same hash");
    Ok(())
}

/// Where `fax recv` puts the file.
enum Dest {
    Stdout,
    /// FILE as given.
    File(PathBuf),
    /// The sender's name, sanitized, in the current directory.
    SenderName,
}

fn recv(ui: &Ui, file: Option<PathBuf>, force: bool, mode: Option<Mode>) -> Result<(), String> {
    let dest = match file {
        Some(f) if f == Path::new("-") => Dest::Stdout,
        Some(f) => Dest::File(f),
        None => Dest::SenderName,
    };
    match &dest {
        Dest::File(f) if f.exists() && !force => {
            return Err(format!(
                "{} exists; refusing to overwrite it (--force to overwrite)",
                f.display()
            ));
        }
        Dest::Stdout if std::io::stdout().is_terminal() => {
            return Err("refusing to write the file to a terminal; redirect stdout".into());
        }
        _ => {}
    }

    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    ctrlc::set_handler(move || s.store(true, Ordering::Relaxed)).map_err(|e| e.to_string())?;

    let mut mic = fax::audio::microphone()?;
    let modes: Vec<Mode> = mode.into_iter().collect();
    ui.line(&format!(
        "fax: listening for {}; Ctrl-C to stop",
        mode.map(|m| format!("mode {}", m.name()))
            .unwrap_or("any mode".into())
    ));

    let mut target: Option<PathBuf> = None;
    let mut refused: Option<String> = None;
    let mut current: Option<Header> = None;
    let (mut have, mut damaged) = (0, 0);
    let outcome = fax::receive(&mut *mic, &modes, &stop, |heard| {
        match heard {
            Heard::Event(Event::Header(h)) => {
                ui.line(&format!(
                    "fax: incoming {} ({} bytes, {} chunks)",
                    ui.bold(&shown(&h.name)),
                    h.size,
                    h.chunks()
                ));
                if let Dest::SenderName = dest {
                    let t = PathBuf::from(sanitize_name(&h.name));
                    if t.exists() && !force {
                        refused = Some(format!(
                            "{} exists; refusing to overwrite it (fax recv FILE to save elsewhere, or --force)",
                            t.display()
                        ));
                        return ControlFlow::Break(());
                    }
                    target = Some(t);
                }
                current = Some(h.clone());
            }
            Heard::Event(Event::Chunk { have: n, .. }) => have = *n,
            Heard::Event(Event::Rejected(_) | Event::BadChunk { .. }) => damaged += 1,
            Heard::Event(Event::Early { .. }) => have += 1,
            Heard::Event(_) => {}
            Heard::Level { peak_dbfs, secs } => {
                ui.progress(&format!(
                    "listening  {secs} s  microphone peak {peak_dbfs:.0} dBFS"
                ));
                return ControlFlow::Continue(());
            }
        }
        let mut line = match &current {
            Some(h) => format!("receiving {}  {have}/{} chunks", shown(&h.name), h.chunks()),
            None => format!("receiving (header not yet heard)  {have} chunks"),
        };
        if damaged > 0 {
            line += &format!("  {damaged} damaged");
        }
        ui.progress(&line);
        ControlFlow::Continue(())
    })?;
    if let Some(r) = refused {
        return Err(r);
    }
    let Outcome {
        reception,
        end,
        started,
        listened,
    } = outcome;
    let End::Complete(data) = &end else {
        return Err(reception.report(&end, started, listened));
    };
    let h = reception
        .header()
        .expect("a complete reception has a header");
    ui.line(&format!(
        "fax: {} {} bytes, hash verified",
        ui.green("received"),
        data.len()
    ));
    ui.hash(&h.hash);
    match dest {
        Dest::Stdout => {
            let mut out = std::io::stdout().lock();
            out.write_all(data)
                .and_then(|()| out.flush())
                .map_err(|e| format!("stdout: {e}"))?;
            ui.line("fax: written to stdout");
        }
        Dest::File(t) => save(ui, &t, data, force)?,
        Dest::SenderName => save(
            ui,
            &target.unwrap_or_else(|| sanitize_name(&h.name).into()),
            data,
            force,
        )?,
    }
    Ok(())
}

/// Save `data` at `t`; without `force`, only if nothing is there.
fn save(ui: &Ui, t: &Path, data: &[u8], force: bool) -> Result<(), String> {
    let f = if force {
        std::fs::File::create(t)
    } else {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(t)
    };
    f.and_then(|mut f| f.write_all(data))
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                format!(
                    "{} appeared while receiving; refusing to overwrite it (--force to overwrite)",
                    t.display()
                )
            }
            _ => format!("{}: {e}", t.display()),
        })?;
    ui.line(&format!("fax: saved {}", t.display()));
    Ok(())
}
