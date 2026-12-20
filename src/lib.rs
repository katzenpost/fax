//! fax: send a small file over a speaker and a microphone, with ggwave.
//!
//! [`wire`] is the packet format, [`transfer`] cuts a file into packets and puts it back
//! together, [`modem`] turns packets into sound and back with ggwave, and [`audio`] reaches the
//! speaker and microphone. [`send`] and [`receive`] tie them together, and [`reception`] keeps
//! track of one reception and reports on it. [`crypto`] holds the hash, passphrase KDF and AEAD,
//! all from hpqc.

pub mod audio;
pub mod crypto;
pub mod modem;
pub mod reception;
pub mod transfer;
pub mod wire;

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use audio::{Microphone, Speaker};
use modem::{Demodulator, Modulator};
use reception::{End, Reception, Unlock};
use transfer::Event;
use wire::Packet;

/// Seconds of quiet before the first packet, while the speaker comes up.
const LEAD_IN: f32 = 0.5;

/// The sound of a whole send, a piece at a time: quiet, the lock-on tone, then each packet.
/// Yields the index of the packet each piece carries (`None` before the first).
pub fn sound<'a>(
    packets: &'a [Packet],
    modulator: &'a Modulator,
) -> impl Iterator<Item = Result<(Option<usize>, Vec<f32>), String>> + 'a {
    let mut start = modulator.silence(LEAD_IN);
    start.extend(modulator.lock_on());
    std::iter::once(Ok((None, start))).chain(
        packets
            .iter()
            .enumerate()
            .map(|(n, p)| Ok((Some(n), modulator.packet(&p.encode())?))),
    )
}

/// Play `packets` through `speaker`, calling `progress(n, left)` as packet `n` starts, `left`
/// the time still to play from there. Returns once all of it has played, or early (Ok) once
/// `stop` is set.
pub fn send(
    packets: &[Packet],
    modulator: &Modulator,
    speaker: &mut dyn Speaker,
    stop: &AtomicBool,
    mut progress: impl FnMut(usize, Duration),
) -> Result<(), String> {
    let lengths = durations(packets, modulator)?;
    for piece in sound(packets, modulator) {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let (n, samples) = piece?;
        if let Some(n) = n {
            progress(n, Duration::from_secs_f64(lengths[n..].iter().sum()));
        }
        speaker.play(&samples)?;
    }
    speaker.drain()
}

/// How long each of `packets` takes to play with `modulator`, in seconds, without making all
/// their sound.
pub fn durations(packets: &[Packet], modulator: &Modulator) -> Result<Vec<f64>, String> {
    // Packets of one length take the same time; measure each length once.
    let mut by_len = std::collections::HashMap::new();
    packets
        .iter()
        .map(|p| {
            let e = p.encode();
            if let Some(&n) = by_len.get(&e.len()) {
                return Ok(n);
            }
            let n = modulator.packet(&e)?.len() as f64 / modulator.rate() as f64;
            by_len.insert(e.len(), n);
            Ok(n)
        })
        .collect()
}

/// What [`receive`] reports as it listens.
#[derive(Debug)]
pub enum Heard<'a> {
    /// What a packet did.
    Event(&'a Event),
    /// Nothing heard yet: the loudest the microphone heard in the last while, in dBFS.
    Level { peak_dbfs: f32, secs: u64 },
}

/// How a [`receive`] went.
#[derive(Debug)]
pub struct Outcome {
    pub reception: Reception,
    pub end: End,
    pub started: SystemTime,
    pub listened: Duration,
}

/// Once something has been heard, the reception ends after this long with nothing more (or
/// three times the longest silence so far, if that is longer).
pub const SILENCE: Duration = Duration::from_secs(60);
/// How often [`receive`] reports the microphone's level while nothing has been heard.
const LEVEL_EVERY: Duration = Duration::from_secs(10);

/// Listen on `mic` for one file sent in any of `modes` (any mode if empty), opening an
/// encrypted one with `unlock`, until it is complete, the sender's end marker comes, nothing
/// more is heard for a while, or `stop` is set.
pub fn receive(
    mic: &mut dyn Microphone,
    modes: &[modem::Mode],
    unlock: Unlock,
    stop: &AtomicBool,
    mut on: impl FnMut(Heard) -> ControlFlow<()>,
) -> Result<Outcome, String> {
    let mut demod = Demodulator::new(modes, mic.rate())?;
    let mut rx = Reception::with(unlock);
    let (started, clock) = (SystemTime::now(), Instant::now());
    let (mut peak, mut level_at) = (0f32, Instant::now());
    let end = loop {
        if stop.load(Ordering::Relaxed) {
            break End::Stopped;
        }
        let samples = match mic.read() {
            Ok(s) => s,
            Err(e) => break End::AudioError(e),
        };
        let t = clock.elapsed().as_secs_f64();
        peak = samples.iter().fold(peak, |p, s| p.max(s.abs()));
        let mut ended = None;
        for heard in demod.push(&samples) {
            let Some(payload) = heard else {
                rx.undecodable(t);
                continue;
            };
            let (events, end) = rx.accept(&payload, t);
            if events.iter().any(|e| on(Heard::Event(e)).is_break()) {
                ended = Some(End::Stopped);
                break;
            }
            if end.is_some() {
                ended = end;
                break;
            }
        }
        if let Some(end) = ended {
            break end;
        }
        match rx.last_heard() {
            Some(last) if !demod.is_receiving() => {
                let quiet = SILENCE.as_secs_f64().max(3.0 * rx.longest_gap());
                if t - last > quiet {
                    break End::Silence(Duration::from_secs_f64(t - last));
                }
            }
            Some(_) => {}
            None if level_at.elapsed() >= LEVEL_EVERY => {
                let level = Heard::Level {
                    peak_dbfs: 20.0 * peak.max(1.0 / 32768.0).log10(),
                    secs: clock.elapsed().as_secs(),
                };
                if on(level).is_break() {
                    break End::Stopped;
                }
                (peak, level_at) = (0.0, Instant::now());
            }
            None => {}
        }
    };
    Ok(Outcome {
        reception: rx,
        end,
        started,
        listened: clock.elapsed(),
    })
}
