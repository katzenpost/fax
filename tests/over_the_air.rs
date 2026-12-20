//! Whole sends and receptions through ggwave, in memory: the sender's sound, maybe damaged, is
//! what the receiver's microphone hears. No sound devices are touched.

use std::sync::atomic::AtomicBool;

use fax::audio::{Microphone, Speaker};
use fax::modem::{Mode, Modulator};
use fax::reception::{End, Unlock};
use fax::transfer::Offer;
use fax::wire::Packet;
use fax::{Outcome, receive, send};

const RATE: u32 = 48000;

/// Collects what is played.
struct Tape(Vec<f32>);

impl Speaker for Tape {
    fn rate(&self) -> u32 {
        RATE
    }
    fn play(&mut self, s: &[f32]) -> Result<(), String> {
        self.0.extend_from_slice(s);
        Ok(())
    }
    fn drain(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// Hears a recording, a twentieth of a second at a time, then fails as a microphone would.
struct Playback {
    sound: Vec<f32>,
    at: usize,
    rate: u32,
}

impl Microphone for Playback {
    fn rate(&self) -> u32 {
        self.rate
    }
    fn read(&mut self) -> Result<Vec<f32>, String> {
        if self.at >= self.sound.len() {
            return Err("end of the recording".into());
        }
        let n = (self.rate as usize / 20).min(self.sound.len() - self.at);
        self.at += n;
        Ok(self.sound[self.at - n..self.at].to_vec())
    }
}

fn file(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 131 + 7) as u8).collect()
}

/// The sound of sending `offer` at `rate`, with packets for which `keep` is false replaced by
/// silence of the same length.
fn sound(offer: &Offer, mode: Mode, rate: u32, mut keep: impl FnMut(&Packet) -> bool) -> Vec<f32> {
    let packets = offer.schedule();
    let m = Modulator::new(mode, 50, rate).unwrap();
    let mut out = Vec::new();
    for piece in fax::sound(&packets, &m) {
        let (n, s) = piece.unwrap();
        if n.is_none_or(|n| keep(&packets[n])) {
            out.extend(s);
        } else {
            out.extend(std::iter::repeat_n(0.0, s.len()));
        }
    }
    out
}

fn hear(sound: Vec<f32>, rate: u32, modes: &[Mode]) -> Outcome {
    hear_with(sound, rate, modes, Unlock::default())
}

fn hear_with(sound: Vec<f32>, rate: u32, modes: &[Mode], unlock: Unlock) -> Outcome {
    let mut mic = Playback { sound, at: 0, rate };
    receive(&mut mic, modes, unlock, &AtomicBool::new(false), |_| {
        std::ops::ControlFlow::Continue(())
    })
    .unwrap()
}

/// Deterministic noise at `sd`.
fn add_noise(x: &mut [f32], sd: f32) {
    let mut s = 0x2545f4914f6cdd1du64;
    for v in x {
        let mut u = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 11) as f32 / (1u64 << 53) as f32
        };
        let (a, b) = (u().max(1e-9), u());
        *v += sd * (-2.0 * a.ln()).sqrt() * (std::f32::consts::TAU * b).cos();
    }
}

#[test]
fn round_trip_through_send_and_receive() {
    let data = file(300);
    let offer = Offer::new("notes.txt", data.clone(), 128).unwrap();
    let mut tape = Tape(Vec::new());
    let m = Modulator::new(Mode::Fastest, 50, RATE).unwrap();
    let mut seen = Vec::new();
    send(
        &offer.schedule(),
        &m,
        &mut tape,
        &AtomicBool::new(false),
        |n, _| seen.push(n),
    )
    .unwrap();
    assert_eq!(seen, (0..offer.schedule().len()).collect::<Vec<_>>());
    let o = hear(tape.0, RATE, &[]);
    assert_eq!(o.end, End::Complete(data));
    assert_eq!(o.reception.header().unwrap().name, "notes.txt");
}

#[test]
fn round_trip_at_44100_with_noise_and_a_single_mode() {
    let data = file(200);
    let offer = Offer::new("a", data.clone(), 128).unwrap();
    let mut s = sound(&offer, Mode::Fast, 44100, |_| true);
    add_noise(&mut s, 0.02);
    assert_eq!(hear(s, 44100, &[Mode::Fast]).end, End::Complete(data));
}

#[test]
fn lost_chunks_end_in_a_report() {
    let offer = Offer::new("lossy.bin", file(500), 128).unwrap();
    let s = sound(&offer, Mode::Fastest, RATE, |p| {
        !matches!(p, Packet::Data { index: 1, .. })
    });
    let o = hear(s, RATE, &[]);
    assert_eq!(o.end, End::EndMarker);
    let r = o.reception.report(&o.end, o.started, o.listened);
    assert!(
        r.contains("3 of 4 received")
            && r.contains("1 chunks: 2")
            && r.contains("bytes:        128-255 missing"),
        "{r}"
    );
}

#[test]
fn a_lost_header_is_recovered_from_the_last() {
    let data = file(300);
    let offer = Offer::new("h", data.clone(), 128).unwrap();
    let mut first = true;
    let s = sound(&offer, Mode::Fastest, RATE, |p| {
        let drop = first && matches!(p, Packet::Header { .. });
        first = false;
        !drop
    });
    assert_eq!(hear(s, RATE, &[]).end, End::Complete(data));
}

#[test]
fn a_garbled_transmission_is_counted() {
    let offer = Offer::new("g", file(100), 128).unwrap();
    let packets = offer.schedule();
    let m = Modulator::new(Mode::Fastest, 50, RATE).unwrap();
    let mut s = m.silence(0.5);
    // The header, then a data packet whose middle is lost.
    s.extend(m.packet(&packets[0].encode()).unwrap());
    let mut d = m.packet(&packets[1].encode()).unwrap();
    let mid = d.len() / 3;
    d[mid..2 * mid].fill(0.0);
    s.extend(d);
    s.extend(m.silence(1.0));
    let o = hear(s, RATE, &[]);
    assert!(matches!(o.end, End::AudioError(_)), "{:?}", o.end);
    let r = o.reception.report(&o.end, o.started, o.listened);
    assert!(r.contains("0 of 1 received"), "{r}");
    assert!(
        r.contains("could not be decoded") || r.contains("failed their checksum"),
        "{r}"
    );
}

#[test]
fn silence_is_not_a_file() {
    let o = hear(vec![0.0; RATE as usize * 3], RATE, &[]);
    let r = o.reception.report(&o.end, o.started, o.listened);
    assert!(
        r.contains("header:       MISSED") && r.contains("no packet was heard"),
        "{r}"
    );
}

#[test]
fn encrypted_round_trip_with_the_default_schemes() {
    use fax::crypto::{DEFAULT_AEAD, DEFAULT_KDF, DEFAULT_KDF_PROFILE, Passphrase, Sealer};
    let pass = || Passphrase::new(b"correct horse battery staple".to_vec()).unwrap();
    let sealer = Sealer::new(DEFAULT_KDF, DEFAULT_KDF_PROFILE, DEFAULT_AEAD).unwrap();
    let data = file(300);
    let offer = Offer::encrypted("key.pub", data.clone(), 128, &pass(), &sealer).unwrap();
    let s = sound(&offer, Mode::Fastest, RATE, |_| true);
    let unlock = |p| Unlock {
        passphrase: Some(p),
        ..Unlock::default()
    };
    let o = hear_with(s.clone(), RATE, &[], unlock(pass()));
    assert_eq!(o.end, End::Complete(data));
    assert_eq!(o.reception.file_name(), Some("key.pub"));

    let wrong = Passphrase::new(b"incorrect horse".to_vec()).unwrap();
    let o = hear_with(s.clone(), RATE, &[], unlock(wrong));
    let r = o.reception.report(&o.end, o.started, o.listened);
    assert!(r.starts_with("decryption failed:"), "{r}");

    let o = hear(s, RATE, &[]);
    assert_eq!(o.end, End::Locked);
}
