//! Packets to sound and sound to packets, with ggwave.

use clap::ValueEnum;
use ggwave::{Decoder, Encoder, Parameters, Protocol};

/// The ggwave protocols fax sends with (those that carry variable-length payloads).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Mode {
    /// Audible, slowest and sturdiest (about 9 bytes/s of file).
    Normal,
    /// Audible (about 13 bytes/s of file).
    Fast,
    /// Audible, quick but fragile (about 23 bytes/s of file).
    Fastest,
    /// Near-ultrasound (15 kHz and up), as slow as normal.
    #[value(name = "ultrasound-normal", alias = "ultrasound")]
    UltrasoundNormal,
    #[value(name = "ultrasound-fast")]
    UltrasoundFast,
    #[value(name = "ultrasound-fastest")]
    UltrasoundFastest,
    /// Dual-tone, low frequencies, a byte at a time: slower.
    #[value(name = "dt-normal")]
    DtNormal,
    #[value(name = "dt-fast")]
    DtFast,
    #[value(name = "dt-fastest")]
    DtFastest,
}

impl Mode {
    pub const ALL: [Mode; 9] = [
        Mode::Normal,
        Mode::Fast,
        Mode::Fastest,
        Mode::UltrasoundNormal,
        Mode::UltrasoundFast,
        Mode::UltrasoundFastest,
        Mode::DtNormal,
        Mode::DtFast,
        Mode::DtFastest,
    ];

    pub fn protocol(self) -> Protocol {
        match self {
            Mode::Normal => Protocol::AudibleNormal,
            Mode::Fast => Protocol::AudibleFast,
            Mode::Fastest => Protocol::AudibleFastest,
            Mode::UltrasoundNormal => Protocol::UltrasoundNormal,
            Mode::UltrasoundFast => Protocol::UltrasoundFast,
            Mode::UltrasoundFastest => Protocol::UltrasoundFastest,
            Mode::DtNormal => Protocol::DtNormal,
            Mode::DtFast => Protocol::DtFast,
            Mode::DtFastest => Protocol::DtFastest,
        }
    }

    pub fn name(self) -> String {
        self.to_possible_value()
            .map(|v| v.get_name().to_string())
            .unwrap_or_default()
    }
}

/// ggwave at its defaults (48 kHz modem, 1024-sample frames), with sound in and out at `rate`.
fn params(rate: u32) -> Parameters {
    Parameters {
        sample_rate_inp: rate as f32,
        sample_rate_out: rate as f32,
        ..Parameters::default()
    }
}

/// Seconds of quiet after each packet, so that the receiver sees its end and the next start.
const GAP: f32 = 0.4;
/// Seconds and pitch of the lock-on tone before the first packet.
const LOCK_ON: f32 = 0.6;
const LOCK_ON_HZ: f32 = 880.0;

/// Turns packets into sound at a given rate.
pub struct Modulator {
    enc: Encoder,
    protocol: Protocol,
    volume: u8,
    rate: u32,
}

impl Modulator {
    /// `volume` is ggwave's 1..=100.
    pub fn new(mode: Mode, volume: u8, rate: u32) -> Result<Modulator, String> {
        let enc = Encoder::new(params(rate)).map_err(|e| format!("ggwave at {rate} Hz: {e}"))?;
        Ok(Modulator {
            enc,
            protocol: mode.protocol(),
            volume,
            rate,
        })
    }

    /// The sound of one packet, followed by a short silence.
    pub fn packet(&self, payload: &[u8]) -> Result<Vec<f32>, String> {
        let mut s = self
            .enc
            .encode(payload, self.protocol, self.volume)
            .map_err(|e| format!("ggwave: {e}"))?;
        s.extend(std::iter::repeat_n(0.0, (self.rate as f32 * GAP) as usize));
        Ok(s)
    }

    /// A short steady tone, then quiet: lets the listener's microphone gain settle and tells
    /// people nearby that a fax is starting. ggwave ignores it.
    pub fn lock_on(&self) -> Vec<f32> {
        let (rate, n) = (self.rate as f32, (self.rate as f32 * LOCK_ON) as usize);
        let fade = (rate * 0.02) as usize;
        let amp = 0.5 * self.volume as f32 / 100.0;
        let mut s: Vec<f32> = (0..n)
            .map(|i| {
                let env = (i.min(n - 1 - i) as f32 / fade as f32).min(1.0);
                amp * env * (std::f32::consts::TAU * LOCK_ON_HZ * i as f32 / rate).sin()
            })
            .collect();
        s.extend(self.silence(GAP));
        s
    }

    /// Silence of `secs` seconds.
    pub fn silence(&self, secs: f32) -> Vec<f32> {
        vec![0.0; (self.rate as f32 * secs) as usize]
    }

    pub fn rate(&self) -> u32 {
        self.rate
    }
}

/// Hears packets in sound at a given rate.
pub struct Demodulator(Decoder);

impl Demodulator {
    /// Listen for `modes`, or for every mode if empty.
    pub fn new(modes: &[Mode], rate: u32) -> Result<Demodulator, String> {
        let modes = if modes.is_empty() {
            &Mode::ALL[..]
        } else {
            modes
        };
        let protocols: Vec<Protocol> = modes.iter().map(|m| m.protocol()).collect();
        Decoder::with_protocols(params(rate), &protocols)
            .map(Demodulator)
            .map_err(|e| format!("ggwave at {rate} Hz: {e}"))
    }

    /// Feed mono samples; returns what they completed: `Some(payload)` for each payload
    /// decoded, `None` for each transmission that began but could not be decoded.
    pub fn push(&mut self, samples: &[f32]) -> Vec<Option<Vec<u8>>> {
        // ggwave reports only the last payload completed in one call, so feed it a frame at a
        // time; packets are far longer than a frame.
        let mut out = Vec::new();
        for c in samples.chunks(1024) {
            let was = self.0.is_receiving();
            match self.0.push(c) {
                Some(p) => out.push(Some(p)),
                None if was && !self.0.is_receiving() => out.push(None),
                None => {}
            }
        }
        out
    }

    /// True while a transmission is coming in.
    pub fn is_receiving(&self) -> bool {
        self.0.is_receiving()
    }
}
