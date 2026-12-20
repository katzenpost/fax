//! The speaker and the microphone: OSS (`/dev/dsp`) on FreeBSD and DragonFly, cpal elsewhere.

#[cfg(not(any(target_os = "freebsd", target_os = "dragonfly")))]
mod cpal_io;
#[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
mod oss;

#[cfg(not(any(target_os = "freebsd", target_os = "dragonfly")))]
pub use cpal_io::{microphone, speaker};
#[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
pub use oss::{microphone, speaker};

/// Somewhere to play mono samples.
pub trait Speaker {
    /// Samples per second this speaker plays.
    fn rate(&self) -> u32;
    /// Queue `samples` (-1..1); may block while earlier sound plays.
    fn play(&mut self, samples: &[f32]) -> Result<(), String>;
    /// Wait until everything queued has played.
    fn drain(&mut self) -> Result<(), String>;
}

/// Somewhere to hear mono samples from.
pub trait Microphone {
    /// Samples per second this microphone gives.
    fn rate(&self) -> u32;
    /// The next samples heard (-1..1); blocks for at most about a tenth of a second.
    fn read(&mut self) -> Result<Vec<f32>, String>;
}
