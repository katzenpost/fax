//! OSS through `/dev/dsp` (or `$FAX_DSP`): 16-bit, mono if the device allows, 48 kHz if it
//! allows, with blocking reads and writes.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;

use super::{Microphone, Speaker};

// <sys/soundcard.h>
const SNDCTL_DSP_SYNC: libc::c_ulong = 0x2000_5001;
const SNDCTL_DSP_SPEED: libc::c_ulong = 0xc004_5002;
const SNDCTL_DSP_SETFMT: libc::c_ulong = 0xc004_5005;
const SNDCTL_DSP_CHANNELS: libc::c_ulong = 0xc004_5006;
const AFMT_S16_NE: libc::c_int = if cfg!(target_endian = "little") {
    0x10
} else {
    0x20
};

const RATE: libc::c_int = 48000;

struct Dsp {
    file: File,
    path: String,
    rate: u32,
    channels: usize,
}

fn ioctl(
    file: &File,
    path: &str,
    what: &str,
    req: libc::c_ulong,
    want: libc::c_int,
) -> Result<libc::c_int, String> {
    let mut v = want;
    // SAFETY: each request here takes a pointer to one int, which lives across the call.
    let r = unsafe { libc::ioctl(file.as_raw_fd(), req, &mut v as *mut libc::c_int) };
    if r < 0 {
        return Err(format!(
            "{path}: setting {what}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(v)
}

impl Dsp {
    fn open(write: bool) -> Result<Dsp, String> {
        let path = std::env::var("FAX_DSP").unwrap_or_else(|_| "/dev/dsp".into());
        let file = OpenOptions::new()
            .read(!write)
            .write(write)
            .open(&path)
            .map_err(|e| format!("{path}: {e}"))?;
        if ioctl(
            &file,
            &path,
            "the sample format",
            SNDCTL_DSP_SETFMT,
            AFMT_S16_NE,
        )? != AFMT_S16_NE
        {
            return Err(format!("{path} does not take 16-bit samples"));
        }
        let channels = ioctl(&file, &path, "the channels", SNDCTL_DSP_CHANNELS, 1)?;
        let rate = ioctl(&file, &path, "the rate", SNDCTL_DSP_SPEED, RATE)?;
        if channels < 1 || rate < 8000 {
            return Err(format!("{path} runs at {rate} Hz with {channels} channels"));
        }
        Ok(Dsp {
            file,
            path,
            rate: rate as u32,
            channels: channels as usize,
        })
    }
}

pub fn speaker() -> Result<Box<dyn Speaker>, String> {
    Ok(Box::new(Dsp::open(true)?))
}

pub fn microphone() -> Result<Box<dyn Microphone>, String> {
    Ok(Box::new(Dsp::open(false)?))
}

impl Speaker for Dsp {
    fn rate(&self) -> u32 {
        self.rate
    }

    fn play(&mut self, samples: &[f32]) -> Result<(), String> {
        let mut b = Vec::with_capacity(samples.len() * 2 * self.channels);
        for &s in samples {
            let v = (s.clamp(-1.0, 1.0) * 32767.0) as i16;
            for _ in 0..self.channels {
                b.extend(v.to_ne_bytes());
            }
        }
        self.file
            .write_all(&b)
            .map_err(|e| format!("{}: {e}", self.path))
    }

    fn drain(&mut self) -> Result<(), String> {
        ioctl(&self.file, &self.path, "sync", SNDCTL_DSP_SYNC, 0).map(drop)
    }
}

impl Microphone for Dsp {
    fn rate(&self) -> u32 {
        self.rate
    }

    fn read(&mut self) -> Result<Vec<f32>, String> {
        // A twentieth of a second.
        let frame = 2 * self.channels;
        let mut b = vec![0u8; self.rate as usize / 20 * frame];
        let n = self
            .file
            .read(&mut b)
            .map_err(|e| format!("{}: {e}", self.path))?;
        Ok(b[..n - n % frame]
            .chunks_exact(frame)
            .map(|f| i16::from_ne_bytes([f[0], f[1]]) as f32 / 32768.0)
            .collect())
    }
}
