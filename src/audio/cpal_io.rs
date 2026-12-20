//! The default speaker and microphone through cpal.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{FromSample, SampleFormat, SizedSample};

use super::{Microphone, Speaker};

type Queue = Arc<Mutex<VecDeque<f32>>>;

struct CpalSpeaker {
    _stream: cpal::Stream,
    queue: Queue,
    rate: u32,
}

struct CpalMicrophone {
    _stream: cpal::Stream,
    heard: Queue,
    rate: u32,
}

pub fn speaker() -> Result<Box<dyn Speaker>, String> {
    let dev = cpal::default_host()
        .default_output_device()
        .ok_or("no speaker (no default output device)")?;
    let cfg = dev
        .default_output_config()
        .map_err(|e| format!("speaker: {e}"))?;
    let (format, cfg) = (cfg.sample_format(), cfg.config());
    let queue: Queue = Default::default();
    let stream = match format {
        SampleFormat::F32 => output::<f32>(&dev, &cfg, queue.clone()),
        SampleFormat::I16 => output::<i16>(&dev, &cfg, queue.clone()),
        SampleFormat::U16 => output::<u16>(&dev, &cfg, queue.clone()),
        SampleFormat::I32 => output::<i32>(&dev, &cfg, queue.clone()),
        f => {
            return Err(format!(
                "the speaker takes {f} samples, which fax does not make"
            ));
        }
    }?;
    stream.play().map_err(|e| format!("speaker: {e}"))?;
    Ok(Box::new(CpalSpeaker {
        _stream: stream,
        queue,
        rate: cfg.sample_rate,
    }))
}

fn output<T: SizedSample + FromSample<f32>>(
    dev: &cpal::Device,
    cfg: &cpal::StreamConfig,
    queue: Queue,
) -> Result<cpal::Stream, String> {
    let ch = cfg.channels.max(1) as usize;
    dev.build_output_stream(
        cfg,
        move |out: &mut [T], _| {
            let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
            for frame in out.chunks_mut(ch) {
                frame.fill(T::from_sample(q.pop_front().unwrap_or(0.0)));
            }
        },
        |e| eprintln!("fax: speaker: {e}"),
        None,
    )
    .map_err(|e| format!("speaker: {e}"))
}

impl CpalSpeaker {
    fn queued(&self) -> usize {
        self.queue.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

impl Speaker for CpalSpeaker {
    fn rate(&self) -> u32 {
        self.rate
    }

    fn play(&mut self, samples: &[f32]) -> Result<(), String> {
        // Keep at most about a second queued.
        while self.queued() > self.rate as usize {
            std::thread::sleep(Duration::from_millis(20));
        }
        self.queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(samples);
        Ok(())
    }

    fn drain(&mut self) -> Result<(), String> {
        while self.queued() > 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
        // What the device itself still buffers.
        std::thread::sleep(Duration::from_millis(250));
        Ok(())
    }
}

pub fn microphone() -> Result<Box<dyn Microphone>, String> {
    let dev = cpal::default_host()
        .default_input_device()
        .ok_or("no microphone (no default input device)")?;
    let cfg = dev
        .default_input_config()
        .map_err(|e| format!("microphone: {e}"))?;
    let (format, cfg) = (cfg.sample_format(), cfg.config());
    let heard: Queue = Default::default();
    let stream = match format {
        SampleFormat::F32 => input::<f32>(&dev, &cfg, heard.clone()),
        SampleFormat::I16 => input::<i16>(&dev, &cfg, heard.clone()),
        SampleFormat::U16 => input::<u16>(&dev, &cfg, heard.clone()),
        SampleFormat::I32 => input::<i32>(&dev, &cfg, heard.clone()),
        f => {
            return Err(format!(
                "the microphone gives {f} samples, which fax does not take"
            ));
        }
    }?;
    stream.play().map_err(|e| format!("microphone: {e}"))?;
    Ok(Box::new(CpalMicrophone {
        _stream: stream,
        heard,
        rate: cfg.sample_rate,
    }))
}

fn input<T: SizedSample>(
    dev: &cpal::Device,
    cfg: &cpal::StreamConfig,
    heard: Queue,
) -> Result<cpal::Stream, String>
where
    f32: FromSample<T>,
{
    let ch = cfg.channels.max(1) as usize;
    // If fax falls more than 10 s behind, drop the oldest rather than grow without bound.
    let most = cfg.sample_rate as usize * 10;
    dev.build_input_stream(
        cfg,
        move |data: &[T], _| {
            let mut h = heard.lock().unwrap_or_else(|e| e.into_inner());
            h.extend(data.chunks(ch).map(|f| f[0].to_sample::<f32>()));
            let over = h.len().saturating_sub(most);
            h.drain(..over);
        },
        |e| eprintln!("fax: microphone: {e}"),
        None,
    )
    .map_err(|e| format!("microphone: {e}"))
}

impl Microphone for CpalMicrophone {
    fn rate(&self) -> u32 {
        self.rate
    }

    fn read(&mut self) -> Result<Vec<f32>, String> {
        std::thread::sleep(Duration::from_millis(50));
        Ok(self
            .heard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect())
    }
}
