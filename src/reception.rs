//! One reception from start to end, and the report of how it went.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::transfer::{Event, Incoming, format_chunks, hash_grouped};
use crate::wire::{Header, Reject};

/// How a reception ended.
#[derive(Clone, Debug, PartialEq)]
pub enum End {
    /// Every chunk came and the hash matched.
    Complete(Vec<u8>),
    /// Every chunk came but the whole does not match the header's hash.
    HashMismatch { got: [u8; 32] },
    /// The sender's last packet came, and chunks were missing.
    EndMarker,
    /// Nothing more was heard for this long after the transmission began.
    Silence(Duration),
    /// Stopped by the user.
    Stopped,
    /// The microphone failed.
    AudioError(String),
}

/// Everything noticed during one reception. Times are seconds since listening began.
#[derive(Debug, Default)]
pub struct Reception {
    incoming: Incoming,
    /// Packets that failed their checksum, with the chunk number they seemed to carry.
    damaged: Vec<Option<usize>>,
    /// Packets that were whole but not valid fax packets (other version, malformed).
    malformed: Vec<Reject>,
    /// Chunks whose number or length does not fit the header.
    misfit: Vec<usize>,
    other_file: usize,
    duplicates: usize,
    /// Transmissions ggwave started to hear but could not decode.
    undecodable: usize,
    first: Option<f64>,
    last: Option<f64>,
    /// The longest silence between two heard packets: (start, length).
    longest_gap: Option<(f64, f64)>,
}

impl Reception {
    pub fn new() -> Reception {
        Reception::default()
    }

    pub fn header(&self) -> Option<&Header> {
        self.incoming.header()
    }

    /// Something was heard at `t`: a packet, or a transmission that would not decode.
    fn heard(&mut self, t: f64) {
        if let Some(last) = self.last {
            let gap = t - last;
            if self.longest_gap.is_none_or(|(_, g)| gap > g) {
                self.longest_gap = Some((last, gap));
            }
        }
        self.first.get_or_insert(t);
        self.last = Some(t);
    }

    /// When the last thing was heard, if anything has been.
    pub fn last_heard(&self) -> Option<f64> {
        self.last
    }

    /// The longest silence between heard packets so far, in seconds.
    pub fn longest_gap(&self) -> f64 {
        self.longest_gap.map_or(0.0, |(_, g)| g)
    }

    /// ggwave started hearing a transmission at `t` but could not decode it.
    pub fn undecodable(&mut self, t: f64) {
        self.undecodable += 1;
        self.heard(t);
    }

    /// Take in a payload heard at `t`. Returns what it did, and the end if it ended the
    /// reception.
    pub fn accept(&mut self, payload: &[u8], t: f64) -> (Vec<Event>, Option<End>) {
        self.heard(t);
        let events = self.incoming.accept(payload);
        let mut end = None;
        for e in &events {
            match e {
                Event::Rejected(Reject::Checksum) => {
                    self.damaged.push(guess_index(payload, self.header()))
                }
                Event::Rejected(r) => self.malformed.push(r.clone()),
                Event::BadChunk { index } => self.misfit.push(*index),
                Event::OtherFile => self.other_file += 1,
                Event::Duplicate { .. } => self.duplicates += 1,
                Event::Complete(data) => end = Some(End::Complete(data.clone())),
                Event::HashMismatch { got, .. } => end = Some(End::HashMismatch { got: *got }),
                Event::Incomplete { .. } => end = Some(End::EndMarker),
                Event::Header(_) | Event::Chunk { .. } | Event::Early { .. } => {}
            }
        }
        (events, end)
    }

    /// The report of a reception that ended with `end`, having listened from `started` for
    /// `listened`.
    pub fn report(&self, end: &End, started: SystemTime, listened: Duration) -> String {
        let mut r = String::new();
        let at = |secs: f64| clock(started + Duration::from_secs_f64(secs.max(0.0)));
        let why = match end {
            End::Complete(_) => "received".to_string(),
            End::HashMismatch { .. } => {
                "every chunk arrived, but the file does not match its hash".into()
            }
            End::EndMarker => "the sender finished, but not every chunk arrived".into(),
            End::Silence(d) => format!("nothing more was heard for {} s", d.as_secs()),
            End::Stopped => "stopped (Ctrl-C)".into(),
            End::AudioError(e) => format!("the microphone failed: {e}"),
        };
        let _ = writeln!(r, "reception failed: {why}; nothing saved");

        match self.header() {
            Some(h) => {
                let _ = writeln!(
                    r,
                    "  header:       received: {:?}, {} bytes, {} chunks of {} bytes",
                    h.name,
                    h.size,
                    h.chunks(),
                    h.chunk_size
                );
                let _ = writeln!(r, "  hash:         {} (expected)", hash_grouped(&h.hash));
            }
            None => {
                let _ = writeln!(
                    r,
                    "  header:       MISSED: the file's name, size and hash never arrived intact"
                );
            }
        }

        match (self.header(), self.incoming.missing()) {
            (Some(h), Some(missing)) => {
                let _ = writeln!(
                    r,
                    "  chunks:       {} of {} received",
                    h.chunks() - missing.len(),
                    h.chunks()
                );
                if !missing.is_empty() {
                    let _ = writeln!(
                        r,
                        "  missing:      {} chunks: {}",
                        missing.len(),
                        format_chunks(&missing)
                    );
                    let _ = writeln!(
                        r,
                        "  bytes:        {} missing (from 0)",
                        byte_ranges(h, &missing)
                    );
                }
            }
            _ => {
                let early = self.incoming.early_chunks();
                let _ = writeln!(
                    r,
                    "  chunks:       {early} heard, but without the header they cannot be placed or checked"
                );
            }
        }
        if !self.damaged.is_empty() {
            let nums: Vec<String> = self
                .damaged
                .iter()
                .map(|i| i.map_or("?".to_string(), |i| (i + 1).to_string()))
                .collect();
            let _ = writeln!(
                r,
                "  damaged:      {} packets failed their checksum (seemed to be chunks: {})",
                self.damaged.len(),
                nums.join(", ")
            );
        }
        if !self.misfit.is_empty() {
            let nums: Vec<String> = self.misfit.iter().map(|i| (i + 1).to_string()).collect();
            let _ = writeln!(
                r,
                "  misfit:       chunks that do not fit the header: {}",
                nums.join(", ")
            );
        }
        if !self.malformed.is_empty() {
            let kinds: Vec<String> = self.malformed.iter().map(|m| m.to_string()).collect();
            let _ = writeln!(
                r,
                "  not fax:      {} packets: {}",
                self.malformed.len(),
                kinds.join(", ")
            );
        }
        if self.undecodable > 0 {
            let _ = writeln!(
                r,
                "  undecodable:  {} transmissions began but could not be decoded (noise, echo, or too quiet)",
                self.undecodable
            );
        }
        if self.other_file > 0 {
            let _ = writeln!(
                r,
                "  other file:   {} packets of a different file, ignored",
                self.other_file
            );
        }
        if let End::HashMismatch { got } = end {
            let _ = writeln!(r, "  hash:         {} received", hash_grouped(got));
        }

        let _ = writeln!(
            r,
            "  timing:       listened {} to {} ({})",
            at(0.0),
            at(listened.as_secs_f64()),
            span(listened.as_secs_f64())
        );
        match (self.first, self.last) {
            (Some(f), Some(l)) => {
                let _ = writeln!(r, "                first packet {}, last {}", at(f), at(l));
            }
            _ => {
                let _ = writeln!(r, "                no packet was heard");
            }
        }
        if let Some((from, gap)) = self.longest_gap {
            let _ = writeln!(
                r,
                "                longest silence between packets {} (from {})",
                span(gap),
                at(from)
            );
        }
        if let End::AudioError(e) = end {
            let _ = writeln!(r, "  audio error:  {e}");
        }
        let _ = write!(
            r,
            "advice: move the devices closer, raise the sender's volume, quiet the room (fans, voices), \
             and point the speaker at the microphone; if packets are damaged or undecodable, try a slower \
             --mode (normal) on both ends; then run fax send again"
        );
        r
    }
}

/// The chunk number a damaged data packet seemed to carry, if it looked like one of this file's.
fn guess_index(payload: &[u8], h: Option<&Header>) -> Option<usize> {
    if payload.len() < 12 || payload[1] != b'D' {
        return None;
    }
    let i = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    match h {
        Some(h) if i >= h.chunks() => None,
        _ => Some(i),
    }
}

/// The byte ranges (0-based, inclusive) that `missing` chunks of `h` cover, contiguous ones
/// merged.
fn byte_ranges(h: &Header, missing: &[usize]) -> String {
    let cs = h.chunk_size as usize;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for &i in missing {
        let (a, b) = (i * cs, i * cs + h.chunk_len(i) - 1);
        match ranges.last_mut() {
            Some(last) if last.1 + 1 == a => last.1 = b,
            _ => ranges.push((a, b)),
        }
    }
    ranges
        .iter()
        .map(|(a, b)| format!("{a}-{b}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `t` as a UTC time of day.
fn clock(t: SystemTime) -> String {
    let s = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) % 86400;
    format!("{:02}:{:02}:{:02} UTC", s / 3600, s / 60 % 60, s % 60)
}

fn span(secs: f64) -> String {
    let s = secs.round() as u64;
    if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s} s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::Offer;
    use crate::wire::Packet;

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    /// Feed `packets` one every 5 s; returns the end, if any.
    fn feed(rx: &mut Reception, packets: &[Packet]) -> Option<End> {
        packets
            .iter()
            .enumerate()
            .find_map(|(n, p)| rx.accept(&p.encode(), 5.0 * n as f64).1)
    }

    fn report(rx: &Reception, end: &End) -> String {
        rx.report(
            end,
            UNIX_EPOCH + Duration::from_secs(3600),
            Duration::from_secs(300),
        )
    }

    #[test]
    fn complete() {
        let d = data(1000);
        let offer = Offer::new("ok.bin", d.clone(), 100).unwrap();
        assert_eq!(
            feed(&mut Reception::new(), &offer.schedule()),
            Some(End::Complete(d))
        );
    }

    #[test]
    fn missing_chunks_end_at_the_end_marker() {
        let offer = Offer::new("m.txt", data(1000), 100).unwrap();
        let sched: Vec<Packet> = offer
            .schedule()
            .into_iter()
            .filter(|p| {
                !matches!(
                    p,
                    Packet::Data {
                        index: 3 | 4 | 8,
                        ..
                    }
                )
            })
            .collect();
        let mut rx = Reception::new();
        let end = feed(&mut rx, &sched).unwrap();
        assert_eq!(end, End::EndMarker);
        let r = report(&rx, &end);
        assert!(
            r.contains("the sender finished, but not every chunk arrived"),
            "{r}"
        );
        assert!(
            r.contains("\"m.txt\", 1000 bytes, 10 chunks of 100 bytes"),
            "{r}"
        );
        assert!(r.contains("7 of 10 received"), "{r}");
        assert!(r.contains("3 chunks: 4-5, 9"), "{r}");
        assert!(r.contains("bytes:        300-499, 800-899 missing"), "{r}");
        assert!(r.contains(&hash_grouped(&offer.header().hash)), "{r}");
        assert!(
            r.contains("listened 01:00:00 UTC to 01:05:00 UTC (5m 00s)"),
            "{r}"
        );
        assert!(r.contains("longest silence between packets 5 s"), "{r}");
        assert!(r.contains("advice:"), "{r}");
    }

    #[test]
    fn damaged_chunks_are_numbered() {
        let offer = Offer::new("d", data(300), 100).unwrap();
        let mut sched: Vec<Vec<u8>> = offer.schedule().iter().map(Packet::encode).collect();
        sched[2][20] ^= 0x55; // chunk 2's data
        let mut rx = Reception::new();
        let end = sched
            .iter()
            .enumerate()
            .find_map(|(n, p)| rx.accept(p, n as f64).1)
            .unwrap();
        assert_eq!(end, End::EndMarker);
        let r = report(&rx, &end);
        assert!(
            r.contains("1 packets failed their checksum (seemed to be chunks: 2)"),
            "{r}"
        );
        assert!(r.contains("missing:      1 chunks: 2"), "{r}");
        assert!(r.contains("bytes:        100-199 missing"), "{r}");
    }

    #[test]
    fn missed_header_is_reported() {
        let offer = Offer::new("h", data(300), 100).unwrap();
        let sched: Vec<Packet> = offer
            .schedule()
            .into_iter()
            .filter(|p| matches!(p, Packet::Data { .. }))
            .collect();
        let mut rx = Reception::new();
        assert_eq!(feed(&mut rx, &sched), None);
        let end = End::Silence(Duration::from_secs(30));
        let r = report(&rx, &end);
        assert!(r.contains("nothing more was heard for 30 s"), "{r}");
        assert!(r.contains("header:       MISSED"), "{r}");
        assert!(r.contains("3 heard, but without the header"), "{r}");
    }

    #[test]
    fn hash_mismatch_shows_both() {
        let offer = Offer::new("x", data(300), 100).unwrap();
        let mut h = offer.header().clone();
        h.hash[20] ^= 0xff;
        let mut rx = Reception::new();
        rx.accept(
            &Packet::Header {
                header: h.clone(),
                last: false,
            }
            .encode(),
            0.0,
        );
        let end = (0..3)
            .find_map(|i| rx.accept(&offer.chunk(i).encode(), 1.0 + i as f64).1)
            .unwrap();
        assert_eq!(
            end,
            End::HashMismatch {
                got: offer.header().hash
            }
        );
        let r = report(&rx, &end);
        assert!(
            r.contains(&format!("{} (expected)", hash_grouped(&h.hash))),
            "{r}"
        );
        assert!(
            r.contains(&format!("{} received", hash_grouped(&offer.header().hash))),
            "{r}"
        );
    }

    #[test]
    fn nothing_heard_stopped_or_audio_error() {
        let mut rx = Reception::new();
        rx.undecodable(12.0);
        let r = report(&rx, &End::Stopped);
        assert!(
            r.contains("stopped (Ctrl-C)")
                && r.contains("1 transmissions began but could not be decoded"),
            "{r}"
        );
        let r = report(&Reception::new(), &End::AudioError("/dev/dsp: gone".into()));
        assert!(
            r.contains("the microphone failed: /dev/dsp: gone")
                && r.contains("no packet was heard"),
            "{r}"
        );
    }
}
