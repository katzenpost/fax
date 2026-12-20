//! One reception from start to end, and the report of how it went.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::crypto::{self, KdfLimits, OpenError, Passphrase};
use crate::transfer::{self, Event, Incoming, format_chunks, hash_grouped};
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
    /// The file is encrypted, and no passphrase was given.
    Locked,
    /// A passphrase was given, but the file was sent unencrypted.
    NotEncrypted,
    /// The file is encrypted but could not be opened.
    Unopened(OpenError),
}

/// What a receiver opens encrypted files with.
#[derive(Debug, Default)]
pub struct Unlock {
    /// The passphrase; with one, only an encrypted file is accepted.
    pub passphrase: Option<Passphrase>,
    /// The KDF parameters accepted from a sender, checked before deriving.
    pub kdf_limits: KdfLimits,
}

/// Everything noticed during one reception. Times are seconds since listening began.
#[derive(Debug, Default)]
pub struct Reception {
    incoming: Incoming,
    unlock: Unlock,
    /// An encrypted file's name, once decrypted.
    opened_name: Option<String>,
    /// Whether a key was derived and the AEAD tried: only once every chunk arrived and the bytes
    /// matched the header's hash.
    decryption_attempted: bool,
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

    /// A reception that opens encrypted files with `unlock`.
    pub fn with(unlock: Unlock) -> Reception {
        Reception {
            unlock,
            ..Reception::default()
        }
    }

    pub fn header(&self) -> Option<&Header> {
        self.incoming.header()
    }

    /// The file's name: the header's, or for an encrypted file the one inside it, once opened.
    pub fn file_name(&self) -> Option<&str> {
        match self.header()? {
            h if h.sealed.is_none() => Some(&h.name),
            _ => self.opened_name.as_deref(),
        }
    }

    /// What a header of an encrypted file (or of a plain one) ends, before any chunk: no
    /// passphrase for an encrypted file, a passphrase for a plain one, or encryption fields that
    /// cannot be opened here.
    fn check_header(&self, h: &Header) -> Option<End> {
        match (&h.sealed, &self.unlock.passphrase) {
            (Some(_), None) => Some(End::Locked),
            (None, Some(_)) => Some(End::NotEncrypted),
            (Some(s), Some(_)) => crypto::check(s, &self.unlock.kdf_limits)
                .err()
                .map(End::Unopened),
            (None, None) => None,
        }
    }

    /// Whether the key was derived and decryption tried.
    pub fn decryption_attempted(&self) -> bool {
        self.decryption_attempted
    }

    /// The end that `sent` makes, once every chunk has arrived and passed its CRC and the whole
    /// matches the header's hash (checked by [`Incoming`] before it reports the file complete).
    /// Only now, for an encrypted file, is the key derived and the AEAD tried.
    fn complete(&mut self, sent: &[u8]) -> End {
        let h = self.header().expect("a complete file has a header");
        if let Some(end) = self.check_header(h) {
            return end;
        }
        let (Some(sealed), Some(pass)) = (&h.sealed, &self.unlock.passphrase) else {
            return End::Complete(sent.to_vec());
        };
        let opened = crypto::open(
            pass,
            sealed,
            sent,
            &h.associated_data(),
            &self.unlock.kdf_limits,
        );
        self.decryption_attempted = true;
        match opened.map(|plain| transfer::unpack(&plain)) {
            Ok(Some((name, file))) => {
                self.opened_name = Some(name);
                End::Complete(file)
            }
            // Authentic, but not as fax packs it: only a broken sender does that.
            Ok(None) => End::Unopened(OpenError::BadFields(
                "the decrypted file is malformed".into(),
            )),
            Err(e) => End::Unopened(e),
        }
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
                Event::Complete(data) => end = Some(self.complete(data)),
                Event::HashMismatch { got, .. } => end = Some(End::HashMismatch { got: *got }),
                Event::Incomplete { .. } => end = Some(End::EndMarker),
                Event::Header(h) => end = self.check_header(h),
                Event::Chunk { .. } | Event::Early { .. } => {}
            }
            if end.is_some() {
                break;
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
            End::HashMismatch { .. } => "every chunk arrived and passed its checksum, but the \
                                         bytes received do not match the header's hash"
                .into(),
            End::EndMarker => "the sender finished, but not every chunk arrived".into(),
            End::Silence(d) => format!("nothing more was heard for {} s", d.as_secs()),
            End::Stopped => "stopped (Ctrl-C)".into(),
            End::AudioError(e) => format!("the microphone failed: {e}"),
            End::Locked => "the file is encrypted, and no passphrase was given \
                            (--passphrase-file FILE or --passphrase)"
                .into(),
            End::NotEncrypted => "a passphrase was given, but the file was sent unencrypted; \
                                  to accept it, receive without a passphrase"
                .into(),
            End::Unopened(OpenError::Failed) => {
                "every chunk arrived intact and matched the header's hash, so reception worked, \
                 but the AEAD refused to open the file: the passphrase is wrong, or the file or \
                 its header was altered"
                    .into()
            }
            End::Unopened(e) => e.to_string(),
        };
        // The checks run in order, and the first that fails is the only one reported: reception
        // (the header and every chunk, each passing its CRC), then the integrity of the whole
        // (the header's hash of the bytes sent), and only then decryption.
        let kind = match end {
            End::Unopened(_) if self.decryption_attempted => "decryption failed",
            End::Unopened(_) | End::Locked | End::NotEncrypted => "refused",
            End::HashMismatch { .. } => "transmission corrupted",
            _ => "reception failed",
        };
        let _ = writeln!(r, "{kind}: {why}; nothing saved");

        match self.header() {
            Some(h) => {
                let what = match &h.sealed {
                    Some(_) => "encrypted (name hidden)".to_string(),
                    None => format!("{:?}", h.name),
                };
                let _ = writeln!(
                    r,
                    "  header:       received: {what}, {} bytes, {} chunks of {} bytes",
                    h.size,
                    h.chunks(),
                    h.chunk_size
                );
                if let Some(s) = &h.sealed {
                    let _ = writeln!(r, "  encryption:   {} {}, {}", s.kdf, s.kdf_params, s.aead);
                }
                let of = if h.sealed.is_some() {
                    ", of the ciphertext"
                } else {
                    ""
                };
                let _ = writeln!(
                    r,
                    "  hash:         {} (expected{of})",
                    hash_grouped(&h.hash)
                );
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
        let advice = match end {
            End::Locked | End::NotEncrypted => {
                "agree with the sender whether to encrypt, then run fax recv and fax send again"
            }
            End::Unopened(OpenError::Failed) => {
                "check that both ends use the same passphrase (a passphrase file's one trailing \
                 newline is ignored), then run fax recv and fax send again; if it keeps failing, \
                 someone may be altering the transmission"
            }
            End::Unopened(OpenError::TooCostly { .. }) => {
                "raise --max-kdf-memory if this machine has the memory, or have the sender use \
                 the default --kdf-profile"
            }
            End::Unopened(OpenError::UnknownParams { .. } | OpenError::OverCap(_)) => {
                "have the sender use a --kdf-profile, or receive with --allow-custom-kdf if you \
                 trust these parameters"
            }
            End::Unopened(_) => "have the sender use the default --kdf and --aead",
            _ => "",
        };
        if !advice.is_empty() {
            let _ = write!(r, "advice: {advice}");
            return r;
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
            r.starts_with("reception failed: the sender finished, but not every chunk arrived"),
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

    mod encrypted {
        use super::*;
        use crate::crypto::tests::{pass, sealer};
        use crate::wire::Header;

        fn unlock(p: &str) -> Unlock {
            Unlock {
                passphrase: Some(pass(p)),
                kdf_limits: crate::crypto::tests::TEST_LIMITS,
            }
        }

        fn offer(d: &[u8]) -> Offer {
            Offer::encrypted("plans.txt", d.to_vec(), 100, &pass("right"), &sealer()).unwrap()
        }

        #[test]
        fn round_trip() {
            let d = data(1000);
            let mut rx = Reception::with(unlock("right"));
            assert_eq!(feed(&mut rx, &offer(&d).schedule()), Some(End::Complete(d)));
            assert_eq!(rx.file_name(), Some("plans.txt"));
        }

        #[test]
        fn a_wrong_passphrase_fails_and_says_so() {
            let mut rx = Reception::with(unlock("wrong"));
            let end = feed(&mut rx, &offer(&data(300)).schedule()).unwrap();
            assert_eq!(end, End::Unopened(OpenError::Failed));
            assert!(rx.decryption_attempted());
            assert_eq!(rx.file_name(), None);
            let r = report(&rx, &end);
            assert!(
                r.starts_with(
                    "decryption failed: every chunk arrived intact and matched the header's hash"
                ) && r.contains("the passphrase is wrong"),
                "{r}"
            );
            assert!(r.contains("nothing saved"), "{r}");
            assert!(r.contains("encrypted (name hidden), 326 bytes"), "{r}");
            assert!(
                r.contains("encryption:   Argon2id m=64,t=1,p=1, XChaCha20-Poly1305"),
                "{r}"
            );
            assert!(r.contains("same passphrase"), "{r}");
        }

        /// `offer`'s file sent again with `sent` changed by `f` and `header` by `g`, its hash
        /// (so its file id) recomputed, as someone altering the transmission would.
        fn altered(o: &Offer, f: impl Fn(&mut Vec<u8>), g: impl Fn(&mut Header)) -> Offer {
            let mut sent = o.sent().to_vec();
            f(&mut sent);
            let mut h = o.header().clone();
            g(&mut h);
            h.hash = transfer::hash(&sent);
            Offer::raw(h, sent)
        }

        #[test]
        fn tampering_fails() {
            let o = offer(&data(300));
            let cases: [(&str, Offer); 4] = [
                ("ciphertext", altered(&o, |s| s[50] ^= 1, |_| {})),
                ("tag", altered(&o, |s| *s.last_mut().unwrap() ^= 1, |_| {})),
                (
                    "nonce",
                    altered(&o, |_| {}, |h| h.sealed.as_mut().unwrap().nonce[0] ^= 1),
                ),
                ("chunk size", altered(&o, |_| {}, |h| h.chunk_size = 99)),
            ];
            for (what, o) in cases {
                let mut rx = Reception::with(unlock("right"));
                assert_eq!(
                    feed(&mut rx, &o.schedule()),
                    Some(End::Unopened(OpenError::Failed)),
                    "{what}"
                );
            }
            let o = altered(
                &o,
                |_| {},
                |h| h.sealed.as_mut().unwrap().kdf_params = "m=64,t=2,p=1".into(),
            );
            let mut rx = Reception::with(unlock("right"));
            assert_eq!(
                feed(&mut rx, &o.schedule()),
                Some(End::Unopened(OpenError::Failed)),
                "KDF parameters"
            );
        }

        /// Asserts that `rx` ended in a failure of reception or integrity, reported as
        /// `kind`, without deriving a key or mentioning decryption.
        fn not_decrypted(rx: &Reception, end: &End, kind: &str) -> String {
            assert!(!rx.decryption_attempted(), "{end:?}");
            let r = report(rx, end);
            assert!(r.starts_with(kind), "{r}");
            assert!(!r.contains("decrypt") && !r.contains("passphrase"), "{r}");
            r
        }

        #[test]
        fn a_missing_chunk_is_a_reception_failure_not_a_decryption_one() {
            let sched: Vec<Packet> = offer(&data(300))
                .schedule()
                .into_iter()
                .filter(|p| !matches!(p, Packet::Data { index: 1, .. }))
                .collect();
            let mut rx = Reception::with(unlock("right"));
            let end = feed(&mut rx, &sched).unwrap();
            assert_eq!(end, End::EndMarker);
            let r = not_decrypted(&rx, &end, "reception failed: the sender finished");
            assert!(r.contains("missing:      1 chunks: 2"), "{r}");
            assert!(r.contains("bytes:        100-199 missing"), "{r}");
        }

        #[test]
        fn a_damaged_chunk_is_a_reception_failure_not_a_decryption_one() {
            let o = offer(&data(300));
            let mut sched: Vec<Vec<u8>> = o.schedule().iter().map(Packet::encode).collect();
            sched[2][20] ^= 0x55; // chunk 2's data: its CRC fails
            let mut rx = Reception::with(unlock("right"));
            let end = sched
                .iter()
                .enumerate()
                .find_map(|(n, p)| rx.accept(p, n as f64).1)
                .unwrap();
            assert_eq!(end, End::EndMarker);
            let r = not_decrypted(&rx, &end, "reception failed:");
            assert!(
                r.contains("failed their checksum (seemed to be chunks: 2)"),
                "{r}"
            );
            assert!(r.contains("missing:      1 chunks: 2"), "{r}");
        }

        #[test]
        fn a_ciphertext_hash_mismatch_is_corruption_not_a_decryption_failure() {
            let o = offer(&data(300));
            // The header's hash keeps the file id (its first 4 bytes) but not the rest.
            let mut h = o.header().clone();
            h.hash[31] ^= 1;
            let o = Offer::raw(h, o.sent().to_vec());
            let mut rx = Reception::with(unlock("right"));
            let end = feed(&mut rx, &o.schedule()).unwrap();
            assert!(matches!(end, End::HashMismatch { .. }), "{end:?}");
            let r = not_decrypted(&rx, &end, "transmission corrupted: every chunk arrived");
            assert!(r.contains("do not match the header's hash"), "{r}");
        }

        #[test]
        fn no_passphrase_ends_at_the_header() {
            let mut rx = Reception::new();
            let sched = offer(&data(300)).schedule();
            let (_, end) = rx.accept(&sched[0].encode(), 0.0);
            assert_eq!(end, Some(End::Locked));
            let r = report(&rx, &End::Locked);
            assert!(
                r.contains("the file is encrypted, and no passphrase was given"),
                "{r}"
            );
        }

        #[test]
        fn a_passphrase_refuses_a_plain_file() {
            let plain = Offer::new("p", data(300), 100).unwrap();
            let mut rx = Reception::with(unlock("right"));
            assert_eq!(feed(&mut rx, &plain.schedule()), Some(End::NotEncrypted));
            let r = report(&rx, &End::NotEncrypted);
            assert!(r.contains("sent unencrypted"), "{r}");
        }

        #[test]
        fn costly_kdf_parameters_end_at_the_header() {
            let o = altered(
                &offer(&data(300)),
                |_| {},
                |h| h.sealed.as_mut().unwrap().kdf_params = "m=4194304,t=1,p=1".into(),
            );
            let mut rx = Reception::with(unlock("right"));
            let (_, end) = rx.accept(&o.schedule()[0].encode(), 0.0);
            let end = end.unwrap();
            assert_eq!(
                end,
                End::Unopened(OpenError::TooCostly {
                    needs: 4 << 30,
                    limit: 64 << 20
                })
            );
            let r = report(&rx, &end);
            assert!(
                r.contains("needs 4096 MiB of memory, more than the limit of 64 MiB"),
                "{r}"
            );
            assert!(
                r.starts_with("refused:") && r.contains("--max-kdf-memory 4096 allows it"),
                "{r}"
            );
        }

        #[test]
        fn unknown_kdf_parameters_are_refused_at_the_header() {
            // Real default receiver limits: the cheap test parameters are no profile.
            let mut rx = Reception::with(Unlock {
                passphrase: Some(pass("right")),
                ..Unlock::default()
            });
            let (_, end) = rx.accept(&offer(&data(300)).schedule()[0].encode(), 0.0);
            let end = end.unwrap();
            assert!(!rx.decryption_attempted());
            let r = report(&rx, &end);
            assert!(
                r.starts_with("refused: unknown key-stretching parameters Argon2id m=64,t=1,p=1"),
                "{r}"
            );
            assert!(r.contains("--allow-custom-kdf"), "{r}");
        }
    }
}
