//! Files into packets and packets back into files, independent of sound.

use std::collections::{BTreeMap, HashMap};

use crate::crypto::{self, Passphrase, Sealer};
use crate::wire::{Header, MAX_CHUNK, MAX_NAME, Packet, Reject};

/// The largest file fax sends: at audible speeds this is already more than an hour of sound.
pub const MAX_FILE: usize = 64 * 1024;
/// The most bytes an AEAD may add for fax to use it.
const MAX_TAG: usize = 64;
/// The most bytes a header may announce: the largest file, encrypted with its name.
pub const MAX_SENT: usize = MAX_FILE + 1 + MAX_NAME + MAX_TAG;
/// File bytes per data packet.
pub const CHUNK: usize = MAX_CHUNK;
/// The sender repeats the header after this many data packets, so that a receiver that missed
/// the first one (or started listening late) still learns what it is receiving.
pub const HEADER_EVERY: usize = 16;

/// BLAKE2b-256 of `data`.
pub fn hash(data: &[u8]) -> [u8; 32] {
    crypto::hash(data)
}

/// A hash as hex in groups of four, easy to read aloud and compare by eye.
pub fn hash_grouped(hash: &[u8; 32]) -> String {
    hash.chunks(2)
        .map(|p| format!("{:02x}{:02x}", p[0], p[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferError {
    TooLarge(usize),
    ChunkSize(usize),
    /// Encryption failed, or its fields do not fit a header.
    Encryption(String),
}

impl std::fmt::Display for OfferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OfferError::TooLarge(n) => write!(
                f,
                "{n} bytes is too big: fax sends at most {} KiB, which already takes over an hour at audible speeds",
                MAX_FILE / 1024
            ),
            OfferError::ChunkSize(n) => {
                write!(f, "chunk size {n}: it must be 1 to {MAX_CHUNK} bytes")
            }
            OfferError::Encryption(e) => write!(f, "cannot encrypt: {e}"),
        }
    }
}

impl std::error::Error for OfferError {}

/// A file ready to send.
#[derive(Clone, Debug)]
pub struct Offer {
    header: Header,
    /// The bytes sent: the file, or its ciphertext.
    data: Vec<u8>,
    /// BLAKE2b-256 of the file itself.
    file_hash: [u8; 32],
}

impl Offer {
    /// Offer `data` under `name` (trimmed to fit the header), in chunks of `chunk_size` bytes.
    pub fn new(name: &str, data: Vec<u8>, chunk_size: usize) -> Result<Offer, OfferError> {
        check(&data, chunk_size)?;
        let file_hash = hash(&data);
        let header = Header {
            size: data.len() as u32,
            chunk_size: chunk_size as u8,
            hash: file_hash,
            name: truncate_utf8(name, MAX_NAME).to_string(),
            sealed: None,
        };
        Ok(Offer {
            header,
            data,
            file_hash,
        })
    }

    /// Offer `data` under `name` like [`Offer::new`], but encrypted under `passphrase` with a
    /// fresh salt and nonce from `sealer`. The name is encrypted along with the file.
    pub fn encrypted(
        name: &str,
        data: Vec<u8>,
        chunk_size: usize,
        passphrase: &Passphrase,
        sealer: &Sealer,
    ) -> Result<Offer, OfferError> {
        check(&data, chunk_size)?;
        let sealed = sealer.fresh().map_err(OfferError::Encryption)?;
        if !sealed.fits() {
            return Err(OfferError::Encryption(format!(
                "{} with {} and {} takes more than the {MAX_NAME} bytes a header has for it",
                sealed.kdf, sealed.kdf_params, sealed.aead
            )));
        }
        if sealer.tag_size() > MAX_TAG {
            return Err(OfferError::Encryption(format!(
                "{} adds more than {MAX_TAG} bytes",
                sealed.aead
            )));
        }
        let name = truncate_utf8(name, MAX_NAME);
        let mut plain = crypto::SecretBytes::new(Vec::with_capacity(1 + name.len() + data.len()));
        plain.push(name.len() as u8);
        plain.extend(name.as_bytes());
        plain.extend(&data);
        let size = plain.len() + sealer.tag_size();
        if size.div_ceil(chunk_size) > u16::MAX as usize + 1 {
            return Err(OfferError::TooLarge(data.len()));
        }
        let mut header = Header {
            size: size as u32,
            chunk_size: chunk_size as u8,
            hash: [0; 32],
            name: String::new(),
            sealed: Some(sealed),
        };
        let sent = crypto::seal(
            passphrase,
            header.sealed.as_ref().unwrap(),
            &plain,
            &header.associated_data(),
        )
        .map_err(OfferError::Encryption)?;
        assert_eq!(sent.len(), size, "the AEAD adds its tag size");
        header.hash = hash(&sent);
        Ok(Offer {
            header,
            data: sent,
            file_hash: hash(&data),
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// BLAKE2b-256 of the file itself (for an encrypted file, not what the header carries).
    pub fn file_hash(&self) -> &[u8; 32] {
        &self.file_hash
    }

    pub fn chunks(&self) -> usize {
        self.header.chunks()
    }

    /// Data packet `index` (0-based).
    pub fn chunk(&self, index: usize) -> Packet {
        let cs = self.header.chunk_size as usize;
        let start = index * cs;
        Packet::Data {
            id: self.header.id(),
            index: index as u16,
            data: self.data[start..(start + cs).min(self.data.len())].to_vec(),
        }
    }

    /// The packets to send, in order: the header, every chunk with the header again after
    /// every [`HEADER_EVERY`] chunks, and the header marked last.
    pub fn schedule(&self) -> Vec<Packet> {
        let h = |last| Packet::Header {
            header: self.header.clone(),
            last,
        };
        let mut out = vec![h(self.chunks() == 0)];
        for i in 0..self.chunks() {
            if i > 0 && i % HEADER_EVERY == 0 {
                out.push(h(false));
            }
            out.push(self.chunk(i));
        }
        if self.chunks() > 0 {
            out.push(h(true));
        }
        out
    }
}

fn check(data: &[u8], chunk_size: usize) -> Result<(), OfferError> {
    if data.len() > MAX_FILE {
        return Err(OfferError::TooLarge(data.len()));
    }
    if !(1..=MAX_CHUNK).contains(&chunk_size) {
        return Err(OfferError::ChunkSize(chunk_size));
    }
    Ok(())
}

/// The name and the file from an encrypted file's plaintext: `name length u8, name, file`.
pub fn unpack(plain: &[u8]) -> Option<(String, Vec<u8>)> {
    let (&n, rest) = plain.split_first()?;
    let (name, file) = rest.split_at_checked(n as usize)?;
    Some((String::from_utf8_lossy(name).into_owned(), file.to_vec()))
}

fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// What one received payload did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The first header of the file: what is coming.
    Header(Header),
    /// The sender's last packet of a transmission came, but `missing` (0-based chunks) did not:
    /// that transmission was incomplete.
    Incomplete { missing: Vec<usize> },
    /// A new chunk (0-based `index`) arrived; `have` of `of` are now in.
    Chunk {
        index: usize,
        have: usize,
        of: usize,
    },
    /// A chunk heard before.
    Duplicate { index: usize },
    /// A chunk heard before its file's header; kept until the header comes.
    Early { index: usize },
    /// A packet of some other file than the one being received.
    OtherFile,
    /// A payload that is not a valid packet.
    Rejected(Reject),
    /// A chunk that does not fit its header (bad index or length).
    BadChunk { index: usize },
    /// Every chunk is in and the hash matches: the file.
    Complete(Vec<u8>),
    /// Every chunk is in but the hash does not match.
    HashMismatch { expected: [u8; 32], got: [u8; 32] },
}

/// Chunks heard before any header are kept, up to this many in all.
const MAX_EARLY: usize = 2 * MAX_FILE / 64;

/// A file being received.
#[derive(Default, Debug)]
pub struct Incoming {
    header: Option<Header>,
    chunks: BTreeMap<usize, Vec<u8>>,
    early: HashMap<[u8; 4], BTreeMap<usize, Vec<u8>>>,
    done: bool,
}

impl Incoming {
    pub fn new() -> Incoming {
        Incoming::default()
    }

    pub fn header(&self) -> Option<&Header> {
        self.header.as_ref()
    }

    /// The 0-based chunks not yet received, or `None` before a header.
    pub fn missing(&self) -> Option<Vec<usize>> {
        let h = self.header.as_ref()?;
        Some(
            (0..h.chunks())
                .filter(|i| !self.chunks.contains_key(i))
                .collect(),
        )
    }

    /// How many chunks are waiting for a header.
    pub fn early_chunks(&self) -> usize {
        self.early.values().map(|m| m.len()).sum()
    }

    /// Take in one payload as ggwave heard it.
    pub fn accept(&mut self, payload: &[u8]) -> Vec<Event> {
        let p = match Packet::decode(payload) {
            Ok(p) => p,
            Err(r) => return vec![Event::Rejected(r)],
        };
        let mut events = Vec::new();
        match p {
            Packet::Header { header: h, last } => match &self.header {
                None if h.size as usize > MAX_SENT => events.push(Event::OtherFile),
                None => {
                    let early = self.early.remove(&h.id()).unwrap_or_default();
                    self.early.clear();
                    events.push(Event::Header(h.clone()));
                    self.header = Some(h);
                    for (index, data) in early {
                        events.push(self.store(index, data));
                    }
                    if self.missing().unwrap().is_empty() {
                        events.extend(self.finish());
                    } else if last {
                        events.push(Event::Incomplete {
                            missing: self.missing().unwrap(),
                        });
                    }
                }
                Some(cur) if *cur == h => {
                    if last {
                        events.push(Event::Incomplete {
                            missing: self.missing().unwrap(),
                        });
                    }
                }
                Some(_) => events.push(Event::OtherFile),
            },
            Packet::Data { id, index, data } => {
                let index = index as usize;
                match &self.header {
                    Some(h) if h.id() == id => {
                        let e = self.store(index, data);
                        let full = matches!(e, Event::Chunk { have, of, .. } if have == of);
                        events.push(e);
                        if full {
                            events.extend(self.finish());
                        }
                    }
                    Some(_) => events.push(Event::OtherFile),
                    None => {
                        let total: usize = self.early.values().map(|m| m.len()).sum();
                        if total < MAX_EARLY {
                            self.early.entry(id).or_default().insert(index, data);
                        }
                        events.push(Event::Early { index });
                    }
                }
            }
        }
        events
    }

    fn store(&mut self, index: usize, data: Vec<u8>) -> Event {
        let h = self.header.as_ref().unwrap();
        if index >= h.chunks() || data.len() != h.chunk_len(index) {
            return Event::BadChunk { index };
        }
        if self.chunks.contains_key(&index) {
            return Event::Duplicate { index };
        }
        self.chunks.insert(index, data);
        Event::Chunk {
            index,
            have: self.chunks.len(),
            of: h.chunks(),
        }
    }

    fn finish(&mut self) -> Option<Event> {
        if self.done {
            return None;
        }
        self.done = true;
        let h = self.header.as_ref().unwrap();
        let data: Vec<u8> = self.chunks.values().flatten().copied().collect();
        let got = hash(&data);
        Some(if got == h.hash {
            Event::Complete(data)
        } else {
            Event::HashMismatch {
                expected: h.hash,
                got,
            }
        })
    }
}

/// 0-based chunk indices as a 1-based list for people: `1, 4, 7-9`.
pub fn format_chunks(indices: &[usize]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < indices.len() {
        let mut j = i;
        while j + 1 < indices.len() && indices[j + 1] == indices[j] + 1 {
            j += 1;
        }
        out.push(if i == j {
            format!("{}", indices[i] + 1)
        } else {
            format!("{}-{}", indices[i] + 1, indices[j] + 1)
        });
        i = j + 1;
    }
    out.join(", ")
}

/// A received file name made safe to create in the current directory: no directories, no
/// control or shell-awkward characters, no leading dot, not empty.
pub fn sanitize_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let s: String = base
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | ',' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let s = s.trim().trim_start_matches('.').to_string();
    if s.is_empty() || s.chars().all(|c| c == '.' || c == '_') {
        "received.bin".into()
    } else {
        s
    }
}

#[cfg(test)]
impl Offer {
    /// `data` as is under `header`, for tests that tamper with what is sent.
    pub(crate) fn raw(header: Header, data: Vec<u8>) -> Offer {
        Offer {
            file_hash: header.hash,
            header,
            data,
        }
    }

    /// The bytes sent.
    pub(crate) fn sent(&self) -> &[u8] {
        &self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn file(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + i / 3) as u8).collect()
    }

    fn run(inc: &mut Incoming, packets: &[Packet]) -> Vec<Event> {
        packets
            .iter()
            .flat_map(|p| inc.accept(&p.encode()))
            .collect()
    }

    fn completed(events: &[Event]) -> Option<&Vec<u8>> {
        events.iter().find_map(|e| {
            if let Event::Complete(d) = e {
                Some(d)
            } else {
                None
            }
        })
    }

    #[test]
    fn whole_file_in_order() {
        let data = file(1000);
        let offer = Offer::new("a.txt", data.clone(), 64).unwrap();
        let sched = offer.schedule();
        assert_eq!(sched.len(), 1 + 16 + 1);
        let mut inc = Incoming::new();
        let ev = run(&mut inc, &sched);
        assert_eq!(completed(&ev), Some(&data));
        assert!(matches!(ev[0], Event::Header(ref h) if h.name == "a.txt" && h.size == 1000));
    }

    #[test]
    fn header_repeats_and_the_last_is_marked() {
        let offer = Offer::new("b", file(40 * 10), 10).unwrap();
        let sched = offer.schedule();
        let headers: Vec<bool> = sched
            .iter()
            .filter_map(|p| {
                if let Packet::Header { last, .. } = p {
                    Some(*last)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            headers,
            [false, false, false, true],
            "start, after 16 and 32, end"
        );
        assert!(matches!(
            sched.last(),
            Some(Packet::Header { last: true, .. })
        ));
    }

    #[test]
    fn a_gap_is_incomplete_and_duplicates_are_harmless() {
        let data = file(2000);
        let offer = Offer::new("c", data.clone(), 100).unwrap();
        let lost = [0usize, 5, 6, 7, 19];
        let sched: Vec<Packet> = offer
            .schedule()
            .into_iter()
            .filter(
                |p| !matches!(p, Packet::Data { index, .. } if lost.contains(&(*index as usize))),
            )
            .collect();
        let mut inc = Incoming::new();
        let ev = run(&mut inc, &sched);
        assert!(completed(&ev).is_none());
        assert_eq!(
            ev.last(),
            Some(&Event::Incomplete {
                missing: lost.to_vec()
            })
        );
        assert_eq!(format_chunks(&inc.missing().unwrap()), "1, 6-8, 20");
        // Duplicates (an echo, say) are harmless, and the gaps still fill.
        let ev = run(&mut inc, &offer.schedule());
        assert_eq!(completed(&ev), Some(&data));
        assert!(ev.iter().any(|e| matches!(e, Event::Duplicate { .. })));
    }

    #[test]
    fn chunks_before_the_header_are_kept() {
        let data = file(500);
        let offer = Offer::new("d", data.clone(), 50).unwrap();
        let sched = offer.schedule();
        let mut inc = Incoming::new();
        // Lose the first header: chunks wait for the last one.
        let ev = run(&mut inc, &sched[1..sched.len() - 1]);
        assert!(
            ev.iter().all(|e| matches!(e, Event::Early { .. })),
            "{ev:?}"
        );
        let ev = run(&mut inc, &sched[sched.len() - 1..]);
        assert_eq!(completed(&ev), Some(&data));
    }

    #[test]
    fn corrupt_and_misfit_chunks_are_refused() {
        let offer = Offer::new("e", file(300), 100).unwrap();
        let mut inc = Incoming::new();
        run(&mut inc, &offer.schedule()[..1]);
        let mut bad = offer.chunk(1).encode();
        bad[10] ^= 0x20;
        assert_eq!(inc.accept(&bad), vec![Event::Rejected(Reject::Checksum)]);
        let short = Packet::Data {
            id: offer.header().id(),
            index: 1,
            data: vec![0; 99],
        };
        assert_eq!(
            inc.accept(&short.encode()),
            vec![Event::BadChunk { index: 1 }]
        );
        let past = Packet::Data {
            id: offer.header().id(),
            index: 3,
            data: vec![0; 100],
        };
        assert_eq!(
            inc.accept(&past.encode()),
            vec![Event::BadChunk { index: 3 }]
        );
        let other = Packet::Data {
            id: [0xee; 4],
            index: 0,
            data: vec![0; 100],
        };
        assert_eq!(inc.accept(&other.encode()), vec![Event::OtherFile]);
        assert_eq!(inc.missing(), Some(vec![0, 1, 2]));
    }

    #[test]
    fn hash_mismatch_is_reported() {
        let offer = Offer::new("f", file(300), 100).unwrap();
        // A header whose hash shares the file id but not the rest.
        let mut h = offer.header().clone();
        h.hash[31] ^= 1;
        let mut inc = Incoming::new();
        let mut ev = inc.accept(
            &Packet::Header {
                header: h.clone(),
                last: false,
            }
            .encode(),
        );
        for i in 0..3 {
            ev.extend(inc.accept(&offer.chunk(i).encode()));
        }
        assert_eq!(
            ev.last(),
            Some(&Event::HashMismatch {
                expected: h.hash,
                got: offer.header().hash
            })
        );
    }

    #[test]
    fn empty_file() {
        let offer = Offer::new("empty", vec![], CHUNK).unwrap();
        let sched = offer.schedule();
        assert_eq!(sched.len(), 1);
        assert_eq!(completed(&run(&mut Incoming::new(), &sched)), Some(&vec![]));
    }

    #[test]
    fn limits() {
        assert_eq!(
            Offer::new("x", vec![0; MAX_FILE + 1], CHUNK).unwrap_err(),
            OfferError::TooLarge(MAX_FILE + 1)
        );
        assert!(Offer::new("x", vec![0; MAX_FILE], CHUNK).is_ok());
        assert_eq!(
            Offer::new("x", vec![], 0).unwrap_err(),
            OfferError::ChunkSize(0)
        );
        let o = Offer::new(&"é".repeat(100), vec![1], CHUNK).unwrap();
        assert!(o.header().name.len() <= MAX_NAME && o.header().name.chars().all(|c| c == 'é'));
    }

    #[test]
    fn names_are_sanitized() {
        assert_eq!(sanitize_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_name("..\\boot.ini"), "boot.ini");
        assert_eq!(sanitize_name(".bashrc"), "bashrc");
        assert_eq!(sanitize_name(".."), "received.bin");
        assert_eq!(sanitize_name(""), "received.bin");
        assert_eq!(sanitize_name("a\nb\x1b[31m;rm -rf"), "a_b__31m_rm -rf");
        assert_eq!(sanitize_name("report (final).pdf"), "report _final_.pdf");
        assert_eq!(sanitize_name("über.txt"), "über.txt");
    }

    #[test]
    fn grouped_hash() {
        let g = hash_grouped(&hash(b""));
        assert_eq!(g.len(), 16 * 4 + 15);
        assert_eq!(
            g.replace(' ', ""),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
    }

    #[test]
    fn an_encrypted_offer_hides_the_name_and_round_trips() {
        use crate::crypto::tests::{pass, sealer};
        let data = file(1000);
        let offer =
            Offer::encrypted("secret.txt", data.clone(), 100, &pass("pw"), &sealer()).unwrap();
        let h = offer.header();
        assert_eq!(h.name, "");
        assert!(h.sealed.is_some());
        assert_eq!(h.size as usize, 1 + 10 + 1000 + 16);
        assert_eq!(*offer.file_hash(), hash(&data));
        assert_eq!(h.hash, hash(offer.sent()));
        assert!(!offer.sent().windows(6).any(|w| w == b"secret"));
        // The receiver gets the ciphertext back intact; opening it is the reception's job.
        let ev = run(&mut Incoming::new(), &offer.schedule());
        assert_eq!(completed(&ev).map(|d| &d[..]), Some(offer.sent()));
        let again = Offer::encrypted("secret.txt", data, 100, &pass("pw"), &sealer()).unwrap();
        assert_ne!(
            again.sent(),
            offer.sent(),
            "a fresh salt and nonce every time"
        );
        assert_eq!(
            unpack(&[3, b'a', b'b', b'c', 9]),
            Some(("abc".into(), vec![9]))
        );
        assert_eq!(unpack(&[4, b'a']), None);
        assert_eq!(unpack(&[]), None);
    }

    #[test]
    fn the_largest_file_fits_encrypted() {
        use crate::crypto::tests::{pass, sealer};
        let o = Offer::encrypted(
            &"n".repeat(500),
            vec![0; MAX_FILE],
            CHUNK,
            &pass("p"),
            &sealer(),
        )
        .unwrap();
        assert!(o.header().size as usize <= MAX_SENT);
        assert!(matches!(
            Offer::encrypted("x", vec![0; MAX_FILE + 1], CHUNK, &pass("p"), &sealer()),
            Err(OfferError::TooLarge(_))
        ));
    }
}
