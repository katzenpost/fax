//! The fax wire format, version 2: what goes into each ggwave transmission.
//!
//! Every packet is at most [`MAX_PACKET`] bytes (ggwave's variable-length limit) and is laid out
//! as (integers big-endian):
//!
//! ```text
//! version  u8       2
//! kind     u8       b'H' header, b'D' data
//! file id  [u8; 4]  the first 4 bytes of the sent bytes' BLAKE2b-256
//! body     ...      see below
//! crc      u32      CRC-32 (IEEE) of every byte before it
//! ```
//!
//! Header body: `size u32`, `chunk size u8`, `flags u8`, `hash [u8; 32]` (the whole BLAKE2b-256
//! of the bytes sent), then the rest of the body. Flag bit 0 marks the sender's last packet of a
//! transmission, flag bit 1 an encrypted file; the other bits are 0.
//!
//! - Plain: the rest is the file name in UTF-8 (at most [`MAX_NAME`] bytes), and the bytes sent
//!   are the file.
//! - Encrypted: the rest is [`Sealed`], five fields each a `u8` length then its bytes: the
//!   passphrase KDF's name, its parameters in text, the salt, the AEAD's name and the nonce. The
//!   bytes sent are the AEAD's ciphertext of `name length u8, name, file`, so the name is hidden
//!   too. The associated data is [`Header::associated_data`].
//!
//! Data body: `index u16` (0-based), then the chunk's bytes: `chunk size` of them, fewer only for
//! the last chunk.

/// ggwave's limit on a variable-length payload.
pub const MAX_PACKET: usize = 140;
/// The format version this build speaks.
pub const VERSION: u8 = 2;
/// Bytes every packet spends on version, kind, file id and CRC.
const FRAMING: usize = 1 + 1 + 4 + 4;
/// The most file bytes one data packet carries.
pub const MAX_CHUNK: usize = MAX_PACKET - FRAMING - 2;
/// Bytes a header body spends before the name or the encryption fields.
const HEADER_FIXED: usize = 4 + 1 + 1 + 32;
/// The longest file name a header carries, and the most bytes its encryption fields take.
pub const MAX_NAME: usize = MAX_PACKET - FRAMING - HEADER_FIXED;

const HEADER: u8 = b'H';
const DATA: u8 = b'D';
const LAST: u8 = 1;
const ENCRYPTED: u8 = 2;

/// How an encrypted file was sealed: everything but the passphrase that the receiver needs to
/// open it. Scheme names are hpqc's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The passphrase KDF, e.g. `Argon2id`.
    pub kdf: String,
    /// Its cost parameters in hpqc's text form, e.g. `m=65536,t=3,p=4`.
    pub kdf_params: String,
    pub salt: Vec<u8>,
    /// The AEAD, e.g. `XChaCha20-Poly1305`.
    pub aead: String,
    pub nonce: Vec<u8>,
}

impl Sealed {
    fn fields(&self) -> [&[u8]; 5] {
        [
            self.kdf.as_bytes(),
            self.kdf_params.as_bytes(),
            &self.salt,
            self.aead.as_bytes(),
            &self.nonce,
        ]
    }

    /// The fields as they go in a header.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        for f in self.fields() {
            b.push(u8::try_from(f.len()).expect("a field of at most 255 bytes"));
            b.extend(f);
        }
        b
    }

    /// Whether the fields fit in a header.
    pub fn fits(&self) -> bool {
        self.fields().iter().map(|f| 1 + f.len()).sum::<usize>() <= MAX_NAME
    }

    fn decode(mut b: &[u8]) -> Option<Sealed> {
        let mut field = || {
            let (&n, rest) = b.split_first()?;
            let (f, rest) = rest.split_at_checked(n as usize)?;
            b = rest;
            Some(f.to_vec())
        };
        let text = |f: Vec<u8>| {
            String::from_utf8(f)
                .ok()
                .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_graphic()))
        };
        let s = Sealed {
            kdf: text(field()?)?,
            kdf_params: String::from_utf8(field()?).ok()?,
            salt: field()?,
            aead: text(field()?)?,
            nonce: field()?,
        };
        (b.is_empty() && s.kdf_params.bytes().all(|c| c.is_ascii_graphic())).then_some(s)
    }
}

/// What a header announces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// The bytes sent: the file, or its ciphertext.
    pub size: u32,
    pub chunk_size: u8,
    /// BLAKE2b-256 of the bytes sent.
    pub hash: [u8; 32],
    /// The file name; empty when encrypted, as the name travels inside the ciphertext.
    pub name: String,
    /// How the file was encrypted, if it was.
    pub sealed: Option<Sealed>,
}

impl Header {
    /// The file id that data packets of this file carry.
    pub fn id(&self) -> [u8; 4] {
        [self.hash[0], self.hash[1], self.hash[2], self.hash[3]]
    }

    /// How many data packets the file takes.
    pub fn chunks(&self) -> usize {
        (self.size as usize).div_ceil(self.chunk_size.max(1) as usize)
    }

    /// How many bytes chunk `index` holds.
    pub fn chunk_len(&self, index: usize) -> usize {
        let cs = self.chunk_size as usize;
        (self.size as usize - index * cs).min(cs)
    }

    /// What the AEAD authenticates along with an encrypted file: the header as sent, without
    /// the file id and the hash (which are of the ciphertext itself), the last-packet flag (which
    /// differs between copies of the header) and the CRC. That is `version, b'H', size,
    /// chunk size, flags (2), the encryption fields`.
    pub fn associated_data(&self) -> Vec<u8> {
        let mut b = vec![VERSION, HEADER];
        b.extend(self.size.to_be_bytes());
        b.push(self.chunk_size);
        match &self.sealed {
            Some(s) => {
                b.push(ENCRYPTED);
                b.extend(s.encode());
            }
            None => {
                b.push(0);
                b.extend(self.name.as_bytes());
            }
        }
        b
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    /// `last`: the sender's final packet of this transmission.
    Header { header: Header, last: bool },
    Data {
        id: [u8; 4],
        index: u16,
        data: Vec<u8>,
    },
}

/// Why a received payload is not a packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Too short to hold the framing.
    Short,
    /// A version this build does not speak.
    Version(u8),
    /// The CRC does not match: damaged in the air.
    Checksum,
    /// An unknown kind, or a body of the wrong shape.
    Malformed,
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reject::Short => write!(f, "too short"),
            Reject::Version(v) => write!(f, "wire format version {v}, this fax speaks {VERSION}"),
            Reject::Checksum => write!(f, "bad checksum"),
            Reject::Malformed => write!(f, "malformed"),
        }
    }
}

impl Packet {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![VERSION];
        match self {
            Packet::Header { header: h, last } => {
                let rest = match &h.sealed {
                    Some(s) => {
                        assert!(
                            h.name.is_empty() && s.fits(),
                            "encryption fields longer than {MAX_NAME} bytes, or a name beside them"
                        );
                        s.encode()
                    }
                    None => {
                        assert!(
                            h.name.len() <= MAX_NAME,
                            "file name longer than {MAX_NAME} bytes"
                        );
                        h.name.as_bytes().to_vec()
                    }
                };
                let flags =
                    if *last { LAST } else { 0 } | if h.sealed.is_some() { ENCRYPTED } else { 0 };
                b.push(HEADER);
                b.extend(h.id());
                b.extend(h.size.to_be_bytes());
                b.push(h.chunk_size);
                b.push(flags);
                b.extend(h.hash);
                b.extend(rest);
            }
            Packet::Data { id, index, data } => {
                assert!(
                    data.len() <= MAX_CHUNK,
                    "chunk longer than {MAX_CHUNK} bytes"
                );
                b.push(DATA);
                b.extend(id);
                b.extend(index.to_be_bytes());
                b.extend(data);
            }
        }
        b.extend(crc32fast::hash(&b).to_be_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Packet, Reject> {
        if b.len() < FRAMING {
            return Err(Reject::Short);
        }
        let (body, crc) = b.split_at(b.len() - 4);
        if crc32fast::hash(body).to_be_bytes() != crc {
            return Err(Reject::Checksum);
        }
        if body[0] != VERSION {
            return Err(Reject::Version(body[0]));
        }
        let id: [u8; 4] = body[2..6].try_into().unwrap();
        let rest = &body[6..];
        match body[1] {
            HEADER => {
                if rest.len() < HEADER_FIXED || rest[5] & !(LAST | ENCRYPTED) != 0 {
                    return Err(Reject::Malformed);
                }
                let after = &rest[HEADER_FIXED..];
                let (name, sealed) = if rest[5] & ENCRYPTED != 0 {
                    (
                        String::new(),
                        Some(Sealed::decode(after).ok_or(Reject::Malformed)?),
                    )
                } else {
                    (String::from_utf8_lossy(after).into_owned(), None)
                };
                let h = Header {
                    size: u32::from_be_bytes(rest[0..4].try_into().unwrap()),
                    chunk_size: rest[4],
                    hash: rest[6..38].try_into().unwrap(),
                    name,
                    sealed,
                };
                if h.id() != id || h.chunk_size == 0 || h.chunks() > u16::MAX as usize + 1 {
                    return Err(Reject::Malformed);
                }
                Ok(Packet::Header {
                    header: h,
                    last: rest[5] & LAST != 0,
                })
            }
            DATA => {
                if rest.len() < 2 {
                    return Err(Reject::Malformed);
                }
                Ok(Packet::Data {
                    id,
                    index: u16::from_be_bytes([rest[0], rest[1]]),
                    data: rest[2..].to_vec(),
                })
            }
            _ => Err(Reject::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str) -> Header {
        Header {
            size: 1000,
            chunk_size: 128,
            hash: [7; 32],
            name: name.into(),
            sealed: None,
        }
    }

    pub(crate) fn sealed() -> Sealed {
        Sealed {
            kdf: "Argon2id".into(),
            kdf_params: "m=2097152,t=1,p=4".into(),
            salt: vec![1; 16],
            aead: "XChaCha20-Poly1305".into(),
            nonce: vec![2; 24],
        }
    }

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut b = body.to_vec();
        b.extend(crc32fast::hash(&b).to_be_bytes());
        b
    }

    #[test]
    fn packets_round_trip_and_fit() {
        for last in [false, true] {
            let h = Packet::Header {
                header: header(&"n".repeat(MAX_NAME)),
                last,
            };
            let e = h.encode();
            assert_eq!(e.len(), MAX_PACKET);
            assert_eq!(Packet::decode(&e), Ok(h));
        }
        let d = Packet::Data {
            id: [7; 4],
            index: 513,
            data: vec![9; MAX_CHUNK],
        };
        let e = d.encode();
        assert_eq!(e.len(), MAX_PACKET);
        assert_eq!(Packet::decode(&e), Ok(d));
    }

    #[test]
    fn encrypted_headers_round_trip() {
        let s = sealed();
        assert!(s.fits());
        let h = Packet::Header {
            header: Header {
                name: String::new(),
                sealed: Some(s),
                ..header("")
            },
            last: true,
        };
        let e = h.encode();
        assert!(e.len() <= MAX_PACKET);
        assert_eq!(Packet::decode(&e), Ok(h));
    }

    #[test]
    fn bad_encryption_fields_are_refused() {
        let encoded = |s: &Sealed| {
            let mut b = Packet::Header {
                header: Header {
                    name: String::new(),
                    sealed: Some(s.clone()),
                    ..header("")
                },
                last: false,
            }
            .encode();
            b.truncate(b.len() - 4);
            b
        };
        let mut b = encoded(&sealed());
        b.pop(); // a short nonce field
        assert_eq!(Packet::decode(&framed(&b)), Err(Reject::Malformed));
        let mut b = encoded(&sealed());
        b.push(0); // a byte past the last field
        assert_eq!(Packet::decode(&framed(&b)), Err(Reject::Malformed));
        let b = encoded(&Sealed {
            aead: "X\nY".into(),
            ..sealed()
        });
        assert_eq!(Packet::decode(&framed(&b)), Err(Reject::Malformed));
        let long = Sealed {
            salt: vec![0; 64],
            ..sealed()
        };
        assert!(!long.fits());
    }

    #[test]
    fn associated_data_covers_the_header_but_not_the_last_flag() {
        let h = Header {
            name: String::new(),
            sealed: Some(sealed()),
            ..header("")
        };
        let ad = h.associated_data();
        assert_eq!(&ad[..2], &[VERSION, b'H']);
        assert!(ad.ends_with(&sealed().encode()));
        let other = |f: &dyn Fn(&mut Header)| {
            let mut x = h.clone();
            f(&mut x);
            x.associated_data()
        };
        assert_eq!(other(&|x| x.hash = [0; 32]), ad);
        assert_ne!(other(&|x| x.size += 1), ad);
        assert_ne!(other(&|x| x.chunk_size -= 1), ad);
        assert_ne!(
            other(&|x| x.sealed.as_mut().unwrap().kdf_params = "m=65536,t=3,p=4".into()),
            ad
        );
        assert_ne!(other(&|x| x.sealed.as_mut().unwrap().salt[0] ^= 1), ad);
        assert_ne!(other(&|x| x.sealed.as_mut().unwrap().nonce[0] ^= 1), ad);
    }

    #[test]
    fn every_flipped_bit_is_caught() {
        let e = Packet::Data {
            id: [1, 2, 3, 4],
            index: 0,
            data: b"hello".to_vec(),
        }
        .encode();
        for i in 0..e.len() * 8 {
            let mut x = e.clone();
            x[i / 8] ^= 1 << (i % 8);
            assert_eq!(Packet::decode(&x), Err(Reject::Checksum), "bit {i}");
        }
        assert_eq!(Packet::decode(&e[..5]), Err(Reject::Short));
    }

    #[test]
    fn other_versions_kinds_and_flags_are_refused() {
        assert_eq!(
            Packet::decode(&framed(&[1, b'D', 0, 0, 0, 0, 0, 0])),
            Err(Reject::Version(1))
        );
        assert_eq!(
            Packet::decode(&framed(&[VERSION, b'X', 0, 0, 0, 0, 0, 0])),
            Err(Reject::Malformed)
        );
        let mut h = Packet::Header {
            header: header("x"),
            last: false,
        }
        .encode();
        h.truncate(h.len() - 4);
        h[6 + 5] = 4;
        assert_eq!(
            Packet::decode(&framed(&h)),
            Err(Reject::Malformed),
            "unknown flag"
        );
        h[6 + 5] = ENCRYPTED;
        assert_eq!(
            Packet::decode(&framed(&h)),
            Err(Reject::Malformed),
            "a name where the encryption fields belong"
        );
    }

    #[test]
    fn chunk_arithmetic() {
        let h = header("x");
        assert_eq!(h.chunks(), 8);
        assert_eq!(h.chunk_len(0), 128);
        assert_eq!(h.chunk_len(7), 1000 - 7 * 128);
        let empty = Header { size: 0, ..h };
        assert_eq!(empty.chunks(), 0);
    }
}
