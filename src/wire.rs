//! The fax wire format, version 1: what goes into each ggwave transmission.
//!
//! Every packet is at most [`MAX_PACKET`] bytes (ggwave's variable-length limit) and is laid out
//! as (integers big-endian):
//!
//! ```text
//! version  u8       1
//! kind     u8       b'H' header, b'D' data
//! file id  [u8; 4]  the first 4 bytes of the file's BLAKE2b-256
//! body     ...      see below
//! crc      u32      CRC-32 (IEEE) of every byte before it
//! ```
//!
//! Header body: `size u32`, `chunk size u8`, `flags u8`, `hash [u8; 32]` (the whole
//! BLAKE2b-256), then the file name in UTF-8 to the end of the body (at most [`MAX_NAME`]
//! bytes). Flag bit 0 marks the sender's last packet of a transmission; the other bits are 0.
//!
//! Data body: `index u16` (0-based), then the chunk's bytes: `chunk size` of them, fewer only for
//! the last chunk.

/// ggwave's limit on a variable-length payload.
pub const MAX_PACKET: usize = 140;
/// The format version this build speaks.
pub const VERSION: u8 = 1;
/// Bytes every packet spends on version, kind, file id and CRC.
const FRAMING: usize = 1 + 1 + 4 + 4;
/// The most file bytes one data packet carries.
pub const MAX_CHUNK: usize = MAX_PACKET - FRAMING - 2;
/// The longest file name a header carries.
pub const MAX_NAME: usize = MAX_PACKET - FRAMING - 4 - 1 - 1 - 32;

const HEADER: u8 = b'H';
const DATA: u8 = b'D';
const LAST: u8 = 1;

/// What a header announces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub size: u32,
    pub chunk_size: u8,
    pub hash: [u8; 32],
    pub name: String,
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
                assert!(
                    h.name.len() <= MAX_NAME,
                    "file name longer than {MAX_NAME} bytes"
                );
                b.push(HEADER);
                b.extend(h.id());
                b.extend(h.size.to_be_bytes());
                b.push(h.chunk_size);
                b.push(if *last { LAST } else { 0 });
                b.extend(h.hash);
                b.extend(h.name.as_bytes());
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
                if rest.len() < 4 + 1 + 1 + 32 || rest[5] & !LAST != 0 {
                    return Err(Reject::Malformed);
                }
                let h = Header {
                    size: u32::from_be_bytes(rest[0..4].try_into().unwrap()),
                    chunk_size: rest[4],
                    hash: rest[6..38].try_into().unwrap(),
                    name: String::from_utf8_lossy(&rest[38..]).into_owned(),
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
            Packet::decode(&framed(&[2, b'D', 0, 0, 0, 0, 0, 0])),
            Err(Reject::Version(2))
        );
        assert_eq!(
            Packet::decode(&framed(&[1, b'X', 0, 0, 0, 0, 0, 0])),
            Err(Reject::Malformed)
        );
        let mut h = Packet::Header {
            header: header("x"),
            last: false,
        }
        .encode();
        h.truncate(h.len() - 4);
        h[6 + 5] = 2;
        assert_eq!(
            Packet::decode(&framed(&h)),
            Err(Reject::Malformed),
            "unknown flag"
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
