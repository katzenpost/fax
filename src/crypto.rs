//! Every cryptographic primitive fax uses, each one taken from hpqc's registries by name: the
//! file hash, the passphrase KDF and the AEAD. The names go on the wire, so another KDF or AEAD
//! that hpqc offers can be used without changing the format.

use std::path::Path;
use std::sync::Arc;

pub use hpqc::SecretBytes;
use hpqc::aead::{self, NoncePolicy};
use hpqc::hash;
use hpqc::pwkdf::{self, Params};

use crate::wire::Sealed;

/// The hash that names and checks every file; part of the wire format.
pub const FILE_HASH: &str = "BLAKE2b-256";
/// The passphrase KDF a sender uses unless told otherwise.
pub const DEFAULT_KDF: &str = "Argon2id";
/// The KDF cost profile a sender uses unless told otherwise: RFC 9106's second recommendation,
/// 64 MiB, which small machines can afford. `rfc9106` (2 GiB) is the stronger one.
pub const DEFAULT_KDF_PROFILE: &str = "rfc9106-low-memory";
/// The AEAD a sender uses unless told otherwise.
pub const DEFAULT_AEAD: &str = "XChaCha20-Poly1305";
/// The most memory a receiver lets the sender's KDF parameters ask for, unless told otherwise:
/// enough for RFC 9106's 2 GiB profile.
pub const DEFAULT_MAX_KDF_MEMORY: u64 = 2 << 30;

/// BLAKE2b-256 of `data`, from hpqc.
pub fn hash(data: &[u8]) -> [u8; 32] {
    let scheme = hash::schemes::by_name(FILE_HASH).expect("hpqc has BLAKE2b-256");
    scheme
        .hash(data)
        .try_into()
        .expect("BLAKE2b-256 is 32 bytes")
}

/// A passphrase, wiped from memory when dropped.
pub struct Passphrase(SecretBytes);

impl Passphrase {
    pub fn new(bytes: Vec<u8>) -> Result<Passphrase, String> {
        let p = Passphrase(SecretBytes::new(bytes));
        if p.0.is_empty() {
            return Err("the passphrase is empty".into());
        }
        Ok(p)
    }

    /// A passphrase typed in answer to `ask(prompt)`: once, or when `confirm` (sending) twice,
    /// failing if the two differ.
    pub fn prompt(
        confirm: bool,
        mut ask: impl FnMut(&str) -> Result<SecretBytes, String>,
    ) -> Result<Passphrase, String> {
        let p = ask("Passphrase: ")?;
        if confirm && ask("Repeat passphrase: ")? != p {
            return Err("the passphrases do not match; nothing was sent".into());
        }
        Passphrase::new(p.to_vec())
    }

    /// The contents of `path`, without one trailing line ending.
    pub fn from_file(path: &Path) -> Result<Passphrase, String> {
        let mut b =
            SecretBytes::new(std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
        if b.ends_with(b"\n") {
            b.pop();
            if b.ends_with(b"\r") {
                b.pop();
            }
        }
        Passphrase::new(std::mem::take(&mut *b)).map_err(|e| format!("{}: {e}", path.display()))
    }
}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase(..)")
    }
}

/// The schemes and cost a sender encrypts with.
pub struct Sealer {
    kdf: Arc<dyn pwkdf::Scheme>,
    params: Params,
    aead: Arc<dyn aead::Scheme>,
}

impl Sealer {
    /// hpqc's KDF `kdf` with its cost profile `profile`, and hpqc's AEAD `aead`.
    pub fn new(kdf: &str, profile: &str, aead: &str) -> Result<Sealer, String> {
        let kdf = pwkdf::schemes::by_name(kdf).ok_or_else(|| {
            format!(
                "no passphrase KDF {kdf:?}; there is {}",
                names(pwkdf::schemes::all().iter().map(|s| s.name()))
            )
        })?;
        let params = kdf.profile(profile).ok_or_else(|| {
            format!(
                "{} has no profile {profile:?}; it has {}",
                kdf.name(),
                names(kdf.profiles().iter().copied())
            )
        })?;
        let aead = aead::schemes::by_name(aead).ok_or_else(|| {
            format!(
                "no AEAD {aead:?}; there is {}",
                names(aead::schemes::all().iter().map(|s| s.name()))
            )
        })?;
        Ok(Sealer { kdf, params, aead })
    }

    /// Fresh encryption fields: a new random salt, so a new key, every time; and a nonce chosen
    /// as the AEAD's nonce policy allows.
    pub fn fresh(&self) -> Result<Sealed, String> {
        let mut salt = vec![0u8; self.kdf.salt_size()];
        getrandom::fill(&mut salt).map_err(|e| format!("random numbers: {e}"))?;
        let nonce = match self.aead.nonce_policy() {
            // Each key seals exactly one message, so a fixed nonce never repeats under a key.
            NoncePolicy::Unique => vec![0u8; self.aead.nonce_size()],
            _ => aead::random_nonce(
                self.aead.as_ref(),
                &mut hpqc::rand_core::UnwrapErr(getrandom::SysRng),
            )
            .map_err(|e| format!("{}: {e}", self.aead.name()))?,
        };
        Ok(Sealed {
            kdf: self.kdf.name().into(),
            kdf_params: self.params.to_string(),
            salt,
            aead: self.aead.name().into(),
            nonce,
        })
    }

    /// The bytes the AEAD adds.
    pub fn tag_size(&self) -> usize {
        self.aead.tag_size()
    }
}

fn names<'a>(n: impl Iterator<Item = &'a str>) -> String {
    n.collect::<Vec<_>>().join(", ")
}

/// Why an encrypted file could not be opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// A KDF hpqc does not have.
    UnknownKdf(String),
    /// An AEAD hpqc does not have.
    UnknownAead(String),
    /// KDF parameters, salt or nonce the schemes refuse.
    BadFields(String),
    /// The KDF parameters ask for more memory than the receiver allows.
    TooCostly { needs: u64, limit: u64 },
    /// The AEAD refused: a wrong passphrase, or a changed ciphertext or header.
    Failed,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mib = |n: u64| n.div_ceil(1 << 20);
        match self {
            OpenError::UnknownKdf(n) => write!(f, "it was encrypted with KDF {n:?}, unknown here"),
            OpenError::UnknownAead(n) => {
                write!(f, "it was encrypted with AEAD {n:?}, unknown here")
            }
            OpenError::BadFields(e) => write!(f, "its encryption fields are invalid: {e}"),
            OpenError::TooCostly { needs, limit } => write!(
                f,
                "its passphrase KDF needs {} MiB of memory, more than the limit of {} MiB \
                 (--max-kdf-memory)",
                mib(*needs),
                mib(*limit)
            ),
            OpenError::Failed => write!(
                f,
                "decryption failed: the passphrase is wrong, or the file or its header was altered"
            ),
        }
    }
}

/// The schemes `sealed` names, checked: known, valid parameters, and a KDF that needs no more
/// than `max_memory` bytes.
fn schemes(sealed: &Sealed, max_memory: u64) -> Result<Sealer, OpenError> {
    let kdf = pwkdf::schemes::by_name(&sealed.kdf)
        .ok_or_else(|| OpenError::UnknownKdf(sealed.kdf.clone()))?;
    let aead = aead::schemes::by_name(&sealed.aead)
        .ok_or_else(|| OpenError::UnknownAead(sealed.aead.clone()))?;
    let bad = |e: hpqc::Error| OpenError::BadFields(format!("{}: {e}", kdf.name()));
    let params = Params::parse(&sealed.kdf_params).map_err(bad)?;
    kdf.check_params(&params).map_err(bad)?;
    let needs = kdf.memory_size(&params).map_err(bad)?;
    if needs > max_memory {
        return Err(OpenError::TooCostly {
            needs,
            limit: max_memory,
        });
    }
    if sealed.salt.len() < kdf.salt_size() {
        return Err(OpenError::BadFields(format!(
            "a {}-byte salt, shorter than {}'s {}",
            sealed.salt.len(),
            kdf.name(),
            kdf.salt_size()
        )));
    }
    if sealed.nonce.len() != aead.nonce_size() {
        return Err(OpenError::BadFields(format!(
            "a {}-byte nonce, where {} takes {}",
            sealed.nonce.len(),
            aead.name(),
            aead.nonce_size()
        )));
    }
    Ok(Sealer { kdf, params, aead })
}

/// Checks, before anything is derived, that `sealed` can be opened here.
pub fn check(sealed: &Sealed, max_memory: u64) -> Result<(), OpenError> {
    schemes(sealed, max_memory).map(|_| ())
}

impl Sealer {
    /// The AEAD key for `passphrase` and `salt`.
    fn key(&self, passphrase: &Passphrase, salt: &[u8]) -> Result<SecretBytes, String> {
        let mut key = SecretBytes::new(vec![0; self.aead.key_size()]);
        self.kdf
            .derive(&passphrase.0, salt, &self.params, &mut key)
            .map_err(|e| format!("{}: {e}", self.kdf.name()))?;
        Ok(key)
    }
}

/// Encrypts `plaintext` as `sealed` says, under a key derived from `passphrase`, authenticating
/// `associated_data` too.
pub fn seal(
    passphrase: &Passphrase,
    sealed: &Sealed,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, String> {
    let s = schemes(sealed, u64::MAX).map_err(|e| e.to_string())?;
    let key = s.key(passphrase, &sealed.salt)?;
    s.aead
        .seal(&key, &sealed.nonce, plaintext, associated_data)
        .map_err(|e| format!("{}: {e}", s.aead.name()))
}

/// Reverses [`seal`], refusing KDF parameters that need more than `max_memory` bytes.
pub fn open(
    passphrase: &Passphrase,
    sealed: &Sealed,
    ciphertext: &[u8],
    associated_data: &[u8],
    max_memory: u64,
) -> Result<SecretBytes, OpenError> {
    let s = schemes(sealed, max_memory)?;
    let key = s
        .key(passphrase, &sealed.salt)
        .map_err(OpenError::BadFields)?;
    s.aead
        .open(&key, &sealed.nonce, ciphertext, associated_data)
        .map(SecretBytes::new)
        .map_err(|_| OpenError::Failed)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Cheap Argon2id parameters for tests.
    pub(crate) const CHEAP: &str = "m=64,t=1,p=1";

    pub(crate) fn sealer() -> Sealer {
        let mut s = Sealer::new(DEFAULT_KDF, DEFAULT_KDF_PROFILE, DEFAULT_AEAD).unwrap();
        s.params = Params::parse(CHEAP).unwrap();
        s
    }

    pub(crate) fn pass(p: &str) -> Passphrase {
        Passphrase::new(p.as_bytes().to_vec()).unwrap()
    }

    #[test]
    fn defaults_fit_and_seal_round_trips() {
        let real = Sealer::new(DEFAULT_KDF, DEFAULT_KDF_PROFILE, DEFAULT_AEAD).unwrap();
        let f = real.fresh().unwrap();
        assert_eq!(f.kdf_params, "m=65536,t=3,p=4");
        assert!(f.fits());
        let strong = Sealer::new("argon2id", "rfc9106", "xchacha20-poly1305").unwrap();
        assert!(strong.fresh().unwrap().fits());
        assert_eq!(
            check(&strong.fresh().unwrap(), DEFAULT_MAX_KDF_MEMORY),
            Ok(())
        );

        let s = sealer();
        let (a, b) = (s.fresh().unwrap(), s.fresh().unwrap());
        assert_ne!(a.salt, b.salt, "a fresh salt, so a fresh key, every time");
        assert_ne!(a.nonce, b.nonce);
        let c = seal(&pass("pw"), &a, b"secret", b"ad").unwrap();
        assert_eq!(c.len(), 6 + s.tag_size());
        assert_eq!(
            &open(&pass("pw"), &a, &c, b"ad", DEFAULT_MAX_KDF_MEMORY).unwrap()[..],
            b"secret"
        );
        assert_eq!(
            open(&pass("pW"), &a, &c, b"ad", DEFAULT_MAX_KDF_MEMORY),
            Err(OpenError::Failed)
        );
        assert_eq!(
            open(&pass("pw"), &a, &c, b"aD", DEFAULT_MAX_KDF_MEMORY),
            Err(OpenError::Failed)
        );
    }

    #[test]
    fn unique_nonce_aeads_get_a_fixed_nonce_under_a_fresh_key() {
        let mut s = Sealer::new(DEFAULT_KDF, DEFAULT_KDF_PROFILE, "ChaCha20-Poly1305").unwrap();
        s.params = Params::parse(CHEAP).unwrap();
        let (a, b) = (s.fresh().unwrap(), s.fresh().unwrap());
        assert_eq!(a.nonce, vec![0; 12]);
        assert_ne!(a.salt, b.salt);
        let c = seal(&pass("pw"), &a, b"x", b"").unwrap();
        assert_eq!(&open(&pass("pw"), &a, &c, b"", 1 << 20).unwrap()[..], b"x");
    }

    #[test]
    fn hostile_fields_are_refused_before_deriving() {
        let s = sealer().fresh().unwrap();
        let with = |f: &dyn Fn(&mut Sealed)| {
            let mut x = s.clone();
            f(&mut x);
            check(&x, DEFAULT_MAX_KDF_MEMORY)
        };
        assert_eq!(
            with(&|x| x.kdf_params = "m=4294967292,t=1,p=1".into()),
            Err(OpenError::TooCostly {
                needs: 4294967292 << 10,
                limit: DEFAULT_MAX_KDF_MEMORY
            })
        );
        assert!(matches!(
            with(&|x| x.kdf_params = "m=64,t=1".into()),
            Err(OpenError::BadFields(_))
        ));
        assert!(matches!(
            with(&|x| x.salt.truncate(8)),
            Err(OpenError::BadFields(_))
        ));
        assert!(matches!(
            with(&|x| x.nonce.push(0)),
            Err(OpenError::BadFields(_))
        ));
        assert_eq!(
            with(&|x| x.kdf = "scrypt".into()),
            Err(OpenError::UnknownKdf("scrypt".into()))
        );
        assert_eq!(
            with(&|x| x.aead = "AES-128-GCM".into()),
            Err(OpenError::UnknownAead("AES-128-GCM".into()))
        );
        let real = Sealer::new(DEFAULT_KDF, DEFAULT_KDF_PROFILE, DEFAULT_AEAD)
            .unwrap()
            .fresh()
            .unwrap();
        assert!(matches!(
            check(&real, 32 << 20),
            Err(OpenError::TooCostly { .. })
        ));
    }

    #[test]
    fn prompting_asks_twice_to_send_and_once_to_receive() {
        let answers = |a: &'static [&'static str]| {
            let mut asked = Vec::new();
            let mut it = a.iter();
            let r = Passphrase::prompt(a.len() == 2, |q| {
                asked.push(q.to_string());
                Ok(SecretBytes::new(it.next().unwrap().as_bytes().to_vec()))
            });
            (r, asked)
        };
        let (r, asked) = answers(&["pw", "pw"]);
        assert_eq!(&r.unwrap().0[..], b"pw");
        assert_eq!(asked, ["Passphrase: ", "Repeat passphrase: "]);
        let (r, _) = answers(&["pw", "pW"]);
        assert_eq!(
            r.unwrap_err(),
            "the passphrases do not match; nothing was sent"
        );
        let (r, asked) = answers(&["pw"]);
        assert!(r.is_ok());
        assert_eq!(asked, ["Passphrase: "]);
        assert!(Passphrase::prompt(false, |_| Ok(SecretBytes::new(vec![]))).is_err());
        assert_eq!(
            Passphrase::prompt(true, |_| Err("no terminal".into())).unwrap_err(),
            "no terminal"
        );
    }

    #[test]
    fn passphrases() {
        assert!(Passphrase::new(vec![]).is_err());
        let dir = std::env::temp_dir().join(format!("fax-pass-{}", std::process::id()));
        std::fs::write(&dir, b"correct horse\r\n").unwrap();
        let p = Passphrase::from_file(&dir).unwrap();
        assert_eq!(&p.0[..], b"correct horse");
        std::fs::write(&dir, b"\n").unwrap();
        assert!(Passphrase::from_file(&dir).is_err());
        std::fs::remove_file(&dir).unwrap();
        assert_eq!(format!("{p:?}"), "Passphrase(..)");
    }

    #[test]
    fn hash_is_blake2b_256() {
        assert_eq!(
            hash(b"")[..4],
            [0x0e, 0x57, 0x51, 0xc0],
            "the empty string's BLAKE2b-256"
        );
    }
}
