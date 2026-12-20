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
/// enough for RFC 9106's 64 MiB low-memory profile, the sender's default, and not its 2 GiB one.
pub const DEFAULT_MAX_KDF_MEMORY: u64 = 64 << 20;
/// With custom KDF parameters allowed, the most passes (Argon2's `t`) they may ask for.
pub const MAX_CUSTOM_PASSES: u32 = 10;
/// With custom KDF parameters allowed, the most lanes (Argon2's `p`) they may ask for.
pub const MAX_CUSTOM_LANES: u32 = 16;
/// With custom KDF parameters allowed, the most work they may ask for: memory in bytes times
/// passes. 8 GiB: four times RFC 9106's 2 GiB, one-pass profile.
pub const MAX_CUSTOM_WORK: u64 = 8 << 30;

/// The KDF parameters a receiver (or a sender, of its own) accepts.
///
/// By default only the exact parameters of the KDF's named profiles, within `max_memory`. With
/// `allow_custom`, other parameters too, within [`MAX_CUSTOM_PASSES`], [`MAX_CUSTOM_LANES`],
/// `max_memory` and [`MAX_CUSTOM_WORK`]. Either way they are checked before anything is
/// derived, so a header cannot make the receiver work without bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfLimits {
    /// The most memory, in bytes.
    pub max_memory: u64,
    /// Accept parameters that are not one of the KDF's profiles, within the caps.
    pub allow_custom: bool,
}

impl Default for KdfLimits {
    fn default() -> KdfLimits {
        KdfLimits {
            max_memory: DEFAULT_MAX_KDF_MEMORY,
            allow_custom: false,
        }
    }
}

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
    /// What the parameters must pass: a sender sends nothing a default receiver would refuse.
    limits: KdfLimits,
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
        Ok(Sealer {
            kdf,
            params,
            aead,
            // Only the KDF's profiles, at any memory: --kdf-profile rfc9106 needs the receiver
            // to raise --max-kdf-memory, which [`Sealer::memory`] tells the sender.
            limits: KdfLimits {
                max_memory: u64::MAX,
                allow_custom: false,
            },
        })
    }

    /// Fresh encryption fields: a new random salt, so a new key, every time; and a nonce chosen
    /// as the AEAD's nonce policy allows. Refuses parameters a default receiver would refuse.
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
        let sealed = Sealed {
            kdf: self.kdf.name().into(),
            kdf_params: self.params.to_string(),
            salt,
            aead: self.aead.name().into(),
            nonce,
        };
        check(&sealed, &self.limits).map_err(|e| format!("a receiver would refuse this: {e}"))?;
        Ok(sealed)
    }

    /// The memory, in bytes, the KDF takes with these parameters; a receiver needs
    /// `--max-kdf-memory` at least this.
    pub fn memory(&self) -> u64 {
        self.kdf.memory_size(&self.params).unwrap_or(u64::MAX)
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
    /// KDF parameters that are none of the KDF's profiles, with custom parameters not allowed.
    UnknownParams { kdf: String, params: String },
    /// Custom KDF parameters over a cap.
    OverCap(String),
    /// The AEAD refused: a wrong passphrase, or a changed ciphertext or header.
    Failed,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mib = |n: u64| n.div_ceil(1 << 20);
        match self {
            OpenError::UnknownKdf(n) => write!(f, "unknown key-stretching scheme {n:?}"),
            OpenError::UnknownAead(n) => write!(f, "unknown AEAD {n:?}"),
            OpenError::BadFields(e) => write!(f, "invalid encryption fields: {e}"),
            OpenError::TooCostly { needs, limit } => write!(
                f,
                "the key stretching needs {} MiB of memory, more than the limit of {} MiB \
                 (--max-kdf-memory {} allows it)",
                mib(*needs),
                mib(*limit),
                mib(*needs)
            ),
            OpenError::UnknownParams { kdf, params } => write!(
                f,
                "unknown key-stretching parameters {kdf} {params}: not one of its profiles \
                 (--allow-custom-kdf accepts them within caps)"
            ),
            OpenError::OverCap(e) => write!(f, "key-stretching parameters over a cap: {e}"),
            OpenError::Failed => write!(
                f,
                "decryption failed: the passphrase is wrong, or the file or its header was altered"
            ),
        }
    }
}

/// The schemes `sealed` names, checked without deriving anything: known schemes, valid
/// parameters within `limits`, and a salt and nonce of the right sizes.
fn schemes(sealed: &Sealed, limits: &KdfLimits) -> Result<Sealer, OpenError> {
    let kdf = pwkdf::schemes::by_name(&sealed.kdf)
        .ok_or_else(|| OpenError::UnknownKdf(sealed.kdf.clone()))?;
    let aead = aead::schemes::by_name(&sealed.aead)
        .ok_or_else(|| OpenError::UnknownAead(sealed.aead.clone()))?;
    let bad = |e: hpqc::Error| OpenError::BadFields(format!("{}: {e}", kdf.name()));
    let params = Params::parse(&sealed.kdf_params).map_err(bad)?;
    kdf.check_params(&params).map_err(bad)?;
    let needs = kdf.memory_size(&params).map_err(bad)?;
    if needs > limits.max_memory {
        return Err(OpenError::TooCostly {
            needs,
            limit: limits.max_memory,
        });
    }
    let profile = kdf
        .profiles()
        .iter()
        .any(|p| kdf.profile(p).as_ref() == Some(&params));
    if !profile {
        if !limits.allow_custom {
            return Err(OpenError::UnknownParams {
                kdf: kdf.name().into(),
                params: params.to_string(),
            });
        }
        check_caps(kdf.name(), &params, needs)?;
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
    Ok(Sealer {
        kdf,
        params,
        aead,
        limits: *limits,
    })
}

/// Checks custom KDF parameters, which need memory `needs`, against the caps. Only parameters
/// with passes `t` and lanes `p` (Argon2's) can be capped, so any others are refused.
fn check_caps(kdf: &str, params: &Params, needs: u64) -> Result<(), OpenError> {
    let (Some(t), Some(p)) = (params.get("t"), params.get("p")) else {
        return Err(OpenError::UnknownParams {
            kdf: kdf.into(),
            params: params.to_string(),
        });
    };
    let over = if t > MAX_CUSTOM_PASSES {
        format!("{t} passes, more than {MAX_CUSTOM_PASSES}")
    } else if p > MAX_CUSTOM_LANES {
        format!("{p} lanes, more than {MAX_CUSTOM_LANES}")
    } else if needs.saturating_mul(t as u64) > MAX_CUSTOM_WORK {
        format!(
            "{} MiB times {t} passes, more than {} MiB-passes",
            needs >> 20,
            MAX_CUSTOM_WORK >> 20
        )
    } else {
        return Ok(());
    };
    Err(OpenError::OverCap(over))
}

/// Checks, before anything is derived, that `sealed` can be opened within `limits`.
pub fn check(sealed: &Sealed, limits: &KdfLimits) -> Result<(), OpenError> {
    schemes(sealed, limits).map(|_| ())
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
    let unbounded = KdfLimits {
        max_memory: u64::MAX,
        allow_custom: true,
    };
    let s = schemes(sealed, &unbounded).map_err(|e| e.to_string())?;
    let key = s.key(passphrase, &sealed.salt)?;
    s.aead
        .seal(&key, &sealed.nonce, plaintext, associated_data)
        .map_err(|e| format!("{}: {e}", s.aead.name()))
}

/// Reverses [`seal`], first refusing KDF parameters outside `limits`.
pub fn open(
    passphrase: &Passphrase,
    sealed: &Sealed,
    ciphertext: &[u8],
    associated_data: &[u8],
    limits: &KdfLimits,
) -> Result<SecretBytes, OpenError> {
    let s = schemes(sealed, limits)?;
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
    use std::time::{Duration, Instant};

    use super::*;

    /// Cheap Argon2id parameters for tests: not a profile, so allowed only as custom.
    pub(crate) const CHEAP: &str = "m=64,t=1,p=1";

    /// Limits that accept [`CHEAP`].
    pub(crate) const TEST_LIMITS: KdfLimits = KdfLimits {
        max_memory: DEFAULT_MAX_KDF_MEMORY,
        allow_custom: true,
    };

    pub(crate) fn sealer() -> Sealer {
        let mut s = Sealer::new(DEFAULT_KDF, DEFAULT_KDF_PROFILE, DEFAULT_AEAD).unwrap();
        s.params = Params::parse(CHEAP).unwrap();
        s.limits = TEST_LIMITS;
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
        assert_eq!(check(&f, &KdfLimits::default()), Ok(()));
        assert_eq!(real.memory(), DEFAULT_MAX_KDF_MEMORY);

        let s = sealer();
        let (a, b) = (s.fresh().unwrap(), s.fresh().unwrap());
        assert_ne!(a.salt, b.salt, "a fresh salt, so a fresh key, every time");
        assert_ne!(a.nonce, b.nonce);
        let c = seal(&pass("pw"), &a, b"secret", b"ad").unwrap();
        assert_eq!(c.len(), 6 + s.tag_size());
        assert_eq!(
            &open(&pass("pw"), &a, &c, b"ad", &TEST_LIMITS).unwrap()[..],
            b"secret"
        );
        assert_eq!(
            open(&pass("pW"), &a, &c, b"ad", &TEST_LIMITS),
            Err(OpenError::Failed)
        );
        assert_eq!(
            open(&pass("pw"), &a, &c, b"aD", &TEST_LIMITS),
            Err(OpenError::Failed)
        );
    }

    #[test]
    fn the_strong_profile_needs_the_receiver_to_opt_in() {
        let strong = Sealer::new("argon2id", "rfc9106", "xchacha20-poly1305").unwrap();
        let f = strong.fresh().unwrap();
        assert!(f.fits());
        assert_eq!(strong.memory(), 2 << 30);
        let e = check(&f, &KdfLimits::default()).unwrap_err();
        assert_eq!(
            e,
            OpenError::TooCostly {
                needs: 2 << 30,
                limit: 64 << 20
            }
        );
        assert!(
            e.to_string().contains("--max-kdf-memory 2048 allows it"),
            "{e}"
        );
        let raised = KdfLimits {
            max_memory: 2 << 30,
            ..KdfLimits::default()
        };
        assert_eq!(check(&f, &raised), Ok(()));
    }

    #[test]
    fn unique_nonce_aeads_get_a_fixed_nonce_under_a_fresh_key() {
        let mut s = Sealer::new(DEFAULT_KDF, DEFAULT_KDF_PROFILE, "ChaCha20-Poly1305").unwrap();
        s.params = Params::parse(CHEAP).unwrap();
        s.limits = TEST_LIMITS;
        let (a, b) = (s.fresh().unwrap(), s.fresh().unwrap());
        assert_eq!(a.nonce, vec![0; 12]);
        assert_ne!(a.salt, b.salt);
        let c = seal(&pass("pw"), &a, b"x", b"").unwrap();
        assert_eq!(
            &open(&pass("pw"), &a, &c, b"", &TEST_LIMITS).unwrap()[..],
            b"x"
        );
    }

    /// `open` with `params`, under `limits`: its error, and how long it took.
    fn refused(params: &str, limits: &KdfLimits) -> (OpenError, Duration) {
        let mut s = sealer().fresh().unwrap();
        s.kdf_params = params.into();
        let t = Instant::now();
        let e = open(&pass("pw"), &s, &[0; 32], b"", limits).unwrap_err();
        (e, t.elapsed())
    }

    #[test]
    fn costly_parameters_are_refused_at_once_without_deriving() {
        let custom = KdfLimits {
            max_memory: 2 << 30,
            allow_custom: true,
        };
        let cases: [(&str, &KdfLimits, &str); 8] = [
            // Not a profile: refused by default, whatever it costs.
            (
                "m=65536,t=4294967295,p=4",
                &KdfLimits::default(),
                "unknown key-stretching parameters",
            ),
            (
                "m=65536,t=3,p=255",
                &KdfLimits::default(),
                "unknown key-stretching parameters",
            ),
            (
                "m=64,t=1,p=1",
                &KdfLimits::default(),
                "unknown key-stretching parameters",
            ),
            // Custom parameters, over a cap.
            ("m=65536,t=4294967295,p=4", &custom, "passes, more than 10"),
            ("m=65536,t=3,p=255", &custom, "lanes, more than 16"),
            // Huge lanes need huge memory, caught by the memory limit first.
            (
                "m=134217720,t=1,p=16777215",
                &custom,
                "more than the limit of 2048 MiB",
            ),
            (
                "m=4194304,t=1,p=4",
                &custom,
                "more than the limit of 2048 MiB",
            ),
            ("m=2097152,t=5,p=4", &custom, "2048 MiB times 5 passes"),
        ];
        for (params, limits, says) in cases {
            let (e, took) = refused(params, limits);
            assert!(e.to_string().contains(says), "{params}: {e}");
            assert!(took < Duration::from_millis(50), "{params}: took {took:?}");
        }
        // Within the caps, custom parameters are derived and the AEAD tried.
        assert_eq!(refused("m=128,t=10,p=16", &custom).0, OpenError::Failed);
    }

    #[test]
    fn hostile_fields_are_refused_before_deriving() {
        let s = sealer().fresh().unwrap();
        let with = |f: &dyn Fn(&mut Sealed)| {
            let mut x = s.clone();
            f(&mut x);
            let t = Instant::now();
            let r = open(&pass("pw"), &x, &[0; 32], b"", &TEST_LIMITS);
            assert!(t.elapsed() < Duration::from_millis(50));
            r.map(|_| ())
        };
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
    }

    #[test]
    fn a_sender_refuses_what_a_default_receiver_would() {
        let mut s = Sealer::new(DEFAULT_KDF, DEFAULT_KDF_PROFILE, DEFAULT_AEAD).unwrap();
        s.params = Params::parse(CHEAP).unwrap();
        let e = s.fresh().unwrap_err();
        assert!(e.contains("unknown key-stretching parameters"), "{e}");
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
