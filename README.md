# fax

Send a small file from one computer to another as sound.

![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Version 0.1.0](https://img.shields.io/badge/version-0.1.0-orange)
![Platforms: FreeBSD, Linux, macOS, Windows](https://img.shields.io/badge/platforms-FreeBSD%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

## What it is

fax plays a file through one computer's speaker and decodes it from another's
microphone. Use it to move a public key or a short config file onto a machine
with no network or USB you trust, such as an air-gapped one. It is one way:
no replies, no resends. An optional shared passphrase encrypts the file.

## Quick start

Build (Rust 1.89 or later):

```bash
git clone https://github.com/katzenpost/fax
cd fax
cargo build --release
```

On the receiving machine, start listening first:

```bash
./target/release/fax recv
```

On the sending machine:

```bash
./target/release/fax send key.pub
```

Both ends print the file's BLAKE2b-256 hash. Read it aloud and compare.

## Usage

### Send and receive

```bash
fax send report.txt              # play a file
fax send - --name key.pub < k    # play stdin, under the name key.pub
fax recv                         # save under the sender's name, here
fax recv saved.txt               # save as saved.txt
fax recv - > out.bin             # write to stdout
```

fax never overwrites a file unless given `--force`. It strips directories and
unsafe characters from the sender's name.

### Encrypt with a passphrase

Use the same passphrase on both ends:

```bash
fax recv --passphrase-file pass.txt
fax send report.txt --passphrase-file pass.txt
```

Or type it, without echo:

```bash
fax recv --passphrase         # asks once
fax send report.txt --passphrase   # asks twice; stops if they differ
```

### Options

| flag | where | meaning |
|------|-------|---------|
| `--mode M` | both | `normal`, `fast` (send default), `fastest`, `ultrasound-*`, `dt-*`; recv hears all by default |
| `--passphrase-file F` | both | passphrase from file F, one trailing newline dropped |
| `--passphrase` | both | type the passphrase at the terminal |
| `--kdf-profile P` | send | `rfc9106-low-memory` (64 MiB, default) or `rfc9106` (2 GiB; the receiver needs `--max-kdf-memory 2048`) |
| `--kdf`, `--aead` | send | other hpqc schemes by name (defaults `Argon2id`, `XChaCha20-Poly1305`) |
| `--max-kdf-memory MIB` | recv | refuse KDF settings needing more (default 64; 2048 accepts `rfc9106`) |
| `--allow-custom-kdf` | recv | accept KDF settings other than the named profiles, within caps: 10 passes, 16 lanes, `--max-kdf-memory`, 8 GiB × passes |
| `--force` | recv | overwrite an existing file |

### When a transfer fails

`recv` saves nothing, exits non-zero and prints a report. Its first line names
the first check that failed:

| first line | meaning |
|------------|---------|
| `reception failed:` | header or chunks missing or damaged; lists which |
| `transmission corrupted:` | all chunks arrived, but do not match the header's hash |
| `decryption failed:` | all arrived intact; wrong passphrase, or data altered |
| `refused:` | passphrase missing or unexpected, or encryption settings not allowed here (unknown scheme or parameters, too much memory); names the flag that allows them |

Fix what it says, then run `fax send` again.

### Speed

Files are at most 64 KiB.

| mode | bytes/s | 1 KiB | 64 KiB |
|------|---------|-------|--------|
| `fastest`, `ultrasound-fastest` | ~23 | ~50 s | ~47 min |
| `fast`, `ultrasound-fast` | ~13 | ~1.5 min | ~85 min |
| `normal`, `ultrasound-normal`, `dt-fastest` | ~9 | ~2 min | ~2 h |
| `dt-fast`, `dt-normal` | 3-5 | 4-6 min | 4-6 h |

Slower modes cope better with noise and distance. Ultrasound modes need a
speaker and microphone that reach 15 kHz; many laptops' do not.

## How it works

fax cuts the file into 128-byte chunks. Each chunk becomes one
[ggwave](https://github.com/katzenpost/ggwave-rs) transmission with a CRC. A
header with the size, the hash and the name (or the encryption settings)
repeats every 16 chunks. With a passphrase, Argon2id turns it and a fresh
random salt into a key, and XChaCha20-Poly1305 encrypts the file and its name
before chunking. All
cryptography comes from [hpqc](https://github.com/katzenpost/hpqc). Details:
[docs/wire-format.md](docs/wire-format.md).

## Security notes

- **Without a passphrase**, anyone in earshot can record and read the file.
- **The hash** catches damage in the air. It only proves who sent the file if
  you compare it over a channel you trust, such as your voice.
- **With a passphrase**, the file and its name are secret and tamper-evident
  to anyone without the passphrase.
- Encryption does not hide that a transfer happened, when, or its size.
- A recording can be attacked offline. Argon2id slows guessing, but a short or
  common passphrase still falls. Use a long random one.
- A passphrase that leaks later decrypts old recordings.
- A receiver checks the sender's key-stretching settings before using them:
  by default only the `rfc9106-low-memory` profile, so a forged header cannot
  make it work or allocate without bound.

## Building and testing

```bash
cargo build --release
cargo test
```

The tests send and receive through ggwave in memory; they use no sound
devices. On FreeBSD, HardenedBSD and DragonFly fax uses OSS (`/dev/dsp`, or
`FAX_DSP`). Elsewhere it uses cpal; on Linux install the ALSA headers
(`libasound2-dev` or `alsa-lib-devel`).

## Status

Early: version 0.1.0. The wire format is version 2 and may change. It depends
on hpqc's AEAD, hash and KDF schemes, from an unmerged hpqc pull request
(katzenpost/hpqc#189).

## License

MIT; see [LICENSE](LICENSE). ggwave-rs is MIT. hpqc is AGPL-3.0-only.
