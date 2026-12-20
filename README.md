# fax

Send or receive a small file over a speaker and a microphone, with
[ggwave](https://github.com/katzenpost/ggwave-rs).

fax is for moving one small file (a public key, a config file, a few lines of
text) onto a machine you have no other way into yet: an air-gapped system, or
one you have no secure channel to. One machine plays the file as sound, the
other listens. It is one way only: one process sends or receives, never both,
with no acknowledgements and no back channel.

**Without a passphrase there is no encryption.** Anyone in earshot can record
and decode the file. With a shared passphrase on both ends (see
[Encryption](#encryption)), the file and its name are encrypted and
authenticated. Either way, both ends print the file's BLAKE2b-256 hash in
groups of four. Compare them by eye, or read them aloud, before you trust the
file.

## Usage

```sh
fax send report.txt           # play report.txt
fax send - --name key.pub     # play stdin, sent under the name key.pub
fax recv                      # receive one file, saved under the sender's name here
fax recv saved.txt            # receive one file, saved as saved.txt
fax recv - > out.bin          # receive one file to stdout
```

Start `fax recv` first, then `fax send` on the other machine. The sender plays
a short lock-on tone, then the file, showing one progress line and the hash at
the end. The receiver shows the file's name and size when its header arrives,
one progress line, and at the end the verified hash, then exits.

- `--mode` (both ends): `normal`, `fast` (the default for `send`), `fastest`,
  `ultrasound-normal`, `ultrasound-fast`, `ultrasound-fastest`, `dt-normal`,
  `dt-fast`, `dt-fastest`. `recv` listens for every mode unless given one.
- `--force` (`recv`): overwrite an existing file. Without it fax never
  overwrites anything.

The received name is only a suggestion: fax strips directories, control and
shell-awkward characters and leading dots from it before saving.

If anything is missing or damaged, `recv` saves nothing, exits non-zero, and
prints a report: whether the header arrived (name, size, chunk count, expected
hash), how many chunks arrived, the missing chunk numbers and the byte ranges
they cover, packets that failed their checksum, both hashes if the whole file
did not match, when listening started and stopped and the longest silence, any
microphone error, and what to try next. Then run `fax send` again.

`recv` ends when the file is complete, when the sender's last packet arrives,
after 60 seconds with nothing heard once a transmission has begun, or on
Ctrl-C.

## Encryption

```sh
fax send report.txt --passphrase-file pass.txt   # on the sending machine
fax recv --passphrase-file pass.txt              # on the receiving machine
fax send report.txt --passphrase                 # type the passphrase instead (twice)
fax recv --passphrase
```

`--passphrase-file FILE` reads the passphrase from FILE, less one trailing
newline. `--passphrase` reads it from the terminal without echo; fax asks for a
passphrase only when given that flag. `send` asks twice (`Passphrase:`,
`Repeat passphrase:`) and, if the two differ, exits non-zero before playing
anything. `recv` asks once: the passphrase either opens the file or fails to.

The sender draws a random salt and stretches the passphrase into a key with
Argon2id, then seals the whole file, with its name, with XChaCha20-Poly1305
under a random nonce before cutting it into chunks. The header carries
everything but the passphrase that the receiver needs: the KDF's name and cost
parameters, the salt, the AEAD's name and the nonce. The AEAD authenticates the
header along with the file, so changing either is caught. A fresh salt means a
fresh key for every transmission, even of the same file with the same
passphrase. The receiver derives the key, decrypts, and saves the file under
the name it decrypts.

- `--kdf-profile` (`send`): `rfc9106-low-memory` (the default: Argon2id with
  64 MiB, 3 passes, 4 lanes), or `rfc9106` (2 GiB, 1 pass, 4 lanes), stronger
  but too much for small machines. Both are RFC 9106's recommendations.
- `--kdf`, `--aead` (`send`): another passphrase KDF or AEAD by its hpqc name,
  e.g. `--aead AES-256-GCM-SIV`. The defaults are `Argon2id` and
  `XChaCha20-Poly1305`. An AEAD whose nonces may never repeat
  (ChaCha20-Poly1305) gets a fixed nonce, which is safe only because every key
  seals exactly one file.
- `--max-kdf-memory MIB` (`recv`, default 2048): the most memory the sender's
  KDF parameters may ask for. The receiver checks the header's parameters
  against it before deriving anything, so a header cannot make it allocate
  without bound.

A receiver with a passphrase accepts only an encrypted file, and one without a
passphrase refuses an encrypted file as soon as its header arrives. A wrong
passphrase, or a file or header altered on the way, fails decryption: `recv`
saves nothing, exits non-zero, and says so in its report.

`recv` checks in order and reports only the first check that fails:

1. Reception: the header arrived, and every chunk arrived and passed its CRC.
   If not, the report starts `reception failed:` and lists what is missing or
   damaged. No key is derived and nothing is decrypted.
2. Integrity: the bytes received (for an encrypted file, the ciphertext) match
   the BLAKE2b-256 in the header. If not, the report starts
   `transmission corrupted:`.
3. Decryption, only once both pass: the key is derived and the AEAD opens the
   file. If it will not open, the report starts `decryption failed:` (a wrong
   passphrase, or the file or its header altered).

`refused:` reports a passphrase given or missing against the sender's choice,
or encryption fields that cannot be used here (an unknown scheme, a KDF over
`--max-kdf-memory`), found from the header before any chunk.

Every cryptographic primitive (the BLAKE2b-256 hash, the KDF and the AEAD)
comes from [hpqc](https://github.com/katzenpost/hpqc)'s scheme registries,
chosen by name, so the names on the wire can change without changing the
format. A passphrase only protects as well as it resists guessing: Argon2id
slows guessing, but a short or common passphrase still falls.

## Speed

ggwave carries at most 140 bytes per transmission. fax files are at most
64 KiB. Measured from the sound fax makes (headers, error correction and gaps
included):

| mode                       | file bytes/s | 1 KiB  | 64 KiB    |
|----------------------------|--------------|--------|-----------|
| `normal`, `ultrasound-normal`   | ~9      | ~2 min | ~2 h      |
| `fast`, `ultrasound-fast`       | ~13     | ~1.5 min | ~85 min |
| `fastest`, `ultrasound-fastest` | ~23     | ~50 s  | ~47 min   |
| `dt-fastest`                    | ~9      | ~2 min | ~2 h      |
| `dt-fast`, `dt-normal`          | 3-5     | 4-6 min | 4-6 h    |

Slower modes survive noise and distance better. Ultrasound modes (15 kHz and
up) need a speaker and microphone that reach that high; many laptops' do not.

## Audio

On FreeBSD (and HardenedBSD, DragonFly) fax uses OSS directly through
`/dev/dsp`, or the device named by `FAX_DSP`. Elsewhere it uses
[cpal](https://github.com/RustAudio/cpal): ALSA on Linux, CoreAudio on macOS,
WASAPI on Windows. It plays and records 16-bit mono at 48 kHz where the device
allows, and whatever rate the device offers otherwise.

## Wire format (version 2)

Each ggwave transmission carries one packet of at most 140 bytes. Integers are
big-endian.

```text
version  u8       2
kind     u8       'H' header, 'D' data
file id  [u8; 4]  the first 4 bytes of the sent bytes' BLAKE2b-256
body     ...
crc      u32      CRC-32 (IEEE) of every byte before it
```

- Header body: `size u32` (of the bytes sent), `chunk size u8` (128),
  `flags u8`, the whole BLAKE2b-256 of the bytes sent (`[u8; 32]`), then the
  rest. Flag bit 0 marks the sender's last packet, flag bit 1 an encrypted
  file; other bits are zero.
  - Unencrypted, the rest is the file name in UTF-8 (at most 92 bytes), and the
    bytes sent are the file.
  - Encrypted, the rest is five fields, each a `u8` length and then its bytes:
    the KDF's name (`Argon2id`), its parameters (`m=65536,t=3,p=4`), the salt,
    the AEAD's name (`XChaCha20-Poly1305`) and the nonce; at most 92 bytes in
    all. The bytes sent are the AEAD's ciphertext of `name length u8`, the
    name, and the file. Its associated data is the header without the file id,
    the hash, the last-packet flag and the CRC: `version, 'H', size,
    chunk size, flags (2)`, then the five fields as sent. The hash covers the
    ciphertext, so it cannot also be associated data (it does not exist until
    the ciphertext does). It is checked before decrypting, and the AEAD's tag
    covers the same ciphertext.
- Data body: `index u16` (from 0), then the chunk: `chunk size` bytes, fewer
  only in the last chunk.

Version 2 adds encryption; an unencrypted version 2 file is laid out as in
version 1. fax refuses packets of other versions, and says so in its report.

The sender plays the header, then every chunk in order, with the header again
after every 16 chunks and once more at the end, marked last. A receiver that
misses the first header keeps chunks with the same file id until a later
header arrives. Packets that fail their CRC are dropped; chunks that do not fit
the header (index or length) are dropped. When every chunk is in, the receiver
checks the BLAKE2b-256 of the bytes sent against the header's, and for an
encrypted file then decrypts, before saving.

## Building

```sh
cargo build --release   # target/release/fax
cargo test              # round trips through ggwave in memory; no sound devices
```

On Linux, cpal needs the ALSA development files (`libasound2-dev` or
`alsa-lib-devel`).

## Licence

MIT; see `LICENSE`. ggwave-rs is MIT as well; hpqc is AGPL-3.0-only.
