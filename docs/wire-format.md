# fax wire format, version 2

Each ggwave transmission carries one packet of at most 140 bytes. Integers are
big-endian.

## Packets

```text
version  u8       2
kind     u8       'H' header, 'D' data
file id  [u8; 4]  first 4 bytes of the BLAKE2b-256 of the bytes sent
body     ...      see below
crc      u32      CRC-32 (IEEE) of every byte before it
```

"The bytes sent" are the file, or for an encrypted file its ciphertext.

### Header body

| field        | type       | meaning                                         |
|--------------|------------|-------------------------------------------------|
| size         | `u32`      | length of the bytes sent                        |
| chunk size   | `u8`       | bytes per data packet (fax sends 128)           |
| flags        | `u8`       | bit 0: sender's last packet; bit 1: encrypted   |
| hash         | `[u8; 32]` | BLAKE2b-256 of the bytes sent                   |
| rest         | ...        | the file name, or the encryption fields         |

Other flag bits are zero.

- **Unencrypted:** the rest is the file name in UTF-8, at most 92 bytes.
- **Encrypted:** the rest is five fields, each a `u8` length and then its
  bytes, at most 92 bytes in all:

  1. KDF name, e.g. `Argon2id`
  2. KDF parameters, e.g. `m=65536,t=3,p=4`
  3. salt
  4. AEAD name, e.g. `XChaCha20-Poly1305`
  5. nonce

  Names are hpqc scheme names.

### Data body

`index u16` (from 0), then `chunk size` bytes of the bytes sent; the last chunk
may be shorter.

## Encryption

The plaintext is `name length u8`, the name, then the file. The key is the KDF
of the passphrase and salt, as long as the AEAD's key.

The associated data is the header without the file id, the hash, the
last-packet flag and the CRC:

```text
version, 'H', size, chunk size, flags = 2, the five encryption fields
```

The hash covers the ciphertext, so it cannot also be associated data: it does
not exist until the ciphertext does. The receiver checks it before decrypting,
and the AEAD tag covers the same ciphertext.

The salt is random for every transmission, so every key seals one file. The
nonce is random when the AEAD allows random nonces; an AEAD whose nonces must
never repeat (ChaCha20-Poly1305) gets an all-zero nonce, safe only because each
key is used once.

## Sending and receiving

The sender plays the header, every chunk in order, the header again after every
16 chunks, and the header once more at the end with the last flag set.

The receiver:

1. drops packets that fail their CRC or have another version;
2. keeps chunks heard before a header, by file id, until a header arrives;
3. drops chunks whose index or length does not fit the header;
4. when every chunk is in, checks the BLAKE2b-256 of the bytes against the
   header's;
5. only then, for an encrypted file, derives the key and opens the AEAD.

## Versions

Version 2 adds encryption. An unencrypted version 2 transfer is laid out as in
version 1, apart from the version byte. fax refuses other versions and names
them in its report.

## KDF parameters a receiver accepts

The parameters come from the sender, so the receiver checks them before
deriving anything:

- By default, only the exact parameters of one of the KDF's named profiles
  (`rfc9106-low-memory`: `m=65536,t=3,p=4`; `rfc9106`: `m=2097152,t=1,p=4`),
  needing no more memory than `--max-kdf-memory` (default 64 MiB, which admits
  only `rfc9106-low-memory`).
- With `--allow-custom-kdf`, other Argon2id parameters within caps: `t` at most
  10, `p` at most 16, memory at most `--max-kdf-memory`, and memory times `t`
  at most 8 GiB.

A sender refuses to send parameters that are none of the profiles.
