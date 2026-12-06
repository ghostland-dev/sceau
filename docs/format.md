---
layout: default
title: Format
description: "Byte layout of a sceau container, version 1."
---

# Format

This page is the specification of the container. A reader rejects a version or a suite it does not know. Multi-byte integers are big-endian. Lengths are in bytes.

One recipient is version 1. Several recipients are version 2. Version 1 is unchanged: a file written by version 1 still opens, and a version 1 reader rejects version 2.

Nothing outside this page is part of the format. Suite names, the HKDF labels, and the lengths below are fixed. Changing them requires a new version.

## Header

| Field | Size | Contents |
| --- | --- | --- |
| magic | 5 | the bytes `SCEAU` |
| version | 1 | `1` |
| suite | 1 | `1` or `2` |
| ML-KEM ciphertext | 1088 or 1568 | encapsulation to the recipient encapsulation key |
| ephemeral key | 97 | uncompressed P-384 point: `04`, then X, then Y |
| salt | 16 | random bytes |
| chunk size | 4 | integer from 4096 to 16777216 inclusive |

This version always writes 65536 as the chunk size. The field is authenticated with the rest of the header.

For suite 1, ML-KEM-768, the header is 1212 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 5 | magic |
| 5 | 1 | version |
| 6 | 1 | suite |
| 7 | 1088 | ML-KEM ciphertext |
| 1095 | 97 | ephemeral key |
| 1192 | 16 | salt |
| 1208 | 4 | chunk size |

For suite 2 the ML-KEM-1024 ciphertext is 1568 bytes, so the header is 1692 bytes. Every field after the ciphertext moves forward by 480 bytes.

<figure>
  <img src="assets/header.svg" alt="Suite 1 header fields with offsets: SCEAU at 0, version at 5, suite at 6, ML-KEM ciphertext at 7, ephemeral point at 1095, salt at 1192, chunk size at 1208.">
  <figcaption>Suite 1 header. The drawing is not to scale: the ciphertext is the long field. Suite 2 shifts everything after it by 480 bytes.</figcaption>
</figure>

The whole header is the associated data of every AES-GCM chunk.

## Version 2

Version 2 carries one payload key and one wrap per recipient. The payload key is 32 random bytes. It is the AES-256 key of the chunks. It is not derived. Each wrap uses a fresh hybrid exchange and HKDF-SHA-384, with the label `sceau v2` instead of `sceau v1`. The five length-prefixed fields are the same as version 1: suite name, ML-KEM ciphertext, ephemeral point, recipient encapsulation key, recipient P-384 point.

| Field | Size | Contents |
| --- | --- | --- |
| magic | 5 | `SCEAU` |
| version | 1 | `2` |
| count | 2 | recipients, from 1 to 16 |
| recipient | repeated | one record, below |
| chunk size | 4 | same bounds as version 1; the writer stores 65536 |

A recipient record:

| Field | Size | Contents |
| --- | --- | --- |
| suite | 1 | `1` or `2` |
| ML-KEM ciphertext | 1088 or 1568 | encapsulation to that recipient |
| ephemeral key | 97 | uncompressed P-384 point |
| salt | 16 | random |
| wrap | 48 | AES-256-GCM of the 32-byte payload key, tag included |

Recipients may use different suites. The wrap nonce is 12 zero bytes. The wrap key is used once. Associated data for the wrap is the record up to, but not including, the wrap itself. Associated data for every chunk is the whole header, so reordering recipients fails the payload tag.

A private key opens the first record of its suite whose wrap authenticates. Any other key fails closed.

## Chunks

The body is a sequence of AES-256-GCM chunks. The plaintext of a chunk is at most `chunk size` bytes. The last chunk may be shorter, including empty. There is always at least one chunk: an empty message produces a 16-byte tag and nothing else.

The tag is 16 bytes. It follows the ciphertext of the chunk, as AES-GCM specifies.

## Nonce

The nonce is 12 bytes.

<figure>
  <img src="assets/container.svg" alt="A file is a header followed by tagged chunks. The twelve-byte nonce is three zero bytes, an eight-byte chunk number, and a final flag.">
  <figcaption>Chunks follow the header. The final flag lives in the last byte of the nonce, so a truncated file fails the tag check.</figcaption>
</figure>

| Bytes | Contents |
| --- | --- |
| 0 to 2 | zero |
| 3 to 10 | chunk number, starting at 0 |
| 11 | `1` if this is the last chunk, otherwise `0` |

A chunk that is not marked final when the file ends, an extra chunk, or two chunks exchanged with each other, fails authentication. The counter and the final flag are inside the nonce, so they do not need a separate field in the body.

## Message key

HKDF-SHA-384, as in RFC 5869. The output is 32 bytes. That output is the AES-256 key.

The input keying material is the concatenation, with no separator, of:

- 32 bytes, the ML-KEM shared secret;
- 48 bytes, the X coordinate of the P-384 ECDH shared point.

The HKDF salt is the 16-byte salt from the header.

The info string starts with the seven ASCII bytes `sceau v1`. Five fields follow. Each is preceded by its length as a 16-bit big-endian integer:

1. the suite name, ASCII;
2. the ML-KEM ciphertext;
3. the ephemeral P-384 public key;
4. the recipient ML-KEM encapsulation key;
5. the recipient P-384 public key.

A combiner check, not a test of ML-KEM or of P-384, is published in `testdata/kdf.txt`. Suite 1's name is used. The shared secrets and the salt are repeated bytes, and the four bound fields are eight bytes each.

| Input | Value |
| --- | --- |
| ML-KEM secret | `0x11` × 32 |
| P-384 secret | `0x22` × 48 |
| salt | `0x33` × 16 |
| ciphertext | `0x44` × 8 |
| ephemeral key | `0x55` × 8 |
| encapsulation key | `0x66` × 8 |
| P-384 point | `0x77` × 8 |

The 32-byte output is `8c5c1aa7f97e9b6d99fbbdc2041e1dbdbfbca62f4e6ecb5c47943bd774dd333c`.

The suite names are part of the format:

- suite 1: `MLKEM768+P384+HKDF-SHA384+AES256GCM`
- suite 2: `MLKEM1024+P384+HKDF-SHA384+AES256GCM`

ML-KEM-768 takes an encapsulation key of 1184 bytes and produces a ciphertext of 1088 bytes. ML-KEM-1024 uses 1568 bytes for both. The shared secret is 32 bytes in both cases (FIPS 203). The ML-KEM private seed, `d` followed by `z`, is 64 bytes.

An ML-KEM ciphertext of the right length that is otherwise invalid does not make decapsulation fail. FIPS 203 returns a different shared secret instead. AES-GCM then rejects the file.

## Keys

A key is a single PEM block. Bytes after the block, once whitespace is removed, are rejected.

Public key, type `SCEAU PUBLIC KEY`:

```
suite (1 byte), ML-KEM encapsulation key, P-384 point (97 bytes)
```

Private key, type `SCEAU PRIVATE KEY`:

```
suite (1 byte), ML-KEM seed (64 bytes), P-384 scalar (48 bytes)
```

The private key above is not encrypted. A password-protected key is a different block, type `SCEAU ENCRYPTED KEY`.

| Field | Size | Contents |
| --- | --- | --- |
| version | 1 | `1` |
| kdf | 1 | `1`, PBKDF2-HMAC-SHA-384 |
| iterations | 4 | count, big-endian |
| salt | 16 | random |
| nonce | 12 | random |
| ciphertext | rest | AES-256-GCM, tag included |

The plaintext is a kind byte, then the clear private body. Kind `1` is an encryption key: the same bytes as `SCEAU PRIVATE KEY`. The associated data is every byte before the ciphertext. PBKDF2 (RFC 8018) produces the 32-byte AES key. The command writes 210000 iterations, the OWASP 2023 count for the SHA-512 family. A reader uses the count stored in the block.

Argon2id is not used. It is not in the Go standard library, and this program does not carry its own copy.

## Signature

A signature is a separate file. It is not appended to the container: trailing bytes on a container still fail decryption. `sign` reads the container bytes and writes this file. The signature is deterministic ML-DSA-65 (FIPS 204). The context string is `sceau container`.

| Field | Size | Contents |
| --- | --- | --- |
| magic | 5 | `SCEAU` |
| version | 1 | `1` |
| kind | 1 | `1`, a signature |
| parameter | 1 | `1`, ML-DSA-65 |
| public key | 1952 | ML-DSA-65 public key |
| signature | 3309 | ML-DSA-65 signature of the container |

The file is 4269 bytes. Verification requires the signing public key as well as this file. The embedded public key must be equal to the one supplied. SLH-DSA is not in this file: the Go standard library does not implement it.

A signing key, type `SCEAU SIGNING KEY`, is the parameter byte `1` and the 32-byte ML-DSA seed. The public key, type `SCEAU SIGNING PUBLIC KEY`, is the parameter byte and the 1952-byte key. An encrypted signing key uses `SCEAU ENCRYPTED KEY` with kind `2`, then those 33 bytes.

## Outside the container

The file name is not authenticated. The container itself carries no sender identity and no timestamp. A detached signature, checked with `verify`, is how a recipient learns who sealed the bytes.
