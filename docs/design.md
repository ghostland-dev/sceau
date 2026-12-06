---
layout: default
title: Design
description: "How a sceau file is built, and what each modification does."
---

# Design

This page is a reading of [Format](format.md). It is concrete enough to reimplement the container, or to try to break a file, without looking at the Go source. The tests in `sceau_test.go` are the same checks, executed.

The format does not contain a new primitive. A break of confidentiality, with the private key unknown and the machine honest, is a break of ML-KEM, of P-384, of HKDF-SHA-384, or of AES-256-GCM. The sections below separate those attempts from the ones that succeed for a simpler reason.

<figure>
  <img src="assets/pipeline.svg" alt="Diagram of sealing: the recipient public key splits into ML-KEM encapsulation and ephemeral ECDH, both shared secrets enter HKDF-SHA-384, and the result is an AES-256-GCM key for the chunks.">
  <figcaption>Sealing one file. Both shared secrets are required. The header is authenticated with every chunk.</figcaption>
</figure>

## Encryption, in order

1. Read the recipient public key. It selects the suite. The ML-KEM half must have the encapsulation-key length of that suite (1184 or 1568). The P-384 half must be 97 bytes and a valid point.
2. Encapsulate to the ML-KEM key. This yields a 32-byte shared secret and a ciphertext (1088 or 1568 bytes). Both are fresh for this file.
3. Generate an ephemeral P-384 key and run ECDH against the recipient point. The shared secret is the 48-byte X coordinate.
4. Draw 16 random salt bytes.
5. Derive the AES-256 key with HKDF-SHA-384, as specified in [Format](format.md). The two shared secrets are the input. The salt is the HKDF salt. The info string contains the suite name, both ciphertexts of the exchange (the ML-KEM ciphertext and the ephemeral public key), and both halves of the recipient public key. Each of those five fields is length-prefixed, so a different length cannot be confused with a different boundary.
6. Write the header. It includes the magic, version 1, the suite, the ML-KEM ciphertext, the ephemeral public key, the salt, and the chunk size 65536.
7. Read the plaintext one chunk ahead. Each chunk is sealed with AES-256-GCM. The nonce carries the chunk number and a final flag. The header is the associated data. The last chunk, which may be empty, is the only one with the final flag set.

The lookahead exists only so the sender knows whether the chunk it is about to seal is the last one. The flag is not stored beside the ciphertext. It is the last byte of the nonce, so a truncated file presents the wrong nonce to GCM.

## Several recipients

`Encrypt` and a single `-pub` write version 1. `EncryptTo` with two or more public keys writes version 2. A 32-byte payload key is drawn at random and used directly as the AES-256 key. For each recipient the sender runs the same ML-KEM and ECDH steps as version 1, derives a wrap key with the label `sceau v2`, and seals the payload key under that wrap. The wrap nonce is twelve zero bytes, and that wrap key is not used again.

A recipient tries each record of their suite. The first wrap that opens yields the payload key. The header, wraps included, is the associated data of the chunks, so a reordered recipient list fails authentication even if a wrap still opens.

## Decryption, in order

1. Read the fixed prefix: 5 bytes of magic, 1 version byte, 1 suite byte. Reject anything other than `SCEAU`, version 1, and a known suite.
2. Read the rest of the header using the ciphertext length of that suite. Reject a short read.
3. Reject a chunk size outside 4096 to 16777216. This happens before any tag is checked, so the bound is what stops a header from asking for an arbitrary allocation. The maximum cost is two buffers of that size plus 16 bytes.
4. Reject a private key whose suite byte differs from the file.
5. Recompute the recipient public key from the private seed and the P-384 scalar. Decapsulate the ML-KEM ciphertext. Parse the ephemeral point and run ECDH. Derive the same AES key.
6. Read ciphertext chunks with one chunk of lookahead, the same rule as encryption. Open each chunk under the header as associated data. A tag failure, a short chunk, or a file that ends with no chunk returns `ErrAuth`. The error text does not say which check failed.
7. Chunks that have already authenticated are written before later chunks are read. Callers must keep the output only when `Decrypt` returns nil. The command-line tool follows that rule for files: it renames the destination only after success. It cannot do so for standard output.

## What changing one field does

Assume the attacker does not have the private key, and can modify the container arbitrarily.

| Change | What the recipient observes |
| --- | --- |
| Magic or version byte | `unrecognized format or version`, before any key is derived |
| Suite byte set to an unknown value | `unknown suite` |
| Suite byte set to the other known suite | the private key does not match the file |
| One bit in the ML-KEM ciphertext | decapsulation returns a different 32-byte secret (FIPS 203 implicit rejection, when the length is still right). HKDF produces a different AES key. GCM returns `ErrAuth` |
| Ephemeral point taken off the curve | `invalid ephemeral key`, before GCM |
| Ephemeral point replaced by another valid point | ECDH produces a different shared secret. GCM returns `ErrAuth` |
| Salt | HKDF produces a different AES key. GCM returns `ErrAuth` |
| Chunk size set below 4096 or above 16777216 | `invalid chunk size` |
| Chunk size changed but left inside that range | the header is associated data, so every tag fails |
| One bit in a chunk, including the tag | `ErrAuth` |
| File cut on a chunk boundary | the last remaining chunk was sealed with the final flag clear, and is opened with the flag set. `ErrAuth` |
| File cut inside a chunk | the tag no longer matches. `ErrAuth` |
| Header with no body | there is no chunk to open. `ErrAuth` |
| Extra bytes after a valid file | those bytes are another chunk and fail authentication |
| Two full chunks swapped | each is opened under the other's counter. `ErrAuth` |
| A second, honest key of the same suite | both shared secrets differ. `ErrAuth` |

A reader who implements only the parser, and skips the final flag or the associated data, will accept some of these files. That is a broken reader, not a property of the format.

## Attempts that do not need a new cryptanalysis

These succeed against version 1 as specified. They are not hidden.

**The private key file.** `alice.key` is the ML-KEM seed and the P-384 scalar, in PEM, with no password. Anyone who can read it can decrypt every file sent to that key, and can recompute the public key. Mode `0600` is the only protection `keygen` applies.

**The process memory.** The shared secrets and the AES key exist while a file is being processed. The library clears the copies it allocated. It cannot clear copies retained inside the standard library, and it cannot clear the caller's private key.

**Encryption is not authentication of a sender.** The public key is enough to produce a file that the private key will decrypt. There is no signature. A file that decrypts was encrypted to this key. It was not, by that fact, written by a particular person.

**Length.** The ciphertext length determines the plaintext length, up to the 16-byte tag and the chunk split. An empty plaintext is a header plus one 16-byte tag. A one-byte plaintext is one byte longer.

**Standard output on failure.** If chunk 0 authenticates and chunk 1 does not, the plaintext of chunk 0 has already been written. A program that treats a prefix of standard output as the message, after a non-zero exit, is wrong.

**A large declared chunk size.** A header can ask for a 16 MiB chunk before any tag is verified. That is a memory cost, bounded by the constant above. It does not reveal plaintext.

## What a break of one primitive does

The AES key is HKDF over the concatenation of the two shared secrets, with the transcript in the info string.

If P-384 is broken and ML-KEM is not, the attacker obtains the 48-byte ECDH secret and still lacks the 32-byte ML-KEM secret. HKDF-SHA-384 does not let one half be substituted for the whole input. The same holds with the two primitives swapped.

If both are broken, the attacker recomputes the AES key and reads the file. Version 1 has no third independent assumption.

AES-256-GCM is the payload cipher. A quadratic speedup against the 256-bit key leaves a 128-bit search, which is the reason the key is 256 bits rather than 128. The nonce is not reused: each file has a fresh salt, a fresh ephemeral key, and a fresh ML-KEM encapsulation, and the chunk counter advances inside the file.

This argument is not a machine-checked proof. It is the claim the tests and the byte layout are built to support. An independent review is still required before the claim is worth relying on.

## What the tests already try

`go test` covers both suites for empty input, for inputs on either side of a chunk boundary, for a bit flipped in the header and in the body, for truncation, for extra bytes, for swapped chunks, for a wrong key, and for a key of the other suite. `FuzzDecrypt` feeds arbitrary bytes to a real private key and requires that the parser not panic. Those runs do not replace a review of the primitives.
