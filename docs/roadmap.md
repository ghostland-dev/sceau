---
layout: default
title: Roadmap
description: "What sceau implements, and what it does not."
redirect_from:
  - /feuille-de-route.html
---

# Roadmap

## Present

- hybrid agreement, ML-KEM-768 or ML-KEM-1024, and ECDH P-384
- HKDF-SHA-384 bound to the ciphertext and the public keys
- AES-256-GCM chunks, with a version and a suite in the header
- `keygen`, `encrypt`, and `decrypt`
- a password on the private key, PBKDF2-HMAC-SHA-384 then AES-256-GCM
- one container for up to 16 recipients (version 2)
- detached ML-DSA-65 signatures
- tests for round trips, tampering, truncation, a wrong key, and a bad signature

## Planned

- a second signature, SLH-DSA, beside ML-DSA. The Go standard library does not implement SLH-DSA yet, so a signature today rests on ML-DSA alone
- an HQC suite, once a standard fixes it

`testdata/kdf.txt` is the combiner check. `make fuzz` runs the header parser for 20 seconds.

## After an external review

- re-encapsulate a file to another suite without re-encrypting the payload
- retire a broken suite by publishing a new identifier, without rewriting files that still use an accepted suite

The current format has not been reviewed by a third party. Until then, identifiers 1 and 2 remain those described in the [format](format.md).
