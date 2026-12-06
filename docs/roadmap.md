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
- tests for round trips, tampering, truncation, and a wrong key

## Planned

- sign files with both ML-DSA and SLH-DSA, so a lattice assumption and a hash assumption are both required
- more than one recipient in one container
- test vectors published separately from the code, and a longer fuzz of the header parser
- an HQC suite, once a standard fixes it

## After an external review

- re-encapsulate a file to another suite without re-encrypting the payload
- retire a broken suite by publishing a new identifier, without rewriting files that still use an accepted suite

The current format has not been reviewed by a third party. Until then, identifiers 1 and 2 remain those described in the [format](format.md).
