---
layout: default
title: sceau
description: "Hybrid file encryption: ML-KEM and ECDH P-384."
---

# sceau

`sceau` encrypts a file to a public key. The message key is established by ML-KEM and by ECDH on P-384, then the payload is encrypted in chunks with AES-256-GCM.

The primitives are those of the Go standard library. The container carries a version and a suite identifier, so adding a suite does not make existing files unreadable.

> Unaudited prototype. Do not use it to protect real data.

## Suites

| Suite | Key agreement | Derivation | Encryption |
| --- | --- | --- | --- |
| 1 | ML-KEM-768, ECDH P-384 | HKDF-SHA-384 | AES-256-GCM, 64 KiB chunks |
| 2 | ML-KEM-1024, ECDH P-384 | HKDF-SHA-384 | AES-256-GCM, 64 KiB chunks |

Suite 1 is what `keygen` selects when `-suite` is omitted. Suite 2 uses ML-KEM-1024. The curve stays P-384.

## Pages

- [Why](why.md) is the problem the container is for, and what it refuses to be.
- [Usage](usage.md) explains the command, the files it writes, the exit codes, and the [downloads](usage.md#download).
- [Format](format.md) is the byte layout. An implementation can be written from that page alone.
- [Design](design.md) walks through encryption and decryption, then records what happens if each field is changed.
- [Threat model](threat-model.md) states which adversaries are in scope.
- [Integrating](integrating.md) is the library, the command, the container, and the limits an operator still owns.
- [Roadmap](roadmap.md) lists what is not implemented.

Ismail Mouyahada designed and wrote sceau. [LinkedIn](https://www.linkedin.com/in/ismail-mouyahada/). The code is on [GitHub](https://github.com/ghostland-dev/sceau).
