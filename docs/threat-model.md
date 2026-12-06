---
layout: default
title: Threat model
description: "Which adversaries sceau is built for, and which it ignores."
redirect_from:
  - /menace.html
---

# Threat model

[Design](design.md) is the field-by-field counterpart of this page. The rows there are the checks. This page is the list of adversaries.

## Adversaries in scope

**Record now, decrypt later.** The adversary stores the file and later has a quantum computer that can break ECDH on P-384. ML-KEM covers that case for as long as its assumptions hold. The ECDH half is still mixed in, so a later break of ML-KEM alone does not open files that were sent while P-384 still held.

**A break of only one family.** The adversary can attack module lattices, or elliptic curves, but not both. The AES key is derived from both shared secrets. One of them is not enough to recompute it.

**Modification of the file.** A changed byte, a cut file, a moved chunk, or appended bytes. AES-GCM, the chunk number, and the final-chunk flag reject these. The whole header is authenticated as associated data.

## Out of scope

**Who wrote the file.** Anyone who has the public key can produce a container the private key will accept. Nothing names the sender.

**The private key at rest.** It is written in the clear. `keygen` only sets mode `0600`.

**Side channels.** The program uses the standard library and adds no extra control over timing or caches.

**A compromised machine.** Whoever can read the memory or the disk of the machine can read the key and the plaintext.

**Length.** The size of the container gives the size of the plaintext, up to the tag and the chunk split.

**A partial output.** The library writes each chunk once it authenticates. If a later chunk fails, it does not take back what was written. The command, when it targets a file, publishes that file only after complete success. Standard output does not give that guarantee.

## Assumptions

The Go packages `crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`, and `crypto/aes` follow their specifications.

Each file draws a new AES key: a random salt, a new ephemeral key, and a new ML-KEM encapsulation.
