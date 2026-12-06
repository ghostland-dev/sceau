---
layout: default
title: Why
description: "Why sceau is a hybrid file container, and what it refuses to be."
---

# Why

Ismail Mouyahada wrote sceau to encrypt a file to a public key with both ML-KEM and ECDH on P-384, and to specify every byte so a second implementation can be checked against the text instead of against this program.

## Long-lived files

The file sceau is for is one that leaves the machine and still has to stay confidential years later. An archive, a backup, an export, a contract, a dump passed from one system to another. The sender has the recipient's public key. The recipient has the private key. The two sides do not have to be online at the same time, and there is no session to negotiate.

A file sealed with ECDH alone has a dated failure. Someone can store the ciphertext now and wait for a quantum computer able to break P-384. That case is named in the [threat model](threat-model.md): record now, decrypt later. ML-KEM is in the container for that case, for as long as its assumptions hold.

ML-KEM alone would move the file from one assumption onto a younger one. The AES-256 key is derived from both shared secrets. A break of the lattice, or a break of the curve, does not recompute the key. AES-256-GCM still has to hold, and the private key still has to stay unread. The construction is written out, field by field, in [Design](design.md).

## No new primitive

The algorithms are already in the Go standard library: `crypto/mlkem` (FIPS 203), `crypto/ecdh`, `crypto/hkdf`, and `crypto/aes`. sceau does not define a cipher, a KEM, or a curve. It defines the container. Which bytes are stored. How the two secrets and the public values are bound into one AES key. How a truncated file fails the tag check.

A version byte and a suite byte are part of that choice. An archive should not have to be rewritten because a program grew a new suite. Suites 1 and 2 are assigned. A later suite gets a new identifier. Files already written stay readable. The layout is frozen in [Format](format.md).

The specification is the document an integrator, or an attacker, can implement from. The Go module is one implementation of it. The tests repeat the same checks the design page describes.

## A command a job can call

The other requirement was operational. A batch job, a pipeline, or a container should be able to seal a file without a prompt, a configuration language, or a key server in the path.

The command reads a file or standard input, writes a file or standard output, and exits 0, 1, or 2. When the output is a path, the destination is replaced only after the whole operation has succeeded. The module imports nothing outside the standard library, so the code under review is this repository and the Go crypto packages it calls.

A private key is not something to bake into an image. `keygen` writes it in the clear, mode `0600`, and refuses to overwrite it. Protecting that file, and deciding which public key is the real recipient, stays with the operator. [Integrating](integrating.md) is that procedure.

## What was left out

Several things a production system eventually wants are absent on purpose, until the container itself has been read and attacked:

- the private key is not wrapped by a password
- a file does not name its sender
- one container has one recipient
- there is no audit log and no policy engine

Those items are listed in the [roadmap](roadmap.md). Adding them before the byte layout was fixed would have mixed a key-management product into a format that was still moving.

## What this is not

sceau is not a key-management service, a hardware token, or a transport protocol. It does not replace the protection of a disk, a network session, or a machine that is already compromised. The algorithms follow published standards. This program has not been validated as a cryptographic module, and it has not been audited.

> Unaudited prototype. Do not use it to protect real data.
