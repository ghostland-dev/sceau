---
layout: default
title: Usage
description: "Build sceau, generate a key, encrypt, and decrypt."
redirect_from:
  - /utilisation.html
---

# Usage

Go 1.27 or later. The module has no dependency outside the standard library. ML-DSA, used by `sign`, arrived in Go 1.27.

## Install

From a checkout of the repository:

```
go build -o sceau ./cmd/sceau
```

From the module:

```
go install github.com/ghostland-dev/sceau/cmd/sceau@v0.2.0
```

## Generate a key

```
sceau keygen -out alice
sceau keygen -suite 2 -out alice
```

| File | Contents | Mode |
| --- | --- | --- |
| `alice.pub` | public key | `0644` |
| `alice.key` | private key, unencrypted | `0600` |

The command stops if `alice.pub` or `alice.key` already exists.

To encrypt the private key, pass a password file. A single trailing newline is removed. The password is not an argument, so it does not appear in the process list.

```
sceau keygen -out alice -pass-file pass.txt
sceau decrypt -key alice.key -pass-file pass.txt -in note.sceau -out note.txt
```

The public key stays in the clear. Decrypting without `-pass-file` fails when the private key is encrypted. The wrapping is PBKDF2-HMAC-SHA-384 with 210000 iterations, then AES-256-GCM. See [Format](format.md).

## Sign

A container does not name its sender. A detached ML-DSA-65 signature does. The key is not an encryption key.

```
sceau keygen -sign -out alice
sceau sign -key alice.key -in note.sceau -out note.sig
sceau verify -pub alice.pub -in note.sceau -sig note.sig
```

`verify` exits 1 when the file and the signature disagree. `-pass-file` works on a signing key the same way it does on an encryption key. The signature is deterministic. SLH-DSA is not available: Go 1.27 ships ML-DSA and does not ship SLH-DSA.

## Encrypt and decrypt

```
sceau encrypt -pub alice.pub -in note.txt -out note.sceau
sceau decrypt -key alice.key -in note.sceau -out note.txt
```

Repeat `-pub` to seal one file for several recipients. One `-pub` stays version 1. Two or more write version 2, up to 16. Each recipient decrypts with their own private key. The plaintext is encrypted once.

Without `-in`, sceau reads standard input. Without `-out`, it writes standard output.

```
sceau encrypt -pub alice.pub < note.txt > note.sceau
```

`-in` and `-out` must not name the same file.

When `-out` is a file path, writing goes through a temporary file in the same directory. That file is renamed only after the operation finishes. A rejected decryption does not replace the destination. A crash during the write can leave a file whose name starts with `.sceau-`.

Standard output does not get that guarantee. Chunks already authenticated are written even if a later chunk is rejected. The plaintext is complete only when the command exits 0.

A file created by `-out` receives mode `0600`.

The suffix `.sceau` is a convention. The format is recognized by the magic `SCEAU`, not by the file name. The bytes are specified in [Format](format.md).

## Exit status

| Code | Meaning |
| --- | --- |
| 0 | the operation succeeded |
| 1 | the operation failed: a missing required option, a bad key, an I/O error, or a file that fails authentication |
| 2 | the command is missing or unknown, help was requested, or a flag is not recognized |

`sceau version` writes the version number to standard output.

## Download

Version 0.2.0. Linux, macOS, and Windows, each for amd64 and arm64. 32-bit systems are not built.

| System | amd64 | arm64 |
| --- | --- | --- |
| Linux | [sceau_0.2.0_linux_amd64.tar.gz](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_linux_amd64.tar.gz) | [sceau_0.2.0_linux_arm64.tar.gz](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_linux_arm64.tar.gz) |
| macOS | [sceau_0.2.0_darwin_amd64.tar.gz](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_darwin_amd64.tar.gz) | [sceau_0.2.0_darwin_arm64.tar.gz](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_darwin_arm64.tar.gz) |
| Windows | [sceau_0.2.0_windows_amd64.zip](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_windows_amd64.zip) | [sceau_0.2.0_windows_arm64.zip](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_windows_arm64.zip) |

Checksums for those six files: [SHA256SUMS](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/SHA256SUMS). Check the file before you run a binary you did not compile. Every archive is also listed on the [release page](https://github.com/ghostland-dev/sceau/releases/tag/v0.2.0).

`make dist` writes the same archives under `dist/`. The name inside the archive is `sceau`, or `sceau.exe` on Windows. `sceau version` prints `0.2.0`.

## Test

```
go test ./...
```
