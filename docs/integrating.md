---
layout: default
title: Integrating
description: "How to call sceau from a program, a job, or a container."
---

# Integrating

This page is the contract an operator can build on. The byte layout is [Format](format.md). The reason the container looks like this is [Why](why.md). The adversaries it does and does not cover are the [threat model](threat-model.md).

<figure>
  <img src="assets/integrate.svg" alt="The recipient keeps the private key and publishes the public key. The sender encrypts to that public key. The recipient decrypts, and a changed file does not replace the destination.">
  <figcaption>The public key travels. The private key stays with the recipient. The container does not say who sent it.</figcaption>
</figure>

> Unaudited prototype. Do not use it to protect real data.

## Two surfaces

Use the module when the program is already Go and should not shell out. Use the command when the caller is a shell, a job, or another language. Both write the same bytes. A file produced by one opens with the other.

| Surface | Pin |
| --- | --- |
| Module | `github.com/ghostland-dev/sceau` |
| Command | `github.com/ghostland-dev/sceau/cmd/sceau` |
| Go | 1.27 or later |
| Container | the `Dockerfile` at the root of the repository |

`go install github.com/ghostland-dev/sceau/cmd/sceau@v0.2.0` installs the tagged command. A container built from a later commit of this repository can be newer than that tag. Record the commit you built.

The module has no `require` block. `go list -m all` from a checkout prints the main module and nothing else.

## Library

```
import "github.com/ghostland-dev/sceau"
```

| Name | Behavior |
| --- | --- |
| `GenerateKey(suite)` | Returns a private key and the matching public key. |
| `(*PrivateKey).Public()` | Recomputes the public key from the private key. |
| `MarshalPublic`, `MarshalPrivate` | PEM. The private encoding is not encrypted. |
| `ParsePublic`, `ParsePrivate` | Reject a truncated block, an unknown suite, a bad P-384 point, and any non-whitespace after the block. |
| `Encrypt(w, r, pub)` | Reads `r` and writes one container to `w`. |
| `Decrypt(w, r, priv)` | Reads a container from `r` and writes plaintext to `w`. |
| `ErrAuth` | Authentication failed: the file was altered, truncated, extended, or the key is wrong. |
| `SuiteMLKEM768P384` | Suite 1. This is the suite `keygen` uses when `-suite` is omitted. |
| `SuiteMLKEM1024P384` | Suite 2. |
| `ChunkSize` | 65536. `Encrypt` always writes this chunk size. |
| `EncryptTo` | One public key writes version 1. Several write version 2. |
| `GenerateSigningKey`, `SignFile`, `VerifyFile` | Detached ML-DSA-65 signature of the container bytes. |

`Encrypt` and `Decrypt` do not modify the key struct passed in. They read `crypto/rand` for the encapsulation, the ephemeral key, and the salt. If the reader fails, encryption stops and the writer may already hold a header and some chunks. Treat that output as incomplete.

`Decrypt` writes each chunk as soon as its tag checks. A later failure returns an error and does not undo bytes already written. The plaintext is complete only when `Decrypt` returns nil. To publish a file, write to a temporary file in the same directory and rename it after nil, which is what the command does for `-out`.

`Decrypt` returns `ErrAuth` for a failed tag. Compare with `errors.Is`. A wrong suite, a broken PEM block, a chunk size outside 4096 to 16777216, or an I/O error is a different error.

The plaintext of one chunk is at most `ChunkSize` bytes. `Encrypt` keeps two buffers of that size. `Decrypt` keeps two buffers of the chunk size declared in the header, plus the 16-byte tag. The declared size is rejected outside 4096 to 16777216 before those buffers are allocated, so a hostile header costs about 32 MiB and not the length of the file. The file itself is not buffered whole.

The library clears the shared secrets and the chunk buffers it allocated. It cannot clear buffers the caller owns.

A minimal program is [`examples/roundtrip`](https://github.com/ghostland-dev/sceau/tree/main/examples/roundtrip). It keeps the key in memory, encrypts standard input, and decrypts it back. It is a round trip, not a pattern for a large file: it holds the plaintext in memory. Its `go.mod` replaces the module with the repository next to it, so `go build` inside that directory tests the checkout rather than the tag.

```
cd examples/roundtrip
go build -o /dev/null .
```

## Keys

PEM types are `SCEAU PUBLIC KEY` and `SCEAU PRIVATE KEY`. The body is the suite byte, then the ML-KEM material, then the P-384 material.

| | Public | Private |
| --- | --- | --- |
| ML-KEM | encapsulation key, 1184 or 1568 bytes | seed, 64 bytes (`d` then `z`) |
| P-384 | uncompressed point, 97 bytes | scalar, 48 bytes |

The private seed reconstructs the encapsulation key. Anyone who can read the private PEM can decrypt. The command writes that file mode `0600` and the public file mode `0644`, and it refuses to replace either if the path exists.

Give `alice.pub` to the senders. How they know it is hers is not in the format. A public key fetched from an untrusted place encrypts the file to whoever holds the matching private key. Sign the public key with a system you already trust, or carry it on a channel you already trust. sceau will not do it.

Keep `alice.key` on the recipient. A container image, a CI log, and a process listing are the wrong places for it. The command takes `-key` as a path, not as the key bytes, so the bytes are not an argument. Prefer a path on a volume with mode `0600`.

`-pass-file` wraps that private key. The file holds the password, and one trailing newline is stripped. The wrap is PBKDF2-HMAC-SHA-384, 210000 iterations, then AES-256-GCM. Opening the key costs about a third of a second. A clear key rejects `-pass-file`. An encrypted key rejects a missing one. Back the file up with the same care as the data it opens: a lost private key does not decrypt, and there is no recovery header.

A new pair does not open old files. Keep the old private key until every file sealed to it has been re-encrypted or destroyed. There is no command that changes the recipient of an existing container.

One `-pub` writes version 1. Repeat `-pub` to write version 2, up to 16 recipients, including a mix of suite 1 and suite 2. The payload is encrypted once. Each recipient gets a separate wrap of that key. A recipient not on the list cannot open the file. Encryption is not deterministic: the same plaintext and the same public keys produce a different container each time.

## Command

```
sceau keygen [-suite 1|2] -out prefix
sceau encrypt -pub file.pub [-in file] [-out file]
sceau decrypt -key file.key [-in file] [-out file]
sceau version
```

Without `-in`, the command reads standard input. Without `-out`, it writes standard output. `-in` and `-out` must not be the same file.

`-out` writes a temporary file whose name starts with `.sceau-` in the destination directory, syncs it, and renames it over the destination only after success. The directory has to be writable, and the rename has to stay on the same filesystem. On failure the destination is left as it was, and the temporary file is removed. A crash can leave a `.sceau-*` file. An output file is mode `0600`.

Standard output does not get that rename. Chunks already checked are written even if a later chunk fails. A job that decrypts to a pipe must throw the pipe away when the exit status is not 0. For an archive, use `-out`.

`keygen -out alice` writes `alice.key` and `alice.pub`. If writing the public file fails, the private file from that invocation is removed.

The suffix `.sceau` is a convention. Readers recognize the magic `SCEAU`.

### Exit status

| Code | When |
| --- | --- |
| 0 | The operation finished. `version` with no other error also exits 0. |
| 1 | The operation failed. This includes a missing `-pub` on `encrypt`, a missing `-key` on `decrypt`, a missing `-out` on `keygen`, a bad key, an I/O error, a suite mismatch, and `ErrAuth`. |
| 2 | The command is missing or unknown, help was requested, or a flag is not recognized. |

Stderr gets one line, `error:` and the message, for status 1. The command does not print the key or the plaintext. Status 2 prints the usage text.

[`examples/pipeline.sh`](https://github.com/ghostland-dev/sceau/tree/main/examples/pipeline.sh) builds nothing by itself. It runs the binary (or `$SCEAU`), checks a round trip, checks that a flipped byte exits 1 and leaves no output file, and checks that a missing command exits 2.

```
go build -o sceau ./cmd/sceau
sh examples/pipeline.sh
```

## Suites

Suite 1 is ML-KEM-768. Suite 2 is ML-KEM-1024. Both use ECDH P-384, HKDF-SHA-384, and AES-256-GCM. The private key and the file carry the same suite byte. A suite 2 file does not open with a suite 1 key.

`Encrypt` writes a chunk size of 65536. A reader accepts a declared size from 4096 to 16777216, so a later writer can choose inside that range without a new version. An empty plaintext is a valid file: a header and one 16-byte tag.

The container does not compress. If the plaintext should be compressed, compress it before encryption, as a step of your own.

## Container

The `Dockerfile` builds a static binary with `CGO_ENABLED=0` and `-trimpath`, then copies it onto `gcr.io/distroless/static-debian12:nonroot`. The image has no shell and no key. The process defaults to uid 65532.

```
docker build -t sceau .
docker run --rm sceau version
```

A mode `0600` key owned by the host user is not readable by uid 65532. Pass the owner's uid, and mount only the directory the job should see. Paths inside the container are absolute. The working directory of the image is `/`.

```
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD:/work" \
  sceau encrypt -pub /work/alice.pub -in /work/note.txt -out /work/note.sceau
```

Do not `COPY` a private key into an image layer. A layer is a file you will forget to delete. Mount the key for the decrypt job, then let the mount go away.

`make image` runs the same build. `make build` produces a static `./sceau` on the host. `make integration` runs the pipeline script against that binary.

## What remains yours

sceau does not store keys, rotate them, authenticate a sender, write an audit log, or apply a policy. A questionnaire that asks for a validated cryptographic module cannot be answered with this program. Go's ML-KEM follows FIPS 203, and the other primitives follow their own specifications. Calling them does not make this binary a CMVP module.

The private key at rest, the trust in the public key, the backup of the private key, and the decision to put real data in the container are the operator's. Until an independent review exists, the honest deployment is a lab, a test pipeline, or a file you can afford to lose.

## Compatibility

Format version 1, suites 1 and 2, the suite-name strings, and the HKDF label `sceau v1` are fixed. Version 2 adds recipients and uses the label `sceau v2` for wraps. A change to those bytes would be a new version or a new suite, not a quiet edit. Version 1 files still open with the 0.1.1 command. Version 2 files, password-protected keys, and signatures need 0.2.0. A new suite can be added without making an old file unreadable. Removing a suite, or changing a field, is not part of this version.
