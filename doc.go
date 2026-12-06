// Package sceau encrypts streams to a hybrid public key.
//
// Key agreement runs ML-KEM (FIPS 203) and ECDH on P-384. HKDF-SHA-384
// (RFC 5869) mixes the two shared secrets. The payload is then encrypted in
// chunks with AES-256-GCM. Every primitive comes from the Go standard library.
//
// The container carries a version and a suite identifier. Adding a suite does
// not change files already written. Byte layout is specified in docs/format.md.
// docs/design.md walks through each step and records which modifications fail.
//
// This module has not been audited.
package sceau
