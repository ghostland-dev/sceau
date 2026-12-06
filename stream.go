package sceau

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// ErrAuth is returned when a chunk fails authentication: the file was altered,
// truncated, extended, or the key is wrong.
var ErrAuth = errors.New("sceau: authentication failed (altered, truncated, or wrong key)")

func newAEAD(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func sealFrame(w io.Writer, aead cipher.AEAD, counter uint64, final bool, pt, aad []byte) error {
	_, err := w.Write(aead.Seal(nil, chunkNonce(counter, final), pt, aad))
	return err
}

func openFrame(w io.Writer, aead cipher.AEAD, counter uint64, final bool, ct, aad []byte) error {
	if len(ct) < tagLen {
		return ErrAuth
	}
	pt, err := aead.Open(nil, chunkNonce(counter, final), ct, aad)
	if err != nil {
		return ErrAuth
	}
	_, err = w.Write(pt)
	clear(pt)
	return err
}

// Encrypt encrypts r to w for the recipient pub.
//
// The output starts with the header, then the chunks. An empty message still
// produces one final chunk, reduced to its tag.
func Encrypt(w io.Writer, r io.Reader, pub *PublicKey) error {
	s, ok := suites[pub.Suite]
	if !ok {
		return fmt.Errorf("sceau: unknown suite %d", pub.Suite)
	}
	if len(pub.PQ) != s.ekLen || len(pub.EC) != p384PubLen {
		return errors.New("sceau: invalid public key")
	}
	ssPQ, ctPQ, err := s.encap(pub.PQ)
	if err != nil {
		return err
	}
	defer clear(ssPQ)
	ecPub, err := ecdh.P384().NewPublicKey(pub.EC)
	if err != nil {
		return err
	}
	eph, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ssEC, err := eph.ECDH(ecPub)
	if err != nil {
		return err
	}
	defer clear(ssEC)
	epk := eph.PublicKey().Bytes()
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key, err := deriveKey(s, ssPQ, ssEC, salt, ctPQ, epk, pub.PQ, pub.EC)
	if err != nil {
		return err
	}
	aead, err := newAEAD(key)
	clear(key)
	if err != nil {
		return err
	}

	hdr := encodeHeader(s, ctPQ, epk, salt, ChunkSize)
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	return sealAll(w, r, aead, hdr)
}

// sealAll writes the payload. The final-chunk flag is known before the chunk
// is sealed, so the reader is one chunk ahead.
func sealAll(w io.Writer, r io.Reader, aead cipher.AEAD, hdr []byte) error {
	cur := make([]byte, ChunkSize)
	next := make([]byte, ChunkSize)
	defer func() {
		clear(cur)
		clear(next)
	}()
	n, rerr := io.ReadFull(r, cur)
	var counter uint64
	for {
		switch rerr {
		case io.EOF, io.ErrUnexpectedEOF:
			return sealFrame(w, aead, counter, true, cur[:n], hdr)
		case nil:
			m, rerr2 := io.ReadFull(r, next)
			if rerr2 == io.EOF {
				return sealFrame(w, aead, counter, true, cur[:n], hdr)
			}
			if rerr2 != nil && rerr2 != io.ErrUnexpectedEOF {
				return rerr2
			}
			if err := sealFrame(w, aead, counter, false, cur[:n], hdr); err != nil {
				return err
			}
			counter++
			cur, next = next, cur
			n, rerr = m, rerr2
		default:
			return rerr
		}
	}
}

// Decrypt decrypts r to w with priv.
//
// Chunks are written as soon as they authenticate. A later failure, including
// truncation, returns ErrAuth. Output written so far is valid only when
// Decrypt returns nil.
func Decrypt(w io.Writer, r io.Reader, priv *PrivateKey) error {
	prefix := make([]byte, 6)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return fmt.Errorf("sceau: unreadable header: %w", err)
	}
	if !bytes.Equal(prefix[:len(magic)], magic) {
		return errors.New("sceau: unrecognized format or version")
	}
	in := io.MultiReader(bytes.NewReader(prefix), r)
	switch prefix[5] {
	case formatVersion:
		return decryptV1(w, in, priv)
	case formatVersion2:
		return decryptV2(w, in, priv)
	default:
		return errors.New("sceau: unrecognized format or version")
	}
}

func decryptV1(w io.Writer, r io.Reader, priv *PrivateKey) error {
	hdr, s, ctPQ, epk, salt, chunk, err := readHeader(r)
	if err != nil {
		return err
	}
	if s.id != priv.Suite {
		return errors.New("sceau: private key does not match the file suite")
	}
	pub, err := priv.Public()
	if err != nil {
		return err
	}
	ssPQ, err := s.decap(priv.PQSeed, ctPQ)
	if err != nil {
		return err
	}
	defer clear(ssPQ)
	ecPriv, err := ecdh.P384().NewPrivateKey(priv.EC)
	if err != nil {
		return err
	}
	ePub, err := ecdh.P384().NewPublicKey(epk)
	if err != nil {
		return fmt.Errorf("sceau: invalid ephemeral key: %w", err)
	}
	ssEC, err := ecPriv.ECDH(ePub)
	if err != nil {
		return err
	}
	defer clear(ssEC)
	key, err := deriveKey(s, ssPQ, ssEC, salt, ctPQ, epk, pub.PQ, pub.EC)
	if err != nil {
		return err
	}
	aead, err := newAEAD(key)
	clear(key)
	if err != nil {
		return err
	}
	return openAll(w, r, aead, hdr, chunk)
}

func openAll(w io.Writer, r io.Reader, aead cipher.AEAD, hdr []byte, chunk int) error {
	size := chunk + tagLen
	cur := make([]byte, size)
	next := make([]byte, size)
	defer func() {
		clear(cur)
		clear(next)
	}()
	n, rerr := io.ReadFull(r, cur)
	var counter uint64
	for {
		if rerr == io.EOF {
			return ErrAuth
		}
		final := false
		var m int
		var rerr2 error
		switch rerr {
		case io.ErrUnexpectedEOF:
			final = true
		case nil:
			m, rerr2 = io.ReadFull(r, next)
			if rerr2 == io.EOF {
				final = true
			} else if rerr2 != nil && rerr2 != io.ErrUnexpectedEOF {
				return rerr2
			}
		default:
			return rerr
		}
		if err := openFrame(w, aead, counter, final, cur[:n], hdr); err != nil {
			return err
		}
		if final {
			return nil
		}
		counter++
		cur, next = next, cur
		n, rerr = m, rerr2
	}
}
