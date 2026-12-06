package sceau

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
)

const (
	pemPublic  = "SCEAU PUBLIC KEY"
	pemPrivate = "SCEAU PRIVATE KEY"
)

// PublicKey is the hybrid public key: ML-KEM encapsulation key, then P-384.
type PublicKey struct {
	Suite byte
	PQ    []byte
	EC    []byte
}

// PrivateKey is the hybrid private key.
// PQSeed is the 64-byte ML-KEM seed (d || z, FIPS 203).
// The PEM encoding of this key is not encrypted.
type PrivateKey struct {
	Suite  byte
	PQSeed []byte
	EC     []byte
}

// GenerateKey creates a key pair for the requested suite.
func GenerateKey(suiteID byte) (*PrivateKey, *PublicKey, error) {
	s, ok := suites[suiteID]
	if !ok {
		return nil, nil, fmt.Errorf("sceau: unknown suite %d", suiteID)
	}
	seed, ek, err := s.newKey()
	if err != nil {
		return nil, nil, err
	}
	ecPriv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return &PrivateKey{Suite: suiteID, PQSeed: seed, EC: ecPriv.Bytes()},
		&PublicKey{Suite: suiteID, PQ: ek, EC: ecPriv.PublicKey().Bytes()}, nil
}

// Public recomputes the public key from the private key.
func (k *PrivateKey) Public() (*PublicKey, error) {
	s, ok := suites[k.Suite]
	if !ok {
		return nil, fmt.Errorf("sceau: unknown suite %d", k.Suite)
	}
	if len(k.PQSeed) != mlkemSeedLen || len(k.EC) != p384PrivLen {
		return nil, errors.New("sceau: invalid private key")
	}
	ek, err := s.ekFrom(k.PQSeed)
	if err != nil {
		return nil, err
	}
	ecPriv, err := ecdh.P384().NewPrivateKey(k.EC)
	if err != nil {
		return nil, err
	}
	return &PublicKey{Suite: k.Suite, PQ: ek, EC: ecPriv.PublicKey().Bytes()}, nil
}

// MarshalPublic encodes the public key as PEM.
func MarshalPublic(p *PublicKey) []byte {
	b := make([]byte, 1+len(p.PQ)+len(p.EC))
	b[0] = p.Suite
	copy(b[1:], p.PQ)
	copy(b[1+len(p.PQ):], p.EC)
	return pem.EncodeToMemory(&pem.Block{Type: pemPublic, Bytes: b})
}

// PrivateBody is the raw encryption private key, without PEM armor.
func PrivateBody(k *PrivateKey) []byte {
	b := make([]byte, 1+len(k.PQSeed)+len(k.EC))
	b[0] = k.Suite
	copy(b[1:], k.PQSeed)
	copy(b[1+len(k.PQSeed):], k.EC)
	return b
}

// MarshalPrivate encodes the private key as PEM, without encryption.
func MarshalPrivate(k *PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Bytes: PrivateBody(k)})
}

// ParsePublic decodes a PEM public key.
func ParsePublic(data []byte) (*PublicKey, error) {
	body, err := pemBody(data, pemPublic)
	if err != nil {
		return nil, err
	}
	s, ok := suites[body[0]]
	if !ok {
		return nil, fmt.Errorf("sceau: unknown suite %d", body[0])
	}
	if len(body) != 1+s.ekLen+p384PubLen {
		return nil, errors.New("sceau: invalid public key length")
	}
	pub := &PublicKey{
		Suite: s.id,
		PQ:    bytes.Clone(body[1 : 1+s.ekLen]),
		EC:    bytes.Clone(body[1+s.ekLen:]),
	}
	if _, err := ecdh.P384().NewPublicKey(pub.EC); err != nil {
		return nil, fmt.Errorf("sceau: invalid P-384 point: %w", err)
	}
	return pub, nil
}

// ParsePrivate decodes a PEM private key.
func ParsePrivate(data []byte) (*PrivateKey, error) {
	body, err := pemBody(data, pemPrivate)
	if err != nil {
		return nil, err
	}
	s, ok := suites[body[0]]
	if !ok {
		return nil, fmt.Errorf("sceau: unknown suite %d", body[0])
	}
	if len(body) != 1+mlkemSeedLen+p384PrivLen {
		return nil, errors.New("sceau: invalid private key length")
	}
	k := &PrivateKey{
		Suite:  s.id,
		PQSeed: bytes.Clone(body[1 : 1+mlkemSeedLen]),
		EC:     bytes.Clone(body[1+mlkemSeedLen:]),
	}
	if _, err := k.Public(); err != nil {
		return nil, fmt.Errorf("sceau: corrupt private key: %w", err)
	}
	return k, nil
}

func pemBody(data []byte, typ string) ([]byte, error) {
	blk, rest := pem.Decode(data)
	if blk == nil || blk.Type != typ || len(blk.Bytes) < 1 {
		return nil, errors.New("sceau: invalid PEM key")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("sceau: data after the PEM block")
	}
	return blk.Bytes, nil
}
