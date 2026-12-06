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

// PublicKey est la clé publique hybride, ML-KEM puis ECDH P-384.
type PublicKey struct {
	Suite byte
	PQ    []byte
	EC    []byte
}

// PrivateKey est la clé privée hybride.
// PQSeed est la graine ML-KEM de 64 octets (d || z, FIPS 203).
// L'encodage PEM de cette clé n'est pas chiffré.
type PrivateKey struct {
	Suite  byte
	PQSeed []byte
	EC     []byte
}

// GenerateKey crée une paire de clés pour la suite demandée.
func GenerateKey(suiteID byte) (*PrivateKey, *PublicKey, error) {
	s, ok := suites[suiteID]
	if !ok {
		return nil, nil, fmt.Errorf("sceau: suite inconnue %d", suiteID)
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

// Public recalcule la clé publique à partir de la clé privée.
func (k *PrivateKey) Public() (*PublicKey, error) {
	s, ok := suites[k.Suite]
	if !ok {
		return nil, fmt.Errorf("sceau: suite inconnue %d", k.Suite)
	}
	if len(k.PQSeed) != mlkemSeedLen || len(k.EC) != p384PrivLen {
		return nil, errors.New("sceau: clé privée invalide")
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

// MarshalPublic encode la clé publique en PEM.
func MarshalPublic(p *PublicKey) []byte {
	b := make([]byte, 1+len(p.PQ)+len(p.EC))
	b[0] = p.Suite
	copy(b[1:], p.PQ)
	copy(b[1+len(p.PQ):], p.EC)
	return pem.EncodeToMemory(&pem.Block{Type: pemPublic, Bytes: b})
}

// MarshalPrivate encode la clé privée en PEM, sans chiffrement.
func MarshalPrivate(k *PrivateKey) []byte {
	b := make([]byte, 1+len(k.PQSeed)+len(k.EC))
	b[0] = k.Suite
	copy(b[1:], k.PQSeed)
	copy(b[1+len(k.PQSeed):], k.EC)
	return pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Bytes: b})
}

// ParsePublic décode une clé publique PEM.
func ParsePublic(data []byte) (*PublicKey, error) {
	body, err := pemBody(data, pemPublic)
	if err != nil {
		return nil, err
	}
	s, ok := suites[body[0]]
	if !ok {
		return nil, fmt.Errorf("sceau: suite inconnue %d", body[0])
	}
	if len(body) != 1+s.ekLen+p384PubLen {
		return nil, errors.New("sceau: taille de clé publique invalide")
	}
	pub := &PublicKey{
		Suite: s.id,
		PQ:    bytes.Clone(body[1 : 1+s.ekLen]),
		EC:    bytes.Clone(body[1+s.ekLen:]),
	}
	if _, err := ecdh.P384().NewPublicKey(pub.EC); err != nil {
		return nil, fmt.Errorf("sceau: point P-384 invalide: %w", err)
	}
	return pub, nil
}

// ParsePrivate décode une clé privée PEM.
func ParsePrivate(data []byte) (*PrivateKey, error) {
	body, err := pemBody(data, pemPrivate)
	if err != nil {
		return nil, err
	}
	s, ok := suites[body[0]]
	if !ok {
		return nil, fmt.Errorf("sceau: suite inconnue %d", body[0])
	}
	if len(body) != 1+mlkemSeedLen+p384PrivLen {
		return nil, errors.New("sceau: taille de clé privée invalide")
	}
	k := &PrivateKey{
		Suite:  s.id,
		PQSeed: bytes.Clone(body[1 : 1+mlkemSeedLen]),
		EC:     bytes.Clone(body[1+mlkemSeedLen:]),
	}
	if _, err := k.Public(); err != nil {
		return nil, fmt.Errorf("sceau: clé privée corrompue: %w", err)
	}
	return k, nil
}

func pemBody(data []byte, typ string) ([]byte, error) {
	blk, rest := pem.Decode(data)
	if blk == nil || blk.Type != typ || len(blk.Bytes) < 1 {
		return nil, errors.New("sceau: clé PEM invalide")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("sceau: données après le bloc PEM")
	}
	return blk.Bytes, nil
}
