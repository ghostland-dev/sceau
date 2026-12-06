package sceau

import (
	"crypto/mlkem"
)

// Identifiants de suite écrits dans l'en-tête. Un identifiant attribué ne
// change pas : une suite nouvelle en reçoit un autre.
const (
	// SuiteMLKEM768P384 : ML-KEM-768, ECDH P-384, HKDF-SHA-384, AES-256-GCM.
	SuiteMLKEM768P384 byte = 1
	// SuiteMLKEM1024P384 : ML-KEM-1024, ECDH P-384, HKDF-SHA-384, AES-256-GCM.
	SuiteMLKEM1024P384 byte = 2
)

type suite struct {
	id    byte
	name  string
	ekLen int // taille de la clé d'encapsulation ML-KEM
	ctLen int // taille du chiffré ML-KEM

	newKey func() (seed, ek []byte, err error)
	ekFrom func(seed []byte) (ek []byte, err error)
	encap  func(ek []byte) (ss, ct []byte, err error)
	decap  func(seed, ct []byte) (ss []byte, err error)
}

var suites = map[byte]*suite{
	SuiteMLKEM768P384: {
		id: SuiteMLKEM768P384, name: "MLKEM768+P384+HKDF-SHA384+AES256GCM",
		ekLen: mlkem.EncapsulationKeySize768, ctLen: mlkem.CiphertextSize768,
		newKey: func() ([]byte, []byte, error) {
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				return nil, nil, err
			}
			return dk.Bytes(), dk.EncapsulationKey().Bytes(), nil
		},
		ekFrom: func(seed []byte) ([]byte, error) {
			dk, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				return nil, err
			}
			return dk.EncapsulationKey().Bytes(), nil
		},
		encap: func(ek []byte) ([]byte, []byte, error) {
			k, err := mlkem.NewEncapsulationKey768(ek)
			if err != nil {
				return nil, nil, err
			}
			ss, ct := k.Encapsulate()
			return ss, ct, nil
		},
		decap: func(seed, ct []byte) ([]byte, error) {
			dk, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				return nil, err
			}
			return dk.Decapsulate(ct)
		},
	},
	SuiteMLKEM1024P384: {
		id: SuiteMLKEM1024P384, name: "MLKEM1024+P384+HKDF-SHA384+AES256GCM",
		ekLen: mlkem.EncapsulationKeySize1024, ctLen: mlkem.CiphertextSize1024,
		newKey: func() ([]byte, []byte, error) {
			dk, err := mlkem.GenerateKey1024()
			if err != nil {
				return nil, nil, err
			}
			return dk.Bytes(), dk.EncapsulationKey().Bytes(), nil
		},
		ekFrom: func(seed []byte) ([]byte, error) {
			dk, err := mlkem.NewDecapsulationKey1024(seed)
			if err != nil {
				return nil, err
			}
			return dk.EncapsulationKey().Bytes(), nil
		},
		encap: func(ek []byte) ([]byte, []byte, error) {
			k, err := mlkem.NewEncapsulationKey1024(ek)
			if err != nil {
				return nil, nil, err
			}
			ss, ct := k.Encapsulate()
			return ss, ct, nil
		},
		decap: func(seed, ct []byte) ([]byte, error) {
			dk, err := mlkem.NewDecapsulationKey1024(seed)
			if err != nil {
				return nil, err
			}
			return dk.Decapsulate(ct)
		},
	},
}
