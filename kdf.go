package sceau

import (
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

// kdfLabel is the fixed HKDF context tag for version 1. It is part of the format.
const kdfLabel = "sceau v1"

// deriveKey mixes the two shared secrets. salt is the header salt.
// The info string binds the suite name, the ML-KEM ciphertext, the ephemeral
// P-384 key, and both halves of the recipient public key. Each field is
// preceded by its length as a 16-bit big-endian integer.
func deriveKey(s *suite, ssPQ, ssEC, salt, ctPQ, epk, pubPQ, pubEC []byte) ([]byte, error) {
	if len(ssPQ) != mlkemSSLen || len(ssEC) != p384SSLen {
		return nil, errors.New("sceau: unexpected shared-secret length")
	}
	if len(salt) != saltLen {
		return nil, errors.New("sceau: invalid salt")
	}
	ikm := make([]byte, 0, len(ssPQ)+len(ssEC))
	ikm = append(ikm, ssPQ...)
	ikm = append(ikm, ssEC...)
	defer clear(ikm)

	info := make([]byte, 0, len(kdfLabel)+2*5+len(s.name)+len(ctPQ)+len(epk)+len(pubPQ)+len(pubEC))
	info = append(info, kdfLabel...)
	var err error
	for _, field := range [][]byte{[]byte(s.name), ctPQ, epk, pubPQ, pubEC} {
		info, err = appendLen16(info, field)
		if err != nil {
			return nil, err
		}
	}
	return hkdf.Key(sha512.New384, ikm, salt, string(info), 32)
}

func appendLen16(dst, field []byte) ([]byte, error) {
	if len(field) > 0xffff {
		return nil, errors.New("sceau: KDF field too long")
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(field)))
	return append(dst, field...), nil
}
