package sceau

import (
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

// Étiquette fixe du contexte HKDF, version 1. Elle fait partie du format.
const kdfLabel = "sceau v1"

// deriveKey mélange les deux secrets partagés. Le sel est celui de l'en-tête.
// info lie le nom de la suite, le chiffré ML-KEM, la clé éphémère P-384 et
// les deux moitiés de la clé publique du destinataire. Chaque champ est
// précédé de sa longueur sur deux octets, en gros-boutiste.
func deriveKey(s *suite, ssPQ, ssEC, salt, ctPQ, epk, pubPQ, pubEC []byte) ([]byte, error) {
	if len(ssPQ) != mlkemSSLen || len(ssEC) != p384SSLen {
		return nil, errors.New("sceau: taille de secret partagé inattendue")
	}
	if len(salt) != saltLen {
		return nil, errors.New("sceau: sel invalide")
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
		return nil, errors.New("sceau: champ de dérivation trop long")
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(field)))
	return append(dst, field...), nil
}
