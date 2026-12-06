package sceau

import (
	"bytes"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Tailles et bornes du format version 1. ChunkSize est la taille de bloc
// écrite par Encrypt. Un lecteur accepte toute taille annoncée dans l'en-tête
// entre minChunkSize et maxChunkSize.
const (
	formatVersion = 1
	ChunkSize     = 64 * 1024

	saltLen      = 16
	tagLen       = 16
	nonceLen     = 12
	minChunkSize = 4 * 1024
	maxChunkSize = 16 * 1024 * 1024

	mlkemSeedLen = mlkem.SeedSize
	mlkemSSLen   = mlkem.SharedKeySize
	p384PubLen   = 97 // point non compressé : 0x04 || X || Y
	p384PrivLen  = 48
	p384SSLen    = 48
)

var magic = []byte("SCEAU")

func headerLen(s *suite) int {
	return len(magic) + 2 + s.ctLen + p384PubLen + saltLen + 4
}

func encodeHeader(s *suite, ct, epk, salt []byte, chunk uint32) []byte {
	hdr := make([]byte, 0, headerLen(s))
	hdr = append(hdr, magic...)
	hdr = append(hdr, formatVersion, s.id)
	hdr = append(hdr, ct...)
	hdr = append(hdr, epk...)
	hdr = append(hdr, salt...)
	return binary.BigEndian.AppendUint32(hdr, chunk)
}

func readHeader(r io.Reader) (hdr []byte, s *suite, ct, epk, salt []byte, chunk int, err error) {
	prefix := make([]byte, len(magic)+2)
	if _, err = io.ReadFull(r, prefix); err != nil {
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("sceau: en-tête illisible: %w", err)
	}
	if !bytes.Equal(prefix[:len(magic)], magic) || prefix[len(magic)] != formatVersion {
		return nil, nil, nil, nil, nil, 0, errors.New("sceau: format ou version non reconnus")
	}
	var ok bool
	s, ok = suites[prefix[len(magic)+1]]
	if !ok {
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("sceau: suite inconnue %d", prefix[len(magic)+1])
	}
	rest := make([]byte, s.ctLen+p384PubLen+saltLen+4)
	if _, err = io.ReadFull(r, rest); err != nil {
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("sceau: en-tête tronqué: %w", err)
	}
	hdr = append(append([]byte{}, prefix...), rest...)
	off := 0
	ct = rest[off : off+s.ctLen]
	off += s.ctLen
	epk = rest[off : off+p384PubLen]
	off += p384PubLen
	salt = rest[off : off+saltLen]
	off += saltLen
	chunk32 := binary.BigEndian.Uint32(rest[off:])
	if chunk32 < minChunkSize || chunk32 > maxChunkSize {
		return nil, nil, nil, nil, nil, 0, errors.New("sceau: taille de bloc invalide")
	}
	return hdr, s, ct, epk, salt, int(chunk32), nil
}

// chunkNonce construit le nonce GCM de 12 octets.
// Les trois premiers octets sont nuls, les huit suivants portent le compteur
// en gros-boutiste, le dernier vaut 1 pour le dernier bloc et 0 sinon.
func chunkNonce(counter uint64, final bool) []byte {
	n := make([]byte, nonceLen)
	binary.BigEndian.PutUint64(n[3:11], counter)
	if final {
		n[11] = 1
	}
	return n
}
