package sceau

import (
	"bytes"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Sizes and bounds of format version 1. ChunkSize is the chunk length Encrypt
// writes. A reader accepts any length declared in the header between
// minChunkSize and maxChunkSize.
const (
	formatVersion  = 1
	formatVersion2 = 2
	ChunkSize      = 64 * 1024

	maxRecipients = 16
	fileKeyLen    = 32

	saltLen      = 16
	tagLen       = 16
	nonceLen     = 12
	minChunkSize = 4 * 1024
	maxChunkSize = 16 * 1024 * 1024

	mlkemSeedLen = mlkem.SeedSize
	mlkemSSLen   = mlkem.SharedKeySize
	p384PubLen   = 97 // uncompressed point: 0x04 || X || Y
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
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("sceau: unreadable header: %w", err)
	}
	if !bytes.Equal(prefix[:len(magic)], magic) || prefix[len(magic)] != formatVersion {
		return nil, nil, nil, nil, nil, 0, errors.New("sceau: unrecognized format or version")
	}
	var ok bool
	s, ok = suites[prefix[len(magic)+1]]
	if !ok {
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("sceau: unknown suite %d", prefix[len(magic)+1])
	}
	rest := make([]byte, s.ctLen+p384PubLen+saltLen+4)
	if _, err = io.ReadFull(r, rest); err != nil {
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("sceau: truncated header: %w", err)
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
		return nil, nil, nil, nil, nil, 0, errors.New("sceau: invalid chunk size")
	}
	return hdr, s, ct, epk, salt, int(chunk32), nil
}

// chunkNonce builds the 12-byte GCM nonce.
// The first three bytes are zero, the next eight are the counter in big-endian
// order, and the last byte is 1 for the final chunk and 0 otherwise.
func chunkNonce(counter uint64, final bool) []byte {
	n := make([]byte, nonceLen)
	binary.BigEndian.PutUint64(n[3:11], counter)
	if final {
		n[11] = 1
	}
	return n
}
