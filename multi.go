package sceau

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// EncryptTo seals r for every public key in pubs.
//
// One recipient is version 1, the same bytes Encrypt writes. Two or more
// recipients are version 2: one payload key, wrapped separately for each
// recipient. The limit is 16.
func EncryptTo(w io.Writer, r io.Reader, pubs []*PublicKey) error {
	switch len(pubs) {
	case 0:
		return errors.New("sceau: no recipient")
	case 1:
		return Encrypt(w, r, pubs[0])
	}
	if len(pubs) > maxRecipients {
		return fmt.Errorf("sceau: %d recipients, the limit is %d", len(pubs), maxRecipients)
	}
	return encryptV2(w, r, pubs)
}

func encryptV2(w io.Writer, r io.Reader, pubs []*PublicKey) error {
	fileKey := make([]byte, fileKeyLen)
	if _, err := rand.Read(fileKey); err != nil {
		return err
	}
	defer clear(fileKey)

	hdr := make([]byte, 0, 8+4+len(pubs)*1800)
	hdr = append(hdr, magic...)
	hdr = append(hdr, formatVersion2)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(pubs)))
	for _, pub := range pubs {
		rec, err := wrapFileKey(pub, fileKey)
		if err != nil {
			return err
		}
		hdr = append(hdr, rec...)
	}
	hdr = binary.BigEndian.AppendUint32(hdr, ChunkSize)

	aead, err := newAEAD(fileKey)
	if err != nil {
		return err
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	return sealAll(w, r, aead, hdr)
}

func wrapFileKey(pub *PublicKey, fileKey []byte) ([]byte, error) {
	s, ok := suites[pub.Suite]
	if !ok {
		return nil, fmt.Errorf("sceau: unknown suite %d", pub.Suite)
	}
	if len(pub.PQ) != s.ekLen || len(pub.EC) != p384PubLen {
		return nil, errors.New("sceau: invalid public key")
	}
	ssPQ, ct, err := s.encap(pub.PQ)
	if err != nil {
		return nil, err
	}
	defer clear(ssPQ)
	ecPub, err := ecdh.P384().NewPublicKey(pub.EC)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssEC, err := eph.ECDH(ecPub)
	if err != nil {
		return nil, err
	}
	defer clear(ssEC)
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	epk := eph.PublicKey().Bytes()
	wrapKey, err := deriveLabeled(kdfLabelV2, s, ssPQ, ssEC, salt, ct, epk, pub.PQ, pub.EC)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(wrapKey)
	clear(wrapKey)
	if err != nil {
		return nil, err
	}
	pre := make([]byte, 0, 1+len(ct)+len(epk)+saltLen)
	pre = append(pre, pub.Suite)
	pre = append(pre, ct...)
	pre = append(pre, epk...)
	pre = append(pre, salt...)
	return aead.Seal(pre, make([]byte, nonceLen), fileKey, pre), nil
}

type v2rec struct {
	suite byte
	pre   []byte
	wrap  []byte
}

func decryptV2(w io.Writer, r io.Reader, priv *PrivateKey) error {
	hdr, recs, chunk, err := readHeaderV2(r)
	if err != nil {
		return err
	}
	var fileKey []byte
	for _, rec := range recs {
		if rec.suite != priv.Suite {
			continue
		}
		key, err := openWrap(priv, rec)
		if err == nil {
			fileKey = key
			break
		}
		if !errors.Is(err, ErrAuth) {
			return err
		}
	}
	if fileKey == nil {
		return ErrAuth
	}
	defer clear(fileKey)
	aead, err := newAEAD(fileKey)
	if err != nil {
		return err
	}
	return openAll(w, r, aead, hdr, chunk)
}

func readHeaderV2(r io.Reader) (hdr []byte, recs []v2rec, chunk int, err error) {
	head := make([]byte, 8)
	if _, err = io.ReadFull(r, head); err != nil {
		return nil, nil, 0, fmt.Errorf("sceau: unreadable header: %w", err)
	}
	if !bytes.Equal(head[:len(magic)], magic) || head[5] != formatVersion2 {
		return nil, nil, 0, errors.New("sceau: unrecognized format or version")
	}
	n := int(binary.BigEndian.Uint16(head[6:8]))
	if n < 1 || n > maxRecipients {
		return nil, nil, 0, errors.New("sceau: invalid recipient count")
	}
	hdr = append([]byte{}, head...)
	for i := 0; i < n; i++ {
		var id [1]byte
		if _, err = io.ReadFull(r, id[:]); err != nil {
			return nil, nil, 0, fmt.Errorf("sceau: truncated header: %w", err)
		}
		s, ok := suites[id[0]]
		if !ok {
			return nil, nil, 0, fmt.Errorf("sceau: unknown suite %d", id[0])
		}
		restLen := s.ctLen + p384PubLen + saltLen + fileKeyLen + tagLen
		rec := make([]byte, 1+restLen)
		rec[0] = id[0]
		if _, err = io.ReadFull(r, rec[1:]); err != nil {
			return nil, nil, 0, fmt.Errorf("sceau: truncated header: %w", err)
		}
		preLen := 1 + s.ctLen + p384PubLen + saltLen
		recs = append(recs, v2rec{suite: id[0], pre: rec[:preLen], wrap: rec[preLen:]})
		hdr = append(hdr, rec...)
	}
	var cs [4]byte
	if _, err = io.ReadFull(r, cs[:]); err != nil {
		return nil, nil, 0, fmt.Errorf("sceau: truncated header: %w", err)
	}
	hdr = append(hdr, cs[:]...)
	chunk32 := binary.BigEndian.Uint32(cs[:])
	if chunk32 < minChunkSize || chunk32 > maxChunkSize {
		return nil, nil, 0, errors.New("sceau: invalid chunk size")
	}
	return hdr, recs, int(chunk32), nil
}

func openWrap(priv *PrivateKey, rec v2rec) ([]byte, error) {
	s := suites[rec.suite]
	off := 1
	ct := rec.pre[off : off+s.ctLen]
	off += s.ctLen
	epk := rec.pre[off : off+p384PubLen]
	off += p384PubLen
	salt := rec.pre[off:]
	pub, err := priv.Public()
	if err != nil {
		return nil, err
	}
	ssPQ, err := s.decap(priv.PQSeed, ct)
	if err != nil {
		return nil, err
	}
	defer clear(ssPQ)
	ecPriv, err := ecdh.P384().NewPrivateKey(priv.EC)
	if err != nil {
		return nil, err
	}
	ePub, err := ecdh.P384().NewPublicKey(epk)
	if err != nil {
		return nil, ErrAuth
	}
	ssEC, err := ecPriv.ECDH(ePub)
	if err != nil {
		return nil, err
	}
	defer clear(ssEC)
	wrapKey, err := deriveLabeled(kdfLabelV2, s, ssPQ, ssEC, salt, ct, epk, pub.PQ, pub.EC)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(wrapKey)
	clear(wrapKey)
	if err != nil {
		return nil, err
	}
	fileKey, err := aead.Open(nil, make([]byte, nonceLen), rec.wrap, rec.pre)
	if err != nil || len(fileKey) != fileKeyLen {
		return nil, ErrAuth
	}
	return fileKey, nil
}
