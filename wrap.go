package sceau

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
)

const (
	pemEncrypted = "SCEAU ENCRYPTED KEY"

	// KeyKindEncrypt is the kind byte in front of an encryption private key.
	KeyKindEncrypt byte = 1
	// KeyKindSign is the kind byte in front of an ML-DSA signing seed.
	KeyKindSign byte = 2

	// PassIterations is the PBKDF2-HMAC-SHA-384 count the command writes.
	// OWASP's 2023 figure for the SHA-512 family is 210000.
	PassIterations = 210000

	passVersion = 1
	passKDF     = 1
	passSalt    = 16
	passNonce   = 12
	passMaxIter = 10_000_000
	passMaxPW   = 1024
)

// WrapKey encrypts body under password and returns a PEM block.
// kind is stored with the body. iterations is written into the block and
// used as the PBKDF2 count. The command passes PassIterations.
func WrapKey(kind byte, body, password []byte, iterations int) ([]byte, error) {
	if kind == 0 {
		return nil, errors.New("sceau: unknown key kind")
	}
	if err := checkPassword(password, iterations); err != nil {
		return nil, err
	}
	salt := make([]byte, passSalt)
	nonce := make([]byte, passNonce)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key, err := passKey(password, salt, iterations)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	hdr := passHeader(iterations, salt, nonce)
	aead, err := aesGCM(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, 1+len(body))
	plain[0] = kind
	copy(plain[1:], body)
	defer clear(plain)
	ct := aead.Seal(nil, nonce, plain, hdr)
	return pem.EncodeToMemory(&pem.Block{Type: pemEncrypted, Bytes: append(hdr, ct...)}), nil
}

// UnwrapKey opens a PEM block from WrapKey.
func UnwrapKey(data, password []byte) (kind byte, body []byte, err error) {
	raw, err := pemBody(data, pemEncrypted)
	if err != nil {
		return 0, nil, err
	}
	hdrLen := 1 + 1 + 4 + passSalt + passNonce
	if len(raw) < hdrLen+tagLen+1 {
		return 0, nil, errors.New("sceau: truncated encrypted key")
	}
	if raw[0] != passVersion || raw[1] != passKDF {
		return 0, nil, errors.New("sceau: unknown encrypted-key format")
	}
	iterations := int(binary.BigEndian.Uint32(raw[2:6]))
	if err := checkPassword(password, iterations); err != nil {
		return 0, nil, err
	}
	salt := raw[6 : 6+passSalt]
	nonce := raw[6+passSalt : hdrLen]
	key, err := passKey(password, salt, iterations)
	if err != nil {
		return 0, nil, err
	}
	defer clear(key)
	aead, err := aesGCM(key)
	if err != nil {
		return 0, nil, err
	}
	plain, err := aead.Open(nil, nonce, raw[hdrLen:], raw[:hdrLen])
	if err != nil {
		return 0, nil, errors.New("sceau: cannot open encrypted key")
	}
	defer clear(plain)
	if len(plain) < 2 {
		return 0, nil, errors.New("sceau: empty encrypted key")
	}
	body = bytesClone(plain[1:])
	return plain[0], body, nil
}

func checkPassword(password []byte, iterations int) error {
	if len(password) == 0 || len(password) > passMaxPW {
		return errors.New("sceau: invalid password length")
	}
	if iterations < 1 || iterations > passMaxIter {
		return errors.New("sceau: invalid PBKDF2 count")
	}
	return nil
}

func passHeader(iterations int, salt, nonce []byte) []byte {
	hdr := make([]byte, 0, 1+1+4+len(salt)+len(nonce))
	hdr = append(hdr, passVersion, passKDF)
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(iterations))
	hdr = append(hdr, salt...)
	hdr = append(hdr, nonce...)
	return hdr
}

func passKey(password, salt []byte, iterations int) ([]byte, error) {
	return pbkdf2.Key(sha512.New384, string(password), salt, iterations, 32)
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func bytesClone(b []byte) []byte {
	return append([]byte(nil), b...)
}
