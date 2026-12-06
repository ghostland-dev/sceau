package sceau

import (
	"bytes"
	"crypto/mldsa"
	"encoding/pem"
	"errors"
)

const (
	pemSignPrivate = "SCEAU SIGNING KEY"
	pemSignPublic  = "SCEAU SIGNING PUBLIC KEY"

	// SignMLDSA65 selects ML-DSA-65 (FIPS 204). It is the only signature
	// parameter. The public key is 1952 bytes and a signature is 3309 bytes.
	SignMLDSA65 byte = 1

	signContext = "sceau container"
	signVersion = 1
	signKind    = 1
)

// SigningKey is an ML-DSA-65 private seed.
type SigningKey struct {
	Param byte
	Seed  []byte
}

// SigningPublic is an ML-DSA-65 public key.
type SigningPublic struct {
	Param byte
	Key   []byte
}

// GenerateSigningKey returns an ML-DSA-65 key pair.
func GenerateSigningKey() (*SigningKey, *SigningPublic, error) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	priv := &SigningKey{Param: SignMLDSA65, Seed: bytes.Clone(sk.Bytes())}
	pub, err := priv.Public()
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// Public recomputes the ML-DSA-65 public key.
func (k *SigningKey) Public() (*SigningPublic, error) {
	sk, err := signingPrivate(k)
	if err != nil {
		return nil, err
	}
	return &SigningPublic{Param: SignMLDSA65, Key: bytes.Clone(sk.PublicKey().Bytes())}, nil
}

// MarshalSigningPrivate encodes a clear signing key.
func MarshalSigningPrivate(k *SigningKey) []byte {
	body := make([]byte, 1+len(k.Seed))
	body[0] = k.Param
	copy(body[1:], k.Seed)
	return pem.EncodeToMemory(&pem.Block{Type: pemSignPrivate, Bytes: body})
}

// MarshalSigningPublic encodes a signing public key.
func MarshalSigningPublic(p *SigningPublic) []byte {
	body := make([]byte, 1+len(p.Key))
	body[0] = p.Param
	copy(body[1:], p.Key)
	return pem.EncodeToMemory(&pem.Block{Type: pemSignPublic, Bytes: body})
}

// ParseSigningPrivate decodes a clear signing key.
func ParseSigningPrivate(data []byte) (*SigningKey, error) {
	body, err := pemBody(data, pemSignPrivate)
	if err != nil {
		return nil, err
	}
	return signingFromBody(body)
}

// ParseSigningPublic decodes a signing public key.
func ParseSigningPublic(data []byte) (*SigningPublic, error) {
	body, err := pemBody(data, pemSignPublic)
	if err != nil {
		return nil, err
	}
	if len(body) != 1+mldsa.MLDSA65PublicKeySize || body[0] != SignMLDSA65 {
		return nil, errors.New("sceau: invalid signing public key")
	}
	pub := &SigningPublic{Param: SignMLDSA65, Key: bytes.Clone(body[1:])}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Key); err != nil {
		return nil, err
	}
	return pub, nil
}

// SignFile returns a detached signature of message.
// The signature is deterministic.
func SignFile(message []byte, key *SigningKey) ([]byte, error) {
	sk, err := signingPrivate(key)
	if err != nil {
		return nil, err
	}
	sig, err := sk.SignDeterministic(message, &mldsa.Options{Context: signContext})
	if err != nil {
		return nil, err
	}
	if len(sig) != mldsa.MLDSA65SignatureSize {
		return nil, errors.New("sceau: unexpected signature length")
	}
	pub, err := key.Public()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 8+len(pub.Key)+len(sig))
	out = append(out, magic...)
	out = append(out, signVersion, signKind, SignMLDSA65)
	out = append(out, pub.Key...)
	out = append(out, sig...)
	return out, nil
}

// VerifyFile checks a detached signature from SignFile.
// pub must be the same key embedded in the signature.
func VerifyFile(message, sig []byte, pub *SigningPublic) error {
	want := 8 + mldsa.MLDSA65PublicKeySize + mldsa.MLDSA65SignatureSize
	if len(sig) != want || !bytes.Equal(sig[:len(magic)], magic) {
		return errors.New("sceau: invalid signature")
	}
	if sig[5] != signVersion || sig[6] != signKind || sig[7] != SignMLDSA65 {
		return errors.New("sceau: unknown signature format")
	}
	if pub == nil || pub.Param != SignMLDSA65 || len(pub.Key) != mldsa.MLDSA65PublicKeySize {
		return errors.New("sceau: invalid signing public key")
	}
	embedded := sig[8 : 8+mldsa.MLDSA65PublicKeySize]
	if !bytes.Equal(embedded, pub.Key) {
		return errors.New("sceau: signature key does not match -pub")
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Key)
	if err != nil {
		return err
	}
	raw := sig[8+mldsa.MLDSA65PublicKeySize:]
	if err := mldsa.Verify(pk, message, raw, &mldsa.Options{Context: signContext}); err != nil {
		return errors.New("sceau: signature rejected")
	}
	return nil
}

func signingFromBody(body []byte) (*SigningKey, error) {
	if len(body) != 1+mldsa.PrivateKeySize || body[0] != SignMLDSA65 {
		return nil, errors.New("sceau: invalid signing key")
	}
	k := &SigningKey{Param: SignMLDSA65, Seed: bytes.Clone(body[1:])}
	if _, err := k.Public(); err != nil {
		return nil, err
	}
	return k, nil
}

func signingPrivate(k *SigningKey) (*mldsa.PrivateKey, error) {
	if k == nil || k.Param != SignMLDSA65 || len(k.Seed) != mldsa.PrivateKeySize {
		return nil, errors.New("sceau: invalid signing key")
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), k.Seed)
}
