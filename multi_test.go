package sceau

import (
	"bytes"
	"errors"
	"testing"
)

func TestSeveralRecipients(t *testing.T) {
	aPriv, aPub := mustKey(t, SuiteMLKEM768P384)
	bPriv, bPub := mustKey(t, SuiteMLKEM1024P384)
	msg := []byte("for both")
	var ct bytes.Buffer
	if err := EncryptTo(&ct, bytes.NewReader(msg), []*PublicKey{aPub, bPub}); err != nil {
		t.Fatal(err)
	}
	raw := ct.Bytes()
	if raw[5] != formatVersion2 {
		t.Fatalf("version %d", raw[5])
	}
	for _, priv := range []*PrivateKey{aPriv, bPriv} {
		var out bytes.Buffer
		if err := Decrypt(&out, bytes.NewReader(raw), priv); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out.Bytes(), msg) {
			t.Fatal("plaintext mismatch")
		}
	}
	other, _ := mustKey(t, SuiteMLKEM768P384)
	var out bytes.Buffer
	err := Decrypt(&out, bytes.NewReader(raw), other)
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("outsider: %v", err)
	}

	raw[len(raw)-1] ^= 1
	out.Reset()
	err = Decrypt(&out, bytes.NewReader(raw), aPriv)
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("tamper: %v", err)
	}
}

func TestOneRecipientStaysVersion1(t *testing.T) {
	_, pub := mustKey(t, SuiteMLKEM768P384)
	var ct bytes.Buffer
	if err := EncryptTo(&ct, bytes.NewReader([]byte("one")), []*PublicKey{pub}); err != nil {
		t.Fatal(err)
	}
	if ct.Bytes()[5] != formatVersion {
		t.Fatalf("version %d", ct.Bytes()[5])
	}
	if err := EncryptTo(discard{}, bytes.NewReader(nil), nil); err == nil {
		t.Fatal("no recipient accepted")
	}
	many := make([]*PublicKey, maxRecipients+1)
	for i := range many {
		many[i] = pub
	}
	if err := EncryptTo(discard{}, bytes.NewReader(nil), many); err == nil {
		t.Fatal("too many recipients accepted")
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
