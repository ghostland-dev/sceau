package sceau

import (
	"bytes"
	"testing"
)

func TestWrapRoundTrip(t *testing.T) {
	priv, _, err := GenerateKey(SuiteMLKEM768P384)
	if err != nil {
		t.Fatal(err)
	}
	pw := []byte("correct horse")
	pemBytes, err := WrapKey(KeyKindEncrypt, PrivateBody(priv), pw, 10000)
	if err != nil {
		t.Fatal(err)
	}
	kind, body, err := UnwrapKey(pemBytes, pw)
	if err != nil {
		t.Fatal(err)
	}
	if kind != KeyKindEncrypt || !bytes.Equal(body, PrivateBody(priv)) {
		t.Fatal("wrapped key did not round-trip")
	}
	if _, _, err := UnwrapKey(pemBytes, []byte("wrong")); err == nil {
		t.Fatal("wrong password was accepted")
	}
	pemBytes[40] ^= 1
	if _, _, err := UnwrapKey(pemBytes, pw); err == nil {
		t.Fatal("damaged key was accepted")
	}
}

func TestPassIterations(t *testing.T) {
	if PassIterations != 210000 {
		t.Fatalf("PBKDF2 count %d", PassIterations)
	}
	if _, err := WrapKey(KeyKindEncrypt, []byte{1}, nil, 10000); err == nil {
		t.Fatal("empty password accepted")
	}
}
