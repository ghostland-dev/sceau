package sceau

import (
	"bytes"
	"testing"
)

func TestSignRoundTrip(t *testing.T) {
	priv, pub, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("container bytes")
	sig, err := SignFile(msg, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyFile(msg, sig, pub); err != nil {
		t.Fatal(err)
	}
	again, err := SignFile(msg, priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, again) {
		t.Fatal("signature was not deterministic")
	}
	msg[0] ^= 1
	if err := VerifyFile(msg, sig, pub); err == nil {
		t.Fatal("altered message was accepted")
	}
	other, _, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	opub, err := other.Public()
	if err != nil {
		t.Fatal(err)
	}
	msg[0] ^= 1
	if err := VerifyFile(msg, sig, opub); err == nil {
		t.Fatal("wrong public key was accepted")
	}

	pemBytes := MarshalSigningPrivate(priv)
	parsed, err := ParseSigningPrivate(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.Seed, priv.Seed) {
		t.Fatal("seed mismatch")
	}
}
