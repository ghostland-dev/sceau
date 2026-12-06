package sceau

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func seal(t *testing.T, pub *PublicKey, msg []byte) []byte {
	t.Helper()
	var ct bytes.Buffer
	if err := Encrypt(&ct, bytes.NewReader(msg), pub); err != nil {
		t.Fatal(err)
	}
	return ct.Bytes()
}

func mustKey(t *testing.T, suite byte) (*PrivateKey, *PublicKey) {
	t.Helper()
	priv, pub, err := GenerateKey(suite)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func TestRoundTrip(t *testing.T) {
	sizes := []int{0, 1, 100, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2 * ChunkSize, 3*ChunkSize + 5}
	for _, suite := range []byte{SuiteMLKEM768P384, SuiteMLKEM1024P384} {
		priv, pub := mustKey(t, suite)
		for _, n := range sizes {
			t.Run(fmt.Sprintf("suite%d/%d", suite, n), func(t *testing.T) {
				msg := make([]byte, n)
				if _, err := rand.Read(msg); err != nil {
					t.Fatal(err)
				}
				var out bytes.Buffer
				if err := Decrypt(&out, bytes.NewReader(seal(t, pub, msg)), priv); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(out.Bytes(), msg) {
					t.Fatal("clair différent")
				}
			})
		}
	}
}

func TestCiphertextsDiffer(t *testing.T) {
	_, pub := mustKey(t, SuiteMLKEM768P384)
	msg := []byte("même clair")
	if bytes.Equal(seal(t, pub, msg), seal(t, pub, msg)) {
		t.Fatal("deux chiffrements identiques")
	}
}

func TestHeaderShape(t *testing.T) {
	_, pub := mustKey(t, SuiteMLKEM768P384)
	ct := seal(t, pub, nil)
	hdr := headerLen(suites[SuiteMLKEM768P384])
	if len(ct) != hdr+tagLen {
		t.Fatalf("message vide : %d octets, en-tête %d", len(ct), hdr)
	}
	if !bytes.Equal(ct[:len(magic)], magic) || ct[5] != formatVersion || ct[6] != SuiteMLKEM768P384 {
		t.Fatalf("préfixe %x", ct[:7])
	}
	if binary.BigEndian.Uint32(ct[hdr-4:hdr]) != ChunkSize {
		t.Fatal("taille de bloc non écrite")
	}
	if headerLen(suites[SuiteMLKEM768P384]) != 1212 {
		t.Fatal(headerLen(suites[SuiteMLKEM768P384]))
	}
	if headerLen(suites[SuiteMLKEM1024P384]) != 1692 {
		t.Fatal(headerLen(suites[SuiteMLKEM1024P384]))
	}
}

func TestPrimitiveSizes(t *testing.T) {
	if mlkem.EncapsulationKeySize768 != 1184 || mlkem.CiphertextSize768 != 1088 {
		t.Fatalf("ML-KEM-768 ek=%d ct=%d", mlkem.EncapsulationKeySize768, mlkem.CiphertextSize768)
	}
	if mlkem.EncapsulationKeySize1024 != 1568 || mlkem.CiphertextSize1024 != 1568 {
		t.Fatalf("ML-KEM-1024 ek=%d ct=%d", mlkem.EncapsulationKeySize1024, mlkem.CiphertextSize1024)
	}
	if mlkem.SharedKeySize != 32 || mlkem.SeedSize != 64 {
		t.Fatalf("ss=%d seed=%d", mlkem.SharedKeySize, mlkem.SeedSize)
	}
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(priv.Bytes()) != p384PrivLen || len(priv.PublicKey().Bytes()) != p384PubLen {
		t.Fatalf("P-384 scal=%d point=%d", len(priv.Bytes()), len(priv.PublicKey().Bytes()))
	}
	eph, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := eph.ECDH(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != p384SSLen {
		t.Fatalf("secret P-384 %d", len(ss))
	}
}

func TestSuiteNames(t *testing.T) {
	want := map[byte]string{
		SuiteMLKEM768P384:  "MLKEM768+P384+HKDF-SHA384+AES256GCM",
		SuiteMLKEM1024P384: "MLKEM1024+P384+HKDF-SHA384+AES256GCM",
	}
	for id, name := range want {
		if suites[id].name != name {
			t.Fatalf("suite %d : %q", id, suites[id].name)
		}
	}
}

func TestKDFVector(t *testing.T) {
	// Régression du combineur, pas un vecteur des primitives.
	// ssPQ = 0x11×32, ssEC = 0x22×48, sel = 0x33×16,
	// ct, epk, pubPQ, pubEC = 0x44×8, 0x55×8, 0x66×8, 0x77×8.
	s := suites[SuiteMLKEM768P384]
	got, err := deriveKey(s,
		bytes.Repeat([]byte{0x11}, 32),
		bytes.Repeat([]byte{0x22}, 48),
		bytes.Repeat([]byte{0x33}, 16),
		bytes.Repeat([]byte{0x44}, 8),
		bytes.Repeat([]byte{0x55}, 8),
		bytes.Repeat([]byte{0x66}, 8),
		bytes.Repeat([]byte{0x77}, 8),
	)
	if err != nil {
		t.Fatal(err)
	}
	const want = "8c5c1aa7f97e9b6d99fbbdc2041e1dbdbfbca62f4e6ecb5c47943bd774dd333c"
	if hex.EncodeToString(got) != want {
		t.Fatalf("vecteur KDF\nreçu %s", hex.EncodeToString(got))
	}
}

func TestTamperAndTruncation(t *testing.T) {
	priv, pub := mustKey(t, SuiteMLKEM768P384)
	msg := make([]byte, 3*ChunkSize+7)
	if _, err := rand.Read(msg); err != nil {
		t.Fatal(err)
	}
	ct := seal(t, pub, msg)
	hdr := headerLen(suites[SuiteMLKEM768P384])
	full := ChunkSize + tagLen

	type tamper struct {
		name string
		data []byte
		auth bool // true : l'erreur attendue est ErrAuth
	}
	var cases []tamper
	for _, off := range []int{8, 400, hdr - 16, hdr + 5, len(ct) - 1} {
		c := bytes.Clone(ct)
		c[off] ^= 1
		cases = append(cases, tamper{fmt.Sprintf("bit %d", off), c, true})
	}
	badPoint := bytes.Clone(ct)
	badPoint[hdr-30] ^= 1
	cases = append(cases, tamper{"point P-384", badPoint, false})
	cases = append(cases,
		tamper{"frontière de bloc", ct[:hdr+2*full], true},
		tamper{"bloc coupé", ct[:len(ct)-3], true},
		tamper{"rien après l'en-tête", ct[:hdr], true},
		tamper{"octets ajoutés", append(bytes.Clone(ct), make([]byte, 40)...), true},
	)
	swapped := bytes.Clone(ct)
	copy(swapped[hdr:], ct[hdr+full:hdr+2*full])
	copy(swapped[hdr+full:], ct[hdr:hdr+full])
	cases = append(cases, tamper{"blocs échangés", swapped, true})

	badChunk := bytes.Clone(ct)
	binary.BigEndian.PutUint32(badChunk[hdr-4:hdr], 3)
	cases = append(cases, tamper{"bloc trop petit", badChunk, false})

	badVer := bytes.Clone(ct)
	badVer[5] = 9
	cases = append(cases, tamper{"version", badVer, false})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := Decrypt(&out, bytes.NewReader(tc.data), priv)
			if err == nil || bytes.Equal(out.Bytes(), msg) {
				t.Fatal("altération acceptée")
			}
			if tc.auth && !errors.Is(err, ErrAuth) {
				t.Fatal(err)
			}
		})
	}
}

func TestWrongKey(t *testing.T) {
	_, pub := mustKey(t, SuiteMLKEM768P384)
	other, _ := mustKey(t, SuiteMLKEM768P384)
	ct := seal(t, pub, []byte("secret"))
	var out bytes.Buffer
	if err := Decrypt(&out, bytes.NewReader(ct), other); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
	k2, _ := mustKey(t, SuiteMLKEM1024P384)
	if err := Decrypt(&out, bytes.NewReader(ct), k2); err == nil || errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
}

func TestUnknownSuite(t *testing.T) {
	if _, _, err := GenerateKey(0); err == nil {
		t.Fatal("suite 0 acceptée")
	}
	if _, _, err := GenerateKey(9); err == nil {
		t.Fatal("suite 9 acceptée")
	}
}

func TestKeyEncoding(t *testing.T) {
	for _, s := range []byte{SuiteMLKEM768P384, SuiteMLKEM1024P384} {
		priv, pub := mustKey(t, s)
		p2, err := ParsePublic(MarshalPublic(pub))
		if err != nil || p2.Suite != pub.Suite || !bytes.Equal(p2.PQ, pub.PQ) || !bytes.Equal(p2.EC, pub.EC) {
			t.Fatal("clé publique", err)
		}
		k2, err := ParsePrivate(MarshalPrivate(priv))
		if err != nil || !bytes.Equal(k2.PQSeed, priv.PQSeed) || !bytes.Equal(k2.EC, priv.EC) {
			t.Fatal("clé privée", err)
		}
		repub, err := k2.Public()
		if err != nil || !bytes.Equal(repub.PQ, pub.PQ) || !bytes.Equal(repub.EC, pub.EC) {
			t.Fatal("recalcul de la clé publique", err)
		}
	}
	if _, err := ParsePublic([]byte("n'importe quoi")); err == nil {
		t.Fatal("PEM invalide accepté")
	}
	priv, pub := mustKey(t, SuiteMLKEM768P384)
	if _, err := ParsePrivate(MarshalPublic(pub)); err == nil {
		t.Fatal("clé publique lue comme privée")
	}
	if _, err := ParsePublic(MarshalPrivate(priv)); err == nil {
		t.Fatal("clé privée lue comme publique")
	}
	trailed := append(MarshalPublic(pub), []byte("\nsuite\n")...)
	if _, err := ParsePublic(trailed); err == nil {
		t.Fatal("données après le PEM acceptées")
	}
}

func TestRejectsShortPublic(t *testing.T) {
	_, pub := mustKey(t, SuiteMLKEM768P384)
	pub.PQ = pub.PQ[:8]
	var ct bytes.Buffer
	if err := Encrypt(&ct, strings.NewReader("x"), pub); err == nil {
		t.Fatal("clé publique trop courte acceptée")
	}
}

func FuzzDecrypt(f *testing.F) {
	priv, pub, err := GenerateKey(SuiteMLKEM768P384)
	if err != nil {
		f.Fatal(err)
	}
	var ct bytes.Buffer
	if err := Encrypt(&ct, strings.NewReader("fuzz"), pub); err != nil {
		f.Fatal(err)
	}
	f.Add(ct.Bytes())
	f.Add([]byte(nil))
	f.Add([]byte("SCEAU"))
	f.Add(bytes.Repeat([]byte{0}, 64))
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		_ = Decrypt(&out, bytes.NewReader(data), priv)
	})
}

func ExampleDecrypt() {
	priv, pub, err := GenerateKey(SuiteMLKEM768P384)
	if err != nil {
		fmt.Println("erreur:", err)
		return
	}
	var ct bytes.Buffer
	if err := Encrypt(&ct, strings.NewReader("bonjour"), pub); err != nil {
		fmt.Println("erreur:", err)
		return
	}
	var out bytes.Buffer
	if err := Decrypt(&out, &ct, priv); err != nil {
		fmt.Println("erreur:", err)
		return
	}
	fmt.Println(out.String())
	// Output:
	// bonjour
}
