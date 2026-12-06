package sceau

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// ErrAuth est renvoyée quand un bloc ne s'authentifie pas : fichier altéré,
// tronqué, rallongé, ou mauvaise clé.
var ErrAuth = errors.New("sceau: échec d'authentification (fichier altéré, tronqué ou mauvaise clé)")

func newAEAD(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func sealFrame(w io.Writer, aead cipher.AEAD, counter uint64, final bool, pt, aad []byte) error {
	_, err := w.Write(aead.Seal(nil, chunkNonce(counter, final), pt, aad))
	return err
}

func openFrame(w io.Writer, aead cipher.AEAD, counter uint64, final bool, ct, aad []byte) error {
	if len(ct) < tagLen {
		return ErrAuth
	}
	pt, err := aead.Open(nil, chunkNonce(counter, final), ct, aad)
	if err != nil {
		return ErrAuth
	}
	_, err = w.Write(pt)
	clear(pt)
	return err
}

// Encrypt chiffre r vers w pour le destinataire pub.
//
// La sortie commence par l'en-tête, puis les blocs. Un message vide produit
// quand même un bloc final, réduit à son tag.
func Encrypt(w io.Writer, r io.Reader, pub *PublicKey) error {
	s, ok := suites[pub.Suite]
	if !ok {
		return fmt.Errorf("sceau: suite inconnue %d", pub.Suite)
	}
	if len(pub.PQ) != s.ekLen || len(pub.EC) != p384PubLen {
		return errors.New("sceau: clé publique invalide")
	}
	ssPQ, ctPQ, err := s.encap(pub.PQ)
	if err != nil {
		return err
	}
	defer clear(ssPQ)
	ecPub, err := ecdh.P384().NewPublicKey(pub.EC)
	if err != nil {
		return err
	}
	eph, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ssEC, err := eph.ECDH(ecPub)
	if err != nil {
		return err
	}
	defer clear(ssEC)
	epk := eph.PublicKey().Bytes()
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key, err := deriveKey(s, ssPQ, ssEC, salt, ctPQ, epk, pub.PQ, pub.EC)
	if err != nil {
		return err
	}
	aead, err := newAEAD(key)
	clear(key)
	if err != nil {
		return err
	}

	hdr := encodeHeader(s, ctPQ, epk, salt, ChunkSize)
	if _, err := w.Write(hdr); err != nil {
		return err
	}

	// Un bloc d'avance : le drapeau « dernier bloc » est posé avant le scellement.
	cur := make([]byte, ChunkSize)
	next := make([]byte, ChunkSize)
	defer func() {
		clear(cur)
		clear(next)
	}()
	n, rerr := io.ReadFull(r, cur)
	var counter uint64
	for {
		switch rerr {
		case io.EOF, io.ErrUnexpectedEOF:
			return sealFrame(w, aead, counter, true, cur[:n], hdr)
		case nil:
			m, rerr2 := io.ReadFull(r, next)
			if rerr2 == io.EOF {
				return sealFrame(w, aead, counter, true, cur[:n], hdr)
			}
			if rerr2 != nil && rerr2 != io.ErrUnexpectedEOF {
				return rerr2
			}
			if err := sealFrame(w, aead, counter, false, cur[:n], hdr); err != nil {
				return err
			}
			counter++
			cur, next = next, cur
			n, rerr = m, rerr2
		default:
			return rerr
		}
	}
}

// Decrypt déchiffre r vers w avec priv.
//
// Les blocs déjà authentifiés sont écrits au fur et à mesure. Une erreur
// ultérieure (troncature comprise) renvoie ErrAuth : le contenu écrit n'est
// valide que si Decrypt renvoie nil.
func Decrypt(w io.Writer, r io.Reader, priv *PrivateKey) error {
	hdr, s, ctPQ, epk, salt, chunk, err := readHeader(r)
	if err != nil {
		return err
	}
	if s.id != priv.Suite {
		return errors.New("sceau: la clé privée ne correspond pas à la suite du fichier")
	}
	pub, err := priv.Public()
	if err != nil {
		return err
	}
	ssPQ, err := s.decap(priv.PQSeed, ctPQ)
	if err != nil {
		return err
	}
	defer clear(ssPQ)
	ecPriv, err := ecdh.P384().NewPrivateKey(priv.EC)
	if err != nil {
		return err
	}
	ePub, err := ecdh.P384().NewPublicKey(epk)
	if err != nil {
		return fmt.Errorf("sceau: clé éphémère invalide: %w", err)
	}
	ssEC, err := ecPriv.ECDH(ePub)
	if err != nil {
		return err
	}
	defer clear(ssEC)
	key, err := deriveKey(s, ssPQ, ssEC, salt, ctPQ, epk, pub.PQ, pub.EC)
	if err != nil {
		return err
	}
	aead, err := newAEAD(key)
	clear(key)
	if err != nil {
		return err
	}

	size := chunk + tagLen
	cur := make([]byte, size)
	next := make([]byte, size)
	defer func() {
		clear(cur)
		clear(next)
	}()
	n, rerr := io.ReadFull(r, cur)
	var counter uint64
	for {
		if rerr == io.EOF {
			return ErrAuth
		}
		final := false
		var m int
		var rerr2 error
		switch rerr {
		case io.ErrUnexpectedEOF:
			final = true
		case nil:
			m, rerr2 = io.ReadFull(r, next)
			if rerr2 == io.EOF {
				final = true
			} else if rerr2 != nil && rerr2 != io.ErrUnexpectedEOF {
				return rerr2
			}
		default:
			return rerr
		}
		if err := openFrame(w, aead, counter, final, cur[:n], hdr); err != nil {
			return err
		}
		if final {
			return nil
		}
		counter++
		cur, next = next, cur
		n, rerr = m, rerr2
	}
}
