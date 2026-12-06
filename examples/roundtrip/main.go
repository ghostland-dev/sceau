// Command roundtrip is the smallest program that calls the sceau library.
//
// It generates a suite 1 key in memory, encrypts standard input, decrypts
// that ciphertext, and writes the plaintext to standard output. The private
// key is not written to disk. For a file larger than memory, call Encrypt
// and Decrypt on files, as the sceau command does.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"github.com/ghostland-dev/sceau"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	priv, pub, err := sceau.GenerateKey(sceau.SuiteMLKEM768P384)
	if err != nil {
		return err
	}
	var sealed bytes.Buffer
	if _, err := io.Copy(&sealed, os.Stdin); err != nil {
		return err
	}
	plain := sealed.Bytes()
	sealed.Reset()
	if err := sceau.Encrypt(&sealed, bytes.NewReader(plain), pub); err != nil {
		return err
	}
	return sceau.Decrypt(os.Stdout, &sealed, priv)
}
