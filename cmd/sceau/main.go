// Command sceau chiffre des fichiers pour une clé publique hybride.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ghostland-dev/sceau"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "version", "-version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		usage()
	case "keygen":
		exit(cmdKeygen(os.Args[2:]))
	case "encrypt":
		exit(cmdEncrypt(os.Args[2:]))
	case "decrypt":
		exit(cmdDecrypt(os.Args[2:]))
	default:
		usage()
	}
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "erreur:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: sceau <commande> [arguments]

Commandes :
  keygen     génère une paire de clés
  encrypt    chiffre pour une clé publique
  decrypt    déchiffre avec une clé privée
  version    affiche la version

  sceau keygen [-suite 1|2] -out préfixe
  sceau encrypt -pub fichier.pub [-in fichier] [-out fichier]
  sceau decrypt -key fichier.key [-in fichier] [-out fichier]

La suite 1, par défaut, est ML-KEM-768 et ECDH P-384.
La suite 2 est ML-KEM-1024 et ECDH P-384.
Sans -in ni -out, sceau lit l'entrée standard et écrit sur la sortie standard.
`)
	os.Exit(2)
}

func parseFlags(fs *flag.FlagSet, args []string, help string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "erreur:", err)
		}
		fmt.Fprint(os.Stderr, help)
		os.Exit(2)
	}
	if fs.NArg() != 0 {
		return errors.New("argument inattendu")
	}
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	suite := fs.Int("suite", int(sceau.SuiteMLKEM768P384), "suite, 1 ou 2")
	out := fs.String("out", "", "préfixe des fichiers de clés")
	if err := parseFlags(fs, args, "usage: sceau keygen [-suite 1|2] -out préfixe\n"); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out est requis")
	}
	if *suite < 0 || *suite > 255 {
		return fmt.Errorf("suite inconnue %d", *suite)
	}
	priv, pub, err := sceau.GenerateKey(byte(*suite))
	if err != nil {
		return err
	}
	keyPath := *out + ".key"
	pubPath := *out + ".pub"
	if err := writeNew(keyPath, sceau.MarshalPrivate(priv), 0o600); err != nil {
		return err
	}
	if err := writeNew(pubPath, sceau.MarshalPublic(pub), 0o644); err != nil {
		os.Remove(keyPath)
		return err
	}
	return nil
}

func cmdEncrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	pubPath := fs.String("pub", "", "clé publique")
	in := fs.String("in", "", "fichier d'entrée")
	out := fs.String("out", "", "fichier de sortie")
	if err := parseFlags(fs, args, "usage: sceau encrypt -pub fichier.pub [-in fichier] [-out fichier]\n"); err != nil {
		return err
	}
	if *pubPath == "" {
		return errors.New("-pub est requis")
	}
	kb, err := os.ReadFile(*pubPath)
	if err != nil {
		return err
	}
	pub, err := sceau.ParsePublic(kb)
	if err != nil {
		return err
	}
	return withIO(*in, *out, func(r io.Reader, w io.Writer) error {
		return sceau.Encrypt(w, r, pub)
	})
}

func cmdDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	keyPath := fs.String("key", "", "clé privée")
	in := fs.String("in", "", "fichier d'entrée")
	out := fs.String("out", "", "fichier de sortie")
	if err := parseFlags(fs, args, "usage: sceau decrypt -key fichier.key [-in fichier] [-out fichier]\n"); err != nil {
		return err
	}
	if *keyPath == "" {
		return errors.New("-key est requis")
	}
	kb, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	priv, err := sceau.ParsePrivate(kb)
	if err != nil {
		return err
	}
	return withIO(*in, *out, func(r io.Reader, w io.Writer) error {
		return sceau.Decrypt(w, r, priv)
	})
}

func withIO(inPath, outPath string, fn func(io.Reader, io.Writer) error) error {
	same, err := sameFile(inPath, outPath)
	if err != nil {
		return err
	}
	if same {
		return errors.New("entrée et sortie désignent le même fichier")
	}
	var in io.Reader = os.Stdin
	var closeIn func() error
	if inPath != "" {
		f, err := os.Open(inPath)
		if err != nil {
			return err
		}
		in = f
		closeIn = f.Close
	}
	sink, err := newSink(outPath)
	if err != nil {
		if closeIn != nil {
			closeIn()
		}
		return err
	}
	err = fn(in, sink.w)
	if closeIn != nil {
		if cerr := closeIn(); err == nil {
			err = cerr
		}
	}
	if cerr := sink.finish(err == nil); err == nil {
		err = cerr
	}
	return err
}

func sameFile(in, out string) (bool, error) {
	if in == "" || out == "" {
		return false, nil
	}
	a, err := os.Stat(in)
	if err != nil {
		return false, err
	}
	b, err := os.Stat(out)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(a, b), nil
}

type sink struct {
	w    io.Writer
	file *os.File
	dst  string
	tmp  string
}

func newSink(path string) (*sink, error) {
	if path == "" {
		return &sink{w: os.Stdout}, nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".sceau-*")
	if err != nil {
		return nil, err
	}
	return &sink{w: f, file: f, dst: path, tmp: f.Name()}, nil
}

func (s *sink) finish(ok bool) error {
	if s.file == nil {
		return nil
	}
	syncErr := s.file.Sync()
	closeErr := s.file.Close()
	if !ok || syncErr != nil || closeErr != nil {
		os.Remove(s.tmp)
		if syncErr != nil {
			return syncErr
		}
		return closeErr
	}
	if err := os.Rename(s.tmp, s.dst); err != nil {
		os.Remove(s.tmp)
		return err
	}
	return os.Chmod(s.dst, 0o600)
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("%s existe déjà", path)
		}
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(path)
		if werr != nil {
			return werr
		}
		return cerr
	}
	return os.Chmod(path, mode)
}
