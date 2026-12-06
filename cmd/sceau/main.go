// Command sceau encrypts files to a hybrid public key.
package main

import (
	"bytes"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ghostland-dev/sceau"
)

const version = "0.1.1"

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
	case "sign":
		exit(cmdSign(os.Args[2:]))
	case "verify":
		exit(cmdVerify(os.Args[2:]))
	default:
		usage()
	}
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: sceau <command> [arguments]

Commands:
  keygen     generate a key pair
  encrypt    encrypt to a public key
  decrypt    decrypt with a private key
  sign       sign a file with ML-DSA-65
  verify     check a detached signature
  version    print the version

  sceau keygen [-suite 1|2] [-sign] [-pass-file file] -out prefix
  sceau encrypt -pub file.pub [-pub file.pub ...] [-in file] [-out file]
  sceau decrypt -key file.key [-pass-file file] [-in file] [-out file]
  sceau sign -key file.key [-pass-file file] [-in file] [-out file]
  sceau verify -pub file.pub [-in file] -sig file

Suite 1, the default, is ML-KEM-768 and ECDH P-384.
Suite 2 is ML-KEM-1024 and ECDH P-384.
Without -in or -out, sceau reads standard input or writes standard output.
`)
	os.Exit(2)
}

func parseFlags(fs *flag.FlagSet, args []string, help string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		fmt.Fprint(os.Stderr, help)
		os.Exit(2)
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	suite := fs.Int("suite", int(sceau.SuiteMLKEM768P384), "suite, 1 or 2")
	sign := fs.Bool("sign", false, "generate an ML-DSA-65 signing key")
	out := fs.String("out", "", "prefix of the key files")
	passFile := fs.String("pass-file", "", "password file for the private key")
	if err := parseFlags(fs, args, "usage: sceau keygen [-suite 1|2] [-sign] [-pass-file file] -out prefix\n"); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	if *sign {
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "suite" {
				*suite = -1
			}
		})
		if *suite == -1 {
			return errors.New("-suite does not apply to a signing key")
		}
		return writeSigningKey(*out, *passFile)
	}
	if *suite < 0 || *suite > 255 {
		return fmt.Errorf("unknown suite %d", *suite)
	}
	priv, pub, err := sceau.GenerateKey(byte(*suite))
	if err != nil {
		return err
	}
	keyPEM := sceau.MarshalPrivate(priv)
	if *passFile != "" {
		pw, err := readPassword(*passFile)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(keyPEM)
		keyPEM, err = sceau.WrapKey(sceau.KeyKindEncrypt, block.Bytes, pw, sceau.PassIterations)
		clear(pw)
		if err != nil {
			return err
		}
	}
	keyPath := *out + ".key"
	pubPath := *out + ".pub"
	if err := writeNew(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(pubPath, sceau.MarshalPublic(pub), 0o644); err != nil {
		os.Remove(keyPath)
		return err
	}
	return nil
}

type repeated []string

func (r *repeated) String() string { return strings.Join(*r, ", ") }

func (r *repeated) Set(v string) error {
	*r = append(*r, v)
	return nil
}

func cmdEncrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	var pubs repeated
	fs.Var(&pubs, "pub", "recipient public key; repeat for another recipient")
	in := fs.String("in", "", "input file")
	out := fs.String("out", "", "output file")
	if err := parseFlags(fs, args, "usage: sceau encrypt -pub file.pub [-pub file.pub ...] [-in file] [-out file]\n"); err != nil {
		return err
	}
	if len(pubs) == 0 {
		return errors.New("-pub is required")
	}
	keys := make([]*sceau.PublicKey, 0, len(pubs))
	for _, path := range pubs {
		kb, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		pub, err := sceau.ParsePublic(kb)
		if err != nil {
			return err
		}
		keys = append(keys, pub)
	}
	return withIO(*in, *out, func(r io.Reader, w io.Writer) error {
		return sceau.EncryptTo(w, r, keys)
	})
}

func cmdDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	keyPath := fs.String("key", "", "private key")
	passFile := fs.String("pass-file", "", "password file, if the private key is encrypted")
	in := fs.String("in", "", "input file")
	out := fs.String("out", "", "output file")
	if err := parseFlags(fs, args, "usage: sceau decrypt -key file.key [-pass-file file] [-in file] [-out file]\n"); err != nil {
		return err
	}
	if *keyPath == "" {
		return errors.New("-key is required")
	}
	priv, err := loadPrivate(*keyPath, *passFile)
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
		return errors.New("input and output are the same file")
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

func writeSigningKey(prefix, passFile string) error {
	priv, pub, err := sceau.GenerateSigningKey()
	if err != nil {
		return err
	}
	keyPEM := sceau.MarshalSigningPrivate(priv)
	if passFile != "" {
		pw, err := readPassword(passFile)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(keyPEM)
		keyPEM, err = sceau.WrapKey(sceau.KeyKindSign, block.Bytes, pw, sceau.PassIterations)
		clear(pw)
		if err != nil {
			return err
		}
	}
	keyPath := prefix + ".key"
	pubPath := prefix + ".pub"
	if err := writeNew(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(pubPath, sceau.MarshalSigningPublic(pub), 0o644); err != nil {
		os.Remove(keyPath)
		return err
	}
	return nil
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "", "signing key")
	passFile := fs.String("pass-file", "", "password file, if the signing key is encrypted")
	in := fs.String("in", "", "file to sign")
	out := fs.String("out", "", "signature file")
	if err := parseFlags(fs, args, "usage: sceau sign -key file.key [-pass-file file] [-in file] [-out file]\n"); err != nil {
		return err
	}
	if *keyPath == "" {
		return errors.New("-key is required")
	}
	key, err := loadSigning(*keyPath, *passFile)
	if err != nil {
		return err
	}
	msg, err := readAll(*in)
	if err != nil {
		return err
	}
	sig, err := sceau.SignFile(msg, key)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = os.Stdout.Write(sig)
		return err
	}
	return writeNew(*out, sig, 0o644)
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubPath := fs.String("pub", "", "signing public key")
	in := fs.String("in", "", "file that was signed")
	sigPath := fs.String("sig", "", "signature file")
	if err := parseFlags(fs, args, "usage: sceau verify -pub file.pub [-in file] -sig file\n"); err != nil {
		return err
	}
	if *pubPath == "" || *sigPath == "" {
		return errors.New("-pub and -sig are required")
	}
	pubPEM, err := os.ReadFile(*pubPath)
	if err != nil {
		return err
	}
	pub, err := sceau.ParseSigningPublic(pubPEM)
	if err != nil {
		return err
	}
	msg, err := readAll(*in)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	return sceau.VerifyFile(msg, sig, pub)
}

func readAll(path string) ([]byte, error) {
	if path == "" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func loadSigning(path, passFile string) (*sceau.SigningKey, error) {
	kb, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(kb)
	if block == nil {
		return nil, errors.New("sceau: invalid PEM key")
	}
	switch block.Type {
	case "SCEAU SIGNING KEY":
		if passFile != "" {
			return nil, errors.New("password given for a clear signing key")
		}
		return sceau.ParseSigningPrivate(kb)
	case "SCEAU ENCRYPTED KEY":
		if passFile == "" {
			return nil, errors.New("signing key is encrypted; set -pass-file")
		}
		pw, err := readPassword(passFile)
		if err != nil {
			return nil, err
		}
		defer clear(pw)
		kind, body, err := sceau.UnwrapKey(kb, pw)
		if err != nil {
			return nil, err
		}
		if kind != sceau.KeyKindSign {
			return nil, errors.New("not a signing key")
		}
		return sceau.ParseSigningPrivate(pem.EncodeToMemory(&pem.Block{Type: "SCEAU SIGNING KEY", Bytes: body}))
	default:
		return nil, errors.New("not a signing key")
	}
}

func readPassword(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSuffix(b, []byte("\r\n"))
	b = bytes.TrimSuffix(b, []byte("\n"))
	if len(b) == 0 {
		return nil, errors.New("empty password")
	}
	return b, nil
}

func loadPrivate(path, passFile string) (*sceau.PrivateKey, error) {
	kb, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(kb)
	if block == nil {
		return nil, errors.New("sceau: invalid PEM key")
	}
	switch block.Type {
	case "SCEAU PRIVATE KEY":
		if passFile != "" {
			return nil, errors.New("password given for a clear private key")
		}
		return sceau.ParsePrivate(kb)
	case "SCEAU ENCRYPTED KEY":
		if passFile == "" {
			return nil, errors.New("private key is encrypted; set -pass-file")
		}
		pw, err := readPassword(passFile)
		if err != nil {
			return nil, err
		}
		defer clear(pw)
		kind, body, err := sceau.UnwrapKey(kb, pw)
		if err != nil {
			return nil, err
		}
		if kind != sceau.KeyKindEncrypt {
			return nil, errors.New("not an encryption key")
		}
		return sceau.ParsePrivate(pem.EncodeToMemory(&pem.Block{Type: "SCEAU PRIVATE KEY", Bytes: body}))
	default:
		return nil, errors.New("sceau: invalid PEM key")
	}
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("%s already exists", path)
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
