package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

var (
	buildOnce sync.Once
	built     string
	buildErr  error
)

func bin(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "sceau-bin-*")
		if err != nil {
			buildErr = err
			return
		}
		built = filepath.Join(dir, "sceau")
		cmd := exec.Command("go", "build", "-o", built, ".")
		out, err := cmd.CombinedOutput()
		if err != nil {
			buildErr = &execError{err, out}
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return built
}

type execError struct {
	err error
	out []byte
}

func (e *execError) Error() string {
	return e.err.Error() + "\n" + string(e.out)
}

func run(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(bin(t), args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return out
}

func TestCLIRoundTrip(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "alice")
	run(t, "keygen", "-suite", "1", "-out", prefix)

	key := prefix + ".key"
	pub := prefix + ".pub"
	if mode(t, key) != 0o600 {
		t.Fatalf("private key mode %o", mode(t, key))
	}
	if mode(t, pub) != 0o644 {
		t.Fatalf("public key mode %o", mode(t, pub))
	}
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(bin(t), "keygen", "-out", prefix).Run(); err == nil {
		t.Fatal("second keygen overwrote the key")
	}
	after, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("private key changed")
	}

	plain := []byte("document\n")
	enc := exec.Command(bin(t), "encrypt", "-pub", pub)
	enc.Stdin = bytes.NewReader(plain)
	ct, err := enc.Output()
	if err != nil {
		t.Fatal(err)
	}
	dec := exec.Command(bin(t), "decrypt", "-key", key)
	dec.Stdin = bytes.NewReader(ct)
	got, err := dec.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("%q", got)
	}

	ct[len(ct)-1] ^= 1
	ctPath := filepath.Join(dir, "doc.sceau")
	if err := os.WriteFile(ctPath, ct, 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "doc")
	cmd := exec.Command(bin(t), "decrypt", "-key", key, "-in", ctPath, "-out", outPath)
	if err := cmd.Run(); err == nil {
		t.Fatal("altered file accepted")
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatal("partial output was left behind", err)
	}

	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	same := exec.Command(bin(t), "encrypt", "-pub", pub, "-in", src, "-out", src)
	if err := same.Run(); err == nil {
		t.Fatal("identical input and output accepted")
	}
	left, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left, plain) {
		t.Fatal("source file was modified")
	}
}

func TestCLIPassword(t *testing.T) {
	dir := t.TempDir()
	pass := filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(dir, "alice")
	run(t, "keygen", "-pass-file", pass, "-out", prefix)
	key, err := os.ReadFile(prefix + ".key")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(key, []byte("SCEAU ENCRYPTED KEY")) {
		t.Fatal("private key was stored in the clear")
	}
	pub := prefix + ".pub"
	plain := []byte("sealed\n")
	enc := exec.Command(bin(t), "encrypt", "-pub", pub)
	enc.Stdin = bytes.NewReader(plain)
	ct, err := enc.Output()
	if err != nil {
		t.Fatal(err)
	}
	open := exec.Command(bin(t), "decrypt", "-key", prefix+".key")
	open.Stdin = bytes.NewReader(ct)
	if err := open.Run(); err == nil {
		t.Fatal("encrypted key opened without a password")
	}
	dec := exec.Command(bin(t), "decrypt", "-key", prefix+".key", "-pass-file", pass)
	dec.Stdin = bytes.NewReader(ct)
	got, err := dec.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("%q", got)
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("nope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrong := exec.Command(bin(t), "decrypt", "-key", prefix+".key", "-pass-file", bad)
	wrong.Stdin = bytes.NewReader(ct)
	if err := wrong.Run(); err == nil {
		t.Fatal("wrong password was accepted")
	}
}

func TestCLISign(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "alice")
	run(t, "keygen", "-sign", "-out", prefix)
	msg := filepath.Join(dir, "note")
	if err := os.WriteFile(msg, []byte("note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sig := filepath.Join(dir, "note.sig")
	run(t, "sign", "-key", prefix+".key", "-in", msg, "-out", sig)
	run(t, "verify", "-pub", prefix+".pub", "-in", msg, "-sig", sig)
	bad := exec.Command(bin(t), "verify", "-pub", prefix+".pub", "-in", prefix+".pub", "-sig", sig)
	if err := bad.Run(); err == nil {
		t.Fatal("verify accepted a different file")
	}
}

func TestCLIVersionAndUsage(t *testing.T) {
	out := run(t, "version")
	if !bytes.Equal(out, []byte(version+"\n")) {
		t.Fatalf("%q", out)
	}
	cmd := exec.Command(bin(t))
	if err := cmd.Run(); err == nil {
		t.Fatal("missing command should fail")
	}
	cmd = exec.Command(bin(t), "keygen", "-suite", "9", "-out", filepath.Join(t.TempDir(), "x"))
	if err := cmd.Run(); err == nil {
		t.Fatal("suite 9 accepted")
	}
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}
