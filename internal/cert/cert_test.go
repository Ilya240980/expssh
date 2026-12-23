package cert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestEnsureKeyKeepsExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh", "k")
	pub1, err := EnsureKey(path)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	pub2, err := EnsureKey(path)
	after, _ := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) || !bytes.Equal(pub1, pub2) {
		t.Fatal("ключ изменился", err)
	}
	st, _ := os.Stat(path)
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	if _, err := ssh.ParsePrivateKey(after); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".pub"); err != nil {
		t.Fatal(err)
	}
}

func writeCert(t *testing.T, path string, until time.Time) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	c := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, KeyId: "ldap-ivanov",
		ValidPrincipals: []string{"ivanov"}, ValidBefore: uint64(until.Unix())}
	if err := c.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(c), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFresh(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "c")
	for left, want := range map[time.Duration][2]bool{
		4 * time.Minute: {false, true},
		6 * time.Minute: {true, true},
		-time.Minute:    {false, false},
	} {
		writeCert(t, path, now.Add(left))
		i, err := Read(path)
		if err != nil || i.Fresh(now) != want[0] || i.Valid(now) != want[1] || i.KeyID != "ldap-ivanov" || i.Principals[0] != "ivanov" {
			t.Errorf("%v: %+v %v", left, i, err)
		}
	}
}

func TestReadMissing(t *testing.T) {
	if _, err := Read(filepath.Join(t.TempDir(), "no")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}
