// Package cert — ключ expssh и срок сертификата.
package cert

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

// margin — за сколько до конца срока выпускать новый сертификат.
const margin = 5 * time.Minute

// Info — то, что нужно знать о сертификате.
type Info struct {
	KeyID       string
	Principals  []string
	ValidBefore time.Time
}

// Valid — срок не истёк.
func (i Info) Valid(now time.Time) bool { return now.Before(i.ValidBefore) }

// Fresh — обновлять ещё рано.
func (i Info) Fresh(now time.Time) bool { return i.ValidBefore.Sub(now) > margin }

// Read разбирает файл сертификата.
func Read(path string) (Info, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Info{}, err
	}
	return Parse(b)
}

// Parse разбирает строку сертификата OpenSSH.
func Parse(line []byte) (Info, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return Info{}, fmt.Errorf("неверный сертификат: %w", err)
	}
	c, ok := key.(*ssh.Certificate)
	if !ok {
		return Info{}, errors.New("это ключ, а не сертификат")
	}
	before := time.Unix(int64(c.ValidBefore), 0)
	if c.ValidBefore == ssh.CertTimeInfinity {
		before = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return Info{KeyID: c.KeyId, Principals: c.ValidPrincipals, ValidBefore: before}, nil
}

// EnsureKey возвращает публичный ключ; приватный создаёт, только если его нет.
func EnsureKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		b, err = generate(path)
	}
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub := ssh.MarshalAuthorizedKey(signer.PublicKey())
	return pub, os.WriteFile(path+".pub", pub, 0o644)
}

func generate(path string) ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "expssh")
	if err != nil {
		return nil, err
	}
	b := pem.EncodeToMemory(block)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return nil, err
	}
	return b, f.Close()
}
