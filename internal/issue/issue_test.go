package issue

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"expssh/internal/config"
	"expssh/internal/tty"
	"expssh/internal/vault"
)

type fake struct {
	mu              sync.Mutex
	logins, revokes int
	roles           []string
	loginErr        error
	forbidden       map[string]bool
	ttl             time.Duration
}

func (f *fake) Login(context.Context, string, []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins++
	return "secret-token", f.loginErr
}

func (f *fake) Sign(_ context.Context, _, role string, pub []byte) ([]byte, error) {
	f.roles = append(f.roles, role)
	if f.forbidden[role] {
		return nil, vault.ErrForbidden
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil {
		return nil, err
	}
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(ca)
	c := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: role, ValidPrincipals: []string{"ivanov"}, ValidBefore: uint64(time.Now().Add(f.ttl).Unix())}
	if err := c.SignCert(rand.Reader, signer); err != nil {
		return nil, err
	}
	return ssh.MarshalAuthorizedKey(c), nil
}

func (f *fake) Revoke(ctx context.Context, _ string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.revokes++
	return nil
}

type env struct {
	*Issuer
	vault   *fake
	prompts *int
	stderr  *bytes.Buffer
}

func setup(t *testing.T, password string, perr error) env {
	cfg := config.Default()
	cfg.User = "ivanov"
	cfg.Profiles["default"] = config.Profile{Role: config.DefaultRole}
	cfg.Profiles["service"] = config.Profile{Role: "ssh-service", LoginAs: "svc"}
	f := &fake{ttl: 8 * time.Hour, forbidden: map[string]bool{}}
	n := new(int)
	var mu sync.Mutex
	out := &bytes.Buffer{}
	return env{&Issuer{Cfg: cfg, Vault: f, SSHDir: t.TempDir(), Stderr: out, Now: time.Now,
		Password: func(string) ([]byte, error) {
			mu.Lock()
			*n++
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			return []byte(password), perr
		}}, f, n, out}
}

func (e env) has(profile string) bool {
	_, err := os.Stat(e.CertPath(profile))
	return err == nil
}

var ctx = context.Background()

func TestLoginSignsAllProfiles(t *testing.T) {
	e := setup(t, "hunter2", nil)
	if err := e.Login(ctx); err != nil {
		t.Fatal(err)
	}
	if *e.prompts != 1 || e.vault.logins != 1 || len(e.vault.roles) != 2 || e.vault.revokes != 1 || !e.has("default") || !e.has("service") {
		t.Fatal(*e.prompts, e.vault.roles, e.vault.revokes)
	}
}

func TestLoginOneForbidden(t *testing.T) {
	e := setup(t, "hunter2", nil)
	e.vault.forbidden["ssh-service"] = true
	err := e.Login(ctx)
	if !errors.Is(err, vault.ErrForbidden) || !strings.Contains(err.Error(), "ssh-service") || !e.has("default") || e.has("service") || e.vault.revokes != 1 {
		t.Fatal(err)
	}
}

func TestEnsureSignsOnlyOwnProfile(t *testing.T) {
	e := setup(t, "hunter2", nil)
	if err := e.Ensure(ctx, "service"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(e.vault.roles, ",") != "ssh-service" || e.has("default") {
		t.Fatal(e.vault.roles)
	}
}

func TestEnsureUnknownProfile(t *testing.T) {
	e := setup(t, "x", nil)
	if err := e.Ensure(ctx, "nope"); err == nil || *e.prompts != 0 {
		t.Fatal(err)
	}
}

func TestEnsureFreshSkipsPrompt(t *testing.T) {
	e := setup(t, "hunter2", nil)
	for range 2 {
		if err := e.Ensure(ctx, "default"); err != nil {
			t.Fatal(err)
		}
	}
	if *e.prompts != 1 {
		t.Fatal(*e.prompts)
	}
}

func TestEnsureExpiring_NoTTY_ReturnsNil(t *testing.T) {
	e := setup(t, "hunter2", nil)
	e.vault.ttl = 2 * time.Minute
	if err := e.Ensure(ctx, "default"); err != nil {
		t.Fatal(err)
	}
	e.Password = func(string) ([]byte, error) { return nil, tty.ErrNoTerminal }
	if err := e.Ensure(ctx, "default"); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureExpired_NoTTY(t *testing.T) {
	e := setup(t, "", tty.ErrNoTerminal)
	err := e.Ensure(ctx, "default")
	if !errors.Is(err, tty.ErrNoTerminal) || !strings.Contains(err.Error(), "выполните expssh login") || e.vault.logins != 0 {
		t.Fatal(err)
	}
}

func TestRevokeAfterSignFailure(t *testing.T) {
	e := setup(t, "hunter2", nil)
	e.vault.forbidden["ssh-users"] = true
	if err := e.Ensure(ctx, "default"); err == nil || e.vault.revokes != 1 {
		t.Fatal(err, e.vault.revokes)
	}
}

func TestEmptyPasswordNotSent(t *testing.T) {
	e := setup(t, "", nil)
	if err := e.Login(ctx); err == nil || e.vault.logins != 0 {
		t.Fatal(err, e.vault.logins)
	}
}

func TestParallelEnsureOnePrompt(t *testing.T) {
	e := setup(t, "wrong", nil)
	e.vault.loginErr = vault.ErrBadPassword
	e.Stderr = &lockedWriter{}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if e.Ensure(ctx, "default") == nil {
				t.Error("ожидалась ошибка")
			}
		}()
	}
	close(start)
	wg.Wait()
	if *e.prompts != 1 || e.vault.logins != 1 {
		t.Fatal(*e.prompts, e.vault.logins)
	}
	// следующий запуск снова спрашивает
	_ = e.Ensure(ctx, "default")
	if *e.prompts != 2 {
		t.Fatal(*e.prompts)
	}
}

type lockedWriter struct{ mu sync.Mutex }

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(p), nil
}

func TestClockSkew(t *testing.T) {
	e := setup(t, "hunter2", nil)
	e.Now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	if err := e.Ensure(ctx, "default"); err != nil || !strings.Contains(e.stderr.String(), "проверьте часы") {
		t.Fatal(err, e.stderr)
	}
}

func TestNoSecretsOnDisk(t *testing.T) {
	e := setup(t, "hunter2-very-secret", nil)
	if err := e.Login(ctx); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(e.SSHDir, "*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if bytes.Contains(b, []byte("hunter2-very-secret")) || bytes.Contains(b, []byte("secret-token")) {
			t.Fatal(f)
		}
	}
}

func parallel(t *testing.T, e env) {
	t.Helper()
	e.Stderr = &lockedWriter{}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = e.Ensure(ctx, "default")
		}()
	}
	close(start)
	wg.Wait()
}

func TestParallelForbiddenOnePrompt(t *testing.T) {
	e := setup(t, "hunter2", nil)
	e.vault.forbidden["ssh-users"] = true
	parallel(t, e)
	if *e.prompts != 1 {
		t.Fatal(*e.prompts)
	}
}

func TestParallelClockSkewOnePrompt(t *testing.T) {
	e := setup(t, "hunter2", nil)
	e.Now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	parallel(t, e)
	if *e.prompts != 1 {
		t.Fatal(*e.prompts)
	}
}

func TestClockSkewWithinTTLWarns(t *testing.T) {
	e := setup(t, "hunter2", nil)
	e.Now = func() time.Time { return time.Now().Add(8*time.Hour - 2*time.Minute) }
	if err := e.Ensure(ctx, "default"); err != nil || !strings.Contains(e.stderr.String(), "проверьте часы") {
		t.Fatal(err, e.stderr)
	}
}

func TestFailedWriteKeepsOldCert(t *testing.T) {
	e := setup(t, "hunter2", nil)
	os.WriteFile(e.CertPath("default"), []byte("old"), 0o600)
	writeFile = func(f *os.File, b []byte) error {
		f.Write(b[:10])
		return errors.New("disk full")
	}
	defer func() { writeFile = writeAll }()
	err := e.Login(ctx)
	b, _ := os.ReadFile(e.CertPath("default"))
	if err == nil || string(b) != "old" {
		t.Fatal(err, string(b))
	}
}
