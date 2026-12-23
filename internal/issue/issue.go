// Package issue выпускает сертификаты: пароль, вход, подпись, отзыв токена.
package issue

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/gofrs/flock"

	"expssh/internal/cert"
	"expssh/internal/config"
	"expssh/internal/tty"
)

// API — то, что нужно от Vault.
type API interface {
	Login(ctx context.Context, user string, password []byte) (string, error)
	Sign(ctx context.Context, token, role string, pub []byte) ([]byte, error)
	Revoke(ctx context.Context, token string) error
}

// Issuer выпускает сертификаты профилей в SSHDir.
type Issuer struct {
	Cfg      config.Config
	Vault    API
	Password func(prompt string) ([]byte, error)
	Now      func() time.Time
	SSHDir   string
	Stderr   io.Writer
}

// KeyPath — приватный ключ, один на все профили.
func KeyPath(sshDir string) string { return filepath.Join(sshDir, "expssh_ed25519") }

// CertPath — сертификат профиля. Имя не совпадает с <ключ>-cert.pub, иначе ssh брал бы его везде.
func CertPath(sshDir, profile string) string {
	return filepath.Join(sshDir, "expssh_"+profile+"-cert.pub")
}

// CertPath — сертификат профиля в SSHDir.
func (i *Issuer) CertPath(profile string) string { return CertPath(i.SSHDir, profile) }

// errLogin — не удалось получить токен: ждавшим блокировку незачем спрашивать пароль снова.
type errLogin struct{ error }

func (e errLogin) Unwrap() error { return e.error }

// Login выпускает сертификаты всех профилей с одним паролем.
func (i *Issuer) Login(ctx context.Context) error {
	if len(i.Cfg.Profiles) == 0 {
		return errors.New("нет профилей, выполните expssh setup")
	}
	unlock, err := i.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return i.issue(ctx, slices.Sorted(maps.Keys(i.Cfg.Profiles)))
}

// Ensure выпускает сертификат профиля, только если старый истёк или истекает.
func (i *Issuer) Ensure(ctx context.Context, profile string) error {
	if _, ok := i.Cfg.Profiles[profile]; !ok {
		return fmt.Errorf("нет профиля %q, см. expssh setup", profile)
	}
	if i.fresh(profile) {
		return nil
	}
	started := time.Now()
	before, _ := os.ReadFile(i.CertPath(profile))
	unlock, err := i.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	// пока ждали, сертификат выпустил другой процесс (даже если из-за часов он «не свежий»)
	if now, _ := os.ReadFile(i.CertPath(profile)); i.fresh(profile) || !bytes.Equal(before, now) {
		return nil
	}
	if i.failedSince(started, "") || i.failedSince(started, profile) {
		err = errors.New("вход не выполнен в параллельном запуске, повторите команду")
	} else {
		err = i.issue(ctx, []string{profile})
		var le errLogin
		if err != nil && !errors.Is(err, tty.ErrNoTerminal) {
			// ошибка входа касается всех профилей, отказ в подписи — только этого
			scope := profile
			if errors.As(err, &le) {
				scope = ""
			}
			_ = os.WriteFile(i.failedPath(scope), []byte(strconv.FormatInt(time.Now().UnixNano(), 10)), 0o600)
		}
	}
	if err == nil {
		return nil
	}
	// старый сертификат ещё действует — не мешаем подключению
	if info, rerr := cert.Read(i.CertPath(profile)); rerr == nil && info.Valid(i.Now()) {
		if !errors.Is(err, tty.ErrNoTerminal) {
			fmt.Fprintf(i.Stderr, "expssh: сертификат не обновлён (%v), действует до %s\n", err, info.ValidBefore.Format("15:04"))
		}
		return nil
	}
	if errors.Is(err, tty.ErrNoTerminal) {
		return fmt.Errorf("негде спросить пароль, выполните expssh login: %w", err)
	}
	return err
}

func (i *Issuer) fresh(profile string) bool {
	info, err := cert.Read(i.CertPath(profile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(i.Stderr, "expssh: %v\n", err)
	}
	return err == nil && info.Fresh(i.Now())
}

func (i *Issuer) failedPath(profile string) string {
	if profile != "" {
		profile = "_" + profile
	}
	return filepath.Join(i.SSHDir, "expssh"+profile+".failed")
}

func (i *Issuer) failedSince(t time.Time, profile string) bool {
	b, err := os.ReadFile(i.failedPath(profile))
	if err != nil {
		return false
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	return err == nil && n >= t.UnixNano()
}

func (i *Issuer) lock(ctx context.Context) (func(), error) {
	if err := os.MkdirAll(i.SSHDir, 0o700); err != nil {
		return nil, err
	}
	l := flock.New(filepath.Join(i.SSHDir, "expssh.lock"))
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if _, err := l.TryLockContext(ctx, 100*time.Millisecond); err != nil {
		return nil, fmt.Errorf("другой expssh всё ещё ждёт ввода: %w", err)
	}
	return func() { _ = l.Unlock() }, nil
}

func (i *Issuer) issue(ctx context.Context, profiles []string) error {
	pub, err := cert.EnsureKey(KeyPath(i.SSHDir))
	if err != nil {
		return err
	}
	pw, err := i.Password(fmt.Sprintf("Пароль %s для Vault: ", i.Cfg.User))
	if err != nil {
		return errLogin{err}
	}
	defer clear(pw)
	if len(pw) == 0 {
		return errLogin{errors.New("пустой пароль")}
	}
	token, err := i.Vault.Login(ctx, i.Cfg.User, pw)
	if err != nil {
		return errLogin{err}
	}
	defer func() {
		// отдельный контекст: отозвать и после отмены
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := i.Vault.Revoke(rctx, token); err != nil {
			fmt.Fprintf(i.Stderr, "expssh: токен не отозван, истечёт сам: %v\n", err)
		}
	}()

	var failed []error
	for _, name := range profiles {
		if err := i.sign(ctx, token, name, pub); err != nil {
			failed = append(failed, fmt.Errorf("профиль %s, роль %s: %w", name, i.Cfg.Profiles[name].Role, err))
		}
	}
	return errors.Join(failed...)
}

func (i *Issuer) sign(ctx context.Context, token, profile string, pub []byte) error {
	line, err := i.Vault.Sign(ctx, token, i.Cfg.Profiles[profile].Role, pub)
	if err != nil {
		return err
	}
	info, err := cert.Parse(line)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(i.SSHDir, "expssh-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	werr := writeFile(tmp, line)
	// переименовывать только целиком записанный файл: прежний сертификат может ещё действовать
	if err := errors.Join(werr, tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), i.CertPath(profile)); err != nil {
		return err
	}
	if !info.Fresh(i.Now()) {
		fmt.Fprintln(i.Stderr, "expssh: новый сертификат выглядит просроченным или истекающим, проверьте часы на этой машине")
	}
	return nil
}

var writeFile = writeAll

func writeAll(f *os.File, b []byte) error {
	_, err := f.Write(b)
	return err
}
