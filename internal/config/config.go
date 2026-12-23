// Package config — настройки expssh (config.toml).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// DefaultProfile — вход под своим логином; создаётся setup без --profile.
const DefaultProfile = "default"

// DefaultRole — роль Vault для профиля default, если не задана другая.
const DefaultRole = "ssh-users"

// Profile — роль Vault, имя входа на сервере и хосты.
type Profile struct {
	Role    string   `toml:"role"`
	LoginAs string   `toml:"login_as,omitempty"`
	Hosts   []string `toml:"hosts,omitempty"`
}

// Config — содержимое config.toml. Секретов здесь нет.
type Config struct {
	VaultAddr string             `toml:"vault_addr"`
	User      string             `toml:"user"`
	LDAPMount string             `toml:"ldap_mount"`
	SSHMount  string             `toml:"ssh_mount"`
	Profiles  map[string]Profile `toml:"profiles"`
}

// ErrNotSetUp — setup ещё не запускали.
var ErrNotSetUp = errors.New("expssh не настроен, выполните expssh setup")

var (
	profileName = regexp.MustCompile(`^[a-z0-9-]+$`)
	// имя роли, mount'а или учётки: без /, пробелов и переводов строк, начинается не с точки
	word = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
)

// Default — настройки по умолчанию.
func Default() Config {
	return Config{
		LDAPMount: "ldap",
		SSHMount:  "ssh",
		Profiles:  map[string]Profile{},
	}
}

// LoginName — под каким именем входить на сервер в этом профиле.
func (c Config) LoginName(profile string) string {
	if as := c.Profiles[profile].LoginAs; as != "" {
		return as
	}
	return c.User
}

// Validate проверяет всё, что попадает в URL и ssh_config.
func (c Config) Validate() error {
	if c.VaultAddr == "" {
		return errors.New("не задан адрес Vault (--vault https://...)")
	}
	u, err := url.Parse(c.VaultAddr)
	if err != nil || u.Host == "" {
		return fmt.Errorf("неверный адрес Vault: %q", c.VaultAddr)
	}
	ip := net.ParseIP(u.Hostname())
	loopback := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return fmt.Errorf("адрес Vault должен начинаться с https://: %q", c.VaultAddr)
	}
	for name, v := range map[string]string{"логин": c.User, "ldap_mount": c.LDAPMount, "ssh_mount": c.SSHMount} {
		if !word.MatchString(v) {
			return fmt.Errorf("недопустимое значение %s: %q", name, v)
		}
	}
	if c.User != strings.ToLower(c.User) {
		return fmt.Errorf("логин пишется строчными буквами: %q", c.User)
	}
	for name, p := range c.Profiles {
		if !profileName.MatchString(name) {
			return fmt.Errorf("имя профиля — строчные латинские буквы, цифры и дефис: %q", name)
		}
		if !word.MatchString(p.Role) {
			return fmt.Errorf("профиль %s: недопустимая роль %q", name, p.Role)
		}
		if !word.MatchString(c.LoginName(name)) || (name != DefaultProfile && p.LoginAs == "") {
			return fmt.Errorf("профиль %s: не задано или недопустимо имя входа (--login-as)", name)
		}
	}
	return nil
}

func path() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "expssh", "config.toml"), nil
}

// Load читает и проверяет настройки.
func Load() (Config, error) {
	p, err := path()
	if err != nil {
		return Config{}, err
	}
	var c Config
	if _, err := toml.DecodeFile(p, &c); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Config{}, ErrNotSetUp
		}
		return Config{}, fmt.Errorf("%s: %w", p, err)
	}
	if c.Profiles == nil {
		c.Profiles = map[string]Profile{}
	}
	return c, c.Validate()
}

// Save записывает настройки.
func Save(c Config) error {
	p, err := path()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(c); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, b.Bytes(), 0o600)
}
