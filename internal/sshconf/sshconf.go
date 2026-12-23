// Package sshconf пишет ~/.ssh/expssh.conf и подключает его из ~/.ssh/config.
package sshconf

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"expssh/internal/config"
)

// ErrModified — expssh.conf правили руками.
var ErrModified = errors.New("~/.ssh/expssh.conf изменён вручную, не перезаписываю: добавьте блок сами")

const include = "Include expssh.conf"

var host = regexp.MustCompile(`^[A-Za-z0-9*?!._:%\[\]-]+$`)

// CheckHost — значение годится для строки Match.
func CheckHost(h string) error {
	if !host.MatchString(h) {
		return fmt.Errorf("недопустимый хост: %q", h)
	}
	return nil
}

func block(b *bytes.Buffer, prefix, hosts, profile, user string) {
	for _, line := range []string{
		fmt.Sprintf(`Match originalhost %s exec "expssh ensure --profile %s"`, hosts, profile),
		"    User " + user,
		"    IdentityFile ~/.ssh/expssh_ed25519",
		"    CertificateFile ~/.ssh/expssh_" + profile + "-cert.pub",
		"    IdentitiesOnly yes",
	} {
		b.WriteString(prefix + line + "\n")
	}
}

// Render — содержимое expssh.conf.
func Render(c config.Config) []byte {
	var b bytes.Buffer
	b.WriteString("# Создано expssh setup. Один хост — один профиль.\n")
	n := 0
	for _, name := range slices.Sorted(maps.Keys(c.Profiles)) {
		if hosts := c.Profiles[name].Hosts; len(hosts) > 0 {
			b.WriteString("\n")
			block(&b, "", strings.Join(hosts, ","), name, c.LoginName(name))
			n++
		}
	}
	if n == 0 && len(c.Profiles) > 0 {
		name := slices.Sorted(maps.Keys(c.Profiles))[0]
		b.WriteString("\n# Впишите свои хосты и уберите #:\n")
		block(&b, "# ", "*.example.com,10.0.0.*", name, c.LoginName(name))
	}
	return b.Bytes()
}

// Install записывает expssh.conf и подключает его. old — настройки, по которым файл создан раньше.
func Install(sshDir string, old, next config.Config) error {
	for _, p := range next.Profiles {
		for _, h := range p.Hosts {
			if err := CheckHost(h); err != nil {
				return err
			}
		}
	}
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return err
	}
	own := filepath.Join(sshDir, "expssh.conf")
	cur, err := os.ReadFile(own)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		// редактор в Windows мог переписать переводы строк
		norm := bytes.ReplaceAll(cur, []byte("\r\n"), []byte("\n"))
		if !bytes.Equal(norm, Render(old)) && !bytes.Equal(norm, Render(next)) {
			return ErrModified
		}
	}
	if err := os.WriteFile(own, Render(next), 0o600); err != nil {
		return err
	}
	return addInclude(sshDir)
}

func addInclude(sshDir string) error {
	path := filepath.Join(sshDir, "config")
	cur, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// BOM (Блокнот, PowerShell) должен остаться в начале файла
	bom := ""
	body, had := bytes.CutPrefix(cur, []byte("\ufeff"))
	if had {
		bom = "\ufeff"
	}
	// Include должен стоять до первого Host/Match, иначе он действует только внутри блока
	for _, line := range strings.Split(string(body), "\n") {
		f := strings.Fields(strings.ToLower(line))
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if f[0] == "host" || f[0] == "match" {
			break
		}
		if strings.TrimSpace(line) == include {
			return nil
		}
	}
	eol := "\n"
	if bytes.Contains(cur, []byte("\r\n")) {
		eol = "\r\n"
	}
	if len(cur) > 0 {
		if err := os.WriteFile(path+".expssh.bak", cur, 0o600); err != nil {
			return err
		}
	}
	// WriteFile сохраняет права и идёт по симлинку
	return os.WriteFile(path, append([]byte(bom+include+eol), body...), 0o600)
}
