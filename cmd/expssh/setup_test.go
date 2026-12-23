package main

import (
	"bytes"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"expssh/internal/config"
)

func exec(t *testing.T, stdin string, args ...string) (int, string) {
	var out bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &out)
	return code, out.String()
}

func TestSetup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home+"/cfg")
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", home+"/cfg")
	read := func() string { b, _ := os.ReadFile(home + "/.ssh/expssh.conf"); return string(b) }

	if code, out := exec(t, "Ivanov\n", "setup"); code == 0 || !strings.Contains(out, "--vault") {
		t.Fatal(out)
	}
	if code, out := exec(t, "Ivanov\n", "setup", "--vault", "https://vault.example.com", "--host", "web,*.corp"); code != 0 {
		t.Fatal(out)
	}
	c, err := config.Load()
	if err != nil || c.User != "ivanov" || strings.Join(c.Profiles["default"].Hosts, " ") != "web *.corp" {
		t.Fatal(c, err)
	}
	if _, err := os.Stat(home + "/.ssh/expssh_ed25519"); err != nil {
		t.Fatal(err)
	}
	if code, out := exec(t, "", "setup", "--profile", "service"); code == 0 || !strings.Contains(out, "--role") {
		t.Fatal(out)
	}
	if code, out := exec(t, "", "setup", "--profile", "service", "--role", "ssh-service", "--login-as", "svc", "--host", "10.1.2.*"); code != 0 || !strings.Contains(read(), "User svc") {
		t.Fatal(out)
	}

	// смена роли: старый сертификат профиля больше не годится
	cert := home + "/.ssh/expssh_service-cert.pub"
	os.WriteFile(cert, []byte("x"), 0o600)
	exec(t, "", "setup", "--profile", "service", "--role", "ssh-other")
	if _, err := os.Stat(cert); !os.IsNotExist(err) {
		t.Fatal("сертификат остался")
	}

	// файл правили руками: не трогаем, настройки сохраняем, блок показываем
	os.WriteFile(home+"/.ssh/expssh.conf", []byte("# моё\n"), 0o600)
	code, out := exec(t, "", "setup", "--host", "db")
	c, _ = config.Load()
	if code != 0 || read() != "# моё\n" || !strings.Contains(out, "Match originalhost db ") || c.Profiles["default"].Hosts[0] != "db" {
		t.Fatal(code, out)
	}

	if code, _ := exec(t, "", "setup", "--vault", "http://evil.example"); code == 0 {
		t.Fatal("http принят")
	}
	if code, _ := exec(t, "", "setup", "--host", "a b"); code == 0 {
		t.Fatal("плохой хост принят")
	}
}

func TestSetupRemoveProfile(t *testing.T) {
	home := t.TempDir()
	for _, v := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(v, home)
	}
	t.Setenv("XDG_CONFIG_HOME", home+"/cfg")
	t.Setenv("APPDATA", home+"/cfg")
	read := func() string { b, _ := os.ReadFile(home + "/.ssh/expssh.conf"); return string(b) }
	add := func() {
		if code, out := exec(t, "", "setup", "--profile", "service", "--role", "r-service", "--login-as", "svc", "--host", "db"); code != 0 {
			t.Fatal(out)
		}
	}
	if code, out := exec(t, "", "setup", "--vault", "https://vault.example.com", "--user", "ivanov", "--host", "web"); code != 0 {
		t.Fatal(out)
	}
	add()
	cert := home + "/.ssh/expssh_service-cert.pub"
	os.WriteFile(cert, []byte("x"), 0o600)

	for _, args := range [][]string{
		{"setup", "--remove"},                                        // default не удаляется
		{"setup", "--profile", "nope", "--remove"},                   // такого нет
		{"setup", "--profile", "service", "--remove", "--host", "x"}, // непонятно, чего хотят
	} {
		if code, out := exec(t, "", args...); code == 0 {
			t.Fatal(args, out)
		}
	}

	if code, out := exec(t, "", "setup", "--profile", "service", "--remove"); code != 0 {
		t.Fatal(out)
	}
	c, err := config.Load()
	if _, ok := c.Profiles["service"]; ok || err != nil {
		t.Fatal(c, err)
	}
	if strings.Contains(read(), "service") || !strings.Contains(read(), "Match originalhost web ") {
		t.Fatal(read())
	}
	if _, err := os.Stat(cert); !os.IsNotExist(err) {
		t.Fatal("сертификат остался")
	}

	// файл правили руками: профиль убираем, про блок говорим
	add()
	os.WriteFile(home+"/.ssh/expssh.conf", []byte("# моё\n"), 0o600)
	code, out := exec(t, "", "setup", "--profile", "service", "--remove")
	c, _ = config.Load()
	if _, ok := c.Profiles["service"]; code != 0 || ok || read() != "# моё\n" || !strings.Contains(out, "удалите из него блок") || !strings.Contains(out, "--profile service") {
		t.Fatal(code, out)
	}
}

func TestSetupNoImplicitDefault(t *testing.T) {
	home := t.TempDir()
	for _, v := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(v, home)
	}
	t.Setenv("XDG_CONFIG_HOME", home+"/cfg")
	t.Setenv("APPDATA", home+"/cfg")
	profiles := func() string {
		c, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(slices.Sorted(maps.Keys(c.Profiles)), ",")
	}
	run := func(args ...string) {
		if code, out := exec(t, "", args...); code != 0 {
			t.Fatal(args, out)
		}
	}
	// профиль указан явно — default не появляется
	run("setup", "--profile", "vps", "--role", "r", "--login-as", "expadmin", "--vault", "https://vault.example.com", "--user", "ivanov", "--host", "vps*.example.com")
	if profiles() != "vps" {
		t.Fatal(profiles())
	}
	// не указан — создаётся
	run("setup", "--host", "web")
	if c, _ := config.Load(); profiles() != "default,vps" || c.Profiles["default"].Role != config.DefaultRole {
		t.Fatal(profiles())
	}
	// и удаляется, но только по явному имени
	if code, out := exec(t, "", "setup", "--remove"); code == 0 {
		t.Fatal(out)
	}
	run("setup", "--profile", "default", "--remove")
	if profiles() != "vps" {
		t.Fatal(profiles())
	}
	run("setup", "--profile", "vps", "--remove")
	if code, out := exec(t, "", "login"); code == 0 || !strings.Contains(out, "нет профилей") {
		t.Fatal(out)
	}
}
