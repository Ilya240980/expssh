package sshconf

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"expssh/internal/config"
)

func cfg(hosts ...string) config.Config {
	c := config.Default()
	c.User = "ivanov"
	c.Profiles["default"] = config.Profile{Role: "ssh-users", Hosts: hosts}
	return c
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallNewFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	c := cfg("*.corp", "web")
	if err := Install(dir, c, c); err != nil {
		t.Fatal(err)
	}
	if read(t, dir+"/config") != "Include expssh.conf\n" {
		t.Fatalf("%q", read(t, dir+"/config"))
	}
	want := `Match originalhost *.corp,web exec "expssh ensure --profile default"
    User ivanov
    IdentityFile ~/.ssh/expssh_ed25519
    CertificateFile ~/.ssh/expssh_default-cert.pub
    IdentitiesOnly yes
`
	if got := read(t, dir+"/expssh.conf"); !strings.Contains(got, want) {
		t.Fatal(got)
	}
}

func TestInstallPreservesConfig(t *testing.T) {
	for name, content := range map[string]string{"crlf": "Host a\r\n  User x\r\n", "noeol": "Host a\n  User x"} {
		dir := t.TempDir()
		os.WriteFile(dir+"/config", []byte(content), 0o644)
		c := cfg("web")
		if err := Install(dir, c, c); err != nil {
			t.Fatal(err)
		}
		eol := "\n"
		if name == "crlf" {
			eol = "\r\n"
		}
		if got := read(t, dir+"/config"); got != "Include expssh.conf"+eol+content {
			t.Errorf("%s: %q", name, got)
		}
		if read(t, dir+"/config.expssh.bak") != content {
			t.Error(name, "копия")
		}
	}
	if runtime.GOOS == "windows" {
		return // симлинки в Windows требуют прав администратора
	}
	dir := t.TempDir()
	real := filepath.Join(t.TempDir(), "dotfiles")
	os.WriteFile(real, []byte("Host a\n"), 0o600)
	os.Symlink(real, dir+"/config")
	c := cfg("web")
	if err := Install(dir, c, c); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Lstat(dir + "/config"); st.Mode()&os.ModeSymlink == 0 || read(t, real) != "Include expssh.conf\nHost a\n" {
		t.Fatal("симлинк")
	}
}

func TestInstallTwice(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(dir+"/config", []byte("Host a\n"), 0o600)
	c := cfg("web")
	for range 2 {
		if err := Install(dir, c, c); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Count(read(t, dir+"/config"), "Include expssh.conf") != 1 || read(t, dir+"/config.expssh.bak") != "Host a\n" {
		t.Fatal(read(t, dir+"/config"))
	}
}

func TestModifiedNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(dir+"/expssh.conf", []byte("# моё\n"), 0o600)
	if err := Install(dir, cfg(), cfg("web")); !errors.Is(err, ErrModified) || read(t, dir+"/expssh.conf") != "# моё\n" {
		t.Fatal(err)
	}
}

func TestAddHostsLater(t *testing.T) {
	dir := t.TempDir()
	if err := Install(dir, cfg(), cfg()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, dir+"/expssh.conf"), "# Match originalhost") {
		t.Fatal("нет примера")
	}
	if err := Install(dir, cfg(), cfg("web")); err != nil || !strings.Contains(read(t, dir+"/expssh.conf"), "\nMatch originalhost web ") {
		t.Fatal(err)
	}
}

func TestAddProfileLater(t *testing.T) {
	dir := t.TempDir()
	old := cfg("web")
	Install(dir, old, old)
	next := cfg("web")
	next.Profiles["service"] = config.Profile{Role: "ssh-service", LoginAs: "svc", Hosts: []string{"10.1.2.*"}}
	if err := Install(dir, old, next); err != nil {
		t.Fatal(err)
	}
	got := read(t, dir+"/expssh.conf")
	if !strings.Contains(got, "--profile default") || !strings.Contains(got, "Match originalhost 10.1.2.* exec \"expssh ensure --profile service\"\n    User svc\n") {
		t.Fatal(got)
	}
}

func TestCheckHostRejectsBad(t *testing.T) {
	for _, h := range []string{"a b", `a"b`, "a\nb", "", "a,b", "#x"} {
		if CheckHost(h) == nil {
			t.Errorf("%q принят", h)
		}
	}
	for _, h := range []string{"*.corp", "10.0.?.1", "web-1", "!x.corp", "fd00::1"} {
		if err := CheckHost(h); err != nil {
			t.Error(err)
		}
	}
	if err := Install(t.TempDir(), cfg(), cfg("a b")); err == nil {
		t.Fatal("Install принял")
	}
}

// Настоящий ssh разбирает то, что мы написали.
func TestRealSSH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("заглушка expssh — shell-скрипт")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("нет ssh")
	}
	home := t.TempDir()
	dir := home + "/.ssh"
	os.MkdirAll(dir, 0o700)
	os.WriteFile(dir+"/config", []byte("Host web\n  HostName 192.0.2.5\n  User other\n\nHost *\n  ServerAliveInterval 77\n"), 0o600)
	c := cfg("web", "10.0.*", "*.corp")
	if err := Install(dir, c, c); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	os.WriteFile(bin+"/expssh", []byte("#!/bin/sh\nexit 0\n"), 0o755)
	// ssh берёт ~ из passwd, поэтому Include и -F задаём полными путями
	conf := read(t, dir+"/config")
	os.WriteFile(dir+"/config", []byte(strings.Replace(conf, "Include expssh.conf", "Include "+dir+"/expssh.conf", 1)), 0o600)
	g := func(host string) string {
		cmd := exec.Command("ssh", "-F", dir+"/config", "-G", host)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	for _, h := range []string{"web", "10.0.1.2", "a.corp"} {
		if out := g(h); !strings.Contains(out, "\nuser ivanov\n") || !strings.Contains(out, "expssh_default-cert.pub") {
			t.Error(h, out)
		}
	}
	if out := g("nomatch"); strings.Contains(out, "expssh") || !strings.Contains(out, "serveraliveinterval 77") {
		t.Error(out)
	}
}

func TestInstallKeepsBOMFirst(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(dir+"/config", []byte("\ufeffHost a\n"), 0o600)
	c := cfg("web")
	for range 2 {
		if err := Install(dir, c, c); err != nil {
			t.Fatal(err)
		}
	}
	if got := read(t, dir+"/config"); got != "\ufeffInclude expssh.conf\nHost a\n" {
		t.Fatalf("%q", got)
	}
}
