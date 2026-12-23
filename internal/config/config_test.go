package config

import (
	"errors"
	"testing"
)

func TestDefaults(t *testing.T) {
	c := Default()
	if c.VaultAddr != "" || c.LDAPMount != "ldap" || c.SSHMount != "ssh" {
		t.Fatalf("%+v", c)
	}
	p := c.Profiles["default"]
	if p.Role != "ssh-users" || len(p.Hosts) != 0 || p.LoginAs != "" {
		t.Fatalf("%+v", p)
	}
}

func valid() Config {
	c := Default()
	c.User = "ivanov"
	c.VaultAddr = "https://vault.example.com"
	return c
}

func TestValidateRejectsHTTP(t *testing.T) {
	for addr, ok := range map[string]bool{
		"https://vault.example.com": true,
		"http://vault.example.com":  false,
		"http://127.0.0.1:8201":     true,
		"http://localhost:8201":     true,
		"http://127.0.0.1.evil.com": false,
		"vault.example.com":         false,
	} {
		c := valid()
		c.VaultAddr = addr
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

func TestProfileName(t *testing.T) {
	for _, name := range []string{"Service", "a b", "../x", ""} {
		c := valid()
		c.Profiles[name] = Profile{Role: "r", LoginAs: "u"}
		if c.Validate() == nil {
			t.Errorf("профиль %q принят", name)
		}
	}
}

// Роль попадает в URL, имя входа — в ssh_config: ни там, ни там не должно быть разделителей.
func TestValidateRejectsBadValues(t *testing.T) {
	for _, p := range []Profile{{Role: "a/b", LoginAs: "u"}, {Role: "..", LoginAs: "u"}, {Role: "r", LoginAs: "u\nProxyCommand x"}, {Role: "r"}} {
		c := valid()
		c.Profiles["service"] = p
		if c.Validate() == nil {
			t.Errorf("принято %+v", p)
		}
	}
}

func TestSaveLoad(t *testing.T) {
	home := t.TempDir()
	for _, v := range []string{"HOME", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(v, home)
	}
	if _, err := Load(); !errors.Is(err, ErrNotSetUp) {
		t.Fatal(err)
	}
	c := valid()
	c.Profiles["service"] = Profile{Role: "ssh-service", LoginAs: "svc", Hosts: []string{"10.1.2.*"}}
	if err := Save(c); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil || got.User != "ivanov" || got.Profiles["service"].Hosts[0] != "10.1.2.*" || got.LoginName("default") != "ivanov" || got.LoginName("service") != "svc" {
		t.Fatalf("%+v %v", got, err)
	}
}

// Vault подставляет логин в принципал как есть, поэтому и правка config.toml руками проверяется.
func TestValidateRejectsUpperCaseUser(t *testing.T) {
	c := valid()
	c.User = "Ivanov"
	if c.Validate() == nil {
		t.Fatal("принят")
	}
}
