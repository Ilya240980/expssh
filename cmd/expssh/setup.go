package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"expssh/internal/cert"
	"expssh/internal/config"
	"expssh/internal/issue"
	"expssh/internal/sshconf"
	"expssh/internal/vault"
)

type list []string

func (l *list) String() string { return strings.Join(*l, ",") }
func (l *list) Set(s string) error {
	*l = append(*l, strings.Split(s, ",")...)
	return nil
}

func setup(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("setup", flag.ContinueOnError)
	f.SetOutput(stderr)
	profile := f.String("profile", config.DefaultProfile, "профиль")
	role := f.String("role", "", "роль Vault")
	loginAs := f.String("login-as", "", "под кем входить на сервер")
	user := f.String("user", "", "логин LDAP")
	addr := f.String("vault", "", "адрес Vault")
	var hosts list
	f.Var(&hosts, "host", "хосты через запятую: домен, IP, алиас, маска")
	remove := f.Bool("remove", false, "удалить профиль")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 0 {
		return fmt.Errorf("лишние аргументы: %v", f.Args())
	}

	if *remove {
		explicit := false
		f.Visit(func(fl *flag.Flag) { explicit = explicit || fl.Name == "profile" })
		if !explicit {
			return errors.New("укажите, какой профиль удалить: --profile имя")
		}
		if *role != "" || *loginAs != "" || *user != "" || *addr != "" || len(hosts) > 0 {
			return errors.New("--remove сочетается только с --profile")
		}
		return removeProfile(*profile, stdout, stderr)
	}

	old, err := config.Load()
	if errors.Is(err, config.ErrNotSetUp) {
		old = config.Default()
	} else if err != nil {
		return err
	}
	next := old
	next.Profiles = maps.Clone(old.Profiles)

	if *addr != "" {
		next.VaultAddr = *addr
	}
	if *user == "" && next.User == "" {
		fmt.Fprint(stdout, "Логин LDAP: ")
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && line == "" {
			return errors.New("не задан логин (--user)")
		}
		*user = line
	}
	if *user != "" {
		if next.User, err = vault.NormalizeUser(*user); err != nil {
			return err
		}
	}

	p, exists := next.Profiles[*profile]
	if !exists && *profile == config.DefaultProfile {
		p.Role = config.DefaultRole
	} else if !exists && (*role == "" || *loginAs == "") {
		return fmt.Errorf("новому профилю %q нужны --role и --login-as", *profile)
	}
	if *role != "" {
		p.Role = *role
	}
	if *loginAs != "" {
		p.LoginAs = *loginAs
	}
	if len(hosts) > 0 {
		p.Hosts = slices.Clone([]string(hosts))
	}
	next.Profiles[*profile] = p

	if err := next.Validate(); err != nil {
		return err
	}
	for _, h := range hosts {
		if err := sshconf.CheckHost(h); err != nil {
			return err
		}
	}

	dir, err := sshDir()
	if err != nil {
		return err
	}
	if _, err := cert.EnsureKey(issue.KeyPath(dir)); err != nil {
		return err
	}
	// сертификат, выпущенный по прежним настройкам, больше не годится
	for name, was := range old.Profiles {
		if was.Role != next.Profiles[name].Role || old.LoginName(name) != next.LoginName(name) || old.VaultAddr != next.VaultAddr {
			if err := os.Remove(issue.CertPath(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}

	err = sshconf.Install(dir, old, next)
	if errors.Is(err, sshconf.ErrModified) {
		fmt.Fprintf(stderr, "expssh: %v\n\n%s\n", err, sshconf.Render(next))
	} else if err != nil {
		return err
	}
	if err := config.Save(next); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Готово. Получить сертификат: expssh login")
	return nil
}

func removeProfile(name string, stdout, stderr io.Writer) error {
	old, err := config.Load()
	if err != nil {
		return err
	}
	if _, ok := old.Profiles[name]; !ok {
		return fmt.Errorf("нет профиля %q", name)
	}
	next := old
	next.Profiles = maps.Clone(old.Profiles)
	delete(next.Profiles, name)

	dir, err := sshDir()
	if err != nil {
		return err
	}
	err = sshconf.Install(dir, old, next)
	if errors.Is(err, sshconf.ErrModified) {
		fmt.Fprintf(stderr, "expssh: ~/.ssh/expssh.conf изменён вручную: удалите из него блок Match с \"--profile %s\"\n", name)
	} else if err != nil {
		return err
	}
	if err := config.Save(next); err != nil {
		return err
	}
	for _, path := range []string{issue.CertPath(dir, name), filepath.Join(dir, "expssh_"+name+".failed")} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	fmt.Fprintf(stdout, "Профиль %s удалён.\n", name)
	return nil
}
