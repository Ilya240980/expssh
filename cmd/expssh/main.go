// expssh — вход по SSH через сертификаты Vault.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"expssh/internal/cert"
	"expssh/internal/config"
	"expssh/internal/issue"
	"expssh/internal/tty"
	"expssh/internal/vault"
)

const usage = `expssh — вход по SSH через сертификаты Vault

  expssh setup [--user логин] [--host список]   настроить
  expssh setup --profile имя --role роль --login-as учётка [--host список]
  expssh setup --profile имя --remove           удалить профиль (и default тоже)
  expssh login                                  получить сертификаты всех профилей
  expssh ensure [--profile имя]                 то же для одного профиля, если истёк
  expssh status                                 кому и до какого времени выданы
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 1
	}
	var err error
	switch args[0] {
	case "setup":
		err = setup(args[1:], stdin, stdout, stderr)
	case "login":
		err = login(stderr)
		if err == nil {
			err = status(stdout)
		}
	case "ensure":
		err = ensure(args[1:], stderr)
	case "status":
		err = status(stdout)
	default:
		fmt.Fprint(stderr, usage)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "expssh:", err)
		return 1
	}
	return 0
}

func sshDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh"), nil
}

func issuer(stderr io.Writer) (*issue.Issuer, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	dir, err := sshDir()
	if err != nil {
		return nil, err
	}
	return &issue.Issuer{
		Cfg:      cfg,
		Vault:    vault.New(cfg.VaultAddr, cfg.LDAPMount, cfg.SSHMount),
		Password: tty.ReadPassword,
		Now:      time.Now,
		SSHDir:   dir,
		Stderr:   stderr,
	}, nil
}

func login(stderr io.Writer) error {
	i, err := issuer(stderr)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err = i.Login(ctx)
	if errors.Is(err, tty.ErrNoTerminal) {
		return fmt.Errorf("login нужно запускать в терминале: %w", err)
	}
	return err
}

func ensure(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("ensure", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", config.DefaultProfile, "профиль")
	if err := fs.Parse(args); err != nil {
		return err
	}
	i, err := issuer(stderr)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return i.Ensure(ctx, *profile)
}

func status(stdout io.Writer) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	dir, err := sshDir()
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Profiles)) {
		info, err := cert.Read(issue.CertPath(dir, name))
		switch {
		case errors.Is(err, os.ErrNotExist):
			fmt.Fprintf(stdout, "%s: сертификата нет\n", name)
		case err != nil:
			fmt.Fprintf(stdout, "%s: %v\n", name, err)
		default:
			state := "действует до"
			if !info.Valid(time.Now()) {
				state = "истёк"
			}
			fmt.Fprintf(stdout, "%s: %s, вход как %s, %s %s\n", name, info.KeyID,
				strings.Join(info.Principals, ", "), state, info.ValidBefore.Format("02.01 15:04"))
		}
	}
	return nil
}
