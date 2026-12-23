// Package tty читает пароль напрямую из терминала: stdin занят ssh.
package tty

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"time"

	"golang.org/x/term"
)

// ErrNoTerminal — спросить пароль негде.
var ErrNoTerminal = errors.New("нет терминала")

// ErrInterrupted — пользователь нажал Ctrl+C.
var ErrInterrupted = errors.New("ввод прерван")

// ReadPassword пишет приглашение в терминал и читает строку без эха.
func ReadPassword(prompt string) ([]byte, error) {
	in, out, err := open()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoTerminal, err)
	}
	defer in.Close()
	if out != in {
		defer out.Close()
	}
	fd := int(in.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoTerminal, err)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)

	type result struct {
		pw  []byte
		err error
	}
	done := make(chan result, 1)
	fmt.Fprint(out, prompt)
	go func() {
		pw, err := term.ReadPassword(fd)
		done <- result{pw, err}
	}()
	select {
	case r := <-done:
		fmt.Fprintln(out)
		return r.pw, r.err
	case <-sig:
		_ = term.Restore(fd, state)
		fmt.Fprintln(out)
		return nil, ErrInterrupted
	case <-time.After(timeout):
		_ = term.Restore(fd, state)
		fmt.Fprintln(out)
		return nil, ErrTimeout
	}
}

// ErrTimeout — пароль так и не ввели.
var ErrTimeout = errors.New("пароль не введён вовремя")

// timeout меньше ожидания блокировки в issue.
var timeout = 2 * time.Minute
