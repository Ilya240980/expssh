//go:build unix

package tty

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestReadPasswordNoTerminal(t *testing.T) {
	if os.Getenv("TTY_CHILD") == "1" {
		_, err := ReadPassword("x: ")
		if errors.Is(err, ErrNoTerminal) {
			os.Exit(0)
		}
		os.Exit(3)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestReadPasswordNoTerminal")
	cmd.Env = append(os.Environ(), "TTY_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v %s", err, out)
	}
}

// Забытое приглашение (или невидимая консоль IDE) не должно висеть вечно.
func TestReadPasswordTimeout(t *testing.T) {
	if os.Getenv("TTY_TIMEOUT") == "1" {
		timeout = 200 * time.Millisecond
		_, err := ReadPassword("x: ")
		if errors.Is(err, ErrTimeout) {
			os.Exit(0)
		}
		os.Exit(3)
	}
	if runtime.GOOS != "linux" {
		t.Skip("нужен script из util-linux")
	}
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("нет script")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "script", "-qec", os.Args[0]+" -test.run=TestReadPasswordTimeout", "/dev/null")
	cmd.Env = append(os.Environ(), "TTY_TIMEOUT=1")
	in, _ := cmd.StdinPipe() // открытый пустой ввод: никто ничего не набирает
	defer in.Close()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}
