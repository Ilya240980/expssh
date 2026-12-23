package main

import (
	"strings"
	"testing"

	"bytes"
)

func TestRunUsageAndNotSetUp(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, v := range []string{"HOME", "USERPROFILE", "APPDATA"} {
		t.Setenv(v, t.TempDir())
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 1, "setup"},
		{[]string{"bogus"}, 1, "setup"},
		{[]string{"login"}, 1, "выполните expssh setup"},
		{[]string{"ensure", "--profile", "default"}, 1, "выполните expssh setup"},
		{[]string{"status"}, 1, "выполните expssh setup"},
	} {
		var out, errw bytes.Buffer
		if code := run(tc.args, strings.NewReader(""), &out, &errw); code != tc.code || !strings.Contains(errw.String(), tc.want) {
			t.Errorf("%v: %d %q", tc.args, code, errw.String())
		}
	}
}
