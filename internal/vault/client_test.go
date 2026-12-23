package vault

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

type seen struct {
	method, path, token string
	body                map[string]any
}

func server(t *testing.T, status int, reply string) (*Client, *seen) {
	got := &seen{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method, got.path, got.token = r.Method, r.URL.Path, r.Header.Get("X-Vault-Token")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got.body)
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	t.Cleanup(s.Close)
	return New(s.URL, "ldap", "ssh"), got
}

var ctx = context.Background()

func TestLoginPath(t *testing.T) {
	c, got := server(t, 200, `{"auth":{"client_token":"tok"}}`)
	tok, err := c.Login(ctx, "ivanov", []byte(`p"w`))
	if err != nil || tok != "tok" || got.method != "POST" || got.path != "/v1/auth/ldap/login/ivanov" || got.body["password"] != `p"w` {
		t.Fatal(tok, err, got)
	}
}

func TestSignRequest(t *testing.T) {
	c, got := server(t, 200, `{"data":{"signed_key":"cert\n"}}`)
	line, err := c.Sign(ctx, "tok", "ssh-users", []byte("pub"))
	want := map[string]any{"public_key": "pub", "extensions": map[string]any{"permit-pty": "", "permit-port-forwarding": ""}}
	if err != nil || string(line) != "cert\n" || got.path != "/v1/ssh/sign/ssh-users" || got.token != "tok" || !reflect.DeepEqual(got.body, want) {
		t.Fatal(string(line), err, got)
	}
}

func TestRevoke(t *testing.T) {
	c, got := server(t, 204, "")
	if err := c.Revoke(ctx, "tok"); err != nil || got.method != "POST" || got.path != "/v1/auth/token/revoke-self" || got.token != "tok" {
		t.Fatal(err, got)
	}
}

func TestErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		reply  string
		want   error
	}{
		{400, `{"errors":["ldap operation failed: failed to bind as user"]}`, ErrBadPassword},
		{400, `{"errors":["invalid credentials"]}`, ErrBadPassword},
		{503, `{"errors":["Vault is sealed"]}`, ErrUnavailable},
	} {
		c, _ := server(t, tc.status, tc.reply)
		if _, err := c.Login(ctx, "u", []byte("p")); !errors.Is(err, tc.want) {
			t.Errorf("%d: %v", tc.status, err)
		}
	}
	c, _ := server(t, 400, `{"errors":["unknown role: x"]}`)
	if _, err := c.Sign(ctx, "t", "x", nil); err == nil || !strings.Contains(err.Error(), "unknown role") {
		t.Error(err)
	}
	if _, err := New("http://127.0.0.1:1", "ldap", "ssh").Login(ctx, "u", []byte("p")); !errors.Is(err, ErrUnavailable) {
		t.Error(err)
	}
}

func TestNormalizeUser(t *testing.T) {
	if u, err := NormalizeUser(" Ivanov "); err != nil || u != "ivanov" {
		t.Fatal(u, err)
	}
	for _, bad := range []string{"a/b", "..", "", "a b", "a?x"} {
		if _, err := NormalizeUser(bad); err == nil {
			t.Errorf("%q принят", bad)
		}
	}
}

func TestNoRedirect(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	s := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer s.Close()
	if _, err := New(s.URL, "ldap", "ssh").Sign(ctx, "tok", "r", nil); err == nil || leaked {
		t.Fatal(err, leaked)
	}
}

// 403 на входе — это не «нет прав на роль» (например, блокировка после неудачных попыток).
func TestLoginForbidden(t *testing.T) {
	c, _ := server(t, 403, `{"errors":["permission denied"]}`)
	_, err := c.Login(ctx, "u", []byte("p"))
	if err == nil || errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "вход запрещён") {
		t.Fatal(err)
	}
}

func TestSignForbidden(t *testing.T) {
	c, _ := server(t, 403, `{"errors":["permission denied"]}`)
	if _, err := c.Sign(ctx, "t", "r", nil); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
}
