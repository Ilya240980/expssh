// Package vault — три запроса к HTTP API Vault: вход, подпись, отзыв токена.
package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var (
	ErrBadPassword = errors.New("неверный логин или пароль")
	ErrForbidden   = errors.New("нет прав на роль")
	ErrUnavailable = errors.New("Vault недоступен или запечатан")
)

var userName = regexp.MustCompile(`^[a-z0-9_][a-z0-9._-]*$`)

// NormalizeUser приводит логин к виду LDAP: Vault подставляет его в сертификат как есть.
func NormalizeUser(s string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(s))
	if !userName.MatchString(u) {
		return "", fmt.Errorf("недопустимый логин: %q", s)
	}
	return u, nil
}

// Client — клиент Vault.
type Client struct {
	addr, ldap, ssh string
	http            *http.Client
}

// New создаёт клиента. Редиректы не выполняются: пароль и токен не должны уйти на другой адрес.
func New(addr, ldapMount, sshMount string) *Client {
	return &Client{
		addr: strings.TrimRight(addr, "/"), ldap: ldapMount, ssh: sshMount,
		http: &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

type reply struct {
	Auth struct {
		ClientToken string `json:"client_token"`
	} `json:"auth"`
	Data struct {
		SignedKey string `json:"signed_key"`
	} `json:"data"`
	Errors []string `json:"errors"`
}

func (c *Client) post(ctx context.Context, path, token string, body any) (reply, error) {
	var out reply
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return out, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.addr+"/v1/"+path, r)
	if err != nil {
		return out, err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer res.Body.Close()
	decodeErr := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out)
	msg := strings.Join(out.Errors, "; ")
	switch {
	case res.StatusCode == http.StatusForbidden:
		return out, ErrForbidden
	case res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests:
		return out, fmt.Errorf("%w: %d %s", ErrUnavailable, res.StatusCode, msg)
	case res.StatusCode >= 300:
		return out, fmt.Errorf("Vault: %d %s", res.StatusCode, msg)
	case res.StatusCode != http.StatusNoContent && decodeErr != nil:
		return out, fmt.Errorf("Vault: непонятный ответ: %w", decodeErr)
	}
	return out, nil
}

// Login возвращает токен. Пароль в ошибки не попадает.
func (c *Client) Login(ctx context.Context, user string, password []byte) (string, error) {
	out, err := c.post(ctx, "auth/"+c.ldap+"/login/"+user, "", map[string]string{"password": string(password)})
	if errors.Is(err, ErrForbidden) {
		return "", errors.New("вход запрещён Vault (403): учётка заблокирована после неудачных попыток или нет доступа")
	}
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "ldap operation failed") || strings.Contains(msg, "invalid credentials") || strings.Contains(msg, "invalid username or password") {
			return "", ErrBadPassword
		}
		return "", err
	}
	if out.Auth.ClientToken == "" {
		return "", errors.New("Vault не выдал токен (возможно, требуется MFA)")
	}
	return out.Auth.ClientToken, nil
}

// Sign подписывает публичный ключ по роли.
func (c *Client) Sign(ctx context.Context, token, role string, pub []byte) ([]byte, error) {
	out, err := c.post(ctx, c.ssh+"/sign/"+role, token, map[string]any{
		"public_key": string(pub),
		"extensions": map[string]string{"permit-pty": "", "permit-port-forwarding": ""},
	})
	if err != nil {
		return nil, err
	}
	if out.Data.SignedKey == "" {
		return nil, errors.New("Vault не вернул сертификат")
	}
	return []byte(out.Data.SignedKey), nil
}

// Revoke отзывает токен.
func (c *Client) Revoke(ctx context.Context, token string) error {
	_, err := c.post(ctx, "auth/token/revoke-self", token, nil)
	return err
}
