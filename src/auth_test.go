package main

import (
	"crypto/cipher"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func testApp(t *testing.T) *app {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set (use `task test`)")
	}
	db, err := openDB(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.ExecContext(t.Context(), "TRUNCATE users, ssh_keys, hosts, commands, groups, server_groups, runs RESTART IDENTITY CASCADE"); err != nil {
		t.Fatal(err)
	}
	return &app{db: db, master: testMaster(t), runner: newRunner(t.Context())}
}

func testMaster(t *testing.T) cipher.AEAD {
	t.Helper()
	master, err := loadMasterKey(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return master
}

// client keeps cookies between requests, like a browser.
type client struct {
	t       *testing.T
	h       http.Handler
	cookies map[string]string
}

func (c *client) do(method, target string, form url.Values, headers ...string) *httptest.ResponseRecorder {
	c.t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	for k, v := range c.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	for _, ck := range w.Result().Cookies() {
		c.cookies[ck.Name] = ck.Value
	}
	return w
}

func (c *client) want(status int, location string, method, target string, form url.Values) string {
	c.t.Helper()
	w := c.do(method, target, form)
	if w.Code != status || w.Header().Get("Location") != location {
		c.t.Fatalf("%s %s: got %d %q, want %d %q\n%s", method, target, w.Code, w.Header().Get("Location"), status, location, w.Body)
	}
	return w.Body.String()
}

// signIn creates a user and signs them in past the forced password change.
func signIn(t *testing.T, a *app, u *User) *client {
	t.Helper()
	password, err := a.createUser(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t, a.routes(), map[string]string{}}
	c.want(303, "/", "POST", "/login", url.Values{"email": {u.Email}, "password": {password}})
	c.want(303, "/password", "GET", "/", nil)
	c.want(303, "/?ok=password", "POST", "/password", url.Values{"current": {password}, "password": {"correct horse battery"}, "repeat": {"correct horse battery"}})
	return c
}

func TestLogin(t *testing.T) {
	a := testApp(t)
	anon := &client{t, a.routes(), map[string]string{}}
	anon.want(303, "/login", "GET", "/", nil)

	u := &User{Email: "Ana@Example.com", Name: "Ana"}
	c := signIn(t, a, u)
	c.want(200, "", "GET", "/", nil)

	if w := c.do("POST", "/logout", nil, "Sec-Fetch-Site", "cross-site"); w.Code != 403 {
		t.Errorf("cross-site post: got %d", w.Code)
	}
	old := c.cookies[sessionCookie]
	c.want(303, "/login", "POST", "/logout", nil)
	c.cookies[sessionCookie] = old
	c.want(303, "/login", "GET", "/", nil)

	good := url.Values{"email": {"ana@example.com"}, "password": {"correct horse battery"}}
	c.want(303, "/", "POST", "/login", good)
	if _, err := a.db.NewUpdate().Model(u).Set("disabled = true").WherePK().Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.want(303, "/login", "GET", "/", nil)
	c.want(422, "", "POST", "/login", good)

	for range 10 {
		c.do("POST", "/login", url.Values{"email": {"ana@example.com"}, "password": {"wrong"}})
	}
	if body := c.want(422, "", "POST", "/login", good); !strings.Contains(body, "Too many attempts") {
		t.Error("login was not throttled")
	}
}
