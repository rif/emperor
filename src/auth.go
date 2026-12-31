package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/uptrace/bun"
	"golang.org/x/crypto/argon2"
)

const (
	sessionCookie   = "__Host-emperor" // the prefix makes browsers insist on Secure, Path=/ and no Domain
	sessionLifetime = 12 * time.Hour
	minPassword     = 12
	maxPassword     = 128
)

type User struct {
	bun.BaseModel `bun:"table:users"`

	ID                 int64 `bun:",pk,autoincrement"`
	Email              string
	Name               string
	PasswordHash       string
	MustChangePassword bool
	IsAdmin            bool
	Disabled           bool
	CreatedAt          time.Time `bun:",nullzero"`
}

type Session struct {
	bun.BaseModel `bun:"table:sessions"`

	TokenHash []byte `bun:",pk"`
	UserID    int64
	ExpiresAt time.Time
}

// hashing bounds how many 64 MiB password hashes run at once, so logins can't exhaust memory.
var hashing = make(chan struct{}, 4)

func derive(password string, salt []byte) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
}

func hashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	return base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(derive(password, salt))
}

func checkPassword(hash, password string) bool {
	s, k, _ := strings.Cut(hash, "$")
	salt, err1 := base64.RawStdEncoding.DecodeString(s)
	key, err2 := base64.RawStdEncoding.DecodeString(k)
	if err1 != nil || err2 != nil || len(key) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(derive(password, salt), key) == 1
}

// dummyHash is checked when the email is unknown, so both cases take the same time.
var dummyHash = sync.OnceValue(func() string { return hashPassword(rand.Text()) })

func validEmail(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if a, err := mail.ParseAddress(s); err != nil || a.Address != s || len(s) > 254 {
		return "", userError("Please enter a valid email address.")
	}
	return s, nil
}

func randomPassword() string { return rand.Text() } // 128 bits

// createUser saves the user with a temporary password, which it returns.
func (a *app) createUser(ctx context.Context, u *User) (string, error) {
	var err error
	if u.Email, err = validEmail(u.Email); err != nil {
		return "", err
	}
	if u.Name, err = validName(u.Name); err != nil {
		return "", err
	}
	password := randomPassword()
	u.PasswordHash, u.MustChangePassword = hashPassword(password), true
	_, err = a.db.NewInsert().Model(u).Exec(ctx)
	return password, err
}

// limiter counts attempts per key in a fixed window.
// shortcut: kept in memory, so it resets on restart; move it to Postgres if several servers ever run.
type limiter struct {
	mu   sync.Mutex
	hits map[string]*hit
}

type hit struct {
	n     int
	until time.Time
}

func (l *limiter) allow(key string, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.hits == nil {
		l.hits = map[string]*hit{}
	}
	if len(l.hits) > 1000 {
		for k, h := range l.hits {
			if now.After(h.until) {
				delete(l.hits, k)
			}
		}
	}
	h := l.hits[key]
	if h == nil || now.After(h.until) {
		h = &hit{until: now.Add(15 * time.Minute)}
		l.hits[key] = h
	}
	h.n++
	return h.n <= limit
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
}

func tokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func (a *app) startSession(ctx context.Context, db bun.IDB, userID int64) (*http.Cookie, error) {
	token := rand.Text() + rand.Text()
	s := &Session{TokenHash: tokenHash(token), UserID: userID, ExpiresAt: time.Now().Add(sessionLifetime)}
	if _, err := db.NewInsert().Model(s).Exec(ctx); err != nil {
		return nil, err
	}
	return &http.Cookie{Name: sessionCookie, Value: token, Path: "/", MaxAge: int(sessionLifetime.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}, nil
}

// currentUser returns nil when nobody is logged in.
func (a *app) currentUser(r *http.Request) (*User, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, nil
	}
	u := new(User)
	err = a.db.NewSelect().Model(u).
		Join("JOIN sessions AS s ON s.user_id = ?TableAlias.id").
		Where("s.token_hash = ? AND s.expires_at > now() AND NOT ?TableAlias.disabled", tokenHash(c.Value)).
		Scan(r.Context())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

type userHandler func(w http.ResponseWriter, r *http.Request, u *User) error

// member wraps pages that need a login.
func (a *app) member(h userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := a.currentUser(r)
		switch {
		case err != nil:
		case u == nil:
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		case u.MustChangePassword && r.URL.Path != "/password" && r.URL.Path != "/logout":
			http.Redirect(w, r, "/password", http.StatusSeeOther)
			return
		default:
			err = h(w, r, u)
		}
		if err != nil {
			a.fail(w, r, u, err)
		}
	}
}

// admin wraps pages only admins may open, and logs every change they make.
func (a *app) admin(h userHandler) http.HandlerFunc {
	return a.member(func(w http.ResponseWriter, r *http.Request, u *User) error {
		if !u.IsAdmin {
			return httpError(http.StatusForbidden)
		}
		if r.Method != http.MethodGet && !strings.HasSuffix(r.URL.Path, "/preview") {
			slog.Info("admin action", "user", u.Email, "path", r.URL.Path)
		}
		return h(w, r, u)
	})
}

func (a *app) loginPage(w http.ResponseWriter, r *http.Request) {
	u, err := a.currentUser(r)
	if err != nil {
		a.fail(w, r, nil, err)
		return
	}
	if u != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	a.render(w, r, http.StatusOK, "login.html", page{Title: "Sign in"})
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	if err := a.tryLogin(w, r); err != nil {
		var msg userError
		if !errors.As(err, &msg) {
			a.fail(w, r, nil, err)
			return
		}
		a.render(w, r, http.StatusUnprocessableEntity, "login.html",
			page{Title: "Sign in", Error: string(msg), Data: r.PostFormValue("email")})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *app) tryLogin(w http.ResponseWriter, r *http.Request) error {
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	password := r.PostFormValue("password")
	if len(email) > 254 { // also keeps the limiter's keys small
		return userError("Please enter a valid email address.")
	}
	// shortcut: behind a proxy every visitor shares one address; read the proxy's header when deploying.
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !a.limits.allow("ip:"+ip, 50) || !a.limits.allow("email:"+email, 10) {
		slog.Warn("login throttled", "email", email, "ip", ip)
		return userError("Too many attempts. Please wait 15 minutes and try again.")
	}
	u := new(User)
	err := a.db.NewSelect().Model(u).Where("email = ? AND NOT disabled", email).Scan(r.Context())
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	hash := u.PasswordHash
	if u.ID == 0 {
		hash = dummyHash()
	}
	if len(password) > maxPassword*utf8.UTFMax || !checkPassword(hash, password) || u.ID == 0 {
		slog.Warn("login failed", "email", email, "ip", ip)
		return userError("That email and password don't match. Please try again.")
	}
	a.limits.reset("email:" + email)
	if _, err := a.db.NewDelete().Model((*Session)(nil)).Where("expires_at < now()").Exec(r.Context()); err != nil {
		return err
	}
	c, err := a.startSession(r.Context(), a.db, u.ID)
	if err != nil {
		return err
	}
	http.SetCookie(w, c)
	return nil
}

func (a *app) logout(w http.ResponseWriter, r *http.Request, u *User) error {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if _, err := a.db.NewDelete().Model((*Session)(nil)).Where("token_hash = ?", tokenHash(c.Value)).Exec(r.Context()); err != nil {
			return err
		}
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
	return nil
}

func (a *app) passwordPage(w http.ResponseWriter, r *http.Request, u *User) error {
	return a.render(w, r, http.StatusOK, "password.html", page{Title: "Change password", User: u})
}

func (a *app) changePassword(w http.ResponseWriter, r *http.Request, u *User) error {
	err := func() error {
		current, password := r.PostFormValue("current"), r.PostFormValue("password")
		if n := utf8.RuneCountInString(password); n < minPassword || n > maxPassword {
			return userError(fmt.Sprintf("Please choose a password of %d to %d characters.", minPassword, maxPassword))
		}
		if len(current) > maxPassword*utf8.UTFMax {
			return userError("Your current password is not right.")
		}
		if password != r.PostFormValue("repeat") {
			return userError("The two new passwords are not the same.")
		}
		if password == current {
			return userError("Please choose a password you are not already using.")
		}
		key := fmt.Sprintf("password:%d", u.ID)
		if !a.limits.allow(key, 10) {
			return userError("Too many attempts. Please wait 15 minutes and try again.")
		}
		if !checkPassword(u.PasswordHash, current) {
			return userError("Your current password is not right.")
		}
		a.limits.reset(key)
		hash := hashPassword(password)
		var c *http.Cookie
		err := a.db.RunInTx(r.Context(), nil, func(ctx context.Context, tx bun.Tx) error {
			// Only replace the password that was checked: an admin may have just reset it.
			res, err := tx.NewUpdate().Model(u).Set("password_hash = ?", hash).Set("must_change_password = false").
				WherePK().Where("password_hash = ?", u.PasswordHash).Exec(ctx)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return userError("Your password was changed meanwhile. Please sign in again.")
			}
			if _, err := tx.NewDelete().Model((*Session)(nil)).Where("user_id = ?", u.ID).Exec(ctx); err != nil {
				return err
			}
			c, err = a.startSession(ctx, tx, u.ID)
			return err
		})
		if err == nil {
			http.SetCookie(w, c)
		}
		return err
	}()
	if msg := userError(""); errors.As(err, &msg) {
		return a.render(w, r, http.StatusUnprocessableEntity, "password.html", page{Title: "Change password", User: u, Error: string(msg)})
	}
	if err != nil {
		return err
	}
	http.Redirect(w, r, "/?ok=password", http.StatusSeeOther)
	return nil
}
