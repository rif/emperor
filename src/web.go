package main

import (
	"bytes"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/uptrace/bun/driver/pgdriver"
)

//go:embed templates static
var assets embed.FS

var templates = func() map[string]*template.Template {
	funcs := template.FuncMap{
		"when":       func(t time.Time) string { return t.Local().Format("2 Jan 2006, 15:04") },
		"emptyParam": func() Param { return Param{Type: "choice", Min: 1, Max: 100} },
		"navlink": func(current, href, label string) navLink {
			return navLink{href, label, current == href || href != "/" && strings.HasPrefix(current, href) || href == "/" && strings.HasPrefix(current, "/commands/")}
		},
	}
	layout := template.Must(template.New("").Funcs(funcs).ParseFS(assets, "templates/layout.html"))
	files, _ := fs.Glob(assets, "templates/*.html")
	pages := map[string]*template.Template{}
	for _, f := range files {
		if name := path.Base(f); name != "layout.html" {
			pages[name] = template.Must(template.Must(layout.Clone()).ParseFS(assets, f))
		}
	}
	return pages
}()

type navLink struct {
	Href, Label string
	Current     bool
}

type page struct {
	Title string
	User  *User // nil when signed out
	Error string
	OK    string
	Path  string
	Part  string // template to show on its own, instead of the whole page
	Data  any
}

func (p page) status() int {
	if p.Error != "" {
		return http.StatusUnprocessableEntity
	}
	return http.StatusOK
}

// notices are the messages shown after a redirect to ?ok=<key>.
var notices = map[string]string{
	"password": "Your password has been changed.",
	"saved":    "Saved.",
	"deleted":  "Deleted.",
	"trusted":  "Host identity confirmed. Commands can now run here.",
}

// userError is a message written for the person using the page.
type userError string

func (e userError) Error() string { return string(e) }

type httpError int

func (e httpError) Error() string { return http.StatusText(int(e)) }

func (a *app) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) error {
	p.Path = r.URL.Path
	if p.OK == "" && p.Error == "" {
		p.OK = notices[r.URL.Query().Get("ok")]
	}
	if p.Part == "" {
		p.Part = "layout"
	}
	var buf bytes.Buffer
	if err := templates[name].ExecuteTemplate(&buf, p.Part, p); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	buf.WriteTo(w)
	return nil
}

// fail shows an error page. Unexpected errors are logged, not shown.
func (a *app) fail(w http.ResponseWriter, r *http.Request, u *User, err error) {
	status, title, text := http.StatusInternalServerError, "Something went wrong", "It's not your fault. Please try again, and tell an admin if it keeps happening."
	var code httpError
	var msg userError
	switch {
	case errors.As(err, &msg):
		status, title, text = http.StatusUnprocessableEntity, "That didn't work", string(msg)
	case errors.Is(err, sql.ErrNoRows), errors.As(err, &code) && code == http.StatusNotFound:
		status, title, text = http.StatusNotFound, "Page not found", "This page doesn't exist, or you don't have access to it."
	case errors.As(err, &code) && code == http.StatusBadRequest:
		status, title, text = http.StatusBadRequest, "That didn't work", "The page sent something unexpected. Please reload it and try again."
	case errors.As(err, &code) && code == http.StatusForbidden:
		status, title, text = http.StatusForbidden, "Admins only", "Please ask an admin if you need access to this page."
	default:
		slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	}
	if err := a.render(w, r, status, "error.html", page{Title: title, User: u, Data: text}); err != nil {
		http.Error(w, title, status)
	}
}

// dbMessage turns constraint violations into something a person can act on.
func dbMessage(err error) error {
	var pg pgdriver.Error
	if errors.As(err, &pg) {
		switch pg.Field('C') {
		case "23505":
			if pg.Field('n') == "users_email_key" {
				return userError("Someone with that email already has an account.")
			}
			return userError("That name is already taken. Please choose another one.")
		case "23001", "23503":
			return userError("This is still in use, or something it refers to was just deleted.")
		}
	}
	return err
}

func validName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > 100 || strings.ContainsFunc(s, unicode.IsControl) {
		return "", userError("Please enter a name of up to 100 characters.")
	}
	return s, nil
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, r *http.Request) {
		if err := a.db.PingContext(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.Handle("GET /static/", http.FileServerFS(assets))
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("POST /logout", a.member(a.logout))
	mux.HandleFunc("GET /password", a.member(a.passwordPage))
	mux.HandleFunc("POST /password", a.member(a.changePassword))
	a.adminRoutes(mux)
	mux.HandleFunc("GET /{$}", a.member(a.home))
	mux.HandleFunc("GET /commands/{id}", a.member(a.runPage))
	mux.HandleFunc("POST /commands/{id}", a.member(a.runCommand))
	mux.HandleFunc("GET /runs", a.member(a.historyPage))
	mux.HandleFunc("GET /runs/{id}", a.member(a.resultPage("")))
	mux.HandleFunc("GET /runs/{id}/results", a.member(a.resultPage("results")))
	mux.HandleFunc("GET /", a.member(func(http.ResponseWriter, *http.Request, *User) error { return httpError(http.StatusNotFound) }))

	return secure(http.NewCrossOriginProtection().Handler(mux))
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "max-age=300")
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	})
}
