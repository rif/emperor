// Emperor lets support staff run admin-defined commands on remote hosts over SSH.
package main

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"
)

type app struct {
	db     *bun.DB
	limits limiter
	master cipher.AEAD // encrypts SSH private keys
	runner *runner
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "emperor:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: emperor serve | create-admin -email EMAIL -name NAME")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := openDB(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer db.Close()
	a := &app{db: db}

	switch args[0] {
	case "serve":
		if a.master, err = loadMasterKey(os.Getenv("EMPEROR_MASTER_KEY")); err != nil {
			return err
		}
		if err := a.checkMasterKey(ctx); err != nil {
			return err
		}
		if err := a.closeInterrupted(ctx); err != nil {
			return err
		}
		return a.serve(ctx, os.Getenv("ADDR"))
	case "create-admin":
		flags := flag.NewFlagSet("create-admin", flag.ExitOnError)
		email := flags.String("email", "", "email address to sign in with")
		name := flags.String("name", "", "full name")
		flags.Parse(args[1:])
		password, err := a.createUser(ctx, &User{Email: *email, Name: *name, IsAdmin: true})
		if err != nil {
			return dbMessage(err)
		}
		fmt.Printf("Admin created. Temporary password: %s\n", password)
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// checkMasterKey fails early when the database was encrypted with another key.
func (a *app) checkMasterKey(ctx context.Context) error {
	k := new(SSHKey)
	err := a.db.NewSelect().Model(k).Limit(1).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err == nil {
		_, err = a.signer(k)
	}
	return err
}

func openDB(ctx context.Context, dsn string) (*bun.DB, error) {
	if dsn == "" {
		return nil, errors.New("DATABASE_URL is not set (run `task env`)")
	}
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), pgdialect.New())
	db.SetMaxOpenConns(20)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect to the database: %w", err)
	}
	return db, nil
}

func (a *app) serve(ctx context.Context, addr string) error {
	if addr == "" {
		addr = "127.0.0.1:8090"
	}
	a.runner = newRunner(context.Background())
	srv := &http.Server{
		Addr:              addr,
		Handler:           a.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	slog.Info("listening", "url", "http://"+addr)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 25*time.Second) // reading a host key can take 20
	defer cancel()
	err := srv.Shutdown(shutdown)
	a.runner.stop()
	return err
}
