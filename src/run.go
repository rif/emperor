package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/uptrace/bun"
	"golang.org/x/crypto/ssh"
)

const (
	maxOutput      = 256 << 10 // bytes kept per host
	maxConnections = 50        // hosts worked on at once; the rest wait their turn
)

type Run struct {
	bun.BaseModel `bun:"table:runs"`

	ID          int64 `bun:",pk,autoincrement"`
	UserID      int64
	CommandID   int64 `bun:",nullzero"`
	CommandName string
	CommandLine string
	SSHUser     string     `bun:"ssh_user"`
	CreatedAt   time.Time  `bun:",nullzero"`
	User        *User      `bun:"rel:belongs-to,join:user_id=id"`
	Hosts       []*RunHost `bun:"rel:has-many,join:id=run_id"`
	CanRepeat   bool       `bun:"-"` // whether the viewer may run the command too
}

type RunHost struct {
	bun.BaseModel `bun:"table:run_hosts"`

	ID         int64 `bun:",pk,autoincrement"`
	RunID      int64
	HostName   string
	Address    string
	Status     string // running, ok, failed, error, timeout or interrupted
	ExitCode   *int
	Output     string
	Truncated  bool
	Error      string
	FinishedAt time.Time `bun:",nullzero"`
}

// runner tracks work that outlives the request that started it.
type runner struct {
	ctx    context.Context // cancelled when the app stops
	cancel context.CancelFunc
	mu     sync.Mutex // keeps enter and stop apart
	wg     sync.WaitGroup
	slots  chan struct{}
}

func newRunner(ctx context.Context) *runner {
	ctx, cancel := context.WithCancel(ctx)
	return &runner{ctx: ctx, cancel: cancel, slots: make(chan struct{}, maxConnections)}
}

// enter reports whether new work may start. If so, stop waits until leave is called.
func (r *runner) enter() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return false
	}
	r.wg.Add(1)
	return true
}

func (r *runner) leave() { r.wg.Done() }

// stop interrupts everything that is running and waits until that is recorded.
func (r *runner) stop() {
	r.mu.Lock()
	r.cancel()
	r.mu.Unlock()
	r.wg.Wait()
}

// allowedHosts are those that share a group with both the user and the command.
func (a *app) allowedHosts(ctx context.Context, userID, commandID int64) ([]*Host, error) {
	var hosts []*Host
	err := a.db.NewSelect().Model(&hosts).Relation("SSHKey").
		Where(`EXISTS (SELECT FROM group_all_hosts gh JOIN group_users gu USING (group_id) JOIN group_commands gc USING (group_id)
			WHERE gh.host_id = ?TableAlias.id AND gu.user_id = ? AND gc.command_id = ?)`, userID, commandID).
		OrderExpr("?TableAlias.name").Scan(ctx)
	return hosts, err
}

// startRun checks permissions and values, records the run and starts it on every host.
func (a *app) startRun(ctx context.Context, u *User, commandID int64, hostIDs []int64, values func(string) string) (*Run, error) {
	if !a.runner.enter() {
		return nil, userError("Emperor is restarting. Please try again in a minute.")
	}
	defer a.runner.leave()
	allowed, err := a.allowedHosts(ctx, u.ID, commandID)
	if err != nil {
		return nil, err
	}
	if len(allowed) == 0 {
		return nil, httpError(http.StatusNotFound)
	}
	if len(hostIDs) == 0 {
		return nil, userError("Please choose at least one host.")
	}
	var hosts []*Host
	for _, h := range allowed {
		if slices.Contains(hostIDs, h.ID) {
			hosts = append(hosts, h)
		}
	}
	for _, id := range hostIDs {
		if !slices.ContainsFunc(hosts, func(h *Host) bool { return h.ID == id }) {
			return nil, userError("You no longer have access to one of these hosts. Please choose again.")
		}
	}
	c := new(Command)
	if err := a.db.NewSelect().Model(c).Where("id = ?", commandID).Scan(ctx); err != nil {
		return nil, err
	}
	line, err := c.render(values)
	if err != nil {
		return nil, err
	}

	run := &Run{UserID: u.ID, CommandID: c.ID, CommandName: c.Name, CommandLine: line, SSHUser: c.SSHUser}
	err = a.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewInsert().Model(run).Exec(ctx); err != nil {
			return err
		}
		for _, h := range hosts {
			run.Hosts = append(run.Hosts, &RunHost{RunID: run.ID, HostName: h.Name, Address: h.Endpoint(), Status: "running"})
		}
		_, err := tx.NewInsert().Model(&run.Hosts).Exec(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	slog.Info("run started", "run", run.ID, "user", u.Email, "command", c.Name, "hosts", len(hosts))
	for i, h := range hosts {
		rh := *run.Hosts[i] // a copy, because the caller keeps run
		a.runner.wg.Go(func() { a.runOn(h, &rh, c.SSHUser, line, time.Duration(c.TimeoutSeconds)*time.Second) })
	}
	return run, nil
}

// output collects what a command prints, up to maxOutput.
type output struct {
	mu        sync.Mutex
	buf       []byte
	truncated bool
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	keep := min(len(p), maxOutput-len(o.buf))
	o.buf = append(o.buf, p[:keep]...)
	o.truncated = o.truncated || keep < len(p)
	return len(p), nil // discard the rest, so the command isn't blocked
}

// text is valid for a Postgres text column.
func (o *output) text() (string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.ReplaceAll(strings.ToValidUTF8(string(o.buf), "\uFFFD"), "\x00", "\uFFFD"), o.truncated
}

// runOn runs the command on one host and records the result.
func (a *app) runOn(h *Host, rh *RunHost, user, line string, timeout time.Duration) {
	out := new(output)
	done := make(chan struct{})
	var saver sync.WaitGroup
	saver.Go(func() { a.saveProgress(rh.ID, out, done) })

	err := a.execute(h, user, line, timeout, out)
	close(done)
	saver.Wait()

	var exit *ssh.ExitError
	var msg userError
	code := 0
	switch {
	case err == nil:
		rh.Status, rh.ExitCode = "ok", &code
	case errors.As(err, &exit):
		code = exit.ExitStatus()
		rh.Status, rh.ExitCode = "failed", &code
		if exit.Signal() != "" {
			rh.Error = "The command was stopped by signal " + exit.Signal() + "."
		}
	case a.runner.ctx.Err() != nil:
		rh.Status, rh.Error = "interrupted", interrupted
	case errors.Is(err, context.DeadlineExceeded):
		rh.Status, rh.Error = "timeout", fmt.Sprintf("Stopped waiting after %s. The command may still be running on the host.", timeout)
	case errors.As(err, &msg):
		rh.Status, rh.Error = "error", string(msg)
	default:
		slog.Error("run failed", "run", rh.RunID, "host", h.Name, "error", err)
		rh.Status, rh.Error = "error", "The connection was lost before the command finished. It may still be running on the host."
	}
	rh.Output, rh.Truncated = out.text()
	rh.FinishedAt = time.Now()

	for try := range 5 {
		time.Sleep(time.Duration(try) * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err = a.db.NewUpdate().Model(rh).Column("status", "exit_code", "output", "truncated", "error", "finished_at").WherePK().Exec(ctx)
		cancel()
		if err == nil {
			return
		}
	}
	slog.Error("run result lost", "run", rh.RunID, "host", h.Name, "status", rh.Status, "error", err)
}

const interrupted = "Emperor was restarted while this was running. The command may or may not have finished."

func (a *app) execute(h *Host, user, line string, timeout time.Duration, out *output) error {
	select {
	case a.runner.slots <- struct{}{}:
		defer func() { <-a.runner.slots }()
	case <-a.runner.ctx.Done():
		return a.runner.ctx.Err()
	}
	// The connection closes when this returns.
	connCtx, closeConn := context.WithCancel(a.runner.ctx)
	defer closeConn()
	client, err := a.dial(connCtx, h, user)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(a.runner.ctx, timeout)
	defer cancel()
	finished := make(chan error, 1)
	started := make(chan *ssh.Session, 1)
	go func() {
		session, err := client.NewSession()
		if err != nil {
			finished <- err
			return
		}
		session.Stdout, session.Stderr = out, out
		if err := session.Start(line); err != nil {
			finished <- err
			return
		}
		started <- session
		finished <- session.Wait()
	}()
	select {
	case err := <-finished:
		return err
	case <-ctx.Done():
	}
	select {
	case err := <-finished: // both happened at once
		return err
	default:
	}
	select {
	case session := <-started:
		// Best effort: older SSH servers ignore this. The deadline keeps a dead host from blocking it.
		go session.Signal(ssh.SIGKILL)
		select {
		case <-finished:
		case <-time.After(time.Second):
		}
	default:
	}
	return ctx.Err()
}

// saveProgress stores new output every second, so people can follow along.
func (a *app) saveProgress(id int64, out *output, done <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	saved := 0
	for {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		text, truncated := out.text()
		if len(text) == saved {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := a.db.NewUpdate().Model((*RunHost)(nil)).Set("output = ?, truncated = ?", text, truncated).Where("id = ?", id).Exec(ctx)
		cancel()
		if err != nil {
			slog.Warn("could not save progress", "error", err)
			continue
		}
		saved = len(text)
	}
}

// closeInterrupted settles runs that were cut off when the app last stopped.
// shortcut: assumes one server process; track an owner per run before starting several.
func (a *app) closeInterrupted(ctx context.Context) error {
	_, err := a.db.NewUpdate().Model((*RunHost)(nil)).
		Set("status = 'interrupted', error = ?, finished_at = now()", interrupted).Where("status = 'running'").Exec(ctx)
	return err
}
