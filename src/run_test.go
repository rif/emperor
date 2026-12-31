package main

import (
	"crypto/ed25519"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshServer runs commands with sh for whoever has the key, like a real host.
func sshServer(t *testing.T, authorized string) (port int, hostKey string) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(generateKey().(ed25519.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() != "root" || marshalKey(key) != authorized {
			return nil, ssh.ErrNoAuth
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, reqs, err := nc.Accept()
					if err != nil {
						return
					}
					go func() {
						for req := range reqs {
							if req.Type != "exec" {
								req.Reply(false, nil)
								continue
							}
							var p struct{ Command string }
							ssh.Unmarshal(req.Payload, &p)
							req.Reply(true, nil)
							go func() {
								cmd := exec.Command("sh", "-c", p.Command)
								cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
								cmd.Run()
								ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(cmd.ProcessState.ExitCode())}))
								ch.Close()
							}()
						}
					}()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, marshalKey(signer.PublicKey())
}

func insert(t *testing.T, a *app, models ...any) {
	t.Helper()
	for _, m := range models {
		if _, err := a.db.NewInsert().Model(m).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRuns(t *testing.T) {
	a := testApp(t)
	key := &SSHKey{Name: "main"}
	if err := a.setPrivateKey(key, generateKey()); err != nil {
		t.Fatal(err)
	}
	port, hostKey := sshServer(t, key.PublicKey)
	_, otherKey := sshServer(t, "")
	u, stranger := &User{Email: "a@example.com", Name: "A"}, &User{Email: "b@example.com", Name: "B"}
	c := &Command{Name: "Run", SSHUser: "root", TimeoutSeconds: 1, Template: "echo {x}; echo err >&2; printf '\\000'", Params: []Param{text("x")}}
	exits := &Command{Name: "Exit", SSHUser: "root", TimeoutSeconds: 9, Template: "exit 3", Params: []Param{}}
	slow := &Command{Name: "Slow", SSHUser: "root", TimeoutSeconds: 1, Template: "echo started; sleep 4", Params: []Param{}}
	big := &Command{Name: "Big", SSHUser: "root", TimeoutSeconds: 9, Template: "head -c 1000000 /dev/zero | tr '\\0' x", Params: []Param{}}
	nobody := &Command{Name: "Nobody", SSHUser: "nobody", TimeoutSeconds: 9, Template: "id", Params: []Param{}}
	insert(t, a, u, stranger, key)
	good := &Host{Name: "good", Address: "127.0.0.1", Port: port, SSHKeyID: key.ID, HostKey: hostKey}
	changed := &Host{Name: "changed", Address: "127.0.0.1", Port: port, SSHKeyID: key.ID, HostKey: otherKey}
	unknown := &Host{Name: "unknown", Address: "127.0.0.1", Port: port, SSHKeyID: key.ID}
	down := &Host{Name: "down", Address: "127.0.0.1", Port: 1, SSHKeyID: key.ID, HostKey: hostKey}
	outside := &Host{Name: "outside", Address: "127.0.0.1", Port: port, SSHKeyID: key.ID, HostKey: hostKey}
	insert(t, a, good, changed, unknown, down, outside, c, exits, slow, big, nobody, &Group{Name: "team"}, &Group{Name: "other"})
	// The second group has the outside host and the user, but not the commands.
	if _, err := a.db.ExecContext(t.Context(), `
		INSERT INTO group_users VALUES (1, 1), (2, 1);
		INSERT INTO group_commands SELECT 1, id FROM commands;
		INSERT INTO group_hosts SELECT CASE name WHEN 'outside' THEN 2 ELSE 1 END, id FROM hosts`); err != nil {
		t.Fatal(err)
	}
	value := func(string) string { return "it's $(id)" }

	if _, err := a.startRun(t.Context(), stranger, c.ID, []int64{good.ID}, value); err == nil {
		t.Error("a user without a group could run a command")
	}
	if _, err := a.startRun(t.Context(), u, c.ID, []int64{good.ID, outside.ID}, value); err == nil {
		t.Error("a host from another group was accepted")
	}
	if n, err := a.db.NewSelect().Model((*Run)(nil)).Count(t.Context()); n != 0 || err != nil {
		t.Errorf("refused runs were recorded: %d %v", n, err)
	}

	start := func(c *Command, hosts ...int64) int64 {
		t.Helper()
		run, err := a.startRun(t.Context(), u, c.ID, hosts, value)
		if err != nil {
			t.Fatal(err)
		}
		return run.ID
	}
	all := start(c, good.ID, good.ID, changed.ID, unknown.ID, down.ID)
	exited, slept, printed, refused := start(exits, good.ID), start(slow, good.ID), start(big, good.ID), start(nobody, good.ID)
	a.runner.wg.Wait()

	result := func(run int64, host string) *RunHost {
		t.Helper()
		rh := new(RunHost)
		if err := a.db.NewSelect().Model(rh).Where("run_id = ? AND host_name = ?", run, host).Scan(t.Context()); err != nil {
			t.Fatal(err)
		}
		return rh
	}
	check := func(run int64, host, status, output, message string) {
		t.Helper()
		rh := result(run, host)
		if rh.Status != status || !strings.Contains(rh.Output, output) || !strings.Contains(rh.Error, message) || rh.FinishedAt.IsZero() {
			t.Errorf("%s: got %s %.80q %q", host, rh.Status, rh.Output, rh.Error)
		}
	}
	check(all, "good", "ok", "it's $(id)\n", "")
	check(all, "good", "ok", "err\n", "")
	check(all, "changed", "error", "", "Stopped for safety")
	check(all, "unknown", "error", "", "not confirmed")
	check(all, "down", "error", "", "could not be reached")
	check(exited, "good", "failed", "", "")
	if code := result(exited, "good").ExitCode; code == nil || *code != 3 {
		t.Errorf("exit code: %v", code)
	}
	check(slept, "good", "timeout", "started\n", "Stopped waiting after 1s")
	check(refused, "good", "error", "", "refused the login as nobody")
	if rh := result(printed, "good"); rh.Status != "ok" || len(rh.Output) != maxOutput || !rh.Truncated {
		t.Errorf("big output: %s, %d bytes, truncated=%v", rh.Status, len(rh.Output), rh.Truncated)
	}

	// Stopping the app settles what is still running.
	slow.TimeoutSeconds = 60
	if _, err := a.db.NewUpdate().Model(slow).Column("timeout_seconds").WherePK().Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	cut := start(slow, good.ID)
	time.Sleep(300 * time.Millisecond)
	a.runner.stop()
	if _, err := a.startRun(t.Context(), u, exits.ID, []int64{good.ID}, value); err == nil {
		t.Error("a run started after the app was stopped")
	}
	check(cut, "good", "interrupted", "started\n", "restarted")
}
