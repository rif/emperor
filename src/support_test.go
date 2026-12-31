package main

import (
	"net/url"
	"strings"
	"testing"
)

func TestSupportPages(t *testing.T) {
	a := testApp(t)
	key := &SSHKey{Name: "main"}
	if err := a.setPrivateKey(key, generateKey()); err != nil {
		t.Fatal(err)
	}
	port, hostKey := sshServer(t, key.PublicKey)
	sam := signIn(t, a, &User{Email: "sam@example.com", Name: "Sam"})
	eve := signIn(t, a, &User{Email: "eve@example.com", Name: "Eve"})
	admin := signIn(t, a, &User{Email: "ana@example.com", Name: "Ana", IsAdmin: true})
	insert(t, a, key)
	insert(t, a, &Host{Name: "web1", Address: "127.0.0.1", Port: port, SSHKeyID: key.ID, HostKey: hostKey},
		&Command{Name: "Say it", SSHUser: "root", TimeoutSeconds: 9, Template: "echo {x} {f}",
			Params: []Param{{Name: "x", Label: "Words", Type: "text", Pattern: "[a-z<>]+"}, {Name: "f", Type: "fixed", Value: "end"}}},
		&Command{Name: "Fields", SSHUser: "root", TimeoutSeconds: 9, Template: "echo {n} {c}",
			Params: []Param{{Name: "n", Label: "N", Type: "number", Min: 2, Max: 7}, {Name: "c", Label: "C", Type: "choice", Choices: []string{"a", "b"}}}},
		&Group{Name: "team"})
	if body := sam.want(200, "", "GET", "/", nil); !strings.Contains(body, "No commands yet") {
		t.Error("commands are visible without a group")
	}
	if _, err := a.db.ExecContext(t.Context(), "INSERT INTO group_users VALUES (1, 1); INSERT INTO group_commands VALUES (1, 1), (1, 2); INSERT INTO group_hosts VALUES (1, 1)"); err != nil {
		t.Fatal(err)
	}
	if body := sam.want(200, "", "GET", "/", nil); !strings.Contains(body, "Say it") {
		t.Error("the shared command is missing")
	}
	sam.want(200, "", "GET", "/commands/1", nil)
	eve.want(404, "", "GET", "/commands/1", nil)
	refill := sam.want(422, "", "POST", "/commands/2", url.Values{"host": {"1"}, "v_n": {"8"}, "v_c": {"b"}})
	for _, want := range []string{`min="2" max="7"`, `value="8"`, `<option selected value="b">`, `value="1" checked`} {
		if !strings.Contains(refill, want) {
			t.Errorf("the form came back without %s", want)
		}
	}
	good := url.Values{"host": {"1"}, "v_x": {"<b>"}, "v_f": {"tampered"}}
	eve.want(404, "", "POST", "/commands/1", good)
	admin.want(404, "", "POST", "/commands/1", good) // admins need a group as well
	sam.want(422, "", "POST", "/commands/1", url.Values{"host": {"1"}, "v_x": {"NO"}})
	sam.want(422, "", "POST", "/commands/1", url.Values{"v_x": {"fine"}})
	sam.want(422, "", "POST", "/commands/1", url.Values{"host": {"2"}, "v_x": {"fine"}})
	sam.want(303, "/runs/1", "POST", "/commands/1", good)
	a.runner.wg.Wait()

	for _, path := range []string{"/runs/1", "/runs/1/results"} {
		if body := sam.want(200, "", "GET", path, nil); !strings.Contains(body, "&lt;b&gt; end") || strings.Contains(body, "<b>") {
			t.Errorf("%s: %s", path, body)
		}
		eve.want(404, "", "GET", path, nil)
		if body := admin.want(200, "", "GET", path, nil); strings.Contains(body, "Run it again") {
			t.Error("offered a repeat that would be refused")
		}
	}
	for c, want := range map[*client]bool{sam: true, eve: false, admin: true} {
		if body := c.want(200, "", "GET", "/runs", nil); strings.Contains(body, "Say it") != want {
			t.Errorf("history: want run visible=%v", want)
		}
	}
	admin.want(303, "/admin/commands?ok=deleted", "POST", "/admin/commands/1/delete", nil)
	admin.want(303, "/admin/hosts?ok=deleted", "POST", "/admin/hosts/1/delete", nil)
	if body := sam.want(200, "", "GET", "/runs/1", nil); !strings.Contains(body, "Say it") {
		t.Error("history was lost with the command")
	}
}
