package main

import (
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAdminPages(t *testing.T) {
	a := testApp(t)
	support := signIn(t, a, &User{Email: "sam@example.com", Name: "Sam"})
	for _, p := range []string{"users", "users/new", "groups", "keys", "hosts", "server-groups", "commands"} {
		support.want(403, "", "GET", "/admin/"+p, nil)
	}
	support.want(403, "", "POST", "/admin/users/1", url.Values{"name": {"Sam"}, "email": {"sam@example.com"}, "is_admin": {"on"}})

	admin := signIn(t, a, &User{Email: "ana@example.com", Name: "Ana", IsAdmin: true})
	admin.want(422, "", "POST", "/admin/users/2", url.Values{"name": {"Ana"}, "email": {"ana@example.com"}})
	if body := admin.want(422, "", "POST", "/admin/users/new", url.Values{"name": {"X"}, "email": {"sam@example.com"}}); !strings.Contains(body, "already has an account") {
		t.Error("duplicate email is not explained")
	}

	admin.want(303, "/admin/keys?ok=saved", "POST", "/admin/keys", url.Values{"name": {"main"}, "action": {"generate"}})
	k := new(SSHKey)
	if err := a.db.NewSelect().Model(k).Scan(t.Context()); err != nil {
		t.Fatal(err)
	}
	if signer, err := a.signer(k); err != nil || marshalKey(signer.PublicKey()) != k.PublicKey {
		t.Errorf("key does not survive storage: %v", err)
	}
	if strings.Contains(string(k.PrivateKeyEnc), "PRIVATE KEY") {
		t.Error("private key is stored in the clear")
	}

	host := url.Values{"name": {"web1"}, "address": {"192.0.2.1"}, "port": {"22"}, "ssh_key_id": {"1"}}
	admin.want(303, "/admin/hosts/1?ok=saved", "POST", "/admin/hosts/new", host)
	trust := url.Values{"host_key": {k.PublicKey}, "address": {"192.0.2.1"}, "port": {"22"}}
	admin.want(303, "/admin/hosts/1?ok=trusted", "POST", "/admin/hosts/1/trust", trust)
	hostKey := func() string {
		h := new(Host)
		if err := a.db.NewSelect().Model(h).Where("id = 1").Scan(t.Context()); err != nil {
			t.Fatal(err)
		}
		return h.Name + "|" + h.HostKey
	}
	host.Set("name", "renamed")
	admin.want(303, "/admin/hosts/1?ok=saved", "POST", "/admin/hosts/1", host)
	if got := hostKey(); got != "renamed|"+k.PublicKey {
		t.Errorf("renaming: %s", got)
	}
	host.Set("address", "192.0.2.2")
	admin.want(303, "/admin/hosts/1?ok=saved", "POST", "/admin/hosts/1", host)
	if got := hostKey(); got != "renamed|" {
		t.Errorf("a new address must be confirmed again: %s", got)
	}
	admin.want(422, "", "POST", "/admin/hosts/1/trust", trust)
	admin.want(422, "", "POST", "/admin/keys/1/delete", nil)

	command := url.Values{"name": {"Tail"}, "template": {"tail -n {n} {file}"}, "ssh_user": {"root"}, "timeout_seconds": {"5"},
		"p_name": {"n", "file"}, "p_label": {"Lines", ""}, "p_hint": {"", ""}, "p_type": {"number", "choice"}, "p_value": {"", ""},
		"p_choices": {"", "/a b\r\n\r\n/c"}, "p_min": {"1", ""}, "p_max": {"9", ""}, "p_pattern": {"", ""}, "p_dash": {"refuse", "refuse"}}
	if body := admin.want(200, "", "POST", "/admin/commands/new/preview", command); body != "tail -n '1' '/a b'" {
		t.Errorf("preview: %s", body)
	}
	admin.want(303, "/admin/commands?ok=saved", "POST", "/admin/commands/new", command)
	admin.want(200, "", "GET", "/admin/commands/1", nil)
	command.Set("template", "tail '{n}' {file}")
	admin.want(422, "", "POST", "/admin/commands/1", command)

	group := url.Values{"name": {"Team"}, "users": {"1"}, "commands": {"1"}, "hosts": {"1"}}
	admin.want(303, "/admin/groups?ok=saved", "POST", "/admin/groups/new", group)
	group.Del("hosts")
	admin.want(303, "/admin/groups?ok=saved", "POST", "/admin/groups/1", group)
	n, err := a.db.NewSelect().Table("group_users").Count(t.Context())
	m, err2 := a.db.NewSelect().Table("group_hosts").Count(t.Context())
	if n != 1 || m != 0 || err != nil || err2 != nil {
		t.Errorf("group links: %d users, %d hosts, %v %v", n, m, err, err2)
	}
	admin.want(303, "/admin/server-groups?ok=saved", "POST", "/admin/server-groups/new", url.Values{"name": {"Web"}, "hosts": {"1"}})
	group.Set("server_groups", "1")
	admin.want(303, "/admin/groups?ok=saved", "POST", "/admin/groups/1", group)
	reach := func(want int) {
		t.Helper()
		if hosts, err := a.allowedHosts(t.Context(), 1, 1); len(hosts) != want || err != nil {
			t.Errorf("user reaches %d hosts, want %d (%v)", len(hosts), want, err)
		}
	}
	reach(1)
	admin.want(303, "/admin/server-groups?ok=saved", "POST", "/admin/server-groups/1", url.Values{"name": {"Web"}})
	reach(0)
	admin.want(303, "/admin/server-groups?ok=saved", "POST", "/admin/server-groups/1", url.Values{"name": {"Web"}, "hosts": {"1"}})
	group.Set("hosts", "1")
	admin.want(303, "/admin/groups?ok=saved", "POST", "/admin/groups/1", group)
	reach(1) // both ways at once is still one host
	if body := support.want(200, "", "GET", "/commands/1", nil); !strings.Contains(body, `data-hosts="1">Web<`) {
		t.Error("the server group is missing from the run form")
	}
	for _, p := range []string{"server-groups", "server-groups/1", "server-groups/new", "users", "users/1", "users/new", "groups", "groups/1", "groups/new", "keys", "hosts", "hosts/1", "hosts/new", "commands", "commands/new"} {
		admin.want(200, "", "GET", "/admin/"+p, nil)
	}
	admin.want(404, "", "GET", "/admin/hosts/99", nil)
	group.Del("hosts")
	admin.want(303, "/admin/groups?ok=saved", "POST", "/admin/groups/1", group)
	admin.want(303, "/admin/server-groups?ok=deleted", "POST", "/admin/server-groups/1/delete", nil)
	reach(0)
	admin.want(303, "/admin/hosts?ok=deleted", "POST", "/admin/hosts/1/delete", nil)
	admin.want(303, "/admin/keys?ok=deleted", "POST", "/admin/keys/1/delete", nil)

	admin.want(200, "", "POST", "/admin/users/1/password", nil)
	support.want(303, "/login", "GET", "/", nil)
}

func TestImportKey(t *testing.T) {
	private := generateKey()
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	for _, tc := range []struct {
		text, passphrase string
		ok               bool
	}{
		{string(pem.EncodeToMemory(locked)), "secret", true},
		{string(pem.EncodeToMemory(locked)), "wrong", false},
		{string(pem.EncodeToMemory(locked)), "", false},
		{"  " + strings.ReplaceAll(pkcs8, "\n", "\r\n"), "", true},
		{"nonsense", "", false},
	} {
		key, err := importKey(tc.text, tc.passphrase)
		if (err == nil) != tc.ok {
			t.Errorf("import: %v, want ok=%v", err, tc.ok)
		}
		if err == nil {
			if err := (&app{master: testMaster(t)}).setPrivateKey(new(SSHKey), key); err != nil {
				t.Error(err)
			}
		}
	}
}
