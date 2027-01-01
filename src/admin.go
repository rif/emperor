package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/uptrace/bun"
	"golang.org/x/crypto/ssh"
)

// Group lets its users run its commands on its hosts.
type Group struct {
	bun.BaseModel `bun:"table:groups"`

	ID          int64 `bun:",pk,autoincrement"`
	Name        string
	Description string
	Users       int `bun:",scanonly"`
	Commands    int `bun:",scanonly"`
	Hosts       int `bun:",scanonly"`
}

// ServerGroup is a named set of hosts.
type ServerGroup struct {
	bun.BaseModel `bun:"table:server_groups"`

	ID          int64 `bun:",pk,autoincrement"`
	Name        string
	Description string
	Hosts       int `bun:",scanonly"`
}

func (a *app) adminRoutes(mux *http.ServeMux) {
	for pattern, h := range map[string]userHandler{
		"GET /admin/users":                      a.usersPage,
		"GET /admin/users/{id}":                 a.userPage,
		"POST /admin/users/{id}":                a.saveUser,
		"POST /admin/users/{id}/password":       a.resetPassword,
		"GET /admin/groups":                     a.groupsPage,
		"GET /admin/groups/{id}":                a.groupPage,
		"POST /admin/groups/{id}":               a.saveGroup,
		"POST /admin/groups/{id}/delete":        a.remove((*Group)(nil), "/admin/groups"),
		"GET /admin/server-groups":              a.serverGroupsPage,
		"GET /admin/server-groups/{id}":         a.serverGroupPage,
		"POST /admin/server-groups/{id}":        a.saveServerGroup,
		"POST /admin/server-groups/{id}/delete": a.remove((*ServerGroup)(nil), "/admin/server-groups"),
		"GET /admin/keys":                       a.keysPage,
		"POST /admin/keys":                      a.addKey,
		"POST /admin/keys/{id}/delete":          a.remove((*SSHKey)(nil), "/admin/keys"),
		"GET /admin/hosts":                      a.hostsPage,
		"GET /admin/hosts/{id}":                 a.hostPage,
		"POST /admin/hosts/{id}":                a.saveHost,
		"POST /admin/hosts/{id}/scan":           a.scanHost,
		"POST /admin/hosts/{id}/trust":          a.trustHost,
		"POST /admin/hosts/{id}/test":           a.testHost,
		"POST /admin/hosts/{id}/delete":         a.remove((*Host)(nil), "/admin/hosts"),
		"GET /admin/commands":                   a.commandsPage,
		"GET /admin/commands/{id}":              a.commandPage,
		"POST /admin/commands/{id}":             a.saveCommand,
		"POST /admin/commands/{id}/preview":     a.previewCommand,
		"POST /admin/commands/{id}/delete":      a.remove((*Command)(nil), "/admin/commands"),
	} {
		mux.HandleFunc(pattern, a.admin(h))
	}
}

// pathID reads {id}; "new" is 0.
func pathID(r *http.Request) (int64, error) {
	if r.PathValue("id") == "new" {
		return 0, nil
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0, httpError(http.StatusNotFound)
	}
	return id, nil
}

// load reads the {id} row into model, which stays empty for "new".
func (a *app) load(r *http.Request, model any, relations ...string) error {
	id, err := pathID(r)
	if err != nil || id == 0 {
		return err
	}
	q := a.db.NewSelect().Model(model).Where("?TableAlias.id = ?", id)
	for _, rel := range relations {
		q = q.Relation(rel)
	}
	return q.Scan(r.Context())
}

// save inserts the row when id is 0, and otherwise updates the given columns.
func save(ctx context.Context, db bun.IDB, model any, id int64, columns ...string) error {
	if id == 0 {
		_, err := db.NewInsert().Model(model).Exec(ctx)
		return err
	}
	res, err := db.NewUpdate().Model(model).Column(columns...).WherePK().Exec(ctx)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return httpError(http.StatusNotFound)
	}
	return nil
}

func (a *app) remove(model any, back string) userHandler {
	return func(w http.ResponseWriter, r *http.Request, u *User) error {
		id, err := pathID(r)
		if err != nil {
			return err
		}
		if _, err := a.db.NewDelete().Model(model).Where("id = ?", id).Exec(r.Context()); err != nil {
			return dbMessage(err)
		}
		http.Redirect(w, r, back+"?ok=deleted", http.StatusSeeOther)
		return nil
	}
}

// finish redirects after a successful save, or shows the form again with what is wrong.
func (a *app) finish(w http.ResponseWriter, r *http.Request, err error, to string, again func(page) error) error {
	if err == nil {
		http.Redirect(w, r, to+"?ok=saved", http.StatusSeeOther)
		return nil
	}
	var msg userError
	if errors.As(dbMessage(err), &msg) {
		return again(page{Error: string(msg)})
	}
	return err
}

func titled(kind, name string, id int64) string {
	if id == 0 {
		return "New " + kind
	}
	return name
}

// --- users

func (a *app) usersPage(w http.ResponseWriter, r *http.Request, u *User) error {
	var users []*User
	if err := a.db.NewSelect().Model(&users).OrderExpr("disabled, name").Scan(r.Context()); err != nil {
		return err
	}
	return a.render(w, r, http.StatusOK, "users.html", page{Title: "Users", User: u, Data: users})
}

func (a *app) showUser(w http.ResponseWriter, r *http.Request, u, edit *User, p page) error {
	p.User, p.Data, p.Title = u, edit, titled("user", edit.Name, edit.ID)
	return a.render(w, r, p.status(), "user.html", p)
}

func (a *app) userPage(w http.ResponseWriter, r *http.Request, u *User) error {
	edit := new(User)
	if err := a.load(r, edit); err != nil {
		return err
	}
	return a.showUser(w, r, u, edit, page{})
}

func (a *app) showPassword(w http.ResponseWriter, r *http.Request, u, edit *User, password string) error {
	return a.render(w, r, http.StatusOK, "user_password.html",
		page{Title: "Temporary password", User: u, Data: map[string]string{"Email": edit.Email, "Name": edit.Name, "Password": password}})
}

func (a *app) saveUser(w http.ResponseWriter, r *http.Request, u *User) error {
	edit := new(User)
	if err := a.load(r, edit); err != nil {
		return err
	}
	edit.Name, edit.Email = r.PostFormValue("name"), r.PostFormValue("email")
	edit.IsAdmin, edit.Disabled = r.PostFormValue("is_admin") != "", r.PostFormValue("disabled") != ""
	again := func(p page) error { return a.showUser(w, r, u, edit, p) }
	if edit.ID == 0 {
		password, err := a.createUser(r.Context(), edit)
		if err != nil {
			edit.ID = 0
			return a.finish(w, r, err, "", again)
		}
		return a.showPassword(w, r, u, edit, password)
	}
	err := func() error {
		var err error
		if edit.Name, err = validName(edit.Name); err != nil {
			return err
		}
		if edit.Email, err = validEmail(edit.Email); err != nil {
			return err
		}
		// Nobody can lock themselves out, so an active admin is left (`task admin` adds one if two disable each other at once).
		if edit.ID == u.ID && (!edit.IsAdmin || edit.Disabled) {
			return userError("You can't disable yourself or give up your own admin role. Ask another admin.")
		}
		return a.db.RunInTx(r.Context(), nil, func(ctx context.Context, tx bun.Tx) error {
			if err := save(ctx, tx, edit, edit.ID, "name", "email", "is_admin", "disabled"); err != nil || !edit.Disabled {
				return err
			}
			_, err := tx.NewDelete().Model((*Session)(nil)).Where("user_id = ?", edit.ID).Exec(ctx)
			return err
		})
	}()
	return a.finish(w, r, err, "/admin/users", again)
}

func (a *app) resetPassword(w http.ResponseWriter, r *http.Request, u *User) error {
	edit := new(User)
	if err := a.load(r, edit); err != nil {
		return err
	}
	if edit.ID == 0 || edit.ID == u.ID {
		return userError("To change your own password, use the Password link in the menu.")
	}
	password := randomPassword()
	edit.PasswordHash, edit.MustChangePassword = hashPassword(password), true
	err := a.db.RunInTx(r.Context(), nil, func(ctx context.Context, tx bun.Tx) error {
		if err := save(ctx, tx, edit, edit.ID, "password_hash", "must_change_password"); err != nil {
			return err
		}
		_, err := tx.NewDelete().Model((*Session)(nil)).Where("user_id = ?", edit.ID).Exec(ctx)
		return err
	})
	if err != nil {
		return err
	}
	return a.showPassword(w, r, u, edit, password)
}

// --- groups

type option struct {
	ID      int64
	Name    string
	Checked bool
}

// link is a table that ties a group of some kind to its members.
type link struct {
	Title  string // heading of the list
	Table  string // the members; also the form field
	Column string // the member's id in Join
	Join   string
	Owner  string // the group's id in Join
	New    string // where to add the first member
}

type optionList struct {
	link
	Options []option
}

type groupForm struct {
	*Group
	Lists []*optionList
}

var (
	groupLinks = []link{
		{"Users", "users", "user_id", "group_users", "group_id", "/admin/users/new"},
		{"Commands", "commands", "command_id", "group_commands", "group_id", "/admin/commands/new"},
		{"Server groups", "server_groups", "server_group_id", "group_server_groups", "group_id", "/admin/server-groups/new"},
		{"Single hosts", "hosts", "host_id", "group_hosts", "group_id", "/admin/hosts/new"},
	}
	serverGroupHosts = link{"Hosts", "hosts", "host_id", "server_group_hosts", "server_group_id", "/admin/hosts/new"}
)

// options lists everything that can be ticked for the group with this id.
func (a *app) options(r *http.Request, l link, id int64) (*optionList, error) {
	list := &optionList{link: l}
	err := a.db.NewSelect().Table(l.Table).Column("id", "name").
		ColumnExpr("EXISTS (SELECT FROM ? WHERE ? = ? AND ? = ?.id) AS checked", bun.Ident(l.Join), bun.Ident(l.Owner), id, bun.Ident(l.Column), bun.Ident(l.Table)).
		Order("name").Scan(r.Context(), &list.Options)
	if r.Method == http.MethodPost { // keep what was ticked
		for i := range list.Options {
			o := &list.Options[i]
			o.Checked = slices.Contains(r.PostForm[l.Table], strconv.FormatInt(o.ID, 10))
		}
	}
	return list, err
}

// saveOptions replaces the group's members with what was ticked.
func saveOptions(ctx context.Context, tx bun.Tx, r *http.Request, l link, id int64) error {
	if _, err := tx.NewDelete().Table(l.Join).Where("? = ?", bun.Ident(l.Owner), id).Exec(ctx); err != nil {
		return err
	}
	ids := []int64{}
	for _, v := range r.PostForm[l.Table] {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return httpError(http.StatusBadRequest)
		}
		ids = append(ids, n)
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.NewRaw("INSERT INTO ? (?, ?) SELECT ?::bigint, id FROM ? WHERE id IN (?)",
		bun.Ident(l.Join), bun.Ident(l.Owner), bun.Ident(l.Column), id, bun.Ident(l.Table), bun.In(ids)).Exec(ctx)
	return err
}

// groupDetails reads the name and description every kind of group has.
func groupDetails(r *http.Request) (name, description string, err error) {
	description = strings.TrimSpace(r.PostFormValue("description"))
	name, err = validName(r.PostFormValue("name"))
	if err == nil && len(description) > 1000 {
		err = userError("Please keep the description under 1000 characters.")
	}
	return name, description, err
}

func (a *app) groupsPage(w http.ResponseWriter, r *http.Request, u *User) error {
	var groups []*Group
	err := a.db.NewSelect().Model(&groups).Column("*").
		ColumnExpr("(SELECT count(*) FROM group_users WHERE group_id = ?TableAlias.id) AS users").
		ColumnExpr("(SELECT count(*) FROM group_commands WHERE group_id = ?TableAlias.id) AS commands").
		ColumnExpr("(SELECT count(*) FROM group_all_hosts WHERE group_id = ?TableAlias.id) AS hosts").
		Order("name").Scan(r.Context())
	if err != nil {
		return err
	}
	return a.render(w, r, http.StatusOK, "groups.html", page{Title: "Groups", User: u, Data: groups})
}

func (a *app) showGroup(w http.ResponseWriter, r *http.Request, u *User, g *Group, p page) error {
	form := groupForm{Group: g}
	for _, l := range groupLinks {
		list, err := a.options(r, l, g.ID)
		if err != nil {
			return err
		}
		form.Lists = append(form.Lists, list)
	}
	p.User, p.Data, p.Title = u, form, titled("group", g.Name, g.ID)
	return a.render(w, r, p.status(), "group.html", p)
}

func (a *app) groupPage(w http.ResponseWriter, r *http.Request, u *User) error {
	g := new(Group)
	if err := a.load(r, g); err != nil {
		return err
	}
	return a.showGroup(w, r, u, g, page{})
}

func (a *app) saveGroup(w http.ResponseWriter, r *http.Request, u *User) error {
	g := new(Group)
	if err := a.load(r, g); err != nil {
		return err
	}
	id := g.ID
	var err error
	if g.Name, g.Description, err = groupDetails(r); err == nil {
		err = a.db.RunInTx(r.Context(), nil, func(ctx context.Context, tx bun.Tx) error {
			if err := save(ctx, tx, g, id, "name", "description"); err != nil {
				return err
			}
			for _, l := range groupLinks {
				if err := saveOptions(ctx, tx, r, l, g.ID); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err != nil {
		g.ID = id
	}
	return a.finish(w, r, err, "/admin/groups", func(p page) error { return a.showGroup(w, r, u, g, p) })
}

// --- server groups

type serverGroupForm struct {
	*ServerGroup
	List *optionList
}

func (a *app) serverGroupsPage(w http.ResponseWriter, r *http.Request, u *User) error {
	var groups []*ServerGroup
	err := a.db.NewSelect().Model(&groups).Column("*").
		ColumnExpr("(SELECT count(*) FROM server_group_hosts WHERE server_group_id = ?TableAlias.id) AS hosts").
		Order("name").Scan(r.Context())
	if err != nil {
		return err
	}
	return a.render(w, r, http.StatusOK, "server_groups.html", page{Title: "Server groups", User: u, Data: groups})
}

func (a *app) showServerGroup(w http.ResponseWriter, r *http.Request, u *User, g *ServerGroup, p page) error {
	list, err := a.options(r, serverGroupHosts, g.ID)
	if err != nil {
		return err
	}
	p.User, p.Data, p.Title = u, serverGroupForm{g, list}, titled("server group", g.Name, g.ID)
	return a.render(w, r, p.status(), "server_group.html", p)
}

func (a *app) serverGroupPage(w http.ResponseWriter, r *http.Request, u *User) error {
	g := new(ServerGroup)
	if err := a.load(r, g); err != nil {
		return err
	}
	return a.showServerGroup(w, r, u, g, page{})
}

func (a *app) saveServerGroup(w http.ResponseWriter, r *http.Request, u *User) error {
	g := new(ServerGroup)
	if err := a.load(r, g); err != nil {
		return err
	}
	id := g.ID
	var err error
	if g.Name, g.Description, err = groupDetails(r); err == nil {
		err = a.db.RunInTx(r.Context(), nil, func(ctx context.Context, tx bun.Tx) error {
			if err := save(ctx, tx, g, id, "name", "description"); err != nil {
				return err
			}
			return saveOptions(ctx, tx, r, serverGroupHosts, g.ID)
		})
	}
	if err != nil {
		g.ID = id
	}
	return a.finish(w, r, err, "/admin/server-groups", func(p page) error { return a.showServerGroup(w, r, u, g, p) })
}

// --- SSH keys

func (a *app) showKeys(w http.ResponseWriter, r *http.Request, u *User, p page) error {
	var keys []*SSHKey
	if err := a.db.NewSelect().Model(&keys).ExcludeColumn("private_key_enc").Relation("Hosts").Order("name").Scan(r.Context()); err != nil {
		return err
	}
	p.Title, p.User, p.Data = "SSH keys", u, keys
	return a.render(w, r, p.status(), "keys.html", p)
}

func (a *app) keysPage(w http.ResponseWriter, r *http.Request, u *User) error {
	return a.showKeys(w, r, u, page{})
}

func (a *app) addKey(w http.ResponseWriter, r *http.Request, u *User) error {
	err := func() error {
		name, err := validName(r.PostFormValue("name"))
		if err != nil {
			return err
		}
		k := &SSHKey{Name: name}
		private := any(nil)
		if r.PostFormValue("action") == "import" {
			if private, err = importKey(r.PostFormValue("private_key"), r.PostFormValue("passphrase")); err != nil {
				return err
			}
		} else {
			private = generateKey()
		}
		if err := a.setPrivateKey(k, private); err != nil {
			return userError("This type of key is not supported. Please use Ed25519, ECDSA or RSA.")
		}
		_, err = a.db.NewInsert().Model(k).Exec(r.Context())
		return err
	}()
	return a.finish(w, r, err, "/admin/keys", func(p page) error { return a.showKeys(w, r, u, p) })
}

// --- hosts

var hostname = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*$`)

type hostForm struct {
	*Host
	Keys    []*SSHKey
	Scanned string // host key just read from the host
}

func (f hostForm) ScannedFingerprint() string { return fingerprint(f.Scanned) }

func (a *app) hostsPage(w http.ResponseWriter, r *http.Request, u *User) error {
	var hosts []*Host
	if err := a.db.NewSelect().Model(&hosts).Relation("SSHKey").OrderExpr("?TableAlias.name").Scan(r.Context()); err != nil {
		return err
	}
	return a.render(w, r, http.StatusOK, "hosts.html", page{Title: "Hosts", User: u, Data: hosts})
}

func (a *app) showHost(w http.ResponseWriter, r *http.Request, u *User, h *Host, scanned string, p page) error {
	form := hostForm{Host: h, Scanned: scanned}
	if err := a.db.NewSelect().Model(&form.Keys).Column("id", "name").Order("name").Scan(r.Context()); err != nil {
		return err
	}
	p.User, p.Data, p.Title = u, form, titled("host", h.Name, h.ID)
	return a.render(w, r, p.status(), "host.html", p)
}

func (a *app) hostPage(w http.ResponseWriter, r *http.Request, u *User) error {
	h := &Host{Port: 22}
	if err := a.load(r, h); err != nil {
		return err
	}
	return a.showHost(w, r, u, h, "", page{})
}

func (a *app) saveHost(w http.ResponseWriter, r *http.Request, u *User) error {
	h := new(Host)
	if err := a.load(r, h); err != nil {
		return err
	}
	id := h.ID
	h.Name, h.Address = r.PostFormValue("name"), strings.TrimSpace(r.PostFormValue("address"))
	h.Port, _ = strconv.Atoi(r.PostFormValue("port"))
	h.SSHKeyID, _ = strconv.ParseInt(r.PostFormValue("ssh_key_id"), 10, 64)
	err := func() error {
		var err error
		if h.Name, err = validName(h.Name); err != nil {
			return err
		}
		if _, ipErr := netip.ParseAddr(h.Address); ipErr != nil && (len(h.Address) > 253 || !hostname.MatchString(h.Address)) {
			return userError("Please enter a host name or IP address, such as web1.example.com.")
		}
		if h.Port < 1 || h.Port > 65535 {
			return userError("The port must be from 1 to 65535. SSH normally uses 22.")
		}
		if h.SSHKeyID == 0 {
			return userError("Please choose an SSH key.")
		}
		if id == 0 {
			return save(r.Context(), a.db, h, 0)
		}
		// A different address may be a different machine, so its identity has to be confirmed again.
		res, err := a.db.NewUpdate().Model(h).Column("name", "address", "port", "ssh_key_id").
			Set("host_key = CASE WHEN address = ? AND port = ? THEN host_key ELSE '' END", h.Address, h.Port).WherePK().Exec(r.Context())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return httpError(http.StatusNotFound)
		}
		return nil
	}()
	if err != nil {
		h.ID = id
	}
	return a.finish(w, r, err, "/admin/hosts/"+strconv.FormatInt(h.ID, 10), func(p page) error { return a.showHost(w, r, u, h, "", p) })
}

func (a *app) scanHost(w http.ResponseWriter, r *http.Request, u *User) error {
	h := new(Host)
	if err := a.load(r, h); err != nil {
		return err
	}
	key, err := scanHostKey(r.Context(), h)
	var p page
	if err != nil {
		p.Error = err.Error()
	} else if key == h.HostKey {
		p.OK = "The host still has the identity you confirmed."
		key = ""
	}
	return a.showHost(w, r, u, h, key, p)
}

func (a *app) trustHost(w http.ResponseWriter, r *http.Request, u *User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.PostFormValue("host_key")))
	if err != nil {
		return httpError(http.StatusBadRequest)
	}
	// Only if the host still has the address the key was read from.
	res, err := a.db.NewUpdate().Model((*Host)(nil)).Set("host_key = ?", marshalKey(key)).
		Where("id = ? AND address = ? AND port = ?", id, r.PostFormValue("address"), r.PostFormValue("port")).Exec(r.Context())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return userError("The host was changed meanwhile. Please read its key again.")
	}
	http.Redirect(w, r, "/admin/hosts/"+strconv.FormatInt(id, 10)+"?ok=trusted", http.StatusSeeOther)
	return nil
}

func (a *app) testHost(w http.ResponseWriter, r *http.Request, u *User) error {
	h := new(Host)
	if err := a.load(r, h, "SSHKey"); err != nil {
		return err
	}
	user := r.PostFormValue("ssh_user")
	if !sshUser.MatchString(user) {
		return a.showHost(w, r, u, h, "", page{Error: "Please enter a valid SSH user, such as root."})
	}
	client, err := a.dial(r.Context(), h, user)
	if err != nil {
		return a.showHost(w, r, u, h, "", page{Error: err.Error()})
	}
	client.Close()
	return a.showHost(w, r, u, h, "", page{OK: "Connected as " + user + "."})
}

// --- commands

func (a *app) commandsPage(w http.ResponseWriter, r *http.Request, u *User) error {
	var commands []*Command
	if err := a.db.NewSelect().Model(&commands).Order("name").Scan(r.Context()); err != nil {
		return err
	}
	return a.render(w, r, http.StatusOK, "commands.html", page{Title: "Edit commands", User: u, Data: commands})
}

func (a *app) showCommand(w http.ResponseWriter, r *http.Request, u *User, c *Command, p page) error {
	p.User, p.Data, p.Title = u, c, titled("command", c.Name, c.ID)
	return a.render(w, r, p.status(), "command.html", p)
}

func (a *app) commandPage(w http.ResponseWriter, r *http.Request, u *User) error {
	c := &Command{SSHUser: "root", TimeoutSeconds: 60}
	if err := a.load(r, c); err != nil {
		return err
	}
	return a.showCommand(w, r, u, c, page{})
}

// commandFromForm also returns what is wrong with the entries, if anything.
func commandFromForm(r *http.Request) (*Command, error) {
	if err := r.ParseForm(); err != nil {
		return nil, httpError(http.StatusBadRequest)
	}
	f := r.PostForm
	c := &Command{
		Name: f.Get("name"), Description: strings.TrimSpace(f.Get("description")),
		Template: strings.TrimSpace(f.Get("template")), SSHUser: strings.TrimSpace(f.Get("ssh_user")), Params: []Param{},
	}
	c.TimeoutSeconds, _ = strconv.Atoi(f.Get("timeout_seconds"))
	// Every parameter row sends all of these, so the lists line up.
	fields := []string{"p_name", "p_label", "p_hint", "p_type", "p_value", "p_choices", "p_min", "p_max", "p_pattern", "p_dash"}
	for _, name := range fields {
		if len(f[name]) != len(f["p_name"]) || len(f[name]) > 50 {
			return nil, httpError(http.StatusBadRequest)
		}
	}
	var numberErr error
	for i := range f["p_name"] {
		get := func(name string) string { return strings.TrimSpace(f[name][i]) }
		p := Param{Name: get("p_name"), Label: get("p_label"), Hint: get("p_hint"), Type: get("p_type")}
		switch p.Type {
		case "fixed":
			p.Value = f["p_value"][i]
		case "choice":
			for line := range strings.Lines(f["p_choices"][i]) {
				if line = strings.TrimSpace(line); line != "" {
					p.Choices = append(p.Choices, line)
				}
			}
		case "number":
			var err1, err2 error
			p.Min, err1 = strconv.ParseInt(get("p_min"), 10, 64)
			p.Max, err2 = strconv.ParseInt(get("p_max"), 10, 64)
			if err1 != nil || err2 != nil {
				p.Min, p.Max = 0, 0 // or validate would complain about their order
				numberErr = userError("Please enter the lowest and highest number for " + p.Name + ".")
			}
		case "text":
			p.Pattern, p.AllowDash = get("p_pattern"), get("p_dash") == "allow"
		}
		c.Params = append(c.Params, p)
	}
	if err := c.validate(); err != nil {
		return c, err
	}
	return c, numberErr
}

func (a *app) saveCommand(w http.ResponseWriter, r *http.Request, u *User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	c, err := commandFromForm(r)
	if c == nil {
		return err
	}
	c.ID = id
	if err == nil {
		err = save(r.Context(), a.db, c, id, "name", "description", "template", "ssh_user", "timeout_seconds", "params")
	}
	return a.finish(w, r, err, "/admin/commands", func(p page) error { return a.showCommand(w, r, u, c, p) })
}

func (a *app) previewCommand(w http.ResponseWriter, r *http.Request, u *User) error {
	c, err := commandFromForm(r)
	line := ""
	if err == nil {
		line, err = c.preview()
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		line = err.Error()
	}
	w.Write([]byte(line))
	return nil
}
