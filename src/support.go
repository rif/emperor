package main

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/uptrace/bun"
)

const historyPage = 50

func (r *Run) count(status string) (n int) {
	for _, h := range r.Hosts {
		if h.Status == status {
			n++
		}
	}
	return n
}

func (r *Run) Running() bool { return r.count("running") > 0 }

// Outcome sums up all hosts: the tag to show and its text.
func (r *Run) Outcome() [2]string {
	running, ok, all := r.count("running"), r.count("ok"), len(r.Hosts)
	switch {
	case running > 0:
		return [2]string{"busy", fmt.Sprintf("Running, %d of %d finished", all-running, all)}
	case ok == all:
		return [2]string{"ok", "Done"}
	case all == 1:
		return r.Hosts[0].Outcome()
	}
	return [2]string{"bad", fmt.Sprintf("Problems on %d of %d hosts", all-ok, all)}
}

func (h *RunHost) Outcome() [2]string {
	switch h.Status {
	case "running":
		return [2]string{"busy", "Running"}
	case "ok":
		return [2]string{"ok", "Done"}
	case "failed":
		return [2]string{"bad", fmt.Sprintf("Finished with error code %d", *h.ExitCode)}
	case "timeout":
		return [2]string{"warn", "Took too long"}
	case "interrupted":
		return [2]string{"warn", "Interrupted"}
	}
	return [2]string{"bad", "Could not run"}
}

func (a *app) home(w http.ResponseWriter, r *http.Request, u *User) error {
	var commands []*Command
	err := a.db.NewSelect().Model(&commands).
		Where(`EXISTS (SELECT FROM group_commands gc JOIN group_users gu USING (group_id) JOIN group_all_hosts gh USING (group_id)
			WHERE gc.command_id = ?TableAlias.id AND gu.user_id = ?)`, u.ID).
		Order("name").Scan(r.Context())
	if err != nil {
		return err
	}
	return a.render(w, r, http.StatusOK, "home.html", page{Title: "Commands", User: u, Data: commands})
}

// hostShortcut ticks all hosts of a server group that the user may use.
type hostShortcut struct {
	Name  string
	Hosts string // ids, separated by spaces
}

type runForm struct {
	*Command
	Hosts        []option
	ServerGroups []hostShortcut
	Values       map[string]string
}

func (a *app) showRunForm(w http.ResponseWriter, r *http.Request, u *User, id int64, p page) error {
	hosts, err := a.allowedHosts(r.Context(), u.ID, id)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return httpError(http.StatusNotFound)
	}
	form := runForm{Command: new(Command), Values: map[string]string{}}
	if err := a.db.NewSelect().Model(form.Command).Where("id = ?", id).Scan(r.Context()); err != nil {
		return err
	}
	ids := []int64{}
	for _, h := range hosts {
		ids = append(ids, h.ID)
		// A single host is chosen already.
		checked := len(hosts) == 1 || slices.Contains(r.PostForm["host"], strconv.FormatInt(h.ID, 10))
		form.Hosts = append(form.Hosts, option{ID: h.ID, Name: h.Name, Checked: checked})
	}
	err = a.db.NewSelect().TableExpr("server_groups AS g").Join("JOIN server_group_hosts AS h ON h.server_group_id = g.id").
		ColumnExpr("g.name, string_agg(h.host_id::text, ' ') AS hosts").Where("h.host_id IN (?)", bun.In(ids)).
		GroupExpr("g.id").Order("g.name").Scan(r.Context(), &form.ServerGroups)
	if err != nil {
		return err
	}
	for _, param := range form.Params {
		form.Values[param.Name] = r.PostForm.Get("v_" + param.Name)
	}
	p.Title, p.User, p.Data = form.Name, u, form
	return a.render(w, r, p.status(), "run_form.html", p)
}

func (a *app) runPage(w http.ResponseWriter, r *http.Request, u *User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return a.showRunForm(w, r, u, id, page{})
}

func (a *app) runCommand(w http.ResponseWriter, r *http.Request, u *User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if err := r.ParseForm(); err != nil {
		return httpError(http.StatusBadRequest)
	}
	var hosts []int64
	for _, v := range r.PostForm["host"] {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return httpError(http.StatusBadRequest)
		}
		hosts = append(hosts, n)
	}
	run, err := a.startRun(r.Context(), u, id, hosts, func(name string) string { return r.PostForm.Get("v_" + name) })
	if msg, ok := err.(userError); ok {
		return a.showRunForm(w, r, u, id, page{Error: string(msg)})
	}
	if err != nil {
		return err
	}
	http.Redirect(w, r, fmt.Sprintf("/runs/%d", run.ID), http.StatusSeeOther)
	return nil
}

// visibleRuns limits a query to the user's own runs, except for admins.
func visibleRuns(u *User) func(*bun.SelectQuery) *bun.SelectQuery {
	return func(q *bun.SelectQuery) *bun.SelectQuery {
		if u.IsAdmin {
			return q
		}
		return q.Where("?TableAlias.user_id = ?", u.ID)
	}
}

// resultPage shows a run; the /results variant is only the part that changes while it runs.
func (a *app) resultPage(part string) userHandler {
	return func(w http.ResponseWriter, r *http.Request, u *User) error {
		id, err := pathID(r)
		if err != nil {
			return err
		}
		run := new(Run)
		err = a.db.NewSelect().Model(run).Relation("User").
			Relation("Hosts", func(q *bun.SelectQuery) *bun.SelectQuery { return q.Order("id") }).
			Where("?TableAlias.id = ?", id).Apply(visibleRuns(u)).Scan(r.Context())
		if err != nil {
			return err
		}
		hosts, err := a.allowedHosts(r.Context(), u.ID, run.CommandID)
		if err != nil {
			return err
		}
		run.CanRepeat = len(hosts) > 0
		return a.render(w, r, http.StatusOK, "run.html", page{Title: run.CommandName, User: u, Data: run, Part: part})
	}
}

func (a *app) historyPage(w http.ResponseWriter, r *http.Request, u *User) error {
	var runs []*Run
	q := a.db.NewSelect().Model(&runs).Relation("User").
		Relation("Hosts", func(q *bun.SelectQuery) *bun.SelectQuery { return q.ExcludeColumn("output").Order("id") }).
		Apply(visibleRuns(u)).OrderExpr("?TableAlias.id DESC").Limit(historyPage + 1)
	if before, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil {
		q = q.Where("?TableAlias.id < ?", before)
	}
	if err := q.Scan(r.Context()); err != nil {
		return err
	}
	data := struct {
		Runs  []*Run
		Older int64
	}{Runs: runs}
	if len(runs) > historyPage {
		data.Runs = runs[:historyPage]
		data.Older = data.Runs[historyPage-1].ID
	}
	return a.render(w, r, http.StatusOK, "history.html", page{Title: "History", User: u, Data: data})
}
