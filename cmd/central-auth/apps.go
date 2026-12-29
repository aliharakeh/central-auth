package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"central-auth/internal/apply"
	"central-auth/internal/config"
	"central-auth/internal/store"
)

// These commands do what the dashboard does with apps, roles and people, for
// scripts and AI agents. The running service notices the changes by itself.

const actor = "(command line)"

// Changed in tests.
var (
	stdin      io.Reader = os.Stdin
	stdout     io.Writer = os.Stdout
	statusFile           = apply.StatusFile
	nginxWait            = 20 * time.Second
)

func say(format string, a ...any) { fmt.Fprintf(stdout, format+"\n", a...) }

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err == nil {
		say("%s", b)
	}
	return err
}

func table(rows [][]string) error {
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		fmt.Fprintln(w, strings.Join(r, "\t"))
	}
	return w.Flush()
}

func readManifest(file string) (*config.Manifest, error) {
	r := stdin
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	m, err := config.ReadManifest(r)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return m, nil
}

// fits puts the app of a manifest among the others and checks everything.
func fits(cfg *config.Config, m *config.Manifest, extras []string) (*config.Config, error) {
	if err := m.CheckRoles(append(m.ExtraNames(), extras...)); err != nil {
		return nil, err
	}
	if a := cfg.App(m.Key); a != nil && !a.Managed {
		return nil, fmt.Errorf("%q is in the config file, so it can only be changed there. To manage it here, remove it from the file first, see the central-auth-operate skill", m.Key)
	}
	apps := slices.DeleteFunc(cfg.Managed(), func(a config.App) bool { return a.Key == m.Key })
	i := slices.IndexFunc(cfg.Managed(), func(a config.App) bool { return a.Key == m.Key })
	if i < 0 {
		i = len(apps)
	}
	next, err := cfg.WithManaged(slices.Insert(apps, i, m.App))
	if err != nil {
		return nil, err
	}
	m.App = *next.App(m.Key) // with defaults
	return next, nil
}

// offline runs the commands that change nothing and need no server. cfg is nil
// if there is none on this machine.
func offline(cfg *config.Config, cmd string, args []string) error {
	m, err := readManifest(args[0])
	if err != nil {
		return err
	}
	if cfg == nil {
		cfg, err = config.Standalone(m.App)
		fmt.Fprintln(os.Stderr, "Note: no server configuration here, so clashes with other apps are not checked.")
	}
	if err != nil {
		return err
	}
	if _, err := fits(cfg, m, nil); err != nil {
		return err
	}
	if cmd == "app check" {
		say("%s is valid.", m.Key)
		return nil
	}
	return routes(m.App, args[1:])
}

// routes shows who gets in. With a list of requests it answers for each, and
// compares with the expected result behind it, if there is one.
func routes(a config.App, args []string) error {
	if len(args) == 0 {
		rows := [][]string{{"METHOD", "PATH", "WHO"}}
		line := func(path, need string) {
			var named []string
			for _, entry := range strings.Fields(need) {
				methods, who, ok := strings.Cut(entry, ":")
				if !ok {
					methods, who = "all", entry
					if len(named) > 0 {
						methods = "others"
					}
				}
				named = append(named, methods)
				rows = append(rows, []string{methods, path, config.WhoOf(who)})
			}
		}
		for _, l := range a.Locations() {
			path := l.Path
			if !l.Exact {
				path += "*"
			}
			line(path, l.Need)
		}
		who := config.NeedAny
		if a.DenyUnlisted {
			who = a.Default()
		}
		line("everything else", who)
		return table(rows)
	}

	r := stdin
	if args[0] != "-" {
		f, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	rows, wrong, count := [][]string{}, 0, 0
	for s, n := bufio.NewScanner(r), 1; ; n++ {
		if !s.Scan() {
			if err := s.Err(); err != nil {
				return err
			}
			break
		}
		words := strings.Fields(s.Text())
		if len(words) == 0 || strings.HasPrefix(words[0], "#") {
			continue
		}
		if len(words) < 2 || len(words) > 3 || !slices.Contains(config.Methods, words[0]) || !strings.HasPrefix(words[1], "/") {
			return fmt.Errorf("line %d: write METHOD /path, and optionally who should get in, such as: GET /api/items app-guest", n)
		}
		if strings.ContainsAny(words[1], "?%#;\\") || strings.Contains(words[1], "//") || strings.Contains(words[1]+"/", "/../") || strings.Contains(words[1]+"/", "/./") {
			return fmt.Errorf("line %d: write the plain path, without a query or encoded characters", n)
		}
		who, row := a.Who(words[0], words[1]), []string{words[0], words[1]}
		row = append(row, who)
		count++
		if len(words) == 3 {
			row = append(row, "ok")
			if want := words[2]; want != who && config.WhoOf(want) != who {
				row[3] = "WRONG, expected " + want
				wrong++
			}
		}
		rows = append(rows, row)
	}
	if err := table(rows); err != nil {
		return err
	}
	if count == 0 {
		return errors.New("the list has no requests")
	}
	if wrong > 0 {
		return fmt.Errorf("%d of %d requests are open to the wrong people", wrong, count)
	}
	return nil
}

func extraRoles(st *store.Store, app string) ([]config.ExtraRole, error) {
	roles, err := st.ExtraRoles(app)
	var out []config.ExtraRole
	for _, r := range roles {
		out = append(out, config.ExtraRole{Name: r.Name, Description: r.Description})
	}
	return out, err
}

// knownApp finds an app, wherever it comes from.
func knownApp(cfg *config.Config, key string) (*config.App, error) {
	if a := cfg.App(key); a != nil {
		return a, nil
	}
	var keys []string
	for _, a := range cfg.Apps {
		keys = append(keys, a.Key)
	}
	return nil, fmt.Errorf("no app with the key %q; there are: %s", key, strings.Join(keys, ", "))
}

func manage(cfg *config.Config, st *store.Store, cmd string, args []string, flags map[string]bool) error {
	switch cmd {
	case "app list":
		return listApps(cfg, flags["json"])
	case "app show", "app routes":
		a, err := knownApp(cfg, args[0])
		if err != nil {
			return err
		}
		if cmd == "app routes" {
			return routes(*a, args[1:])
		}
		roles, err := extraRoles(st, a.Key)
		if err != nil {
			return err
		}
		return printJSON(config.Manifest{App: *a, ExtraRoles: roles})
	case "app apply":
		m, err := readManifest(args[0])
		if err != nil {
			return err
		}
		return applyApp(cfg, st, m, flags["dry-run"], flags["allow-public"])
	case "app remove":
		return removeApp(cfg, st, args[0])
	case "role add", "role remove":
		return changeRole(cfg, st, cmd, args)
	case "user list":
		return listUsers(st, flags["json"])
	case "access list":
		return listAccess(cfg, st, args[0], flags["json"])
	}
	return setAccess(cfg, st, args)
}

func listApps(cfg *config.Config, asJSON bool) error {
	type row struct {
		Key        string `json:"key"`
		Name       string `json:"name"`
		URL        string `json:"url"`
		Upstream   string `json:"upstream"`
		Changeable bool   `json:"changeable"`
	}
	list, rows := []row{}, [][]string{{"KEY", "ADDRESS", "RUNS AT", "FROM"}}
	for _, a := range cfg.Apps {
		list = append(list, row{a.Key, a.Name, cfg.AppURL(a) + "/", a.Upstream, a.Managed})
		from := "config file"
		if a.Managed {
			from = "dashboard or command"
		}
		rows = append(rows, []string{a.Key, cfg.AppURL(a) + "/", a.Upstream, from})
	}
	if asJSON {
		return printJSON(list)
	}
	return table(rows)
}

func applyApp(cfg *config.Config, st *store.Store, m *config.Manifest, dry, allowPublic bool) error {
	cfg, unlock, err := cfg.LockApps()
	if err != nil {
		return err
	}
	defer unlock()
	have, err := extraRoles(st, m.Key)
	if err != nil {
		return err
	}
	var names []string
	for _, r := range have {
		names = append(names, r.Name)
	}
	next, err := fits(cfg, m, names)
	if err != nil {
		return err
	}
	var old *config.Manifest
	if a := cfg.App(m.Key); a != nil {
		old = &config.Manifest{App: *a, ExtraRoles: have}
	}

	// Roles that the file does not name stay, because removing one takes it away from people.
	wanted := *m
	for _, r := range have {
		if !slices.Contains(m.ExtraNames(), r.Name) {
			wanted.ExtraRoles = append(slices.Clone(wanted.ExtraRoles), r)
			say("Kept the extra role %q, which is not in the file. To remove it: central-auth role remove %s %s", r.Name, m.Key, r.Name)
		}
	}
	changes, err := config.Differences(old, &wanted)
	if err != nil {
		return err
	}
	for _, line := range changes {
		say("%s", line)
	}

	var public []string
	for _, r := range m.PublicRules() {
		if old == nil || !slices.ContainsFunc(old.PublicRules(), func(o config.Rule) bool { return o.String() == r.String() }) {
			public = append(public, r.String())
		}
	}
	if len(public) > 0 {
		say("\nWARNING: open to the whole internet, without a login: %s", strings.Join(public, "; "))
	}
	if dry {
		say("\nDry run: nothing was changed.")
		return nil
	}
	if len(public) > 0 && !allowPublic {
		return errors.New("not saved: new public paths need the user's consent, then repeat this with --allow-public")
	}
	if len(changes) == 0 {
		say("No changes.")
		unlock()
		return inUse(cfg)
	}

	for _, r := range m.ExtraRoles {
		i := slices.IndexFunc(have, func(h config.ExtraRole) bool { return h.Name == r.Name })
		event, err := "role_created", error(nil)
		switch {
		case i < 0:
			err = st.CreateRole(m.Key, r.Name, r.Description)
		case have[i].Description != r.Description:
			event, err = "role_described", st.DescribeRole(m.Key, r.Name, r.Description)
		default:
			continue
		}
		if err = errors.Join(err, st.Audit(actor, event, m.Key+":"+r.Name, "", "")); err != nil {
			return fmt.Errorf("role %s: %w", r.Name, err)
		}
	}
	if err := next.SaveManaged(); err != nil {
		return err
	}
	event, detail := "app_added", next.AppURL(m.App)+" -> "+m.Upstream
	if old != nil {
		event = "app_changed"
	}
	for _, r := range m.PublicRules() {
		detail += ", " + r.String()
	}
	if err := st.Audit(actor, event, m.Key, "", detail); err != nil {
		return err
	}
	say("\nSaved. Address: %s/", next.AppURL(m.App))
	unlock() // the dashboard need not wait for NGINX
	return inUse(next)
}

func removeApp(cfg *config.Config, st *store.Store, key string) error {
	cfg, unlock, err := cfg.LockApps()
	if err != nil {
		return err
	}
	defer unlock()
	a, err := knownApp(cfg, key)
	if err != nil {
		return err
	}
	if !a.Managed {
		return fmt.Errorf("%q is in the config file, so it can only be removed there", key)
	}
	next, err := cfg.WithManaged(slices.DeleteFunc(cfg.Managed(), func(b config.App) bool { return b.Key == key }))
	if err != nil {
		return err
	}
	if err := errors.Join(next.SaveManaged(), st.Audit(actor, "app_removed", key, "", "")); err != nil {
		return err
	}
	say("Removed %s. Its roles and people are kept in case it is added again.", key)
	unlock()
	return inUse(next)
}

// inUse waits until the service and NGINX work with the saved apps.
func inUse(cfg *config.Config) error {
	if err := serviceKnows(cfg); err != nil {
		return err
	}
	return nginxKnows(cfg)
}

func serviceKnows(cfg *config.Config) error {
	network, addr := "tcp", cfg.VerifyListen
	if p, ok := strings.CutPrefix(addr, "unix:"); ok {
		network, addr = "unix", p
	}
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		res, err := client.Get("http://central-auth/apps-version")
		if err != nil {
			say("Note: the service does not answer. It uses the change once it runs.")
			return nil
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 1000))
		res.Body.Close()
		if err == nil && res.StatusCode == http.StatusOK && string(b) == cfg.AppsHash {
			return nil
		}
		if res.StatusCode == http.StatusNotFound {
			return errors.New("saved, but an older version of the service is running; run: sudo systemctl restart central-auth")
		}
		if time.Now().After(end) {
			return errors.New("saved, but the service does not use it; see: sudo journalctl -u central-auth -n 20")
		}
	}
}

// nginxKnows waits until "central-auth apply" has put the saved apps into NGINX.
func nginxKnows(cfg *config.Config) error {
	if cfg.DevHTTP || cfg.AppsHash == "" {
		return nil
	}
	for end := time.Now().Add(nginxWait); ; time.Sleep(200 * time.Millisecond) {
		st, err := apply.ReadStatus(statusFile)
		if err == nil && st.Hash == cfg.AppsHash {
			if st.Error != "" {
				return fmt.Errorf("saved, but NGINX did not accept it and keeps the version before: %s", st.Error)
			}
			say("The service and NGINX use it.")
			for _, n := range st.Notes {
				say("Note: %s", n)
			}
			return nil
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) || time.Now().After(end) {
			return errors.New("saved, but NGINX does not know it yet; run: sudo central-auth apply")
		}
	}
}

func changeRole(cfg *config.Config, st *store.Store, cmd string, args []string) error {
	a, err := knownApp(cfg, args[0])
	if err != nil {
		return err
	}
	name, event := args[1], "role_created"
	if cmd == "role add" {
		if !config.NameRE.MatchString(name) {
			return fmt.Errorf("%q: use lowercase letters, digits and dashes", name)
		}
		err = st.CreateRole(a.Key, name, config.Clip(strings.Join(args[2:], " ")))
	} else {
		for _, r := range a.Rules {
			if slices.Contains(r.Roles, name) {
				return fmt.Errorf("the rule %q still names this role; change the rule first", r)
			}
		}
		event, err = "role_deleted", st.DeleteRole(a.Key, name)
	}
	if err != nil {
		return fmt.Errorf("role %s: %w", name, err)
	}
	say("Done.")
	return st.Audit(actor, event, a.Key+":"+name, "", "")
}

func listUsers(st *store.Store, asJSON bool) error {
	users, err := st.Users("")
	if err != nil {
		return err
	}
	type row struct {
		Username string `json:"username"`
		Role     string `json:"role"`
		Disabled bool   `json:"disabled"`
	}
	list, rows := []row{}, [][]string{{"USER", "ROLE", "STATE"}}
	for _, u := range users {
		list = append(list, row{u.Username, u.Role, u.Disabled})
		state := "active"
		if u.Disabled {
			state = "disabled"
		}
		rows = append(rows, []string{u.Username, u.Role, state})
	}
	if asJSON {
		return printJSON(list)
	}
	return table(rows)
}

func listAccess(cfg *config.Config, st *store.Store, key string, asJSON bool) error {
	if _, err := knownApp(cfg, key); err != nil {
		return err
	}
	users, err := st.Users("")
	if err != nil {
		return err
	}
	type row struct {
		Username string   `json:"username"`
		Roles    []string `json:"roles"`
		Super    bool     `json:"super_admin"`
	}
	list, rows := []row{}, [][]string{{"USER", "ROLES", ""}}
	for _, u := range users {
		a, err := st.Access(u.ID, key)
		if err != nil {
			return err
		}
		if u.Disabled || !a.Allowed() {
			continue
		}
		list = append(list, row{u.Username, a.Roles(), u.SuperAdmin()})
		why := ""
		if u.SuperAdmin() {
			why = "(super admin)"
		}
		rows = append(rows, []string{u.Username, strings.Join(a.Roles(), ","), why})
	}
	if asJSON {
		return printJSON(list)
	}
	return table(rows)
}

// setAccess replaces what one user has in one app. "none" takes it all away.
func setAccess(cfg *config.Config, st *store.Store, args []string) error {
	name, key, roles := store.NormalizeUsername(args[0]), args[1], strings.Split(args[2], ",")
	if _, err := knownApp(cfg, key); err != nil {
		return err
	}
	u, err := st.UserByName(name)
	if err != nil {
		return fmt.Errorf("user %s: %w", name, err)
	}
	var g store.Grant
	if args[2] != "none" {
		for _, r := range roles {
			switch {
			case r == store.AppAdmin || r == store.AppGuest:
				if g.Role != "" {
					return errors.New("give either app-guest or app-admin, not both")
				}
				g.Role = r
			case r != "":
				g.Extra = append(g.Extra, r)
			}
		}
		if g.Role == "" {
			return errors.New("name app-guest or app-admin, then any extra roles: app-guest,report-editor. Or none")
		}
	}
	if err := st.SetAppRoles(u.ID, map[string]store.Grant{key: g}); errors.Is(err, store.ErrInvalid) {
		return fmt.Errorf("%s does not have all of these roles; see: central-auth app show %s", key, key)
	} else if err != nil {
		return err
	}
	say("%s in %s: %s", u.Username, key, g)
	return st.Audit(actor, "roles_changed", u.Username, "", key+" now: "+g.String())
}
