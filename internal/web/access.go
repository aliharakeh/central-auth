package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"central-auth/internal/config"
	"central-auth/internal/store"
)

// pageSize keeps every list short. The rest is one click or a search away.
const pageSize = 25

type pager struct {
	From, To, Total int
	Prev, Next      string
}

// paginate cuts out the page that the address asks for.
func paginate[T any](r *http.Request, all []T, size int) ([]T, pager) {
	n, _ := strconv.Atoi(r.URL.Query().Get("page"))
	n = max(1, min(n, (len(all)+size-1)/size))
	from, to := (n-1)*size, min(n*size, len(all))
	p := pager{From: from + 1, To: to, Total: len(all)}
	link := func(n int) string {
		q := r.URL.Query()
		q.Del("ok")
		q.Set("page", strconv.Itoa(n))
		return r.URL.Path + "?" + q.Encode()
	}
	if n > 1 {
		p.Prev = link(n - 1)
	}
	if to < len(all) {
		p.Next = link(n + 1)
	}
	return all[from:to], p
}

// directory is everyone, every app and what connects them, for display only.
// Decisions about access always read the database through store.Access.
type directory struct {
	apps   []config.App
	users  []store.User
	grants map[int64]map[string]store.Grant
}

func (s *Server) directory() (*directory, error) {
	users, err1 := s.st.Users("")
	grants, err2 := s.st.Grants()
	return &directory{s.cfg().Apps, users, grants}, errors.Join(err1, err2)
}

// cell is one user in one app.
type cell struct {
	App config.App
	store.Access
}

func (d *directory) cell(u store.User, app config.App) cell {
	g := d.grants[u.ID][app.Key]
	return cell{app, store.Access{Global: u.Role, InApp: g.Role, Extra: g.Extra}}
}

// reach lists the apps a user can open.
func (d *directory) reach(u store.User) []cell {
	var out []cell
	for _, a := range d.apps {
		if c := d.cell(u, a); c.Allowed() {
			out = append(out, c)
		}
	}
	return out
}

// members counts the active users who can open an app, and those among them
// who were let in, rather than being a super admin.
func (d *directory) members(app config.App) (all, given int) {
	for _, u := range d.users {
		if c := d.cell(u, app); !u.Disabled && c.Allowed() {
			all++
			if !u.SuperAdmin() {
				given++
			}
		}
	}
	return all, given
}

func (d *directory) app(key string) *config.App {
	if i := slices.IndexFunc(d.apps, func(a config.App) bool { return a.Key == key }); i >= 0 {
		return &d.apps[i]
	}
	return nil
}

// holds reports whether the user has the role, in one app or in any.
func (d *directory) holds(u store.User, role, app string) bool {
	return u.Role == role || slices.ContainsFunc(d.apps, func(a config.App) bool {
		g := d.grants[u.ID][a.Key]
		return (app == "" || a.Key == app) && (g.Role == role || slices.Contains(g.Extra, role))
	})
}

type accessRow struct {
	store.User
	Cells []cell
}

// adminAccess shows users against apps. Every cell leads to the page that
// changes it.
func (s *Server) adminAccess(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	d, err := s.directory()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	v := r.URL.Query()
	q, role, app := store.NormalizeUsername(v.Get("q")), v.Get("role"), d.app(v.Get("app"))
	shown, key := d.apps, ""
	if app != nil {
		shown, key = []config.App{*app}, app.Key
	}
	extra, err := s.st.ExtraRoles("")
	if err != nil {
		s.internal(w, r, err)
		return
	}
	// An extra role is written with its app, as "reports:auditor".
	name, in := role, key
	if a, n, ok := strings.Cut(role, ":"); ok {
		name, in = n, a
	}
	byRole := role != "" && role != "any" && role != "none"
	var users []store.User
	for _, u := range d.users {
		open := slices.ContainsFunc(shown, func(a config.App) bool { return d.cell(u, a).Allowed() })
		if !strings.Contains(u.Username, q) || role == "none" && open || role == "any" && !open || byRole && (key != "" && in != key || !d.holds(u, name, in)) {
			continue
		}
		users = append(users, u)
	}
	users, pages := paginate(r, users, pageSize)
	rows := make([]accessRow, len(users))
	for i, u := range users {
		rows[i].User = u
		for _, a := range shown {
			rows[i].Cells = append(rows[i].Cells, d.cell(u, a))
		}
	}
	v.Del("ok")
	s.adminPage(w, r, sess, "admin_access", "Access", "access", map[string]any{"Rows": rows, "Shown": shown, "Apps": d.apps,
		"Roles": store.Roles, "Extra": extra, "Query": q, "App": key, "Role": role, "Pages": pages,
		"Filtered": q != "" || key != "" || role != "", "Here": r.URL.Path + "?" + v.Encode()}, nil)
}

// next returns the dashboard page a form wants to go back to, or fallback,
// with a notice for it.
func next(r *http.Request, fallback, ok string) string {
	to := r.PostFormValue("next")
	if !strings.HasPrefix(to, "/admin/") || safeNext(to) != to || strings.Contains(to, "..") {
		to = fallback
	}
	u, err := url.Parse(to)
	if err != nil {
		return fallback
	}
	q := u.Query()
	q.Set("ok", ok)
	u.RawQuery = q.Encode()
	return u.String()
}
