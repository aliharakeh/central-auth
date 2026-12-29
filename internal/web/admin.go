package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"central-auth/internal/config"
	"central-auth/internal/password"
	"central-auth/internal/store"
)

const (
	reauthFor = 10 * 60 // seconds
	tempFor   = 24 * time.Hour
	auditPage = 50
)

func (s *Server) adminRoutes(mux *http.ServeMux) {
	get := func(p string, h handler) { mux.HandleFunc("GET "+p, s.signedIn(s.admin(h))) }
	post := func(p string, h handler) { mux.HandleFunc("POST "+p, s.signedIn(s.admin(s.recent(h)))) }
	get("/admin", s.adminOverview)
	get("/admin/access", s.adminAccess)
	get("/admin/users", s.adminUsers)
	get("/admin/users/new", s.adminNewUser)
	post("/admin/users", s.adminCreateUser)
	get("/admin/users/{id}", s.withUser(s.adminUser))
	get("/admin/users/{id}/delete", s.withUser(s.adminDeletePage))
	get("/admin/users/{id}/add", s.withUser(s.addAppPage))
	post("/admin/users/{id}/add", s.withUser(s.addApp))
	post("/admin/users/{id}/{action}", s.withUser(s.adminUserAction))
	get("/admin/sessions", s.adminSessions)
	post("/admin/sessions/end-all", s.adminEndAll)
	post("/admin/sessions/{id}/end", s.adminEndSession)
	get("/admin/roles", s.adminRoles)
	post("/admin/roles", s.adminCreateRole)
	get("/admin/roles/{id}", s.adminRole)
	post("/admin/roles/{id}/{action}", s.adminRoleAction)
	get("/admin/apps", s.adminApps)
	get("/admin/apps/new", s.adminNewApp)
	post("/admin/apps", s.adminSaveApp)
	get("/admin/apps/{key}", s.adminApp)
	post("/admin/apps/{key}", s.adminSaveApp)
	post("/admin/apps/{key}/delete", s.adminRemoveApp)
	post("/admin/apply", s.adminApply)
	get("/admin/audit", s.adminAudit)
	s.peopleRoutes(mux)
}

// admin admits only system admins from allowed networks. Others get a 404.
func (s *Server) admin(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request, sess *store.Session) {
		if !sess.User.AuthAdmin || !s.cfg().AdminAllowed(clientIP(r)) {
			s.audit(r, sess.User.Username, "admin_denied", "", "")
			s.fail(w, r, http.StatusNotFound, "Page not found", "There is nothing at this address.")
			return
		}
		h(w, r, sess)
	}
}

type field struct{ Name, Value string }

// recent asks for the password again before a change, unless it was entered
// in the last 10 minutes. The submitted form is carried through that page.
func (s *Server) recent(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request, sess *store.Session) {
		if s.st.Now().Unix()-sess.ReauthAt < reauthFor {
			h(w, r, sess)
			return
		}
		status, msg := http.StatusOK, ""
		if r.PostForm.Has("_password") {
			var err error
			if msg, err = s.confirm(r, sess, r.PostFormValue("_password")); err != nil {
				s.internal(w, r, err)
				return
			}
			if msg == "" {
				if err := s.st.MarkReauth(sess.ID); err != nil {
					s.internal(w, r, err)
					return
				}
				h(w, r, sess)
				return
			}
			status = http.StatusUnauthorized
		}
		var fields []field
		for k, vs := range r.PostForm {
			for _, v := range vs {
				if k != "_password" {
					fields = append(fields, field{k, v})
				}
			}
		}
		sort.Slice(fields, func(i, j int) bool { return fields[i].Name < fields[j].Name })
		s.render(w, r, status, "reauth", page{Title: "Confirm it's you", User: &sess.User, Error: msg,
			Data: map[string]any{"Action": r.URL.Path, "Fields": fields}})
	}
}

var notices = map[string]string{
	"saved":    "Changes saved.",
	"disabled": "User disabled and signed out everywhere.",
	"enabled":  "User enabled.",
	"deleted":  "Deleted.",
	"unlocked": "Login delays cleared.",
	"ended":    "Sessions ended.",
	"created":  "Role created.",
	"app":      "App saved. System admins can open it. Give others a role in it to let them in.",
	"checking": "Checking again. Reload this page in a moment.",
	"removed":  "App removed. Its roles and people are kept, in case you add it again.",
}

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request, sess *store.Session, name, title, section string, data any, err error) {
	s.modalPage(w, r, sess, http.StatusOK, name, title, section, data, nil, err)
}

// modalPage is adminPage with a dialog over it, unless m is nil.
func (s *Server) modalPage(w http.ResponseWriter, r *http.Request, sess *store.Session, status int, name, title, section string, data any, m *modal, err error) {
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, status, name, page{Title: title, Section: section, User: &sess.User,
		Notice: notices[r.URL.Query().Get("ok")], Data: data, Modal: m})
}

// problem shows expected errors to the admin and hides unexpected ones.
func (s *Server) problem(w http.ResponseWriter, r *http.Request, sess *store.Session, err error) {
	status, msg := http.StatusConflict, ""
	switch {
	case errors.Is(err, store.ErrLastAdmin):
		msg = "This is the last active system admin. Make someone else a system admin first."
	case errors.Is(err, store.ErrExists):
		msg = "That name is already in use."
	case errors.Is(err, store.ErrInvalid):
		status, msg = http.StatusUnprocessableEntity, "That name is not allowed. Check the format shown under the field."
	case errors.Is(err, store.ErrNotFound):
		status, msg = http.StatusNotFound, "It no longer exists. Someone may have removed it."
	default:
		s.internal(w, r, err)
		return
	}
	s.render(w, r, status, "message", page{Title: "Not done", User: &sess.User, Data: msg})
}

// userRow is one line of the list of users.
type userRow struct {
	store.User
	Reach []cell
	Login int64
}

// adminUsers lists users. "show" picks those that need something.
func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	q, show := store.NormalizeUsername(r.FormValue("q")), r.FormValue("show")
	d, err := s.directory()
	logins, err2 := s.st.LastLogins()
	now := s.st.Now().Unix()
	var rows []userRow
	for _, u := range d.users {
		row := userRow{u, d.reach(u), logins[u.ID]}
		match := true
		switch show {
		case "admins":
			match = u.AuthAdmin
		case "closed":
			match = !u.Disabled && len(row.Reach) == 0
		case "expired":
			match = !u.Disabled && u.MustChange && u.TempExpires <= now
		case "disabled":
			match = u.Disabled
		}
		if match && strings.Contains(u.Username, q) {
			rows = append(rows, row)
		}
	}
	rows, pages := paginate(r, rows, pageSize)
	s.adminPage(w, r, sess, "admin_users", "Users", "users", map[string]any{"Users": rows, "Pages": pages, "Query": q, "Show": show,
		"Now": now, "AppCount": len(d.apps)}, errors.Join(err, err2))
}

func tempPassword(ctx context.Context) (plain, hash string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	plain = password.Temporary()
	hash, err = password.Hash(ctx, plain)
	return plain, hash, err
}

func (s *Server) showTemp(w http.ResponseWriter, r *http.Request, sess *store.Session, id int64, username, plain string) {
	s.adminPage(w, r, sess, "admin_temp", "Temporary password", "users",
		map[string]any{"ID": id, "Username": username, "Password": plain}, nil)
}

func (s *Server) adminCreateUser(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	username := store.NormalizeUsername(r.PostFormValue("username"))
	plain, hash, err := tempPassword(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	id, err := s.st.CreateUser(username, hash, false, tempFor)
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, "user_created", username, "")
	if r.PostForm.Has("role") || r.PostForm.Has("app_admin") {
		detail, err := s.saveGrants(id, r.PostForm)
		if err != nil {
			s.problem(w, r, sess, err)
			return
		}
		s.audit(r, sess.User.Username, "roles_changed", username, detail)
	}
	s.showTemp(w, r, sess, id, username, plain)
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

type userHandler func(http.ResponseWriter, *http.Request, *store.Session, *store.User)

func (s *Server) withUser(h userHandler) handler {
	return func(w http.ResponseWriter, r *http.Request, sess *store.Session) {
		u, err := s.st.UserByID(pathID(r))
		if err != nil {
			s.problem(w, r, sess, err)
			return
		}
		h(w, r, sess, u)
	}
}

type roleGroup struct {
	Name  string
	App   string
	Roles []store.Role
}

// groups arranges roles by app, shared roles first.
func (s *Server) groups(all []store.Role) []roleGroup {
	var out []roleGroup
	add := func(app, name string) {
		g := roleGroup{Name: name, App: app}
		for _, role := range all {
			if role.App == app {
				g.Roles = append(g.Roles, role)
			}
		}
		out = append(out, g)
	}
	add("", "Every app")
	for _, a := range s.cfg().Apps {
		add(a.Key, a.Name)
	}
	return out
}

// userApp is one app on a user's page.
type userApp struct {
	App   config.App
	Cell  cell
	Grant store.Grant
	Roles []store.Role
	Last  int64
}

// Given reports whether the user was given anything in the app. A system
// admin can open it even without.
func (a userApp) Given() bool { return a.Grant.Admin || len(a.Grant.RoleIDs) > 0 }

// give shows the grant instead of what is stored.
func (a *userApp) give(g store.Grant) {
	a.Grant, a.Cell = g, cell{App: a.App, AppAdmin: g.Admin}
	for _, role := range a.Roles {
		if g.Has(role.ID) {
			a.Cell.Roles = append(a.Cell.Roles, role.Name)
		}
	}
}

// userApps lists every app with what the user has there. User 0 has nothing.
func (s *Server) userApps(userID int64) ([]userApp, error) {
	visits, err := s.st.LastVisits(userID)
	if err != nil {
		return nil, err
	}
	var out []userApp
	for _, a := range s.cfg().Apps {
		roles, err1 := s.st.AppRoles(a.Key)
		g, err2 := s.st.Grant(userID, a.Key)
		if err := errors.Join(err1, err2); err != nil {
			return nil, err
		}
		row := userApp{App: a, Roles: roles, Last: visits[a.Key]}
		row.give(g)
		out = append(out, row)
	}
	return out, nil
}

func (s *Server) adminUser(w http.ResponseWriter, r *http.Request, sess *store.Session, u *store.User) {
	s.userPage(w, r, sess, http.StatusOK, u, nil)
}

func (s *Server) userPage(w http.ResponseWriter, r *http.Request, sess *store.Session, status int, u *store.User, m *modal) {
	apps, err1 := s.userApps(u.ID)
	sessions, err2 := s.st.Sessions(u.ID)
	for i := range apps {
		apps[i].Cell.System = u.AuthAdmin
	}
	open := 0
	for _, a := range apps {
		if a.Cell.Allowed() && !u.Disabled {
			open++
		}
	}
	total := len(apps)
	apps = slices.DeleteFunc(apps, func(a userApp) bool { return !a.Given() })
	count := len(sessions)
	s.modalPage(w, r, sess, status, "admin_user", u.Username, "users",
		map[string]any{"U": u, "Apps": apps, "Total": total, "Open": open, "Sessions": sessions[:min(5, count)], "SessionCount": count}, m, errors.Join(err1, err2))
}

func (s *Server) adminDeletePage(w http.ResponseWriter, r *http.Request, sess *store.Session, u *store.User) {
	s.adminPage(w, r, sess, "admin_delete", "Delete "+u.Username, "users", u, nil)
}

func (s *Server) adminUserAction(w http.ResponseWriter, r *http.Request, sess *store.Session, u *store.User) {
	var err error
	event, detail, ok := "", "", "saved"
	back := fmt.Sprintf("/admin/users/%d", u.ID)
	switch r.PathValue("action") {
	case "disable":
		event, ok, err = "user_disabled", "disabled", s.st.Disable(u.ID)
	case "enable":
		event, ok, err = "user_enabled", "enabled", s.st.Enable(u.ID)
	case "delete":
		event, ok, back, err = "user_deleted", "deleted", "/admin/users", s.st.DeleteUser(u.ID)
	case "grant-admin":
		event, err = "auth_admin_granted", s.st.SetAdmin(u.ID, true)
	case "revoke-admin":
		event, err = "auth_admin_revoked", s.st.SetAdmin(u.ID, false)
	case "end-sessions":
		event, ok, err = "sessions_ended", "ended", s.st.EndUserSessions(u.ID)
	case "unlock":
		k := store.HashToken(u.Username)
		event, ok = "delays_cleared", "unlocked"
		err = s.st.ClearAttempts("user:"+k, "device:"+k+":%", fmt.Sprintf("confirm:%d", u.ID))
	case "roles":
		event = "roles_changed"
		detail, err = s.saveGrants(u.ID, r.PostForm)
	case "reset":
		plain, hash, e := tempPassword(r.Context())
		if e == nil {
			e = s.st.SetPassword(u.ID, hash, tempFor)
		}
		if e != nil {
			s.problem(w, r, sess, e)
			return
		}
		s.audit(r, sess.User.Username, "password_reset", u.Username, "")
		s.showTemp(w, r, sess, u.ID, u.Username, plain)
		return
	default:
		err = store.ErrNotFound
	}
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, event, u.Username, detail)
	redirect(w, r, back+"?ok="+ok)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// label is how people read a role name: "report-reader" is "Report reader".
func label(name string) string {
	name = strings.ReplaceAll(name, "-", " ")
	return strings.ToUpper(name[:min(1, len(name))]) + name[min(1, len(name)):]
}

func roleLabel(r store.Role) string {
	if r.App == "" {
		return r.Name
	}
	return r.App + ":" + r.Name
}

// formGrant reads what was ticked for one app, in a form that has several.
func formGrant(a config.App, can []store.Role, form url.Values) (store.Grant, []string) {
	var ticked []string
	for _, v := range form["role"] {
		if id, ok := strings.CutPrefix(v, a.Key+":"); ok {
			ticked = append(ticked, id)
		}
	}
	ids, names := picked(can, ticked)
	g := store.Grant{App: a.Key, RoleIDs: ids, Admin: slices.Contains(form["app_admin"], a.Key)}
	if g.Admin {
		names = append(names, "(app admin)")
	}
	return g, names
}

// saveGrants stores the roles ticked on a user's page. The form names each app
// it showed, so an app that was added in the meantime is left alone. "drop"
// takes away everything in one app and leaves the rest of the form unsaved.
func (s *Server) saveGrants(userID int64, form url.Values) (string, error) {
	var grants []store.Grant
	var now []string
	if form.Has("drop") {
		form = url.Values{"app": form["drop"]}
	}
	for _, a := range s.cfg().Apps {
		if !slices.Contains(form["app"], a.Key) {
			continue
		}
		can, err := s.st.AppRoles(a.Key)
		if err != nil {
			return "", err
		}
		g, names := formGrant(a, can, form)
		grants = append(grants, g)
		now = append(now, a.Key+" now: "+orNone(names))
	}
	return strings.Join(now, "; "), s.st.SetGrants(userID, grants)
}

func (s *Server) adminSessions(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	all, err := s.st.Sessions(0)
	q := store.NormalizeUsername(r.FormValue("q"))
	all = slices.DeleteFunc(all, func(v store.Session) bool { return !strings.Contains(v.User.Username, q) })
	list, pages := paginate(r, all, pageSize)
	s.adminPage(w, r, sess, "admin_sessions", "Sessions", "sessions",
		map[string]any{"Sessions": list, "Pages": pages, "Query": q, "Current": sess.ID}, err)
}

func (s *Server) adminEndSession(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	if err := s.st.EndSession(pathID(r)); err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, "session_ended", r.PostFormValue("username"), "")
	redirect(w, r, "/admin/sessions?ok=ended")
}

func (s *Server) adminEndAll(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	if err := s.st.EndAllSessions(); err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, "sessions_ended", "everyone", "")
	redirect(w, r, "/login?out=1")
}

func (s *Server) adminRoles(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	d, err := s.directory()
	s.adminPage(w, r, sess, "admin_roles", "Roles", "roles",
		map[string]any{"Groups": s.groups(d.roles), "Apps": d.apps}, err)
}

func (s *Server) adminCreateRole(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	s.createRole(w, r, sess, r.PostFormValue("app"), "/admin/roles")
}

func (s *Server) createRole(w http.ResponseWriter, r *http.Request, sess *store.Session, app, back string) {
	name := slug(r.PostFormValue("name")) // "Report reader" becomes report-reader
	err := store.ErrInvalid
	if config.NameRE.MatchString(name) && (app == "" || s.cfg().App(app) != nil) {
		err = s.st.CreateRole(app, name, clip(r.PostFormValue("description")))
	}
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, "role_created", roleLabel(store.Role{App: app, Name: name}), "")
	redirect(w, r, back+"?ok=created")
}

func clip(d string) string {
	if r := []rune(strings.TrimSpace(d)); len(r) > 200 {
		return string(r[:200])
	} else {
		return string(r)
	}
}

func (s *Server) role(id int64) (store.Role, error) {
	all, err := s.st.Roles()
	if err != nil {
		return store.Role{}, err
	}
	for _, role := range all {
		if role.ID == id {
			return role, nil
		}
	}
	return store.Role{}, store.ErrNotFound
}

func (s *Server) adminRole(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	role, err := s.role(pathID(r))
	s.rolePage(w, r, sess, role, err, fmt.Sprintf("/admin/roles/%d", role.ID), "")
}

// roleUse counts who has a role in one app.
type roleUse struct {
	Name, Link string
	Count      int
}

func (s *Server) rolePage(w http.ResponseWriter, r *http.Request, sess *store.Session, role store.Role, err error, base, app string) {
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	holders, err := s.st.RoleHolders(role.ID)
	var uses []roleUse
	total := 0
	for _, a := range s.cfg().Apps {
		// Who has the role elsewhere is not this app's business.
		if app != "" && a.Key != app || role.App != "" && a.Key != role.App {
			continue
		}
		u := roleUse{Name: a.Name, Link: fmt.Sprintf("%s?role=%d", peopleURL(a), role.ID)}
		for _, h := range holders {
			if h.App == a.Key {
				u.Count++
			}
		}
		total += u.Count
		uses = append(uses, u)
	}
	section := "roles"
	if app != "" {
		section = "apps"
	}
	s.adminPage(w, r, sess, "admin_role", label(role.Name), section,
		map[string]any{"Role": role, "Uses": uses, "Total": total, "Base": base, "InApp": s.cfg().App(app)}, err)
}

func (s *Server) adminRoleAction(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	role, err := s.role(pathID(r))
	s.changeRole(w, r, sess, role, err, "/admin/roles")
}

func (s *Server) changeRole(w http.ResponseWriter, r *http.Request, sess *store.Session, role store.Role, err error, back string) {
	event, ok := "", ""
	if err == nil {
		switch r.PathValue("action") {
		case "describe":
			event, ok, err = "role_described", "saved", s.st.DescribeRole(role.ID, clip(r.PostFormValue("description")))
		case "delete":
			event, ok, err = "role_deleted", "deleted", s.st.DeleteRole(role.ID)
		default:
			err = store.ErrNotFound
		}
	}
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, event, roleLabel(role), "")
	redirect(w, r, back+"?ok="+ok)
}

func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	q := r.URL.Query()
	day := func(k string, plus time.Duration) int64 {
		t, err := time.Parse(time.DateOnly, q.Get(k))
		if err != nil {
			return 0
		}
		return t.Add(plus).Unix()
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	log, err := s.st.AuditLog(store.AuditFilter{User: q.Get("user"), Event: q.Get("event"),
		From: day("from", 0), To: day("to", 24*time.Hour), Before: before, Limit: auditPage + 1})
	names, err2 := s.st.AuditEvents()
	older := ""
	if len(log) > auditPage {
		log = log[:auditPage]
		older = "/admin/audit?" + url.Values{"user": {q.Get("user")}, "event": {q.Get("event")}, "from": {q.Get("from")},
			"to": {q.Get("to")}, "before": {strconv.FormatInt(log[auditPage-1].ID, 10)}}.Encode()
	}
	s.adminPage(w, r, sess, "admin_audit", "Audit log", "audit", map[string]any{"Log": log, "Events": names, "Older": older,
		"User": q.Get("user"), "Event": q.Get("event"), "From": q.Get("from"), "To": q.Get("to")}, errors.Join(err, err2))
}
