package web

import (
	"cmp"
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

// admin admits only super admins from allowed networks. Others get a 404.
func (s *Server) admin(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request, sess *store.Session) {
		if !sess.User.SuperAdmin() || !s.cfg().AdminAllowed(clientIP(r)) {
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
	"created":  "Role created. Give it to people on the page of the app or of a user.",
	"app":      "App saved. Super admins can open it. Add people to let others in.",
	"checking": "Checking again. Reload this page in a moment.",
	"removed":  "App removed. Its people are kept, in case you add it again.",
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
		msg = "This is the last active super admin. Make someone else a super admin first."
	case errors.Is(err, store.ErrExists):
		msg = "That name is already in use."
	case errors.Is(err, store.ErrInvalid):
		status, msg = http.StatusUnprocessableEntity, "That name or role is not allowed."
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
			match = u.SuperAdmin()
		case "guests":
			match = !u.SuperAdmin()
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
	username, role := store.NormalizeUsername(r.PostFormValue("username")), cmp.Or(r.PostFormValue("role"), store.Guest)
	apps, detail, err := s.formRoles(r.PostForm)
	if err != nil { // before the account exists
		s.problem(w, r, sess, err)
		return
	}
	plain, hash, err := tempPassword(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	id, err := s.st.CreateUser(username, hash, role, tempFor)
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, "user_created", username, role)
	if len(apps) > 0 {
		if err := s.st.SetAppRoles(id, apps); err != nil {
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

// userApp is one app on a user's page.
type userApp struct {
	cell
	Extras []store.Role // that can be given in the app
	Last   int64
}

// Given reports whether the user has a role in this very app, rather than one
// that counts in every app.
func (a userApp) Given() bool { return a.InApp != "" }

// userApps lists every app with what the user has there. A user without an ID
// has nothing.
func (s *Server) userApps(userID int64) ([]userApp, error) {
	visits, err := s.st.LastVisits(userID)
	if err != nil {
		return nil, err
	}
	var out []userApp
	for _, a := range s.cfg().Apps {
		access, err := s.st.Access(userID, a.Key)
		if err != nil && (userID != 0 || !errors.Is(err, store.ErrNotFound)) {
			return nil, err
		}
		extras, err := s.st.ExtraRoles(a.Key)
		if err != nil {
			return nil, err
		}
		out = append(out, userApp{cell{a, access}, extras, visits[a.Key]})
	}
	return out, nil
}

func (s *Server) adminUser(w http.ResponseWriter, r *http.Request, sess *store.Session, u *store.User) {
	s.userPage(w, r, sess, http.StatusOK, u, nil)
}

func (s *Server) userPage(w http.ResponseWriter, r *http.Request, sess *store.Session, status int, u *store.User, m *modal) {
	apps, err1 := s.userApps(u.ID)
	sessions, err2 := s.st.Sessions(u.ID)
	open := 0
	for _, a := range apps {
		if a.Allowed() && !u.Disabled {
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
	case "role": // super admin or guest
		role := r.PostFormValue("role")
		event, detail, err = "roles_changed", "now: "+role, s.st.SetRole(u.ID, role)
		if role != u.Role && role == store.SuperAdmin {
			event = "auth_admin_granted"
		} else if role != u.Role && u.SuperAdmin() {
			event = "auth_admin_revoked"
		}
	case "end-sessions":
		event, ok, err = "sessions_ended", "ended", s.st.EndUserSessions(u.ID)
	case "unlock":
		k := store.HashToken(u.Username)
		event, ok = "delays_cleared", "unlocked"
		err = s.st.ClearAttempts("user:"+k, "device:"+k+":%", fmt.Sprintf("confirm:%d", u.ID))
	case "roles":
		event = "roles_changed"
		var apps map[string]store.Grant
		if apps, detail, err = s.formRoles(r.PostForm); err == nil {
			err = s.st.SetAppRoles(u.ID, apps)
		}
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

// label makes a name readable: "app-admin" is "App admin".
func label(name string) string {
	name = strings.ReplaceAll(name, "-", " ")
	return strings.ToUpper(name[:min(1, len(name))]) + name[min(1, len(name)):]
}

// formGrant reads the choice for one app. A form with several apps names its
// fields "role.app1" and "extra.app1", others "role" and "extra".
func formGrant(form url.Values, suffix, fallback string) store.Grant {
	return store.Grant{Role: cmp.Or(form.Get("role"+suffix), fallback), Extra: form["extra"+suffix]}
}

// formRoles reads the roles in single apps from a form about one user. The form
// names each app it showed, so an app that was added in the meantime is left
// alone. "drop" takes away the role in one app and leaves the rest unsaved.
func (s *Server) formRoles(form url.Values) (grants map[string]store.Grant, detail string, err error) {
	if form.Has("drop") {
		form = url.Values{"app": form["drop"]}
	}
	grants = map[string]store.Grant{}
	var now []string
	for _, a := range s.cfg().Apps {
		if !slices.Contains(form["app"], a.Key) {
			continue
		}
		g := formGrant(form, "."+a.Key, "")
		if err := s.checkGrant(a.Key, g); err != nil {
			return nil, "", err
		}
		grants[a.Key] = g
		now = append(now, a.Key+" now: "+g.String())
	}
	return grants, strings.Join(now, "; "), nil
}

// checkGrant refuses what does not exist in the app, before anything is stored.
func (s *Server) checkGrant(app string, g store.Grant) error {
	if g.Role != store.AppAdmin && g.Role != store.AppGuest && (g.Role != "" || len(g.Extra) > 0) {
		return store.ErrInvalid
	}
	extra, err := s.st.ExtraRoles(app)
	for _, name := range g.Extra {
		if err == nil && !slices.ContainsFunc(extra, func(r store.Role) bool { return r.Name == name }) {
			return store.ErrInvalid
		}
	}
	return err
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

// roleUse is one of the fixed roles, and how many people have it somewhere.
type roleUse struct {
	Role   string
	People int
}

// appRoles are the extra roles of one app.
type appRoles struct {
	App   config.App
	Roles []store.Role
}

func (s *Server) adminRoles(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	d, err := s.directory()
	var uses []roleUse
	for _, role := range store.Roles {
		use := roleUse{Role: role}
		for _, u := range d.users {
			if d.holds(u, role, "") {
				use.People++
			}
		}
		uses = append(uses, use)
	}
	extra, err2 := s.st.ExtraRoles("")
	apps := make([]appRoles, len(d.apps))
	for i, a := range d.apps {
		apps[i].App = a
		for _, role := range extra {
			if role.App == a.Key {
				apps[i].Roles = append(apps[i].Roles, role)
			}
		}
	}
	s.adminPage(w, r, sess, "admin_roles", "Roles", "roles", map[string]any{"Fixed": uses, "Apps": apps}, errors.Join(err, err2))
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
