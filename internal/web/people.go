package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strings"

	"central-auth/internal/config"
	"central-auth/internal/store"
)

// These pages manage the people and the extra roles of one app. They are the only
// ones under /admin that an app admin can open, so everything here
// must stay within the app named in the address.

func (s *Server) peopleRoutes(mux *http.ServeMux) {
	get := func(p string, h appHandler) { mux.HandleFunc("GET /admin/apps/{key}/"+p, s.signedIn(s.appAdmin(h))) }
	post := func(p string, h appHandler) {
		mux.HandleFunc("POST /admin/apps/{key}/"+p, s.signedIn(s.appAdmin(func(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
			s.recent(func(w http.ResponseWriter, r *http.Request, sess *store.Session) { h(w, r, sess, app) })(w, r, sess)
		})))
	}
	get("people", s.people)
	get("people/add", s.addPeoplePage)
	post("people", s.addPerson)
	get("people/{id}", s.withPerson(s.person))
	post("people/{id}", s.withPerson(s.savePerson))
	get("roles", s.appRoles)
	post("roles", s.createRole)
	get("roles/{name}", s.rolePage)
	post("roles/{name}/{action}", s.changeRole)
}

type appHandler func(http.ResponseWriter, *http.Request, *store.Session, config.App)

// appAdmin admits super admins and the administrators of the app in the
// address, from allowed networks. Others get a 404.
func (s *Server) appAdmin(h appHandler) handler {
	return func(w http.ResponseWriter, r *http.Request, sess *store.Session) {
		app := s.cfg().App(r.PathValue("key"))
		allowed := false
		if app != nil && s.cfg().AdminAllowed(clientIP(r)) {
			access, err := s.st.Access(sess.User.ID, app.Key)
			if err != nil {
				s.internal(w, r, err)
				return
			}
			allowed = access.Admin()
		}
		if !allowed {
			s.audit(r, sess.User.Username, "admin_denied", "", "")
			s.fail(w, r, http.StatusNotFound, "Page not found", "There is nothing at this address.")
			return
		}
		h(w, r, sess, *app)
	}
}

func peopleURL(app config.App) string { return "/admin/apps/" + app.Key + "/people" }

type person struct {
	store.User
	Access store.Access
}

// personRow is one line of the list of an app's people.
type personRow struct {
	store.User
	Cell cell
}

func (s *Server) people(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	s.peoplePage(w, r, sess, http.StatusOK, app, nil)
}

func (s *Server) peoplePage(w http.ResponseWriter, r *http.Request, sess *store.Session, status int, app config.App, m *modal) {
	d, err := s.directory()
	extras, err2 := s.st.ExtraRoles(app.Key)
	q := store.NormalizeUsername(r.FormValue("q"))
	role := r.FormValue("role")
	if m != nil { // these belong to the dialog
		q, role = "", ""
	}
	var rows []personRow
	total := 0
	for _, u := range d.users {
		c := d.cell(u, app)
		if !c.Allowed() {
			continue
		}
		total++
		if strings.Contains(u.Username, q) && (role == "" || d.holds(u, role, app.Key)) {
			rows = append(rows, personRow{u, c})
		}
	}
	rows, pages := paginate(r, rows, pageSize)
	s.modalPage(w, r, sess, status, "admin_people", app.Name, "apps", map[string]any{"App": app, "People": rows, "Total": total,
		"Pages": pages, "Roles": store.Roles, "Extras": extras, "Query": q, "Role": role}, m, errors.Join(err, err2))
}

// mayGive reports whether the person who is signed in may give the fixed role. App
// admins let guests in, and only super admins appoint app admins.
func mayGive(sess *store.Session, role string) bool {
	return role == store.AppGuest || role == store.AppAdmin && sess.User.SuperAdmin()
}

// addPerson lets existing users into the app.
func (s *Server) addPerson(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	g := formGrant(r.PostForm, "", store.AppGuest)
	err := s.checkGrant(app.Key, g)
	if err == nil && !mayGive(sess, g.Role) {
		err = store.ErrInvalid
	}
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	// Look up every name first, so that a mistyped one changes nothing.
	var users []*store.User
	split := func(c rune) bool { return c == ',' || c == ';' || c <= ' ' }
	for _, name := range strings.FieldsFunc(strings.Join(r.PostForm["username"], " "), split) {
		u, err := s.st.UserByName(name)
		if errors.Is(err, store.ErrNotFound) {
			s.addPeopleDialog(w, r, sess, http.StatusNotFound, app, "There is no user with exactly the name "+name+", so nobody was added. A super admin creates new accounts.")
			return
		} else if err != nil {
			s.internal(w, r, err)
			return
		}
		users = append(users, u)
	}
	if len(users) == 0 {
		s.addPeopleDialog(w, r, sess, http.StatusUnprocessableEntity, app, "Choose at least one person.")
		return
	}
	for _, u := range users {
		if err := s.give(r, sess, u, app.Key, g); err != nil {
			s.problem(w, r, sess, err)
			return
		}
	}
	redirect(w, r, peopleURL(app)+"?ok=saved")
}

type personHandler func(http.ResponseWriter, *http.Request, *store.Session, config.App, person)

// withPerson finds only people who can open the app, so that an app
// administrator cannot look up other accounts. Super admins find everyone.
func (s *Server) withPerson(h personHandler) appHandler {
	return func(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
		u, err := s.st.UserByID(pathID(r))
		var access store.Access
		if err == nil {
			access, err = s.st.Access(u.ID, app.Key)
		}
		if err == nil && !access.Allowed() && !sess.User.SuperAdmin() {
			err = store.ErrNotFound
		}
		if err != nil {
			s.problem(w, r, sess, err)
			return
		}
		h(w, r, sess, app, person{*u, access})
	}
}

func (s *Server) person(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App, p person) {
	extras, err := s.st.ExtraRoles(app.Key)
	s.adminPage(w, r, sess, "admin_person", p.Username+" in "+app.Name, "apps",
		map[string]any{"App": app, "P": p, "Grant": store.Grant{Role: cmp.Or(p.Access.InApp, store.AppGuest), Extra: p.Access.Extra}, "Extras": extras, "Back": peopleURL(app), "Next": r.FormValue("next")}, err)
}

// savePerson changes what a person has in this app. Without a fixed role,
// everything is taken away.
func (s *Server) savePerson(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App, p person) {
	g := formGrant(r.PostForm, "", "")
	// An app admin can neither appoint nor dismiss another one.
	if g.Role != "" && !mayGive(sess, g.Role) || p.Access.InApp == store.AppAdmin && !sess.User.SuperAdmin() {
		s.problem(w, r, sess, store.ErrInvalid)
		return
	}
	if err := s.st.SetAppRoles(p.ID, map[string]store.Grant{app.Key: g}); err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, "roles_changed", p.Username, app.Key+" now: "+g.String())
	redirect(w, r, next(r, peopleURL(app), "saved"))
}

func rolesURL(app config.App) string { return "/admin/apps/" + app.Key + "/roles" }

func (s *Server) appRoles(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	extras, err := s.st.ExtraRoles(app.Key)
	s.adminPage(w, r, sess, "admin_app_roles", app.Name, "apps", map[string]any{"App": app, "Fixed": store.Roles, "Extras": extras}, err)
}

func (s *Server) createRole(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	name := slug(r.PostFormValue("name")) // "Report reader" becomes report-reader
	err := store.ErrInvalid
	if config.NameRE.MatchString(name) {
		err = s.st.CreateRole(app.Key, name, clip(r.PostFormValue("description")))
	}
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, "role_created", app.Key+":"+name, "")
	redirect(w, r, rolesURL(app)+"?ok=created")
}

func clip(d string) string {
	r := []rune(strings.TrimSpace(d))
	return string(r[:min(200, len(r))])
}

func (s *Server) rolePage(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	extras, err := s.st.ExtraRoles(app.Key)
	i := slices.IndexFunc(extras, func(role store.Role) bool { return role.Name == r.PathValue("name") })
	if err == nil && i < 0 { // also for the fixed roles, which nobody can change
		err = store.ErrNotFound
	}
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.adminPage(w, r, sess, "admin_role", label(extras[i].Name), "apps", map[string]any{"App": app, "Role": extras[i], "Back": rolesURL(app)}, nil)
}

func (s *Server) changeRole(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	name, event, ok := r.PathValue("name"), "", ""
	err := store.ErrNotFound
	switch r.PathValue("action") {
	case "describe":
		event, ok, err = "role_described", "saved", s.st.DescribeRole(app.Key, name, clip(r.PostFormValue("description")))
	case "delete":
		event, ok, err = "role_deleted", "deleted", s.st.DeleteRole(app.Key, name)
	}
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, event, app.Key+":"+name, "")
	redirect(w, r, rolesURL(app)+"?ok="+ok)
}
