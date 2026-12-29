package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"central-auth/internal/config"
	"central-auth/internal/store"
)

// These pages manage the people and the roles of one app. They are the only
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
	post("roles", s.createAppRole)
	get("roles/{id}", s.appRole)
	post("roles/{id}/{action}", s.appRoleAction)
}

type appHandler func(http.ResponseWriter, *http.Request, *store.Session, config.App)

// appAdmin admits system admins and the administrators of the app in the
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
			allowed = access.All()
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

// picked returns the ticked roles among those that can be given.
func picked(can []store.Role, ticked []string) (ids []int64, names []string) {
	for _, role := range can {
		if slices.Contains(ticked, strconv.FormatInt(role.ID, 10)) {
			ids, names = append(ids, role.ID), append(names, role.Name)
		}
	}
	return ids, names
}

func rolesURL(app config.App) string { return "/admin/apps/" + app.Key + "/roles" }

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
	d, err := s.directory()
	roles, err2 := s.st.AppRoles(app.Key)
	q := store.NormalizeUsername(r.FormValue("q"))
	roleID, _ := strconv.ParseInt(r.FormValue("role"), 10, 64)
	var rows []personRow
	total := 0
	for _, u := range d.users {
		c := d.cell(u, app)
		if !c.Allowed() {
			continue
		}
		total++
		if strings.Contains(u.Username, q) && (roleID == 0 || d.holds(u, roleID, app.Key)) {
			rows = append(rows, personRow{u, c})
		}
	}
	rows, pages := paginate(r, rows, pageSize)
	s.adminPage(w, r, sess, "admin_people", app.Name, "apps", map[string]any{"App": app, "People": rows, "Total": total,
		"Pages": pages, "Roles": roles, "Query": q, "RoleID": roleID}, errors.Join(err, err2))
}

// appRoles lists the roles that can be given in the app, with how many
// people have each of them there.
func (s *Server) appRoles(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	d, err := s.directory()
	roles, err2 := s.st.AppRoles(app.Key)
	for i := range roles {
		for _, u := range d.users {
			if d.grants[u.ID][app.Key].Has(roles[i].ID) {
				roles[i].Holders++
			}
		}
	}
	s.adminPage(w, r, sess, "admin_app_roles", app.Name, "apps", map[string]any{"App": app, "Roles": roles}, errors.Join(err, err2))
}

func (s *Server) refuse(w http.ResponseWriter, r *http.Request, sess *store.Session, status int, msg string) {
	s.render(w, r, status, "message", page{Title: "Not done", User: &sess.User, Data: msg})
}

// maxOffered limits the list of users to tick. Others can be typed.
const maxOffered = 200

func (s *Server) addPeoplePage(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	roles, err := s.st.AppRoles(app.Key)
	var offered []store.User
	more := false
	if sess.User.AuthAdmin { // app admins must not see who else has an account
		d, e := s.directory()
		err = errors.Join(err, e)
		for _, u := range d.users {
			if !u.Disabled && !d.cell(u, app).Allowed() {
				offered = append(offered, u)
			}
		}
		if more = len(offered) > maxOffered; more {
			offered = offered[:maxOffered]
		}
	}
	s.adminPage(w, r, sess, "admin_people_add", "Add people to "+app.Name, "apps",
		map[string]any{"App": app, "Roles": roles, "Offered": offered, "More": more}, err)
}

// addPerson lets existing users into the app. Roles they have there stay.
func (s *Server) addPerson(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	can, err := s.st.AppRoles(app.Key)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	ids, names := picked(can, r.PostForm["role"])
	if len(ids) == 0 {
		s.refuse(w, r, sess, http.StatusUnprocessableEntity, "Choose at least one role. Without a role, nobody can open the app.")
		return
	}
	// Look up every name first, so that a mistyped one changes nothing.
	var users []*store.User
	split := func(c rune) bool { return c == ',' || c == ';' || c <= ' ' }
	for _, name := range strings.FieldsFunc(strings.Join(r.PostForm["username"], " "), split) {
		u, err := s.st.UserByName(name)
		if errors.Is(err, store.ErrNotFound) {
			s.refuse(w, r, sess, http.StatusNotFound, "There is no user with exactly the name "+name+", so nobody was added. A system admin creates new accounts.")
			return
		} else if err != nil {
			s.internal(w, r, err)
			return
		}
		users = append(users, u)
	}
	if len(users) == 0 {
		s.refuse(w, r, sess, http.StatusUnprocessableEntity, "Choose at least one person.")
		return
	}
	for _, u := range users {
		g, err := s.st.Grant(u.ID, app.Key)
		if err == nil {
			err = s.st.SetRoles(u.ID, app.Key, append(g.RoleIDs, ids...))
		}
		if err != nil {
			s.problem(w, r, sess, err)
			return
		}
		s.audit(r, sess.User.Username, "roles_changed", u.Username, app.Key+" also: "+strings.Join(names, ", "))
	}
	redirect(w, r, peopleURL(app)+"?ok=saved")
}

type personHandler func(http.ResponseWriter, *http.Request, *store.Session, config.App, person)

// withPerson finds only people who can open the app, so that an app
// administrator cannot look up other accounts. System admins find everyone.
func (s *Server) withPerson(h personHandler) appHandler {
	return func(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
		u, err := s.st.UserByID(pathID(r))
		var access store.Access
		if err == nil {
			access, err = s.st.Access(u.ID, app.Key)
		}
		if err == nil && !access.Allowed() && !sess.User.AuthAdmin {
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
	can, err := s.st.AppRoles(app.Key)
	g, err2 := s.st.Grant(p.ID, app.Key)
	s.adminPage(w, r, sess, "admin_person", p.Username+" in "+app.Name, "apps",
		map[string]any{"App": app, "P": p, "Roles": can, "Grant": g, "Back": peopleURL(app), "Next": r.FormValue("next")}, errors.Join(err, err2))
}

func (s *Server) savePerson(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App, p person) {
	can, err := s.st.AppRoles(app.Key)
	ids, names := picked(can, r.PostForm["role"])
	if err == nil && sess.User.AuthAdmin { // only they can appoint app admins
		g := store.Grant{App: app.Key, RoleIDs: ids, Admin: r.PostForm.Has("app_admin")}
		if g.Admin {
			names = append(names, "(app admin)")
		}
		err = s.st.SetGrants(p.ID, []store.Grant{g})
	} else if err == nil {
		err = s.st.SetRoles(p.ID, app.Key, ids)
	}
	if err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, "roles_changed", p.Username, app.Key+" now: "+orNone(names))
	redirect(w, r, next(r, peopleURL(app), "saved"))
}

func orNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func (s *Server) createAppRole(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	s.createRole(w, r, sess, app.Key, rolesURL(app))
}

// roleIn finds a role that can be given in this app, with its hint there.
func (s *Server) roleIn(r *http.Request, app config.App) (store.Role, error) {
	roles, err := s.st.AppRoles(app.Key)
	if i := slices.IndexFunc(roles, func(role store.Role) bool { return role.ID == pathID(r) }); i >= 0 {
		return roles[i], err
	}
	return store.Role{}, errors.Join(err, store.ErrNotFound)
}

func (s *Server) appRole(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	role, err := s.roleIn(r, app)
	s.rolePage(w, r, sess, role, err, fmt.Sprintf("/admin/apps/%s/roles/%d", app.Key, role.ID), app.Key)
}

func (s *Server) appRoleAction(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	role, err := s.roleIn(r, app)
	if err != nil || role.App == app.Key {
		s.changeRole(w, r, sess, role, err, rolesURL(app))
		return
	}
	// A shared role belongs to every app. Only its hint for this one can change.
	if r.PathValue("action") != "describe" {
		s.problem(w, r, sess, store.ErrNotFound)
		return
	}
	if err := s.st.SetHint(app.Key, role.ID, clip(r.PostFormValue("description"))); err != nil {
		s.problem(w, r, sess, err)
		return
	}
	s.audit(r, sess.User.Username, "role_described", role.Name, "in "+app.Key)
	redirect(w, r, rolesURL(app)+"?ok=saved")
}
