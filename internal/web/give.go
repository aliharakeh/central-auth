package web

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"central-auth/internal/config"
	"central-auth/internal/store"
)

// The dialogs that give access: an app to a user, from the user's page or
// while creating one, and people to an app, from the app's page. "find" is
// what was typed into their search field.

// appChoice is the content of the dialog that adds an app to a user.
type appChoice struct {
	Find, Pick string
	Names      []string // offered while typing
	Apps       []userApp
	More       bool
	Create     bool    // for a user who does not exist yet
	Keep       []field // the rest of the form of the new user
}

// chooseApp lists the apps the user has nothing in yet, those that match
// the search. A single match is picked, so its roles show at once. A guest is the
// starting choice.
func chooseApp(all []userApp, form url.Values) appChoice {
	c := appChoice{Find: strings.TrimSpace(form.Get("find")), Pick: form.Get("pick")}
	find := strings.ToLower(c.Find)
	exact := -1
	for _, a := range all {
		if a.Given() {
			continue
		}
		c.Names = append(c.Names, a.App.Name)
		name := strings.ToLower(a.App.Name)
		if !strings.Contains(name, find) && !strings.Contains(a.App.Key, find) {
			continue
		}
		if name == find && exact < 0 {
			exact = len(c.Apps)
		}
		a.choose(form)
		c.Apps = append(c.Apps, a)
	}
	if exact >= 0 { // first, so that the limit below keeps it
		a := c.Apps[exact]
		c.Apps = slices.Insert(slices.Delete(c.Apps, exact, exact+1), 0, a)
		c.Pick = a.App.Key
	} else if len(c.Apps) == 1 {
		c.Pick = c.Apps[0].App.Key
	}
	if c.More = len(c.Apps) > pageSize; c.More {
		c.Apps = c.Apps[:pageSize]
	}
	return c
}

// choose shows what the form says instead of what is stored.
func (a *userApp) choose(form url.Values) {
	g := formGrant(form, "."+a.App.Key, store.AppGuest)
	a.InApp, a.Extra = g.Role, g.Extra
}

func (s *Server) addAppPage(w http.ResponseWriter, r *http.Request, sess *store.Session, u *store.User) {
	s.addAppDialog(w, r, sess, http.StatusOK, u, "")
}

func (s *Server) addAppDialog(w http.ResponseWriter, r *http.Request, sess *store.Session, status int, u *store.User, msg string) {
	r.ParseForm() // for a GET. A part that cannot be read is not shown
	all, err := s.userApps(u.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.userPage(w, r, sess, status, u, &modal{Title: "Add an app for " + u.Username, Error: msg,
		Back: fmt.Sprintf("/admin/users/%d", u.ID), Data: chooseApp(all, r.Form)})
}

// addApp gives a user a role in one more app.
func (s *Server) addApp(w http.ResponseWriter, r *http.Request, sess *store.Session, u *store.User) {
	app := s.cfg().App(r.PostFormValue("pick"))
	if app == nil {
		s.addAppDialog(w, r, sess, http.StatusUnprocessableEntity, u, "Choose an app.")
		return
	}
	if err := s.give(r, sess, u, app.Key, formGrant(r.PostForm, "."+app.Key, store.AppGuest)); err != nil {
		s.problem(w, r, sess, err)
		return
	}
	redirect(w, r, fmt.Sprintf("/admin/users/%d?ok=saved", u.ID))
}

// give adds to what a user has in one app. An app admin stays one: only the page
// of the person takes that away. The caller checks who may give the role.
func (s *Server) give(r *http.Request, sess *store.Session, u *store.User, app string, g store.Grant) error {
	old, err := s.st.Access(u.ID, app)
	if err != nil {
		return err
	}
	if old.InApp == store.AppAdmin {
		if !sess.User.SuperAdmin() {
			return nil
		}
		g.Role = store.AppAdmin
	}
	g.Extra = slices.Concat(old.Extra, g.Extra)
	slices.Sort(g.Extra)
	g.Extra = slices.Compact(g.Extra)
	if err := s.st.SetAppRoles(u.ID, map[string]store.Grant{app: g}); err != nil {
		return err
	}
	s.audit(r, sess.User.Username, "roles_changed", u.Username, app+" now: "+g.String())
	return nil
}

// adminNewUser shows the form for a user who does not exist yet. What was
// chosen so far travels in the address, and nothing is stored until the end.
func (s *Server) adminNewUser(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	all, err := s.userApps(0)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	form := r.URL.Query()
	pick, status, msg := form.Get("pick"), http.StatusOK, ""
	if form.Has("done") {
		status = http.StatusUnprocessableEntity
		if i := slices.IndexFunc(all, func(a userApp) bool { return a.App.Key == pick }); i < 0 {
			msg = "Choose an app."
		} else {
			status = http.StatusOK
			form.Add("app", pick)
		}
	}
	username, role := form.Get("username"), cmp.Or(form.Get("role"), store.Guest)
	keep := []field{{"username", username}, {"role", role}}
	var chosen []userApp
	for i := range all {
		a := &all[i]
		if !slices.Contains(form["app"], a.App.Key) || form.Get("drop") == a.App.Key {
			continue
		}
		a.choose(form)
		chosen = append(chosen, *a)
		keep = append(keep, field{"app", a.App.Key}, field{"role." + a.App.Key, a.InApp})
		for _, name := range a.Extra {
			keep = append(keep, field{"extra." + a.App.Key, name})
		}
	}
	address := url.Values{}
	for _, f := range keep {
		address.Add(f.Name, f.Value)
	}
	back := "/admin/users/new?" + address.Encode()
	if msg == "" && (form.Has("done") || form.Has("drop")) {
		redirect(w, r, back)
		return
	}
	var m *modal
	if msg != "" || form.Has("add") {
		c := chooseApp(all, form)
		c.Create, c.Keep = true, keep
		m = &modal{Title: "Add an app", Back: back, Error: msg, Data: c}
	}
	s.modalPage(w, r, sess, status, "admin_user_new", "New user", "users",
		map[string]any{"Username": username, "Role": role, "Apps": chosen, "Total": len(all)}, m, nil)
}

// personChoice is one user in the dialog that adds people to an app.
type personChoice struct {
	Username string
	Checked  bool
}

func (s *Server) addPeoplePage(w http.ResponseWriter, r *http.Request, sess *store.Session, app config.App) {
	s.addPeopleDialog(w, r, sess, http.StatusOK, app, "")
}

// maxNames limits the names offered while typing. The search finds all.
const maxNames = 200

func (s *Server) addPeopleDialog(w http.ResponseWriter, r *http.Request, sess *store.Session, status int, app config.App, msg string) {
	r.ParseForm() // for a GET. A part that cannot be read is not shown
	extras, err := s.st.ExtraRoles(app.Key)
	find, ticked := store.NormalizeUsername(r.Form.Get("find")), r.Form["username"]
	var on, off []personChoice
	var names []string
	if sess.User.SuperAdmin() { // app admins must not see who else has an account
		d, e := s.directory()
		err = errors.Join(err, e)
		var open []store.User
		for _, u := range d.users {
			if !u.Disabled && !u.SuperAdmin() && d.grants[u.ID][app.Key].Role == "" {
				open = append(open, u)
			}
		}
		// A full name ticks that person and makes room for the next search.
		if slices.ContainsFunc(open, func(u store.User) bool { return u.Username == find }) {
			ticked, find = append(ticked, find), ""
		}
		for _, u := range open {
			if len(names) < maxNames {
				names = append(names, u.Username)
			}
			if slices.Contains(ticked, u.Username) {
				on = append(on, personChoice{u.Username, true})
			} else if strings.Contains(u.Username, find) {
				off = append(off, personChoice{u.Username, false})
			}
		}
	}
	more := len(off) > pageSize
	if more {
		off = off[:pageSize]
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.peoplePage(w, r, sess, status, app, &modal{Title: "Add people to " + app.Name, Back: peopleURL(app), Error: msg,
		Data: map[string]any{"App": app, "Grant": formGrant(r.Form, "", store.AppGuest), "Extras": extras,
			"Find": find, "Names": names, "People": append(on, off...), "Found": len(off), "More": more,
			"Typed": strings.Join(ticked, " "), "Admin": sess.User.SuperAdmin()}})
}
