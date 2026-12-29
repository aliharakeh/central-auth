package web

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"central-auth/internal/apply"
	"central-auth/internal/config"
	"central-auth/internal/store"
)

// The dashboard only saves the apps. "central-auth apply", which runs as root
// outside this service, checks them again and puts them into NGINX.

type syncNote struct {
	Class, Text, Command string
	List                 []string
	Retry                bool
}

// syncStatus tells whether NGINX knows the saved apps. Nil means all is well.
func (s *Server) syncStatus() *syncNote {
	const command = "sudo central-auth apply"
	cfg := s.cfg()
	st, err := apply.ReadStatus(s.StatusFile)
	if cfg.DevHTTP || err != nil && cfg.AppsHash == "" {
		return nil // no NGINX here, or no app was ever added
	}
	if err != nil || st.Hash != cfg.AppsHash {
		if err == nil && st.Error != "" && st.Hash == "" {
			return &syncNote{Class: "error", Text: "The configuration on the server cannot be used: " + st.Error}
		}
		if fi, e := os.Stat(cfg.AppsFile()); e == nil && time.Since(fi.ModTime()) < 30*time.Second {
			return &syncNote{Class: "notice warn", Text: "NGINX is being updated. Reload this page in a moment."}
		}
		return &syncNote{Class: "notice warn", Text: "NGINX does not know the last change yet. Run this on the server:", Command: command}
	}
	if st.Error != "" {
		return &syncNote{Class: "error", Text: "NGINX did not accept the last change and keeps the one before: " + st.Error, Retry: true}
	}
	if len(st.Notes) > 0 {
		return &syncNote{Class: "notice warn", Text: "Seen at the last check, " + time.Unix(st.At, 0).UTC().Format("2006-01-02 15:04") + " UTC:", List: st.Notes, Retry: true}
	}
	return nil
}

func (s *Server) adminApps(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	d, err := s.directory()
	apps, err2 := s.appInfos(d)
	s.adminPage(w, r, sess, "admin_apps", "Apps", "apps", map[string]any{"Apps": apps, "Sync": s.syncStatus()}, errors.Join(err, err2))
}

// appForm holds the fields as the admin typed them.
type appForm struct {
	Name, Key, Path, Host, Local, MaxBodyMB, UpstreamHost, Rules string
	UserHeader, RolesHeader, RoleNames                           string
	PassCookies, KeepPath, DenyUnlisted                          bool
}

func readForm(r *http.Request) appForm {
	v := func(k string) string { return strings.TrimSpace(strings.ReplaceAll(r.PostFormValue(k), "\r\n", "\n")) }
	path := strings.Trim(v("path"), "/")
	if path != "" {
		path = "/" + path
	}
	return appForm{Name: v("name"), Key: v("key"), Path: path, Host: strings.ToLower(v("host")), Local: v("local"),
		MaxBodyMB: v("max_body_mb"), UpstreamHost: strings.ToLower(v("upstream_host")),
		UserHeader: v("user_header"), RolesHeader: v("roles_header"), RoleNames: v("role_names"), DenyUnlisted: v("deny_unlisted") != "",
		Rules: v("rules"), PassCookies: v("pass_cookies") != "", KeepPath: v("keep_path") != ""}
}

func formOf(a config.App) appForm {
	f := appForm{Name: a.Name, Key: a.Key, Path: a.Path, Host: a.Host, Local: a.Upstream, MaxBodyMB: strconv.Itoa(a.MaxBodyMB),
		UpstreamHost: a.UpstreamHost, PassCookies: a.PassCookies, KeepPath: a.KeepPath,
		UserHeader: a.UserHeader, RolesHeader: a.RolesHeader, DenyUnlisted: a.DenyUnlisted}
	for _, rule := range a.Rules {
		f.Rules += rule.String() + "\n"
	}
	for _, role := range slices.Sorted(maps.Keys(a.RoleNames)) {
		f.RoleNames += role + " " + a.RoleNames[role] + "\n"
	}
	return f
}

// slug makes "Sales Reports" into "sales-reports", for the key and the path.
func slug(name string) string {
	s := strings.Join(strings.FieldsFunc(strings.ToLower(name), func(c rune) bool { return (c < 'a' || c > 'z') && (c < '0' || c > '9') }), "-")
	return strings.TrimRight(s[:min(len(s), 32)], "-")
}

// app turns the form into an app. The name alone decides key and path, unless
// they are given. The rest is checked by config.Validate.
func (f appForm) app() (config.App, error) {
	if f.Key == "" {
		f.Key = slug(f.Name)
	}
	if f.Path == "" && f.Host == "" {
		f.Path = "/" + f.Key
	}
	a := config.App{Key: f.Key, Name: f.Name, Host: f.Host, Path: f.Path, KeepPath: f.KeepPath, PassCookies: f.PassCookies,
		UserHeader: f.UserHeader, RolesHeader: f.RolesHeader, DenyUnlisted: f.DenyUnlisted, UpstreamHost: f.UpstreamHost, Upstream: config.Upstream(f.Local), Managed: true}
	var errs []error
	if u, err := url.Parse(a.Upstream); err != nil || !validPort(u.Port()) {
		errs = append(errs, errors.New("local address: must name a port of this server, such as http://localhost:8765"))
	}
	if f.Key == "" {
		errs = append(errs, errors.New("name: must contain a letter from a to z or a digit, or set the key yourself"))
	}
	if err := a.CheckName(); err != nil {
		errs = append(errs, err)
	}
	if f.MaxBodyMB != "" {
		n, err := strconv.Atoi(f.MaxBodyMB)
		if err != nil || n < 1 || n > 100000 {
			errs = append(errs, errors.New("largest upload: must be a number of megabytes"))
		}
		a.MaxBodyMB = n
	}
	for line := range strings.Lines(f.Rules) {
		if line = strings.TrimSpace(line); line != "" {
			a.Rules = append(a.Rules, config.ParseRule(line))
		}
	}
	for line := range strings.Lines(f.RoleNames) {
		if line = strings.TrimSpace(line); line != "" {
			role, name, _ := strings.Cut(line, " ")
			if a.RoleNames == nil {
				a.RoleNames = map[string]string{}
			}
			if a.RoleNames[role] != "" {
				errs = append(errs, fmt.Errorf("role names: %q is there twice", role))
			}
			a.RoleNames[role] = strings.TrimSpace(name)
		}
	}
	return a, errors.Join(errs...)
}

// checkRules refuses rules and role names with roles that do not exist in the app.
func (s *Server) checkRules(a config.App) (invalid, err error) {
	extras, err := s.st.ExtraRoles(a.Key)
	var names []string
	for _, role := range extras {
		names = append(names, role.Name)
	}
	return a.CheckRoles(names), err
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && strconv.Itoa(n) == p && n > 0 && n < 65536
}

func (s *Server) appPage(w http.ResponseWriter, r *http.Request, sess *store.Session, status int, old *config.App, f appForm, msg string) {
	cfg := s.cfg()
	data := map[string]any{"New": old == nil, "Form": f, "Origin": cfg.Origin(cfg.AuthHost), "Domain": !cfg.ByIP(), "Sync": s.syncStatus()}
	title := "Add an app"
	if old != nil {
		title = old.Name
		data["App"] = *old
	}
	s.render(w, r, status, "admin_app", page{Title: title, Section: "apps", User: &sess.User, Error: msg,
		Notice: notices[r.URL.Query().Get("ok")], Data: data})
}

func (s *Server) adminNewApp(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	s.appPage(w, r, sess, http.StatusOK, nil, appForm{MaxBodyMB: "100"}, "")
}

// managed finds an app that the dashboard may change.
func (s *Server) managed(key string) *config.App {
	if a := s.cfg().App(key); a != nil && a.Managed {
		c := *a
		return &c
	}
	return nil
}

func (s *Server) adminApp(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	a := s.managed(r.PathValue("key"))
	if a == nil {
		s.problem(w, r, sess, store.ErrNotFound)
		return
	}
	s.appPage(w, r, sess, http.StatusOK, a, formOf(*a), "")
}

// lockApps lets one request or command at a time change the apps, and picks up
// what others have changed. The caller must unlock.
func (s *Server) lockApps() (unlock func(), err error) {
	s.edit.Lock()
	now, release, err := s.cfg().LockApps()
	if err != nil {
		s.edit.Unlock()
		return nil, err
	}
	s.conf.Store(now)
	return func() { release(); s.edit.Unlock() }, nil
}

// Reload uses the apps that a command has saved, if there are any new ones.
func (s *Server) Reload() error {
	s.edit.Lock()
	defer s.edit.Unlock()
	now, err := s.cfg().Reread()
	if err == nil {
		s.conf.Store(now)
	}
	return err
}

// saveApps validates and stores a new list of apps, then uses it.
func (s *Server) saveApps(apps []config.App) (invalid, err error) {
	next, invalid := s.cfg().WithManaged(apps)
	if invalid != nil {
		return invalid, nil
	}
	if err := next.SaveManaged(); err != nil {
		return nil, err
	}
	s.conf.Store(next)
	return nil, nil
}

// readable drops the position in the list, which means nothing on a form.
func readable(err error) string {
	var out []string
	for line := range strings.Lines(err.Error()) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "apps[") {
			if _, rest, ok := strings.Cut(line, "]"); ok {
				line = strings.TrimPrefix(strings.TrimPrefix(rest, "."), ": ")
			}
		}
		out = append(out, line)
	}
	return "Not saved. " + strings.Join(out, ". ") + "."
}

func (s *Server) adminSaveApp(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	unlock, err := s.lockApps()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	defer unlock()
	f, event := readForm(r), "app_added"
	var old *config.App
	if key := r.PathValue("key"); key != "" {
		if old = s.managed(key); old == nil {
			s.problem(w, r, sess, store.ErrNotFound)
			return
		}
		f.Key, event = key, "app_changed"
	}
	a, invalid := f.app()
	if invalid == nil {
		invalid, err = s.checkRules(a)
	}
	if invalid == nil && err == nil {
		apps := s.cfg().Managed()
		if i := slices.IndexFunc(apps, func(b config.App) bool { return old != nil && b.Key == old.Key }); i >= 0 {
			apps[i] = a
		} else {
			apps = append(apps, a)
		}
		invalid, err = s.saveApps(apps)
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if invalid != nil {
		s.appPage(w, r, sess, http.StatusUnprocessableEntity, old, f, readable(invalid))
		return
	}
	detail := s.cfg().AppURL(a) + " -> " + a.Upstream
	for _, rule := range a.PublicRules() {
		detail += ", " + rule.String()
	}
	s.audit(r, sess.User.Username, event, a.Key, detail)
	redirect(w, r, "/admin/apps/"+a.Key+"?ok=app")
}

func (s *Server) adminRemoveApp(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	unlock, err := s.lockApps()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	defer unlock()
	key := r.PathValue("key")
	if s.managed(key) == nil {
		s.problem(w, r, sess, store.ErrNotFound)
		return
	}
	apps := slices.DeleteFunc(s.cfg().Managed(), func(a config.App) bool { return a.Key == key })
	if invalid, err := s.saveApps(apps); err != nil || invalid != nil {
		s.internal(w, r, errors.Join(err, invalid))
		return
	}
	s.audit(r, sess.User.Username, "app_removed", key, "")
	redirect(w, r, "/admin/apps?ok=removed")
}

// adminApply writes the same apps again, which makes systemd run "apply".
func (s *Server) adminApply(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	unlock, err := s.lockApps()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	defer unlock()
	if invalid, err := s.saveApps(s.cfg().Managed()); err != nil || invalid != nil {
		s.internal(w, r, errors.Join(err, invalid))
		return
	}
	redirect(w, r, "/admin/apps?ok=checking")
}
