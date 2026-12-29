package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"central-auth/internal/apply"
	"central-auth/internal/config"
	"central-auth/internal/password"
	"central-auth/internal/store"
)

const goodPassword = "violet tractor lemon sky"

type env struct {
	t   *testing.T
	s   *Server
	st  *store.Store
	now time.Time
}

func setup(t *testing.T) *env {
	t.Helper()
	return setupApps(t, "auth.example.com", config.App{Key: "one", Host: "one.example.com", Upstream: "http://127.0.0.1:81"},
		config.App{Key: "two", Host: "two.example.com", Upstream: "http://127.0.0.1:82"})
}

func setupApps(t *testing.T, authHost string, apps ...config.App) *env {
	t.Helper()
	t.Parallel()
	cfg := &config.Config{AuthHost: authHost, Database: filepath.Join(t.TempDir(), "a.db"), PublicListen: "127.0.0.1:1", VerifyListen: "127.0.0.1:2",
		Apps: apps}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database, cfg.Idle(), cfg.Max())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &env{t: t, st: st, now: time.Now()}
	st.Now = func() time.Time { return e.now }
	if err := st.Seed([]string{"one", "two"}); err != nil {
		t.Fatal(err)
	}
	if e.s, err = New(cfg, st); err != nil {
		t.Fatal(err)
	}
	e.s.StatusFile = filepath.Join(t.TempDir(), "status.json")
	return e
}

func (e *env) user(name string, admin bool, roles ...string) *store.User {
	e.t.Helper()
	hash, _ := password.Hash(context.Background(), goodPassword)
	id, err := e.st.CreateUser(name, hash, admin, time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	e.st.SetPassword(id, hash, 0)
	e.grant(id, roles...)
	u, _ := e.st.UserByID(id)
	return u
}

// grant replaces everything the user was given, written as "app:role" or
// "app:*" for an app admin.
func (e *env) grant(id int64, roles ...string) {
	e.t.Helper()
	all, _ := e.st.Roles()
	byApp := map[string]*store.Grant{}
	for _, a := range e.s.cfg().Apps {
		byApp[a.Key] = &store.Grant{App: a.Key}
	}
	for _, want := range roles {
		app, name, _ := strings.Cut(want, ":")
		g, found := byApp[app], name == "*"
		if found {
			g.Admin = true
		}
		for _, r := range all {
			if g != nil && r.Name == name && (r.App == "" || r.App == app) {
				g.RoleIDs, found = append(g.RoleIDs, r.ID), true
			}
		}
		if !found {
			e.t.Fatal("unknown role", want)
		}
	}
	var grants []store.Grant
	for _, g := range byApp {
		grants = append(grants, *g)
	}
	if err := e.st.SetGrants(id, grants); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) roleID(app, name string) string {
	e.t.Helper()
	all, _ := e.st.Roles()
	for _, r := range all {
		if r.App == app && r.Name == name {
			return strconv.FormatInt(r.ID, 10)
		}
	}
	e.t.Fatal("no role", app, name)
	return ""
}

// browser keeps cookies per host and behaves like a browser behind NGINX.
type browser struct {
	*env
	ip   string
	jars map[string]map[string]string
}

func (e *env) browser() *browser {
	return &browser{e, "203.0.113.5", map[string]map[string]string{}}
}

type response struct {
	*http.Response
	body string
	loc  string
}

func (b *browser) send(h http.Handler, method, rawURL string, form url.Values, hdr map[string]string) response {
	b.t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		b.t.Fatal(err)
	}
	r := httptest.NewRequest(method, rawURL, strings.NewReader(form.Encode()))
	r.Header.Set("X-Real-IP", b.ip)
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://"+u.Host)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	for k, v := range b.jars[u.Host] {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	res := w.Result()
	for _, c := range res.Cookies() {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Domain != "" || c.Path != "/" {
			b.t.Errorf("weak cookie: %v", c)
		}
		if b.jars[u.Host] == nil {
			b.jars[u.Host] = map[string]string{}
		}
		if c.MaxAge < 0 {
			delete(b.jars[u.Host], c.Name)
		} else {
			b.jars[u.Host][c.Name] = c.Value
		}
	}
	body, _ := io.ReadAll(res.Body)
	loc := res.Header.Get("Location")
	if strings.HasPrefix(loc, "/") {
		loc = "https://" + u.Host + loc
	}
	return response{res, string(body), loc}
}

func (b *browser) get(u string) response {
	b.t.Helper()
	return b.send(b.s.Public(), "GET", u, nil, nil)
}
func (b *browser) post(u string, kv ...string) response {
	b.t.Helper()
	f := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return b.send(b.s.Public(), "POST", u, f, nil)
}

const auth = "https://auth.example.com"

func (b *browser) login(name, pw string) response {
	b.t.Helper()
	return b.post(auth+"/login", "username", name, "password", pw)
}

// check is NGINX's auth_request.
func (b *browser) check(app string, hdr map[string]string) response {
	b.t.Helper()
	h := map[string]string{"X-Auth-App": app, "X-Original-Method": "GET"}
	for k, v := range hdr {
		h[k] = v
	}
	return b.send(b.s.Verify(), "GET", "https://"+app+".example.com/verify", nil, h)
}

// open visits an app page and follows redirects until it stops.
func (b *browser) open(app, path string) (response, string) {
	b.t.Helper()
	if b.check(app, nil).StatusCode == 200 {
		return response{}, path
	}
	r := b.send(b.s.Public(), "GET", "https://"+app+".example.com/.auth/start", nil,
		map[string]string{"X-Original-URI": path, "Sec-Fetch-Mode": "navigate"})
	last := ""
	for range 6 {
		if r.loc == "" || !strings.Contains(r.loc, "/.auth/") && !strings.HasPrefix(r.loc, auth) {
			return r, r.loc
		}
		last = r.loc
		r = b.get(r.loc)
	}
	return r, last
}

func want(t *testing.T, what string, got, exp any) {
	t.Helper()
	if got != exp {
		t.Errorf("%s: got %v, want %v", what, got, exp)
	}
}

func TestLoginOnceForAllApps(t *testing.T) {
	e := setup(t)
	if err := e.st.CreateRole("one", "auditor", ""); err != nil {
		t.Fatal(err)
	}
	e.user("lina", false, "one:editor", "one:auditor", "two:manager")
	b := e.browser()
	want(t, "anonymous", b.check("one", nil).StatusCode, 401)

	r, _ := b.open("one", "/docs?a=1&b=2")
	want(t, "login form", r.StatusCode, 200)
	form := url.Values{"username": {"Lina"}, "password": {goodPassword}}
	for _, m := range regexp.MustCompile(`type="hidden" name="(\w+)" value="([^"]*)"`).FindAllStringSubmatch(r.body, -1) {
		form.Set(m[1], strings.ReplaceAll(m[2], "&amp;", "&"))
	}
	r = b.send(e.s.Public(), "POST", auth+"/login", form, nil)
	r = b.get(r.loc) // authorize
	callback := r.loc
	r = b.get(callback)
	want(t, "returns to the page", r.loc, "https://one.example.com/docs?a=1&b=2")

	v := b.check("one", nil)
	want(t, "session", v.StatusCode, 200)
	want(t, "user", v.Header.Get("X-Auth-User"), "lina")
	want(t, "shared roles", v.Header.Get("X-Auth-General-Roles"), "editor")
	want(t, "all roles in the app", v.Header.Get("X-Auth-App-Roles"), "editor,auditor")

	r = b.get(callback)
	want(t, "code replay", r.StatusCode, 400)
	want(t, "way back to the app", strings.Contains(r.body, `<a class="button" href="/">Open one</a>`), true)
	_, at := b.open("two", "/x")
	want(t, "second app without a form", at, "https://two.example.com/x")
	want(t, "roles of second app", b.check("two", nil).Header.Get("X-Auth-App-Roles"), "manager")

	// A cookie stolen by one app is useless elsewhere.
	thief := e.browser()
	stolen := b.jars["one.example.com"]
	thief.jars["two.example.com"], thief.jars["auth.example.com"] = stolen, stolen
	want(t, "app cookie in other app", thief.check("two", nil).StatusCode, 401)
	want(t, "app cookie at login service", thief.get(auth+"/account").loc, auth+"/login")

	b.post("https://one.example.com/.auth/logout")
	want(t, "other app after logout", b.check("two", nil).StatusCode, 401)
	want(t, "service after logout", b.get(auth+"/account").loc, auth+"/login")
}

// Without a domain, apps are paths on the address of the login.
func TestAppsWithPaths(t *testing.T) {
	const ip = "https://203.0.113.10"
	e := setupApps(t, "203.0.113.10", config.App{Key: "one", Path: "/app1", Upstream: "http://127.0.0.1:81"},
		config.App{Key: "two", Path: "/app2", Upstream: "http://127.0.0.1:82"})
	e.user("lina", false, "one:editor")
	b := e.browser()
	check := func(app string, kv ...string) response {
		h := map[string]string{"X-Auth-App": app, "X-Original-Method": "GET"}
		for i := 0; i < len(kv); i += 2 {
			h[kv[i]] = kv[i+1]
		}
		return b.send(e.s.Verify(), "GET", ip+"/verify", nil, h)
	}
	open := func(app, uri string) response {
		return b.send(e.s.Public(), "GET", ip+"/.auth/start", nil,
			map[string]string{"X-Auth-App": app, "X-Original-URI": uri, "Sec-Fetch-Mode": "navigate"})
	}
	want(t, "anonymous", check("one").StatusCode, 401)
	want(t, "unknown app", open("nope", "/").StatusCode, 404)
	want(t, "background request", b.send(e.s.Public(), "GET", ip+"/.auth/start", nil,
		map[string]string{"X-Auth-App": "one", "Sec-Fetch-Mode": "cors"}).StatusCode, 401)

	r := b.get(open("one", "/app1/docs?a=1&b=2").loc) // authorize
	want(t, "asks for a login", strings.HasPrefix(r.loc, ip+"/login?"), true)
	form := url.Values{"username": {"lina"}, "password": {goodPassword}}
	for _, m := range regexp.MustCompile(`type="hidden" name="(\w+)" value="([^"]*)"`).FindAllStringSubmatch(b.get(r.loc).body, -1) {
		form.Set(m[1], strings.ReplaceAll(m[2], "&amp;", "&"))
	}
	r = b.send(e.s.Public(), "POST", ip+"/login", form, nil)
	want(t, "returns to the page", b.get(r.loc).loc, ip+"/app1/docs?a=1&b=2")

	v := check("one")
	want(t, "session", v.StatusCode, 200)
	want(t, "user", v.Header.Get("X-Auth-User"), "lina")
	want(t, "app roles", v.Header.Get("X-Auth-App-Roles"), "editor")
	want(t, "app without a role", check("two").StatusCode, 403)
	want(t, "no access page", b.get(open("two", "/app2/").loc).StatusCode, 403)
	want(t, "own form", check("one", "X-Original-Method", "POST", "Origin", ip).StatusCode, 200)
	want(t, "form from elsewhere", check("one", "X-Original-Method", "POST", "Origin", "https://evil.example").StatusCode, 403)
	want(t, "link to the app", strings.Contains(b.get(ip+"/").body, `href="`+ip+`/app1/"`), true)

	for uri, next := range map[string]string{"/app2/x": "/app1/", "/app10": "/app1/", "//evil": "/app1/", "/app1": "/app1", "/app1?a": "/app1?a"} {
		want(t, "return to "+uri, b.get(open("one", uri).loc).loc, ip+next)
	}

	want(t, "sign-out page", b.get(ip+"/.auth/logout").StatusCode, 200)
	b.post(ip + "/.auth/logout")
	want(t, "after sign-out", check("one").StatusCode, 401)

	// A temporary password must be changed before any app opens.
	hash, _ := password.Hash(context.Background(), goodPassword)
	id, err := e.st.CreateUser("newbie", hash, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.grant(id, "one:viewer")
	want(t, "temporary login", b.post(ip+"/login", "username", "newbie", "password", goodPassword).loc, ip+"/account")
	want(t, "temporary password", check("one").StatusCode, 401)
	r = b.get(open("one", "/app1/").loc)
	want(t, "must change it", strings.HasPrefix(r.loc, ip+"/account?app=one"), true)
	const other = "copper walnut river fog"
	r = b.post(r.loc, "current", goodPassword, "new", other, "confirm", other)
	want(t, "then opens the app", b.get(r.loc).loc, ip+"/app1/")
	want(t, "session after the change", check("one").StatusCode, 200)

	e.st.Close()
	want(t, "database gone", check("one").StatusCode, 500)
}

func TestStolenCodeNeedsSameBrowser(t *testing.T) {
	e := setup(t)
	e.user("sara", false, "one:viewer")
	b, victim := e.browser(), e.browser()
	b.login("sara", goodPassword)
	r := b.send(e.s.Public(), "GET", "https://one.example.com/.auth/start", nil, map[string]string{"Sec-Fetch-Mode": "navigate"})
	cb := b.get(r.loc).loc
	want(t, "code in another browser", victim.get(cb).StatusCode, 400)
}

func TestRolesDecideAccessImmediately(t *testing.T) {
	e := setup(t)
	u := e.user("omar", false, "one:editor")
	b := e.browser()
	b.login("omar", goodPassword)
	b.open("one", "/")
	want(t, "own app", b.check("one", nil).StatusCode, 200)
	r, _ := b.open("two", "/")
	want(t, "other app", r.StatusCode, 403)

	want(t, "rule not met", b.check("one", map[string]string{"X-Auth-Require": "manager,admin"}).StatusCode, 403)
	want(t, "rule met", b.check("one", map[string]string{"X-Auth-Require": "manager,editor"}).StatusCode, 200)

	e.grant(u.ID, "two:viewer")
	want(t, "role removed", b.check("one", nil).StatusCode, 403)
	e.grant(u.ID, "one:viewer", "two:viewer")
	want(t, "shared role", b.check("one", nil).StatusCode, 200)
	other := e.user("zoe", true)
	if err := e.st.Disable(u.ID); err != nil {
		t.Fatal(err)
	}
	want(t, "disabled", b.check("one", nil).StatusCode, 401)
	e.st.Enable(u.ID)
	want(t, "sessions stay ended after enabling", b.check("one", nil).StatusCode, 401)
	_ = other
}

func TestAppsAreProtectedFromForgedRequests(t *testing.T) {
	e := setup(t)
	e.user("sara", false, "one:viewer")
	b := e.browser()
	b.login("sara", goodPassword)
	b.open("one", "/")
	for _, c := range []struct {
		name string
		hdr  map[string]string
		code int
	}{
		{"own form", map[string]string{"X-Original-Method": "POST", "Origin": "https://one.example.com"}, 200},
		{"sibling site", map[string]string{"X-Original-Method": "POST", "Origin": "https://two.example.com"}, 403},
		{"opaque origin", map[string]string{"X-Original-Method": "DELETE", "Origin": "null"}, 403},
		{"same-site fetch", map[string]string{"X-Original-Method": "POST", "Sec-Fetch-Site": "same-site"}, 403},
		{"websocket from sibling", map[string]string{"X-Original-Upgrade": "websocket", "Origin": "https://two.example.com"}, 403},
		{"unknown app", map[string]string{"X-Auth-App": "nope"}, 403},
		{"link from elsewhere", map[string]string{"Sec-Fetch-Site": "cross-site"}, 200},
	} {
		want(t, c.name, b.check("one", c.hdr).StatusCode, c.code)
	}
}

func TestLoginRejections(t *testing.T) {
	e := setup(t)
	u := e.user("sara", false)
	b := e.browser()
	wrong, unknown := b.login("sara", "wrong"), b.login("nobody", "wrong")
	want(t, "wrong password", wrong.StatusCode, 401)
	want(t, "unknown user looks the same", unknown.body, wrong.body)
	e.user("boss", true)
	e.st.Disable(u.ID)
	want(t, "disabled looks the same", b.login("sara", goodPassword).body, wrong.body)
	want(t, "no session", b.jars["auth.example.com"]["__Host-ca_session"], "")

	for name, h := range map[string]map[string]string{"other origin": {"Origin": "https://evil.example"}, "sibling": {"Origin": "https://one.example.com"},
		"null": {"Origin": "null"}, "none": {"Origin": ""}} {
		r := b.send(e.s.Public(), "POST", auth+"/login", url.Values{"username": {"boss"}, "password": {goodPassword}}, h)
		want(t, "login from "+name, r.StatusCode, 403)
	}
	want(t, "unknown host", b.get("https://evil.example/login").StatusCode, 421)
	want(t, "verify is not public", b.get(auth+"/verify").StatusCode, 404)
	log, _ := e.st.AuditLog(store.AuditFilter{Limit: 100})
	for _, l := range log {
		if l.Target == "nobody" {
			t.Error("unknown usernames may be mistyped passwords and must not be logged")
		}
	}
}

func TestGuessingDoesNotLockOutKnownBrowser(t *testing.T) {
	e := setup(t)
	e.user("sara", false)
	b, attacker := e.browser(), e.browser()
	attacker.ip = "198.51.100.9"
	b.login("sara", goodPassword)
	b.post(auth + "/logout")
	code := 0
	for range 7 {
		code = attacker.login("sara", "guess").StatusCode
	}
	want(t, "attacker slowed", code, 429)
	fresh := e.browser()
	want(t, "new browser waits", fresh.login("sara", goodPassword).StatusCode, 429)
	want(t, "known browser gets in", b.login("sara", goodPassword).StatusCode, 303)
}

func TestSessionChangesAtLogin(t *testing.T) {
	e := setup(t)
	e.user("sara", false)
	b := e.browser()
	b.login("sara", goodPassword)
	old := b.jars["auth.example.com"]["__Host-ca_session"]
	b.login("sara", goodPassword)
	if b.jars["auth.example.com"]["__Host-ca_session"] == old {
		t.Error("token reused")
	}
	if _, err := e.st.Session(old); err == nil {
		t.Error("old session still valid")
	}
}

func TestDashboard(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	if err := e.st.CreateRole("", "admin", ""); err != nil {
		t.Fatal(err)
	}
	e.user("mallory", false, "one:admin") // a role that is only named "admin"
	m := e.browser()
	m.login("mallory", goodPassword)
	for _, p := range []string{"/admin", "/admin/users", "/admin/users/1", "/admin/users/new", "/admin/access", "/admin/roles", "/admin/sessions", "/admin/apps", "/admin/apps/one/people", "/admin/audit"} {
		want(t, "non-admin GET "+p, m.get(auth+p).StatusCode, 404)
		want(t, "anonymous GET "+p, e.browser().get(auth+p).loc, auth+"/login")
	}
	want(t, "non-admin POST", m.post(auth+"/admin/users/2/grant-admin").StatusCode, 404)

	b := e.browser()
	b.login("boss", goodPassword)
	for _, p := range []string{"", "/users", "/users/1", "/users/1/delete", "/users/new", "/access", "/roles", "/roles/1", "/sessions", "/apps", "/apps/one/people", "/apps/one/people/1", "/apps/one/people/add", "/apps/one/roles", "/audit"} {
		want(t, "admin GET "+p, b.get(auth+"/admin"+p).StatusCode, 200)
	}
	r := b.post(auth+"/admin/users", "username", "newbie")
	tmp := regexp.MustCompile(`class="secret">([a-z0-9-]+)<`).FindStringSubmatch(r.body)
	if tmp == nil {
		t.Fatal("no temporary password shown", r.StatusCode)
	}
	want(t, "bad name", b.post(auth+"/admin/users", "username", "a b\r\nX: y").StatusCode, 422)
	want(t, "duplicate", b.post(auth+"/admin/users", "username", "NEWBIE").StatusCode, 409)
	want(t, "last admin", b.post(auth+"/admin/users/1/disable").StatusCode, 409)

	// First sign-in forces a new password before anything else.
	n := e.browser()
	want(t, "temporary login", n.login("newbie", tmp[1]).loc, auth+"/account")
	want(t, "home blocked", n.get(auth+"/").loc, auth+"/account")
	want(t, "too short", n.post(auth+"/account", "current", tmp[1], "new", "short", "confirm", "short").StatusCode, 422)
	want(t, "wrong current", n.post(auth+"/account", "current", "x", "new", goodPassword, "confirm", goodPassword).StatusCode, 401)
	want(t, "changed", n.post(auth+"/account", "current", tmp[1], "new", goodPassword, "confirm", goodPassword).loc, auth+"/account?ok=1")
	want(t, "home open", n.get(auth+"/").StatusCode, 200)

	// Changes ask for the password again after 10 minutes, keeping the form.
	e.now = e.now.Add(11 * time.Minute)
	r = b.post(auth+"/admin/roles", "app", "one", "name", "auditor")
	if !strings.Contains(r.body, "Confirm it") || !strings.Contains(r.body, `value="auditor"`) {
		t.Error("no password prompt with the original form")
	}
	want(t, "wrong confirmation", b.post(auth+"/admin/roles", "app", "one", "name", "auditor", "_password", "no").StatusCode, 401)
	want(t, "confirmed", b.post(auth+"/admin/roles", "app", "one", "name", "auditor", "_password", goodPassword).StatusCode, 303)
	want(t, "not asked again", b.post(auth+"/admin/users/3/roles", "app", "one", "role", "one:1").StatusCode, 303)

	want(t, "reset", b.post(auth+"/admin/users/3/reset").StatusCode, 200)
	want(t, "reset ends sessions", n.get(auth+"/").loc, auth+"/login")
	want(t, "delete", b.post(auth+"/admin/users/3/delete").StatusCode, 303)

	e.s.cfg().AdminAllowCIDRs = []string{"10.8.0.0/24"}
	want(t, "outside allowed network", b.get(auth+"/admin").StatusCode, 404)
}

func TestAddAppInDashboard(t *testing.T) {
	const ip = "https://203.0.113.10"
	e := setupApps(t, "203.0.113.10", config.App{Key: "fixed", Path: "/fixed", Upstream: "http://127.0.0.1:81"})
	e.user("boss", true)
	e.user("mallory", false, "fixed:manager")
	m := e.browser()
	m.post(ip+"/login", "username", "mallory", "password", goodPassword)
	want(t, "not an admin", m.post(ip+"/admin/apps", "name", "X", "key", "x", "path", "/x", "local", "8765").StatusCode, 404)

	b := e.browser()
	b.post(ip+"/login", "username", "boss", "password", goodPassword)
	want(t, "form", b.get(ip+"/admin/apps/new").StatusCode, 200)
	for name, kv := range map[string][]string{
		"no local address":   {},
		"another machine":    {"local", "http://10.0.0.5:8765"},
		"address with path":  {"local", "http://localhost:8765/x"},
		"https":              {"local", "https://localhost:8765"},
		"bad port":           {"local", "80;"},
		"port too large":     {"local", "localhost:99999"},
		"path of the login":  {"local", "8765", "path", "/admin"},
		"path in use":        {"local", "8765", "path", "/fixed"},
		"key in use":         {"local", "8765", "key", "fixed"},
		"injection in rule":  {"local", "8765", "rules", "/a{ manager"},
		"rule without roles": {"local", "8765", "rules", "/a"},
	} {
		r := b.post(ip+"/admin/apps", append(kv, "name", "Typed name")...)
		want(t, name, r.StatusCode, 422)
		want(t, name+": keeps the form", strings.Contains(r.body, `value="Typed name"`) && strings.Contains(r.body, "Not saved."), true)
	}
	if _, err := os.Stat(e.s.cfg().AppsFile()); err == nil {
		t.Error("a refused app was saved")
	}

	want(t, "name without letters", b.post(ip+"/admin/apps", "name", "!", "local", "8765").StatusCode, 422)
	want(t, "name of a login page", b.post(ip+"/admin/apps", "name", "Admin", "local", "8765").StatusCode, 422)

	// A name and a local address are enough.
	want(t, "added by name", b.post(ip+"/admin/apps", "name", " Sales Reports! ", "local", "http://localhost:8770/").loc, ip+"/admin/apps/sales-reports?ok=app")
	want(t, "address", e.s.cfg().AppURL(*e.s.cfg().App("sales-reports")), ip+"/sales-reports")
	want(t, "leads to", e.s.cfg().App("sales-reports").Upstream, "http://127.0.0.1:8770")

	want(t, "added", b.post(ip+"/admin/apps", "name", "App 1", "key", "app1", "path", "app1", "local", "8765", "max_body_mb", "5",
		"rules", "/settings manager, admin\r\n").loc, ip+"/admin/apps/app1?ok=app")
	a := e.s.cfg().App("app1")
	want(t, "path", a.Path, "/app1")
	want(t, "rule", strings.Join(a.Rules[0].Roles, "+"), "manager+admin")
	r := b.get(ip + "/admin/apps/app1")
	want(t, "NGINX must still be told", strings.Contains(r.body, "NGINX is being updated"), true)

	// It works at once: roles exist, and the session check knows the app.
	e.user("lina", false, "app1:viewer")
	l := e.browser()
	l.post(ip+"/login", "username", "lina", "password", goodPassword)
	check := func() int {
		return l.send(e.s.Verify(), "GET", ip+"/verify", nil, map[string]string{"X-Auth-App": "app1", "X-Original-Method": "GET"}).StatusCode
	}
	want(t, "opens with a role", check(), 200)

	report := func(s apply.Status) string {
		j, _ := json.Marshal(s)
		if err := os.WriteFile(e.s.StatusFile, j, 0o600); err != nil {
			t.Fatal(err)
		}
		return b.get(ip + "/admin/apps").body
	}
	hash := e.s.cfg().AppsHash
	want(t, "all well", strings.Contains(report(apply.Status{Hash: hash}), "NGINX"), false)
	want(t, "refused", strings.Contains(report(apply.Status{Hash: hash, Error: "<b>"}), "did not accept the last change and keeps the one before: &lt;b&gt;"), true)
	want(t, "note", strings.Contains(report(apply.Status{Hash: hash, Notes: []string{"nothing answers"}}), "<li>nothing answers</li>"), true)
	want(t, "check again", b.post(ip+"/admin/apply").loc, ip+"/admin/apps?ok=checking")

	want(t, "changed", b.post(ip+"/admin/apps/app1", "name", "App 1", "key", "other", "path", "/one", "local", "[::1]:8766").loc, ip+"/admin/apps/app1?ok=app")
	want(t, "key is permanent", e.s.cfg().App("other") == nil && e.s.cfg().App("app1").Path == "/one", true)
	want(t, "app of the config file", b.post(ip+"/admin/apps/fixed", "name", "x", "path", "/y", "local", "1").StatusCode, 404)
	want(t, "removing it", b.post(ip+"/admin/apps/fixed/delete").StatusCode, 404)
	want(t, "removed", b.post(ip+"/admin/apps/app1/delete").loc, ip+"/admin/apps?ok=removed")
	want(t, "closed at once", check(), 403)

	e.now = e.now.Add(11 * time.Minute)
	want(t, "asks for the password", strings.Contains(b.post(ip+"/admin/apps", "name", "Y", "key", "y", "path", "/y", "local", "8765").body, "Confirm it"), true)
	want(t, "nothing saved before that", e.s.cfg().App("y") == nil, true)
}

// Roles belong to one app each, and system admins have all of them.
func TestRolesPerApp(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	u := e.user("lina", false)
	b, l := e.browser(), e.browser()
	b.login("boss", goodPassword)
	l.login("lina", goodPassword)

	want(t, "own role of one app", b.post(auth+"/admin/roles", "app", "one", "name", "auditor").StatusCode, 303)
	want(t, "same name again", b.post(auth+"/admin/roles", "app", "one", "name", "auditor").StatusCode, 409)
	want(t, "name of a shared role", b.post(auth+"/admin/roles", "app", "one", "name", "editor").StatusCode, 409)
	want(t, "shared role with the name of an app's role", b.post(auth+"/admin/roles", "app", "", "name", "auditor").StatusCode, 409)
	want(t, "same name in another app", b.post(auth+"/admin/roles", "app", "two", "name", "auditor").StatusCode, 303)

	save := auth + "/admin/users/" + strconv.FormatInt(u.ID, 10) + "/roles"
	viewer, editor := e.roleID("", "viewer"), e.roleID("", "editor")
	auditor1, auditor2 := e.roleID("one", "auditor"), e.roleID("two", "auditor")
	// The last role belongs to app two, so it must not count in app one.
	want(t, "saved", b.post(save, "app", "one", "app", "two", "role", "one:"+editor, "role", "one:"+auditor1,
		"role", "two:"+viewer, "role", "one:"+auditor2).StatusCode, 303)
	roles := func(b *browser, app string) string {
		if r, at := b.open(app, "/"); at == "" {
			return strconv.Itoa(r.StatusCode)
		}
		return b.check(app, nil).Header.Get("X-Auth-App-Roles")
	}
	want(t, "roles in one", roles(l, "one"), "editor,auditor")
	want(t, "roles in two", roles(l, "two"), "viewer")
	want(t, "editor in one is not editor in two", l.check("two", map[string]string{"X-Auth-Require": "editor"}).StatusCode, 403)

	want(t, "form without app two", b.post(save, "app", "one", "role", "one:"+viewer).StatusCode, 303)
	want(t, "one changed", roles(l, "one"), "viewer")
	want(t, "two kept", roles(l, "two"), "viewer")
	want(t, "all removed", b.post(save, "app", "one", "app", "two").StatusCode, 303)
	want(t, "no access left", l.check("one", nil).StatusCode, 403)

	want(t, "system admin in one", roles(b, "one"), "editor,manager,viewer,auditor")
	want(t, "system admin in two", roles(b, "two"), "editor,manager,viewer,auditor")
	want(t, "system admin meets every rule", b.check("one", map[string]string{"X-Auth-Require": "whatever"}).StatusCode, 200)
}

// An app admin manages one app and nothing else.
func TestAppAdministrator(t *testing.T) {
	e := setup(t)
	boss := e.user("boss", true)
	ada, lina := e.user("ada", false, "two:viewer"), e.user("lina", false, "two:editor")
	other := e.user("zoe", false, "two:viewer")
	b, a := e.browser(), e.browser()
	b.login("boss", goodPassword)
	a.login("ada", goodPassword)
	id := func(u *store.User) string { return strconv.FormatInt(u.ID, 10) }
	one := auth + "/admin/apps/one"
	want(t, "before", a.get(one+"/people").StatusCode, 404)
	want(t, "appointed", b.post(auth+"/admin/users/"+id(ada)+"/roles", "app", "one", "app_admin", "one").StatusCode, 303)

	a.open("one", "/")
	want(t, "has every role", a.check("one", nil).Header.Get("X-Auth-App-Roles"), "editor,manager,viewer")
	want(t, "meets every rule", a.check("one", map[string]string{"X-Auth-Require": "whatever"}).StatusCode, 200)
	a.open("two", "/")
	want(t, "not in the other app", a.check("two", nil).Header.Get("X-Auth-App-Roles"), "viewer")
	want(t, "link on the home page", strings.Contains(a.get(auth+"/").body, `href="/admin/apps/one/people"`), true)
	want(t, "none for the other app", strings.Contains(a.get(auth+"/").body, "/admin/apps/two"), false)

	// Their own app.
	want(t, "people", a.get(one+"/people").StatusCode, 200)
	want(t, "new role", a.post(one+"/roles", "name", "auditor", "app", "two").StatusCode, 303)
	auditor, viewer := e.roleID("one", "auditor"), e.roleID("", "viewer")
	want(t, "unknown user", a.post(one+"/people", "username", "nobody", "role", viewer).StatusCode, 404)
	want(t, "without a role", a.post(one+"/people", "username", "lina").StatusCode, 422)
	want(t, "stranger's page", a.get(one+"/people/"+id(lina)).StatusCode, 404)
	want(t, "stranger's roles", a.post(one+"/people/"+id(lina), "role", viewer).StatusCode, 404)
	want(t, "let in", a.post(one+"/people", "username", "Lina", "role", viewer).StatusCode, 303)
	want(t, "let in again adds", a.post(one+"/people", "username", "lina", "role", auditor).StatusCode, 303)
	want(t, "listed", regexp.MustCompile(`>Viewer</span>\s*<span class="badge">Auditor<`).MatchString(a.get(one+"/people").body), true)
	want(t, "others are not", strings.Contains(a.get(one+"/people").body+a.get(one+"/people/add").body+a.get(one+"/roles").body, "zoe"), false)
	l := e.browser()
	l.login("lina", goodPassword)
	l.open("one", "/")
	want(t, "new roles", l.check("one", nil).Header.Get("X-Auth-App-Roles"), "viewer,auditor")
	want(t, "changed", a.post(one+"/people/"+id(lina), "role", auditor).StatusCode, 303)
	want(t, "at once", l.check("one", nil).Header.Get("X-Auth-App-Roles"), "auditor")
	l.open("two", "/")
	want(t, "other app untouched", l.check("two", nil).Header.Get("X-Auth-App-Roles"), "editor")

	// The hint of a shared role, for their app only.
	want(t, "new hint", a.post(one+"/roles/"+viewer+"/describe", "description", "Can ask <b>questions").StatusCode, 303)
	want(t, "their people see it", strings.Contains(a.get(one+"/people/add").body, "Can ask &lt;b&gt;questions"), true)
	want(t, "the other app does not", strings.Contains(b.get(auth+"/admin/apps/two/people/add").body, "Can ask"), false)
	r := a.get(one + "/roles/" + viewer)
	want(t, "holders in other apps stay private", r.StatusCode == 200 && !strings.Contains(r.body, "zoe") && !strings.Contains(r.body, "/delete"), true)
	want(t, "readable name", a.post(one+"/roles", "name", "Report reader", "description", "Can read").StatusCode, 303)
	want(t, "what the app receives", e.roleID("one", "report-reader") != "", true)
	a.post(one+"/people/"+id(lina), "role", auditor, "role", e.roleID("one", "report-reader"))
	home := l.get(auth + "/").body
	want(t, "own roles explained", strings.Contains(home, "Report reader") && strings.Contains(home, "Can read"), true)
	a.post(one+"/people/"+id(lina), "role", auditor)

	// Everything else is closed, also through their own app's address.
	want(t, "their role", b.post(auth+"/admin/roles", "app", "two", "name", "secret").StatusCode, 303)
	secret := e.roleID("two", "secret")
	a.post(one+"/people/"+id(lina), "role", auditor, "role", secret)
	want(t, "role of another app is not given", l.check("one", nil).Header.Get("X-Auth-App-Roles"), "auditor")
	a.post(one+"/people/"+id(lina), "role", auditor, "app_admin", "one", "app", "two", "role", "two:"+viewer)
	g, _ := e.st.Grant(lina.ID, "one")
	want(t, "cannot appoint administrators", g.Admin, false)
	for _, p := range []string{"", "/access", "/users", "/users/new", "/users/" + id(lina), "/roles", "/roles/" + auditor, "/sessions", "/apps", "/apps/new", "/apps/one",
		"/audit", "/apps/two/people", "/apps/two/people/" + id(lina), "/apps/two/people/add", "/apps/two/roles", "/apps/two/roles/" + secret, "/apps/one/roles/" + secret,
		"/apps/one/people/" + id(other), "/apps/nope/people"} {
		want(t, "GET /admin"+p, a.get(auth+"/admin"+p).StatusCode, 404)
	}
	for _, p := range []string{"/users", "/users/" + id(ada) + "/grant-admin", "/users/" + id(ada) + "/roles", "/users/" + id(lina) + "/reset",
		"/users/" + id(lina) + "/disable", "/roles", "/roles/" + auditor + "/delete", "/sessions/end-all", "/apps", "/apps/one", "/apps/one/delete",
		"/apply", "/apps/two/people", "/apps/two/people/" + id(lina), "/apps/two/roles", "/apps/two/roles/" + secret + "/delete",
		"/apps/one/roles/" + secret + "/delete", "/apps/one/roles/" + viewer + "/delete"} {
		want(t, "POST /admin"+p, a.post(auth+"/admin"+p, "username", "lina", "role", viewer, "app", "two", "app_admin", "two", "name", "x").StatusCode, 404)
	}
	want(t, "boss still system admin", func() bool { u, _ := e.st.UserByID(boss.ID); return u.AuthAdmin }(), true)
	want(t, "other origin", a.send(e.s.Public(), "POST", one+"/roles", url.Values{"name": {"x"}}, map[string]string{"Origin": "https://one.example.com"}).StatusCode, 403)

	want(t, "removed", a.post(one+"/people/"+id(lina)).StatusCode, 303)
	want(t, "closed", l.check("one", nil).StatusCode, 403)
	want(t, "role deleted", a.post(one+"/roles/"+auditor+"/delete").StatusCode, 303)

	e.now = e.now.Add(11 * time.Minute)
	want(t, "asks for the password", strings.Contains(a.post(one+"/roles", "name", "late").body, "Confirm it"), true)
	want(t, "after it", a.post(one+"/roles", "name", "late", "_password", goodPassword).loc, one+"/roles?ok=created")

	want(t, "dismissed", b.post(auth+"/admin/users/"+id(ada)+"/roles", "app", "one", "_password", goodPassword).StatusCode, 303)
	want(t, "closed to them at once", a.get(one+"/people").StatusCode, 404)
	want(t, "and the app too", a.check("one", nil).StatusCode, 403)
}

func TestExpiredTemporaryPassword(t *testing.T) {
	e := setup(t)
	hash, _ := password.Hash(context.Background(), goodPassword)
	e.st.CreateUser("late", hash, false, 24*time.Hour)
	e.now = e.now.Add(25 * time.Hour)
	want(t, "expired", e.browser().login("late", goodPassword).StatusCode, 401)
}

func TestFailsClosed(t *testing.T) {
	e := setup(t)
	e.user("sara", false, "one:viewer")
	b := e.browser()
	b.login("sara", goodPassword)
	b.open("one", "/")
	e.st.Close()
	want(t, "database gone", b.check("one", nil).StatusCode, 500)
}

func TestBackgroundRequestsGet401(t *testing.T) {
	e := setup(t)
	r := e.browser().send(e.s.Public(), "GET", "https://one.example.com/.auth/start", nil, map[string]string{"Sec-Fetch-Mode": "cors"})
	want(t, "fetch", r.StatusCode, 401)
}

func TestHTMLIsEscaped(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	b := e.browser()
	b.send(e.s.Public(), "POST", auth+"/login", url.Values{"username": {"boss"}, "password": {goodPassword}},
		map[string]string{"User-Agent": "<script>x</script>"})
	r := b.get(auth + "/admin/sessions")
	if strings.Contains(r.body, "<script>") || !strings.Contains(r.body, "&lt;script&gt;") {
		t.Error("user agent not escaped")
	}
	if c := r.Header.Get("Content-Security-Policy"); !strings.Contains(c, "default-src 'none'") || strings.Contains(c, "unsafe") {
		t.Error("weak CSP", c)
	}
}

func FuzzSafeNext(f *testing.F) {
	for _, s := range []string{"/", "/a?b=c", "//evil", `/\evil`, "https://evil", "/%2f/evil", "/\t/evil", "/.auth/logout", "@evil", "/a#b"} {
		f.Add(s)
	}
	base, _ := url.Parse("https://one.example.com/")
	f.Fuzz(func(t *testing.T, s string) {
		n := safeNext(s)
		u, err := base.Parse(n)
		if err != nil || u.Host != "one.example.com" || u.Scheme != "https" || strings.HasPrefix(n, "//") || strings.ContainsAny(n, "\\\r\n\t ") {
			t.Fatalf("%q became %q", s, n)
		}
	})
}
