package config

import (
	"strings"
	"testing"
)

func TestLocations(t *testing.T) {
	guest, admin, editor := []string{"app-guest"}, []string{"app-admin"}, []string{"editor"}
	write := []string{"POST", "PUT", "PATCH", "DELETE"}
	for _, c := range []struct {
		name  string
		deny  bool
		rules []Rule
		want  string // "path need" or "=path need" for exact ones
	}{
		{"as before", false, []Rule{{Path: "/settings", Roles: []string{"app-admin", "x"}}}, "/settings app-admin,x"},
		{"one method", false, []Rule{{Path: "/r", Methods: write, Roles: editor}}, "/r POST,PUT,PATCH,DELETE:editor ANY"},
		{"methods first, in any order", false, []Rule{{Path: "/r", Roles: admin}, {Path: "/r", Methods: []string{"GET"}, Roles: guest}}, "/r GET,HEAD:app-guest app-admin"},
		{"HEAD on its own", false, []Rule{{Path: "/r", Methods: []string{"GET"}, Roles: guest}, {Path: "/r", Methods: []string{"HEAD"}, Roles: admin}},
			"/r GET:app-guest HEAD:app-admin ANY"},
		// A rule for one method must not open the others.
		{"the shorter path decides about the rest", false, []Rule{{Path: "/admin", Roles: admin}, {Path: "/admin/export", Methods: []string{"GET"}, Roles: editor}},
			"/admin app-admin|/admin/export GET,HEAD:editor app-admin"},
		{"public is exact", false, []Rule{{Path: "/health", Public: true}}, "=/health PUBLIC"},
		{"public folder", false, []Rule{{Path: "/hooks/", Public: true}}, "/hooks/ PUBLIC"},
		{"public method", false, []Rule{{Path: "/admin", Roles: admin}, {Path: "/admin/hook", Methods: []string{"POST"}, Public: true}},
			"/admin app-admin|=/admin/hook POST:PUBLIC app-admin"},
		{"public and a role at one path", false, []Rule{{Path: "/h", Methods: []string{"POST"}, Public: true}, {Path: "/h", Roles: admin}},
			"=/h POST:PUBLIC app-admin|/h app-admin"},
		{"rule below a public folder", false, []Rule{{Path: "/p/", Public: true}, {Path: "/p/secret", Roles: admin}}, "/p/ PUBLIC|/p/secret app-admin"},
		{"deny unlisted", true, []Rule{{Path: "/", Roles: guest}, {Path: "/r", Methods: []string{"GET"}, Roles: guest}},
			"=/ app-guest|=/r GET,HEAD:app-guest app-admin|/r/ GET,HEAD:app-guest app-admin|/r app-admin"},
		{"deny unlisted, similar name", true, []Rule{{Path: "/r", Roles: guest}, {Path: "/r-old", Methods: []string{"GET"}, Roles: editor}},
			"=/r app-guest|/r/ app-guest|/r app-admin|=/r-old GET,HEAD:editor app-admin|/r-old/ GET,HEAD:editor app-admin|/r-old app-admin"},
	} {
		cfg := valid()
		cfg.Apps[0].Rules, cfg.Apps[0].DenyUnlisted = c.rules, c.deny
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		var got []string
		for _, l := range cfg.Apps[0].Locations() {
			s := l.Path + " " + l.Need
			if l.Exact {
				s = "=" + s
			}
			got = append(got, s)
		}
		if g := strings.Join(got, "|"); g != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, g, c.want)
		}
	}
	a := App{Rules: []Rule{{Path: "/", Public: true}}, DenyUnlisted: true}
	if a.Home() != "PUBLIC" || a.Default() != "app-admin" {
		t.Error("home page:", a.Home(), a.Default())
	}
}

func TestNeeded(t *testing.T) {
	for _, c := range []struct{ need, method, want string }{
		{"", "GET", "ANY"}, {"app-admin,x", "GET", "app-admin,x"}, {"GET,HEAD:x POST:PUBLIC y", "HEAD", "x"},
		{"GET,HEAD:x POST:PUBLIC y", "POST", "PUBLIC"}, {"GET,HEAD:x POST:PUBLIC y", "DELETE", "y"}, {"GET:x", "POST", ""},
		{"GET:x ANY", "get", "ANY"}, {" ", "GET", ""},
	} {
		if got := Needed(c.need, c.method); got != c.want {
			t.Errorf("%q for %s: got %q, want %q", c.need, c.method, got, c.want)
		}
	}
}

func TestNewSettingsAreChecked(t *testing.T) {
	r := []string{"x"}
	for name, change := range map[string]func(*App){
		"header injection":       func(a *App) { a.UserHeader = "X;y" },
		"header underscore":      func(a *App) { a.UserHeader = "Remote_User" },
		"header of NGINX":        func(a *App) { a.UserHeader = "x-forwarded-FOR" },
		"header of HTTP":         func(a *App) { a.RolesHeader = "Content-Type" },
		"header of this service": func(a *App) { a.RolesHeader = "X-Auth-User" },
		"same header twice":      func(a *App) { a.UserHeader, a.RolesHeader = "Remote-User", "remote-user" },
		"names without header":   func(a *App) { a.RoleNames = map[string]string{"app-admin": "A"} },
		"name with comma":        func(a *App) { a.RolesHeader, a.RoleNames = "R", map[string]string{"app-guest": "a,admin"} },
		"name with line break":   func(a *App) { a.RolesHeader, a.RoleNames = "R", map[string]string{"app-guest": "a\nb"} },
		"name for super-admin":   func(a *App) { a.RolesHeader, a.RoleNames = "R", map[string]string{"super-admin": "a"} },
		"unknown method":         func(a *App) { a.Rules = []Rule{{Path: "/a", Methods: []string{"PSOT"}, Roles: r}} },
		"lowercase method":       func(a *App) { a.Rules = []Rule{{Path: "/a", Methods: []string{"get"}, Roles: r}} },
		"same method twice": func(a *App) {
			a.Rules = []Rule{{Path: "/a", Methods: []string{"GET", "PUT"}, Roles: r}, {Path: "/a", Methods: []string{"PUT"}, Roles: r}}
		},
		"public and roles":        func(a *App) { a.Rules = []Rule{{Path: "/a", Public: true, Roles: r}} },
		"public login path":       func(a *App) { a.Rules = []Rule{{Path: "/.auth/", Public: true}} },
		"path of the check":       func(a *App) { a.Rules = []Rule{{Path: "/_central_auth", Public: true}} },
		"/ that looks like all":   func(a *App) { a.Rules = []Rule{{Path: "/", Roles: r}} },
		"token in place of role":  func(a *App) { a.Rules = []Rule{{Path: "/a", Roles: []string{"PUBLIC"}}} },
		"method in place of role": func(a *App) { a.Rules = []Rule{{Path: "/a", Roles: []string{"GET:x"}}} },
	} {
		c := valid()
		change(&c.Apps[0])
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSentRoles(t *testing.T) {
	a := App{RolesHeader: "Remote-Groups"}
	if got := a.SentRoles([]string{"app-guest", "editor"}); got != "app-guest,editor" {
		t.Error(got)
	}
	a.RoleNames = map[string]string{"app-guest": "Viewer", "editor": "Editor", "writer": "Editor"}
	if got := a.SentRoles([]string{"app-guest", "editor", "writer", "other"}); got != "Viewer,Editor" {
		t.Error(got)
	}
	if got := a.SentRoles([]string{"app-admin"}); got != "" {
		t.Error("a role without a name was sent:", got)
	}
	a.UserHeader = "remote-user"
	cleared := strings.Join(a.ClearedHeaders(), " ") + " "
	if strings.HasPrefix(cleared, "Remote-User ") || !strings.Contains(cleared, "Remote-Email ") {
		t.Error(cleared)
	}
	if all := strings.Join((App{}).ClearedHeaders(), " ") + " "; !strings.Contains(all, "X-Original-URL ") || !strings.Contains(all, "Remote-User ") {
		t.Error("an app without extra headers must be protected too:", all)
	}
}
