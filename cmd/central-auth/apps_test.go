package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"central-auth/deploy"
	"central-auth/internal/apply"
	"central-auth/internal/config"
)

// TestAppCommands goes through what an agent does with a new app.
func TestAppCommands(t *testing.T) {
	rootInTests = true
	dir := t.TempDir()
	conf := filepath.Join(dir, "config.json")
	write := func(name, text string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("config.json", `{"auth_host": "auth.example.com", "database": "`+filepath.ToSlash(dir)+`/a.db", "public_listen": "unix:/a", "verify_listen": "unix:`+filepath.ToSlash(dir)+`/v",
		"apps": [{"key": "fixed", "path": "/fixed", "upstream": "http://127.0.0.1:81"}]}`)
	statusFile, nginxWait = filepath.Join(dir, "status.json"), 0
	var out bytes.Buffer
	stdout = &out
	defer func() {
		rootInTests = false
		stdin, stdout, statusFile, nginxWait = os.Stdin, os.Stdout, apply.StatusFile, 20*time.Second
	}()

	// do returns the output and the error in one text.
	do := func(input string, args ...string) string {
		t.Helper()
		out.Reset()
		stdin = strings.NewReader(input)
		if err := run(conf, args); err != nil {
			return out.String() + "ERROR " + err.Error()
		}
		return out.String()
	}
	expect := func(what, got string, want ...string) {
		t.Helper()
		for _, w := range want {
			no, found := strings.CutPrefix(w, "!")
			if strings.Contains(got, no) == found {
				t.Errorf("%s: want %q in:\n%s", what, w, got)
			}
		}
	}
	saved := func() *config.Config {
		t.Helper()
		c, err := config.Load(conf)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	expect("check", do(deploy.App, "app", "check", "-"), "reports is valid", "!ERROR")
	expect("unknown field", do(`{"key": "a", "upstreem": "1"}`, "app", "check", "-"), "ERROR", "upstreem")
	expect("unknown role", do(`{"key": "a", "upstream": "8001", "rules": [{"path": "/x", "roles": ["editor"]}]}`, "app", "check", "-"), "ERROR", `no role "editor"`)
	expect("fixed role as extra", do(`{"key": "a", "upstream": "8001", "extra_roles": [{"name": "guest"}]}`, "app", "check", "-"), "ERROR")
	expect("other machine", do(`{"key": "a", "upstream": "http://10.0.0.1:80"}`, "app", "check", "-"), "ERROR", "upstream")
	expect("path in use", do(`{"key": "a", "upstream": "8001", "path": "/fixed"}`, "app", "check", "-"), "ERROR", "used twice")
	expect("app of the config file", do(`{"key": "fixed", "upstream": "8001"}`, "app", "apply", "-"), "ERROR", "in the config file")

	expect("dry run", do(deploy.App, "app", "apply", "-", "--dry-run"), `+ key: "reports"`, "+ rule: GET /api/reports app-guest", "+ extra role: report-editor", "nothing was changed", "!ERROR")
	if len(saved().Managed()) != 0 {
		t.Fatal("the dry run saved the app")
	}
	expect("apply", do(deploy.App, "app", "apply", "-"), "Saved. Address: https://auth.example.com/reports/", "ERROR saved, but NGINX does not know it yet")
	if len(saved().Managed()) != 1 {
		t.Fatal("not saved")
	}

	report := func(s apply.Status) {
		s.Hash = saved().AppsHash
		b, _ := json.Marshal(s)
		write("status.json", string(b))
	}
	report(apply.Status{Notes: []string{"nothing answers"}})
	expect("again", do(deploy.App, "app", "apply", "-"), "No changes", "The service and NGINX use it", "Note: nothing answers", "!ERROR", "!+ ")
	report(apply.Status{Error: "bad file"})
	ln, err := net.Listen("unix", filepath.Join(dir, "v"))
	if err != nil {
		t.Fatal(err)
	}
	version := saved().AppsHash
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if version == "" {
			http.NotFound(w, r)
		}
		io.WriteString(w, version)
	})}
	go hs.Serve(ln)
	defer hs.Close()
	expect("service has it", do(deploy.App, "app", "apply", "-"), "!does not answer", "!older version")
	version = ""
	expect("older service", do(deploy.App, "app", "apply", "-"), "ERROR saved, but an older version")
	hs.Close()
	expect("refused by NGINX", do(deploy.App, "app", "apply", "-"), "ERROR saved, but NGINX did not accept it", "bad file")

	// What "show" prints can be changed and applied.
	shown := do("", "app", "show", "reports")
	expect("show", shown, `"extra_roles"`, `"report-editor"`)
	expect("show and apply", do(shown, "app", "apply", "-"), "No changes")

	hook := strings.Replace(deploy.App, `"rules": [`, `"rules": [ { "path": "/hook", "methods": ["POST"], "public": true },`, 1)
	expect("public, dry run", do(hook, "app", "apply", "--dry-run", "-"), "WARNING", "POST /hook PUBLIC", "!ERROR")
	expect("public", do(hook, "app", "apply", "-"), "WARNING", "ERROR not saved", "--allow-public")
	if len(saved().App("reports").PublicRules()) != 0 {
		t.Fatal("a public path was saved without consent")
	}
	do(hook, "app", "apply", "-", "--allow-public")
	expect("public, already there", do(hook, "app", "apply", "-"), "No changes", "!WARNING")

	list := write("list", "# comment\n\nGET / app-guest\nGET /api/reports/1 app-guest\nDELETE /api/reports/1 app-admin,report-editor\nPOST /hook PUBLIC\nGET /forgotten app-admin\nPUT /api/settings\n")
	expect("routes", do("", "app", "routes", "reports", list), "!WRONG", "!ERROR")
	expect("routes of a file", do(hook, "app", "routes", "-", list), "!WRONG", "!ERROR")
	expect("wrong route", do("GET /api/settings app-guest", "app", "routes", "reports", "-"), "WRONG, expected app-guest", "ERROR 1 of 1")
	expect("empty list", do("", "app", "routes", "reports", "-"), "ERROR")
	expect("query", do("GET /a?b", "app", "routes", "reports", "-"), "ERROR line 1")
	expect("table", do("", "app", "routes", "reports"), "/hook", "PUBLIC", "everything else")

	expect("new user", do("", "user", "create", "Lina"), "!ERROR")
	expect("users", do("", "user", "list"), "lina", "guest")
	expect("access", do("", "access", "set", "lina", "reports", "app-guest,report-editor"), "lina in reports: app-guest, report-editor")
	expect("access list", do("", "access", "list", "reports", "--json"), `"report-editor"`)
	for _, bad := range [][]string{{"lina", "nope", "app-guest"}, {"nobody", "reports", "app-guest"}, {"lina", "reports", "report-editor"},
		{"lina", "reports", "app-guest,app-admin"}, {"lina", "reports", "app-guest,nope"}, {"lina", "reports", "super-admin"}} {
		expect("bad access", do("", append([]string{"access", "set"}, bad...)...), "ERROR")
	}
	expect("unchanged by these", do("", "access", "list", "reports"), "app-guest,report-editor")

	expect("role in use by a rule", do("", "role", "remove", "reports", "report-editor"), "ERROR", "still names this role")
	expect("role", do("", "role", "add", "reports", "auditor", "Reads all"), "Done")
	expect("role not in the file", do(hook, "app", "apply", "-"), `Kept the extra role "auditor"`, "No changes")
	expect("role removed", do("", "role", "remove", "reports", "auditor"), "Done")
	expect("no access", do("", "access", "set", "lina", "reports", "none"), "lina in reports: none")

	expect("remove, config file", do("", "app", "remove", "fixed"), "ERROR", "config file")
	expect("remove", do("", "app", "remove", "reports"), "Removed reports")
	expect("list", do("", "app", "list"), "fixed", "!reports")

	conf = filepath.Join(dir, "none.json")
	expect("check without a server", do(deploy.App, "app", "check", "-"), "is valid", "!ERROR")
	expect("apply without a server", do(deploy.App, "app", "apply", "-"), "ERROR")
}
