package apply

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"central-auth/internal/config"
)

func TestRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("servers run Linux")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "config.json")
	if err := os.WriteFile(conf, []byte(`{"auth_host": "203.0.113.10", "database": "`+dir+`/a.db", "public_listen": "unix:/a", "verify_listen": "unix:/b",
		"tls": {"certificate": "`+dir+`/none", "key": "/k", "acme_webroot": "/w"}, "apps": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	d := Dirs{Nginx: dir + "/nginx", State: dir + "/state"}
	var calls []string
	refuse := false
	run := func(args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		if refuse && args[0] == "nginx" {
			return "", errors.New("emerg")
		}
		return "", nil
	}
	expect := func(name, wantCalls string, wantErr bool) *Status {
		t.Helper()
		calls = nil
		err := Run(conf, d, run)
		if got := strings.Join(calls, "|"); got != wantCalls || (err != nil) != wantErr {
			t.Errorf("%s: calls %q, error %v", name, got, err)
		}
		st, err := ReadStatus(d.State + "/status.json")
		if err != nil {
			t.Fatal(err)
		}
		if (st.Error != "") != wantErr {
			t.Errorf("%s: status %+v", name, st)
		}
		return st
	}
	const reload = "nginx -t|systemctl reload nginx"
	expect("first", reload, false)
	expect("no change", "", false)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	save := func(path string) string {
		c, err := config.Load(conf)
		if err == nil {
			c, err = c.WithManaged([]config.App{{Key: "app1", Name: "App 1", Path: path, Upstream: "http://" + l.Addr().String()}})
		}
		if err == nil {
			err = c.SaveManaged()
		}
		if err != nil {
			t.Fatal(err)
		}
		return c.AppsHash
	}
	hash := save("/app1")
	if st := expect("app added", reload, false); st.Hash != hash || len(st.Notes) != 0 {
		t.Errorf("status %+v", st)
	}
	l.Close()
	if st := expect("app stopped", "", false); len(st.Notes) != 1 || !strings.Contains(st.Notes[0], "nothing answers") {
		t.Errorf("status %+v", st)
	}

	good := content(d.Nginx + "/central-auth-https.conf")
	if !strings.Contains(good, "location ^~ /app1/ {") {
		t.Error("the app is not in the NGINX file")
	}
	refuse = true
	hash = save("/app2")
	if st := expect("NGINX refuses", "nginx -t", true); st.Hash != hash {
		t.Errorf("status %+v", st)
	}
	if content(d.Nginx+"/central-auth-https.conf") != good {
		t.Error("the working file was not put back")
	}
	refuse = false
	expect("tried again", reload, false)

	if err := os.WriteFile(dir+"/apps.json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	expect("broken apps file", "", true)
}
