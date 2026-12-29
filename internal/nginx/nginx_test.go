package nginx

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"central-auth/internal/config"
)

// This checks the generated text only. TestLive runs NGINX.
func TestRender(t *testing.T) {
	// A copy with its own data folder. The real one may hold apps on a server.
	dir := t.TempDir()
	b, err := os.ReadFile("../../deploy/config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte("/var/lib/central-auth"), []byte(filepath.ToSlash(dir)))
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		b, err := os.ReadFile("../../deploy/nginx/" + name)
		if err != nil || strings.ReplaceAll(string(b), "\r\n", "\n") != text {
			t.Errorf("deploy/nginx/%s is out of date; run central-auth nginx render", name)
		}
	}
	c.AdminAllowCIDRs = []string{"10.8.0.0/24"}
	c.Apps[0].Rules = []config.Rule{{Path: "/settings", Roles: []string{"app-admin", "guest"}}}
	if files, err = Render(c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files[HTTPFile], "listen [::]:80;") {
		t.Error("IPv6 listener missing")
	}
	conf := files[HTTPSFile]
	if strings.Count(conf, "{") != strings.Count(conf, "}") {
		t.Error("unbalanced braces")
	}
	for _, want := range []string{"allow 10.8.0.0/24;\n        deny all;", `X-Auth-Require "app-admin,guest";`,
		"location ^~ /settings {\n        auth_request /_central_auth_rule_0;"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Every location that reaches an app must check the session, drop cookies
	// and replace the identity headers.
	for _, block := range strings.Split(conf, "\n    location ")[1:] {
		if !strings.Contains(block, "proxy_pass http://127.0.0.1:") {
			continue
		}
		for _, want := range []string{"auth_request /_central_auth", `proxy_set_header Cookie "";`, "X-Auth-User          $ca_user",
			"X-Auth-General-Roles $ca_general", "X-Auth-App-Roles     $ca_roles"} {
			if !strings.Contains(block, want) {
				t.Errorf("app location without %q:\n%s", want, block)
			}
		}
	}

	c.AuthHost, c.Apps[1].Host, c.Apps[1].Path = "203.0.113.10", "", "/two"
	if files, err = Render(c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files[HTTPFile], "--preferred-profile shortlived \\\n#     --ip-address 203.0.113.10 -d app.example.com\n") {
		t.Error("wrong certbot command for an IP address")
	}
	if strings.Contains(files[HTTPSFile], "ssl_reject_handshake") {
		t.Error("browsers send no hostname for an IP address, so the default server must not refuse them")
	}

	c.Apps[1].Path = ""
	c.Apps[1].Host = strings.Repeat("long-", 9) + "name.example.com"
	c.DisableIPv6 = true
	if files, err = Render(c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files[HTTPFile], "\nserver_names_hash_bucket_size 512;\n") {
		t.Error("long hostname without a larger hash bucket")
	}
	for name, text := range files {
		if strings.Contains(text, "[::]") {
			t.Errorf("%s: IPv6 listener although disabled", name)
		}
	}
}
