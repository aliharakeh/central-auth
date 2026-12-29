package config

import (
	"os"
	"path/filepath"
	"testing"
)

func valid() Config {
	return Config{AuthHost: "auth.example.com", Database: "x.db", PublicListen: "unix:/run/a.sock", VerifyListen: "unix:/run/b.sock",
		Apps: []App{{Key: "one", Host: "one.example.com", Upstream: "http://127.0.0.1:8765"}}}
}

func TestValidate(t *testing.T) {
	c := valid()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"nginx injection in host": func(c *Config) { c.Apps[0].Host = "a.com; return 200" },
		"injection in upstream":   func(c *Config) { c.Apps[0].Upstream = "http://127.0.0.1:80;x" },
		"upstream not loopback":   func(c *Config) { c.Apps[0].Upstream = "http://10.0.0.5:80" },
		"upstream with path":      func(c *Config) { c.Apps[0].Upstream = "http://127.0.0.1:80/x" },
		"public listener":         func(c *Config) { c.PublicListen = "0.0.0.0:9000" },
		"same listener":           func(c *Config) { c.VerifyListen = c.PublicListen },
		"duplicate host":          func(c *Config) { c.Apps[0].Host = c.AuthHost },
		"dev mode on real host":   func(c *Config) { c.DevHTTP = true },
		"injection in rule":       func(c *Config) { c.Apps[0].Rules = []Rule{{Path: "/a{", Roles: []string{"x"}}} },
		"injection in rule role":  func(c *Config) { c.Apps[0].Rules = []Rule{{Path: "/a", Roles: []string{`x";`}}} },
		"rule without roles":      func(c *Config) { c.Apps[0].Rules = []Rule{{Path: "/a"}} },
		"rule on login paths":     func(c *Config) { c.Apps[0].Rules = []Rule{{Path: "/.auth/x", Roles: []string{"x"}}} },
		"injection in cert path":  func(c *Config) { c.TLS.Certificate = "/a;b" },
		"wrong ip address":        func(c *Config) { c.AuthHost = "203.0.113.500" },
		"host and path":           func(c *Config) { c.Apps[0].Path = "/one" },
		"neither host nor path":   func(c *Config) { c.Apps[0].Host = "" },
		"path of the login":       func(c *Config) { c.Apps[0].Host, c.Apps[0].Path = "", "/admin" },
		"login path, other case":  func(c *Config) { c.Apps[0].Host, c.Apps[0].Path = "", "/Login" },
		"reserved prefix":         func(c *Config) { c.Apps[0].Host, c.Apps[0].Path = "", "/.auth" },
		"root path":               func(c *Config) { c.Apps[0].Host, c.Apps[0].Path = "", "/" },
		"nested path":             func(c *Config) { c.Apps[0].Host, c.Apps[0].Path = "", "/a/b" },
		"injection in path":       func(c *Config) { c.Apps[0].Host, c.Apps[0].Path = "", "/a{" },
		"port of the service":     func(c *Config) { c.PublicListen = "127.0.0.1:8765" },
		"keep_path without path":  func(c *Config) { c.Apps[0].KeepPath = true },
		"duplicate path": func(c *Config) {
			c.Apps[0].Host, c.Apps[0].Path = "", "/a"
			c.Apps = append(c.Apps, App{Key: "two", Path: "/a", Upstream: "http://127.0.0.1:8766"})
		},
		"bad network": func(c *Config) { c.AdminAllowCIDRs = []string{"all"} },
	} {
		c := valid()
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAppAddresses(t *testing.T) {
	c := valid()
	c.Apps = append(c.Apps, App{Key: "two", Path: "/two", Upstream: "http://127.0.0.1:8766"})
	for _, host := range []string{"203.0.113.10", "example.com"} { // only this changes with a new domain
		c.AuthHost = host
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if got := c.AppURL(c.Apps[1]); got != "https://"+host+"/two" {
			t.Error(got)
		}
		if c.ByIP() != (host == "203.0.113.10") {
			t.Error("ByIP is wrong for", host)
		}
	}
	if got := c.AppURL(c.Apps[0]); got != "https://one.example.com" {
		t.Error(got)
	}
	if len(c.Hosts()) != 2 || c.AppByHost("") != nil {
		t.Error("an app with a path has no host of its own")
	}
}

func TestAppsFile(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "config.json")
	text := `{"auth_host": "203.0.113.10", "database": "` + filepath.ToSlash(dir) + `/a.db", "public_listen": "unix:/a", "verify_listen": "unix:/b",
		"apps": [{"key": "one", "path": "/one", "upstream": "http://127.0.0.1:8765"}]}`
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(conf)
	if err != nil || c.AppsHash != "" {
		t.Fatal(err, c)
	}
	two := App{Key: "two", Path: "/two", Upstream: "http://127.0.0.1:8766"}
	n, err := c.WithManaged([]App{two})
	if err != nil || len(c.Apps) != 1 {
		t.Fatal(err, c.Apps)
	}
	if err := n.SaveManaged(); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(conf); err != nil || c.AppsHash != n.AppsHash || len(c.Managed()) != 1 || c.Managed()[0].Key != "two" || c.App("one").Managed {
		t.Fatal(err, c)
	}
	if n, err = c.WithManaged([]App{{Key: "three", Path: "/one", Upstream: "http://127.0.0.1:8767"}}); err == nil {
		t.Error("path of the config file accepted twice")
	}
	// Root reads this file, but the service writes it.
	for name, bad := range map[string]string{"injection": `{"apps": [{"key": "x", "path": "/x;{", "upstream": "http://127.0.0.1:1"}]}`,
		"unknown field": `{"apps": [], "auth_host": "evil"}`, "broken": `{`, "empty": ``} {
		if err := os.WriteFile(c.AppsFile(), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(conf); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	os.Remove(c.AppsFile())
	if err := os.Symlink(conf, c.AppsFile()); err == nil {
		if _, err := Load(conf); err == nil {
			t.Error("symbolic link accepted")
		}
	}
}

func TestAdminAllowed(t *testing.T) {
	c := valid()
	if !c.AdminAllowed("8.8.8.8") {
		t.Error("an empty list must allow everyone")
	}
	c.AdminAllowCIDRs = []string{"10.8.0.0/24"}
	if !c.AdminAllowed("10.8.0.7") || c.AdminAllowed("10.9.0.7") || c.AdminAllowed("unknown") {
		t.Error("allow list not applied")
	}
}
