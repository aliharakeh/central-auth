package config

import "testing"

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
		"injection in rule":       func(c *Config) { c.Apps[0].Rules = []Rule{{"/a{", []string{"x"}}} },
		"injection in rule role":  func(c *Config) { c.Apps[0].Rules = []Rule{{"/a", []string{`x";`}}} },
		"rule without roles":      func(c *Config) { c.Apps[0].Rules = []Rule{{"/a", nil}} },
		"rule on login paths":     func(c *Config) { c.Apps[0].Rules = []Rule{{"/.auth/x", []string{"x"}}} },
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
