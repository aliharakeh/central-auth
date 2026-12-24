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
		"bad network":             func(c *Config) { c.AdminAllowCIDRs = []string{"all"} },
	} {
		c := valid()
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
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
