// Package config loads and strictly validates the service configuration.
// Values end up in generated NGINX files, so every string is checked against
// a narrow pattern.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Rule requires one of Roles for every request below Path.
type Rule struct {
	Path  string   `json:"path"`
	Roles []string `json:"roles"`
}

// App is one protected application.
type App struct {
	Key          string `json:"key"`
	Name         string `json:"name"`
	Host         string `json:"host"`
	Upstream     string `json:"upstream"`
	UpstreamHost string `json:"upstream_host"`
	MaxBodyMB    int    `json:"max_body_mb"`
	// PassCookies lets the app use its own cookies. Login cookies are always
	// removed.
	PassCookies bool   `json:"pass_cookies"`
	Rules       []Rule `json:"rules"`
}

// UpstreamPort returns the port the app listens on.
func (a App) UpstreamPort() string {
	return a.Upstream[strings.LastIndex(a.Upstream, ":")+1:]
}

type TLS struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	ACMEWebroot string `json:"acme_webroot"`
}

type Config struct {
	AuthHost        string   `json:"auth_host"`
	Database        string   `json:"database"`
	PublicListen    string   `json:"public_listen"`
	VerifyListen    string   `json:"verify_listen"`
	IdleMinutes     int      `json:"session_idle_minutes"`
	MaxHours        int      `json:"session_max_hours"`
	AdminAllowCIDRs []string `json:"admin_allow_cidrs"`
	TLS             TLS      `json:"tls"`
	Apps            []App    `json:"apps"`

	// DisableIPv6 leaves the IPv6 listeners out of the NGINX files, for
	// servers whose kernel has IPv6 switched off.
	DisableIPv6 bool `json:"disable_ipv6"`

	// DevHTTP serves plain HTTP cookies and URLs. It is only accepted when
	// every hostname is localhost.
	DevHTTP bool `json:"dev_http"`
}

var (
	hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	pathRE = regexp.MustCompile(`^/[A-Za-z0-9/_.-]*$`)
	// NameRE limits app keys and role names to header-safe characters.
	NameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("%s: unexpected data after the configuration", path)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Validate applies defaults and reports every problem found.
func (c *Config) Validate() error {
	if c.IdleMinutes == 0 {
		c.IdleMinutes = 30
	}
	if c.MaxHours == 0 {
		c.MaxHours = 12
	}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if c.IdleMinutes < 1 || c.MaxHours < 1 || c.IdleMinutes > c.MaxHours*60 {
		bad("session_idle_minutes and session_max_hours must be positive, with idle no longer than max")
	}
	if c.Database == "" || strings.Contains(c.Database, "?") {
		bad("database must be a file path without '?'")
	}
	hosts := map[string]bool{}
	checkHost := func(field, h string) {
		name := h
		if c.DevHTTP {
			if n, _, err := net.SplitHostPort(h); err == nil {
				name = n
			}
			if name != "localhost" && !strings.HasSuffix(name, ".localhost") {
				bad("%s: dev_http only allows localhost names, got %q", field, h)
			}
		}
		if len(name) > 253 || !hostRE.MatchString(name) {
			bad("%s: invalid lowercase hostname %q", field, h)
		}
		if hosts[h] {
			bad("%s: hostname %q is used twice", field, h)
		}
		hosts[h] = true
	}
	checkHost("auth_host", c.AuthHost)
	for _, l := range []struct{ f, v string }{{"public_listen", c.PublicListen}, {"verify_listen", c.VerifyListen}} {
		if err := checkListen(l.v); err != nil {
			bad("%s: %w", l.f, err)
		}
	}
	if c.PublicListen == c.VerifyListen {
		bad("public_listen and verify_listen must differ")
	}
	for _, s := range c.AdminAllowCIDRs {
		if _, err := netip.ParsePrefix(s); err != nil {
			bad("admin_allow_cidrs: %w", err)
		}
	}
	for _, p := range []struct{ f, v string }{{"certificate", c.TLS.Certificate}, {"key", c.TLS.Key}, {"acme_webroot", c.TLS.ACMEWebroot}} {
		if p.v != "" && !pathRE.MatchString(p.v) {
			bad("tls.%s: must be an absolute path without special characters", p.f)
		}
	}
	keys := map[string]bool{}
	for i := range c.Apps {
		a := &c.Apps[i]
		f := fmt.Sprintf("apps[%d]", i)
		if !NameRE.MatchString(a.Key) {
			bad("%s.key: use lowercase letters, digits and dashes", f)
		}
		if keys[a.Key] {
			bad("%s.key: %q is used twice", f, a.Key)
		}
		keys[a.Key] = true
		if a.Name == "" {
			a.Name = a.Key
		}
		checkHost(f+".host", a.Host)
		u, err := url.Parse(a.Upstream)
		if err != nil || u.Scheme != "http" || u.Port() == "" || a.Upstream != "http://"+u.Host || !isLoopback(u.Hostname()) {
			bad("%s.upstream: must look like http://127.0.0.1:8765 (apps must only listen on loopback)", f)
		}
		if a.UpstreamHost != "" && !hostRE.MatchString(a.UpstreamHost) {
			bad("%s.upstream_host: invalid hostname", f)
		}
		if a.MaxBodyMB == 0 {
			a.MaxBodyMB = 100
		}
		if a.MaxBodyMB < 0 {
			bad("%s.max_body_mb: must be positive", f)
		}
		paths := map[string]bool{}
		for _, r := range a.Rules {
			if !pathRE.MatchString(r.Path) || r.Path == "/" || strings.HasPrefix(r.Path, "/.auth") || paths[r.Path] {
				bad("%s.rules: invalid, reserved or repeated path %q", f, r.Path)
			}
			paths[r.Path] = true
			if len(r.Roles) == 0 {
				bad("%s.rules: %q needs at least one role", f, r.Path)
			}
			for _, role := range r.Roles {
				if !NameRE.MatchString(role) {
					bad("%s.rules: invalid role %q", f, role)
				}
			}
		}
	}
	return errors.Join(errs...)
}

func isLoopback(h string) bool {
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

func checkListen(s string) error {
	if p, ok := strings.CutPrefix(s, "unix:"); ok {
		if !pathRE.MatchString(p) {
			return errors.New("socket must be an absolute path without special characters")
		}
		return nil
	}
	h, _, err := net.SplitHostPort(s)
	if err != nil || !isLoopback(h) {
		return errors.New("must be unix:/path.sock or a loopback address such as 127.0.0.1:9000")
	}
	return nil
}

// Listen opens a configured listener. Sockets are readable by owner and group.
func Listen(s string) (net.Listener, error) {
	p, ok := strings.CutPrefix(s, "unix:")
	if !ok {
		return net.Listen("tcp", s)
	}
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", p)
		}
		if err := os.Remove(p); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(p, 0o660); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (c *Config) Idle() time.Duration { return time.Duration(c.IdleMinutes) * time.Minute }
func (c *Config) Max() time.Duration  { return time.Duration(c.MaxHours) * time.Hour }

// Origin returns the browser origin of a configured host.
func (c *Config) Origin(host string) string {
	if c.DevHTTP {
		return "http://" + host
	}
	return "https://" + host
}

func (c *Config) App(key string) *App {
	for i := range c.Apps {
		if c.Apps[i].Key == key {
			return &c.Apps[i]
		}
	}
	return nil
}

func (c *Config) AppByHost(host string) *App {
	for i := range c.Apps {
		if c.Apps[i].Host == host {
			return &c.Apps[i]
		}
	}
	return nil
}

// AdminAllowed reports whether ip may reach the dashboard.
func (c *Config) AdminAllowed(ip string) bool {
	if len(c.AdminAllowCIDRs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, s := range c.AdminAllowCIDRs {
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}
