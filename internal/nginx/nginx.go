// Package nginx turns the service configuration into NGINX files. It only
// produces text; it never runs or reloads NGINX.
package nginx

import (
	"bytes"
	_ "embed"
	"errors"
	"regexp"
	"strings"
	"text/template"

	"central-auth/internal/config"
)

//go:embed http.conf.tmpl
var httpTmpl string

//go:embed https.conf.tmpl
var httpsTmpl string

const (
	HTTPFile  = "central-auth-http.conf"
	HTTPSFile = "central-auth-https.conf"
)

// site is one location that leads to an app.
type site struct {
	config.App
	Public string // hostname or IP address in the browser
	Below  string // path of the location inside the app, such as / or /settings
}

// Self matches every address by which the app may call itself in a redirect.
func (s site) Self() string {
	names := []string{regexp.QuoteMeta(s.Public), regexp.QuoteMeta(strings.TrimSuffix(strings.TrimPrefix(s.Upstream, "http://"), ":"+s.UpstreamPort()))}
	if s.UpstreamHost != "" {
		names = append(names, regexp.QuoteMeta(s.UpstreamHost))
	}
	return "https?://(?:" + strings.Join(names, "|") + ")(?::" + s.UpstreamPort() + ")?"
}

// Render returns the files by name.
func Render(c *config.Config) (map[string]string, error) {
	if c.DevHTTP {
		return nil, errors.New("dev_http is on; use a production configuration")
	}
	if c.TLS.Certificate == "" || c.TLS.Key == "" || c.TLS.ACMEWebroot == "" {
		return nil, errors.New("tls.certificate, tls.key and tls.acme_webroot are required")
	}
	hosts := c.Hosts()
	longHost := false
	for _, h := range hosts {
		longHost = longHost || len(h) > 40
	}
	funcs := template.FuncMap{"join": strings.Join, "quote": regexp.QuoteMeta,
		"site": func(a config.App, below string) site { return site{a, c.AppHost(a), below} }}
	out := map[string]string{}
	for name, text := range map[string]string{HTTPFile: httpTmpl, HTTPSFile: httpsTmpl} {
		t, err := template.New(name).Funcs(funcs).Parse(text)
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		if err := t.Execute(&b, map[string]any{"C": c, "Hosts": hosts, "LongHost": longHost}); err != nil {
			return nil, err
		}
		out[name] = b.String()
	}
	return out, nil
}
