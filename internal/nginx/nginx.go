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

// Render returns the files by name.
func Render(c *config.Config) (map[string]string, error) {
	if c.DevHTTP {
		return nil, errors.New("dev_http is on; use a production configuration")
	}
	if c.TLS.Certificate == "" || c.TLS.Key == "" || c.TLS.ACMEWebroot == "" {
		return nil, errors.New("tls.certificate, tls.key and tls.acme_webroot are required")
	}
	hosts := []string{c.AuthHost}
	longHost := len(c.AuthHost) > 40
	for _, a := range c.Apps {
		hosts = append(hosts, a.Host)
		longHost = longHost || len(a.Host) > 40
	}
	funcs := template.FuncMap{"join": strings.Join, "quote": regexp.QuoteMeta}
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
