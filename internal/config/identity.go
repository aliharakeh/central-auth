package config

import (
	"regexp"
	"slices"
	"strings"
)

var (
	// headerRE leaves out underscores: many apps cannot tell them from dashes.
	headerRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	// sentRoleRE leaves out the comma, which separates roles.
	sentRoleRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 _.@/:-]{0,62}[A-Za-z0-9])?$`)
)

// takenHeaders mean something to NGINX, to HTTP or to this service. A second
// value under the same name would confuse the app.
var takenHeaders = map[string]bool{"authorization": true, "connection": true, "cookie": true, "date": true, "expect": true,
	"forwarded": true, "host": true, "keep-alive": true, "origin": true, "range": true, "referer": true, "te": true, "trailer": true,
	"transfer-encoding": true, "upgrade": true, "user-agent": true, "via": true, "x-real-ip": true, "x-requested-with": true,
	"x-forwarded-for": true, "x-forwarded-host": true, "x-forwarded-port": true, "x-forwarded-prefix": true,
	"x-forwarded-proto": true, "x-forwarded-scheme": true, "x-forwarded-server": true, "x-forwarded-ssl": true,
	"x-auth-user": true, "x-auth-app": true, "x-auth-app-roles": true, "x-auth-general-roles": true, "x-auth-require": true,
	"x-http-method": true, "x-http-method-override": true, "x-method-override": true}

var takenPrefixes = []string{"accept", "access-control-", "cache-", "content-", "if-", "proxy-", "sec-"}

// identityHeaders are names under which ready-made apps commonly trust a proxy.
var identityHeaders = []string{"Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups", "Remote-Role", "Remote-Roles",
	"X-Remote-User", "X-Remote-Name", "X-Remote-Email", "X-Remote-Group", "X-Remote-Groups", "X-Remote-Role", "X-Remote-Roles",
	"X-Forwarded-User", "X-Forwarded-Preferred-Username", "X-Forwarded-Email", "X-Forwarded-Groups", "X-Forwarded-Access-Token",
	"X-Auth-Request-User", "X-Auth-Request-Preferred-Username", "X-Auth-Request-Email", "X-Auth-Request-Groups",
	"X-WebAuth-User", "X-WebAuth-Name", "X-WebAuth-Email", "X-WebAuth-Role", "X-WebAuth-Groups", "X-WebAuth-Fullname",
	"X-Auth-Username", "X-Auth-Name", "X-Auth-Email", "X-Auth-Groups", "X-Auth-Role", "X-Auth-Roles", "X-User", "X-Email"}

// originHeaders make some frameworks believe in another path, which would get
// around the rules, or in another address of the visitor or of the app.
var originHeaders = []string{"X-Original-URL", "X-Original-URI", "X-Original-Path", "X-Rewrite-URL", "X-Original-Method", "X-Original-Host",
	"Forwarded", "X-Forwarded", "X-Forwarded-Port", "X-Forwarded-Scheme", "X-Forwarded-Server", "X-Forwarded-Ssl", "X-Forwarded-Path", "X-Forwarded-Uri",
	"X-Host", "X-Client-IP", "Client-IP", "True-Client-IP", "X-Cluster-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP", "X-Originating-IP",
	"X-Remote-IP", "X-Remote-Addr"}

// ClearedHeaders are headers that only a proxy should send. NGINX removes them
// for every app, because any of them could come from the browser.
func (a App) ClearedHeaders() []string {
	return slices.DeleteFunc(slices.Concat(originHeaders, []string{"X-Auth-Sent-Roles"}, identityHeaders), func(h string) bool {
		return strings.EqualFold(h, a.UserHeader) || strings.EqualFold(h, a.RolesHeader)
	})
}

// SentRoles translates roles for RolesHeader.
func (a App) SentRoles(roles []string) string {
	var out []string
	for _, r := range roles {
		if len(a.RoleNames) > 0 {
			r = a.RoleNames[r]
		}
		if r != "" && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return strings.Join(out, ",")
}

func (a App) checkIdentity(bad func(string, ...any)) {
	for _, h := range []struct{ field, name string }{{"user_header", a.UserHeader}, {"roles_header", a.RolesHeader}} {
		l := strings.ToLower(h.name)
		switch {
		case h.name == "":
		case !headerRE.MatchString(h.name):
			bad("%s: %q must be a header name with letters, digits and dashes", h.field, h.name)
		case takenHeaders[l] || slices.ContainsFunc(takenPrefixes, func(p string) bool { return strings.HasPrefix(l, p) }):
			bad("%s: %q already has a meaning, choose another", h.field, h.name)
		}
	}
	if a.UserHeader != "" && strings.EqualFold(a.UserHeader, a.RolesHeader) {
		bad("roles_header: must differ from user_header")
	}
	if len(a.RoleNames) > 0 && a.RolesHeader == "" {
		bad("role_names: needs roles_header")
	}
	for role, name := range a.RoleNames {
		if !NameRE.MatchString(role) {
			bad("role_names: invalid role %q", role)
		} else if role == "super-admin" || role == "guest" {
			bad("role_names: %q is not sent to apps, super admins arrive as app-admin", role)
		}
		if !sentRoleRE.MatchString(name) {
			bad("role_names: %q cannot be sent as a role", name)
		}
	}
}
