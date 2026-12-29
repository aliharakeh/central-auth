// Package web serves the login pages, the dashboard and the session check
// used by NGINX.
package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"central-auth/internal/apply"
	"central-auth/internal/config"
	"central-auth/internal/password"
	"central-auth/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed style.css
var styleCSS []byte

// styleVersion changes the stylesheet URL when its content changes, because
// browsers keep the old one for an hour.
var styleVersion = fmt.Sprintf("%.6x", sha256.Sum256(styleCSS))

type Server struct {
	conf      atomic.Pointer[config.Config]
	edit      sync.Mutex // held while the apps change
	st        *store.Store
	dummyHash string
	pages     map[string]*template.Template
	budget    *budget
	prefix    string

	// StatusFile is where "central-auth apply" reports.
	StatusFile string
}

func New(cfg *config.Config, st *store.Store) (*Server, error) {
	s := &Server{st: st, pages: map[string]*template.Template{}, prefix: "__Host-", StatusFile: apply.StatusFile, budget: &budget{max: 60}}
	s.conf.Store(cfg)
	if cfg.DevHTTP {
		s.prefix = "dev-"
	}
	var err error
	// Verified against when the user does not exist, so both cases do equal work.
	if s.dummyHash, err = password.Hash(context.Background(), password.Temporary()); err != nil {
		return nil, err
	}
	funcs := template.FuncMap{
		"time":        func(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04") + " UTC" },
		"join":        func(v []string) string { return strings.Join(v, ", ") },
		"label":       label,
		"hint":        roleHint,
		"has":         func(names []string, name string) bool { return slices.Contains(names, name) },
		"globalRoles": func() []string { return []string{store.Guest, store.SuperAdmin} },
		"appRoles":    func() []string { return []string{store.AppGuest, store.AppAdmin} },
		"ago":         func(t int64) string { return ago(st.Now().Unix(), t) },
		"plural":      plural,
		"dict":        dict,
		"browser":     browserName,
		"eventLabel":  eventLabel,
		"eventTone":   eventTone,
		"initial":     func(name string) string { return strings.ToUpper(name[:min(1, len(name))]) },
		"url":         func(a config.App) string { return s.cfg().AppURL(a) },
		"opened": func(apps string) string {
			if apps != "" {
				return apps
			}
			for _, a := range s.cfg().Apps {
				if a.Path != "" { // these use the central session directly
					return "not recorded"
				}
			}
			return "none"
		},
	}
	files, err := templateFS.ReadDir("templates")
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if f.Name() == "layout.html" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+f.Name())
		if err != nil {
			return nil, err
		}
		s.pages[strings.TrimSuffix(f.Name(), ".html")] = t
	}
	return s, nil
}

// cfg returns the current configuration, which must not be modified.
func (s *Server) cfg() *config.Config { return s.conf.Load() }

// Public serves browsers, through NGINX.
func (s *Server) Public() http.Handler {
	auth, app := s.authRoutes(), s.appRoutes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.headers(w)
		var h http.Handler
		var origin string
		if r.Host == s.cfg().AuthHost {
			h, origin = auth, s.cfg().Origin(r.Host)
		} else if a := s.cfg().AppByHost(r.Host); a != nil {
			h, origin = app, s.cfg().Origin(r.Host)
		} else {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !sameOrigin(r, origin) {
				s.fail(w, r, http.StatusForbidden, "Request blocked", "This request did not come from this site. Go back, reload the page and try again.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			if err := r.ParseForm(); err != nil {
				s.fail(w, r, http.StatusBadRequest, "Bad request", "The form could not be read.")
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// Verify serves only NGINX's auth_request, on its own listener.
func (s *Server) Verify() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /verify", s.verify)
	// Tells commands which version of the apps file is in use. NGINX does not lead here.
	mux.HandleFunc("GET /apps-version", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, s.cfg().AppsHash) })
	return mux
}

func (s *Server) headers(w http.ResponseWriter) {
	h, cfg := w.Header(), s.cfg()
	// The login form redirects through the apps, which form-action must permit.
	formAction := "'self' " + cfg.Origin(cfg.AuthHost)
	for _, a := range cfg.Apps {
		if a.Host != "" {
			formAction += " " + cfg.Origin(a.Host)
		}
	}
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action "+formAction)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	// "no-referrer" would turn the Origin header of our own forms into "null".
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Cache-Control", "no-store")
}

// sameOrigin rejects cross-site requests, and any that cannot prove otherwise.
func sameOrigin(r *http.Request, origin string) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return o == origin
	}
	return r.Header.Get("Sec-Fetch-Site") == "same-origin"
}

func (s *Server) style(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(styleCSS)
}

// page is what every template receives.
type page struct {
	Title   string
	CSS     string
	Section string
	User    *store.User
	Admin   bool
	Error   string
	Notice  string
	Flow    flow
	Data    any
	Modal   *modal
}

// modal is a dialog over the page. The server opens it, because without
// scripts a search in it has to load the page again.
type modal struct {
	Title, Back, Error string
	Data               any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	p.CSS = "/static/style.css"
	if r.Host != s.cfg().AuthHost {
		p.CSS = "/.auth/style.css"
	}
	p.CSS += "?v=" + styleVersion
	p.Admin = p.User != nil && p.User.SuperAdmin() && !p.User.MustChange
	var buf bytes.Buffer
	if err := s.pages[name].Execute(&buf, p); err != nil {
		slog.Error("render page", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, title, message string) {
	s.render(w, r, status, "message", page{Title: title, Data: message})
}

func (s *Server) internal(w http.ResponseWriter, r *http.Request, err error) {
	slog.Error("request failed", "path", r.URL.Path, "err", err)
	if errors.Is(err, context.DeadlineExceeded) {
		w.Header().Set("Retry-After", "5")
		s.fail(w, r, http.StatusServiceUnavailable, "Busy", "The service is busy. Try again in a few seconds.")
		return
	}
	s.fail(w, r, http.StatusInternalServerError, "Something went wrong", "The request could not be completed. Try again.")
}

func (s *Server) audit(r *http.Request, actor, event, target, detail string) {
	if err := s.st.Audit(actor, event, target, clientIP(r), detail); err != nil {
		slog.Error("write audit log", "event", event, "err", err)
	}
}

// ---- cookies ----

const (
	cookieSession = "ca_session"
	cookieState   = "ca_state"
	cookieDevice  = "ca_device"
)

func (s *Server) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: s.prefix + name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: !s.cfg().DevHTTP, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// cookie returns a well-formed token cookie or "".
func (s *Server) cookie(r *http.Request, name string) string {
	c, err := r.Cookie(s.prefix + name)
	if err != nil || !tokenRE.MatchString(c.Value) {
		return ""
	}
	return c.Value
}

// ---- requests ----

// clientIP trusts X-Real-IP because only the local NGINX can connect.
func clientIP(r *http.Request) string {
	raw := r.Header.Get("X-Real-IP")
	if raw == "" {
		raw, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		return ip.Unmap().String()
	}
	return "unknown"
}

// ipKey groups IPv6 clients by /64, the usual size of one customer's network.
func ipKey(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
		if p, err := a.WithZone("").Prefix(64); err == nil {
			return "ip:" + p.String()
		}
	}
	return "ip:" + ip
}

// safeNext accepts only a path on the same app.
func safeNext(n string) string {
	if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") || strings.HasPrefix(n, "/.auth/") || len(n) > 2048 {
		return "/"
	}
	for _, c := range n {
		if c <= ' ' || c == '\\' || c >= 0x7f {
			return "/"
		}
	}
	if u, err := url.Parse(n); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return n
}

// appNext is safeNext for one app: a page of another app on the same address
// becomes the app's own start page.
func appNext(a *config.App, n string) string {
	n = safeNext(n)
	if a.Path != "" && n != a.Path && !strings.HasPrefix(n, a.Path+"/") && !strings.HasPrefix(n, a.Path+"?") {
		return a.Path + "/"
	}
	return n
}

// flow remembers which app a login is for. Apps with a path need no State.
type flow struct{ App, State, Next string }

var stateRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Server) flow(r *http.Request) flow {
	f := flow{r.FormValue("app"), r.FormValue("state"), r.FormValue("next")}
	app := s.cfg().App(f.App)
	if app == nil || app.Path == "" && !stateRE.MatchString(f.State) {
		return flow{}
	}
	if app.Path != "" {
		f.State = ""
	}
	f.Next = appNext(app, f.Next)
	return f
}

func (f flow) to(path string) string {
	if f.App == "" {
		return path
	}
	return path + "?" + url.Values{"app": {f.App}, "state": {f.State}, "next": {f.Next}}.Encode()
}

func redirect(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}
