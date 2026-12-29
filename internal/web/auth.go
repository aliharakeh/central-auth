package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"central-auth/internal/config"
	"central-auth/internal/password"
	"central-auth/internal/store"
)

func (s *Server) authRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /static/style.css", s.style)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /authorize", s.authorize)
	// Apps with a path share this host, and with it the login cookie.
	mux.HandleFunc("GET /.auth/start", s.pathStart)
	mux.HandleFunc("GET /.auth/logout", s.logoutPage)
	mux.HandleFunc("POST /.auth/logout", s.logout)
	mux.HandleFunc("GET /{$}", s.signedIn(s.home))
	mux.HandleFunc("GET /account", s.signedIn(s.accountPage))
	mux.HandleFunc("POST /account", s.signedIn(s.changePassword))
	s.adminRoutes(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, r, http.StatusNotFound, "Page not found", "There is nothing at this address.")
	})
	return mux
}

type handler func(http.ResponseWriter, *http.Request, *store.Session)

// signedIn requires a live session, and a permanent password everywhere
// except on the page that sets one.
func (s *Server) signedIn(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.current(r)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if sess == nil {
			redirect(w, r, "/login")
			return
		}
		if sess.User.MustChange && r.URL.Path != "/account" {
			redirect(w, r, "/account")
			return
		}
		h(w, r, sess)
	}
}

// current returns the session of the request, or nil if there is none.
func (s *Server) current(r *http.Request) (*store.Session, error) {
	t := s.cookie(r, cookieSession)
	if t == "" {
		return nil, nil
	}
	sess, err := s.st.Session(t)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return sess, err
}

func (s *Server) proceed(w http.ResponseWriter, r *http.Request, u *store.User, f flow) {
	switch {
	case u.MustChange:
		redirect(w, r, f.to("/account"))
	case f.App != "":
		redirect(w, r, f.to("/authorize"))
	default:
		redirect(w, r, "/")
	}
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	f := s.flow(r)
	sess, err := s.current(r)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if sess != nil {
		s.proceed(w, r, &sess.User, f)
		return
	}
	p := page{Title: "Sign in", Flow: f}
	if r.FormValue("out") != "" {
		p.Notice = "You are signed out."
	}
	s.render(w, r, http.StatusOK, "login", p)
}

const badLogin = "The username or password is not correct."

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	f := s.flow(r)
	username, pw := store.NormalizeUsername(r.PostFormValue("username")), r.PostFormValue("password")
	refuse := func(status int, msg string) {
		s.render(w, r, status, "login", page{Title: "Sign in", Flow: f, Error: msg})
	}
	if username == "" || pw == "" || len(username) > 64 || len(pw) > 4*password.MaxLength {
		refuse(http.StatusUnauthorized, badLogin)
		return
	}
	u, err := s.st.UserByName(username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	exists := err == nil

	// A browser that signed in before has its own allowance, so guessing by
	// others cannot keep the real user out.
	device, known := s.cookie(r, cookieDevice), false
	if exists && device != "" {
		if known, err = s.st.KnownDevice(device, u.ID); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	// Names are hashed because people sometimes type a password there.
	nameKey := store.HashToken(username)
	ip := ipKey(clientIP(r))
	limits := []store.Limit{{Key: ip, Free: 20}, {Key: "user:" + nameKey, Free: 5}}
	if known {
		limits = []store.Limit{{Key: "device:" + nameKey + ":" + store.HashToken(device), Free: 5}}
	}
	wait, err := s.st.Attempt(limits...)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if wait > 0 {
		w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())))
		refuse(http.StatusTooManyRequests, fmt.Sprintf("Too many failed attempts. Try again in %s.", wait.Round(time.Second)))
		return
	}
	// Taken after the delays above, so a blocked client cannot use it up.
	if !known && !s.budget.take() {
		if err := errors.Join(s.st.Refund(ip), s.st.Refund("user:"+nameKey)); err != nil {
			s.internal(w, r, err)
			return
		}
		w.Header().Set("Retry-After", "60")
		refuse(http.StatusTooManyRequests, "Too many sign-in attempts. Try again in a minute.")
		return
	}

	hash := s.dummyHash
	if exists {
		hash = u.Hash
	}
	ok, err := verifyPassword(r.Context(), pw, hash)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	reason, target := "", username
	switch {
	case !exists:
		reason, target = "unknown username", "(unknown)"
	case !ok:
		reason = "wrong password"
	case u.Disabled:
		reason = "account disabled"
	case u.MustChange && u.TempExpires <= s.st.Now().Unix():
		reason = "temporary password expired"
	}
	if reason != "" {
		s.audit(r, target, "login_failed", target, reason)
		refuse(http.StatusUnauthorized, badLogin)
		return
	}

	if old, err := s.current(r); err == nil && old != nil {
		_ = s.st.EndSession(old.ID)
	}
	if err := s.start(w, r, u); err != nil {
		if errors.Is(err, store.ErrNotFound) { // changed while we were checking
			refuse(http.StatusUnauthorized, badLogin)
			return
		}
		s.internal(w, r, err)
		return
	}
	if !known {
		err = errors.Join(s.st.Refund(ip), s.st.ClearAttempts("user:"+nameKey))
		device = store.NewToken()
	} else {
		err = s.st.ClearAttempts(limits[0].Key)
	}
	if err = errors.Join(err, s.st.RememberDevice(device, u.ID)); err != nil {
		s.internal(w, r, err)
		return
	}
	s.setCookie(w, cookieDevice, device, 180*86400)
	s.audit(r, u.Username, "login", u.Username, "")
	s.proceed(w, r, u, f)
}

// start creates a session with a new token and sends its cookie.
func (s *Server) start(w http.ResponseWriter, r *http.Request, u *store.User) error {
	token, err := s.st.CreateSession(u, clientIP(r), r.UserAgent())
	if err == nil {
		s.setCookie(w, cookieSession, token, int(s.cfg().Max().Seconds()))
	}
	return err
}

func verifyPassword(ctx context.Context, pw, hash string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return password.Verify(ctx, pw, hash)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	sess, err := s.current(r)
	if err == nil && sess != nil {
		if err = s.st.EndSession(sess.ID); err == nil {
			s.audit(r, sess.User.Username, "logout", sess.User.Username, "")
		}
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.setCookie(w, cookieSession, "", -1)
	redirect(w, r, "/login?out=1")
}

// authorize sends a signed-in user back to an app with a one-time code.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	f := s.flow(r)
	if f.App == "" {
		redirect(w, r, "/")
		return
	}
	sess, err := s.current(r)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if sess == nil {
		redirect(w, r, f.to("/login"))
		return
	}
	if sess.User.MustChange {
		redirect(w, r, f.to("/account"))
		return
	}
	app := s.cfg().App(f.App)
	access, err := s.st.Access(sess.User.ID, f.App)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !access.Allowed() {
		s.audit(r, sess.User.Username, "access_denied", f.App, "")
		s.render(w, r, http.StatusForbidden, "message", page{Title: "No access", User: &sess.User,
			Data: "Your account cannot open " + app.Name + ". Ask an administrator for access."})
		return
	}
	if app.Path != "" {
		redirect(w, r, f.Next) // the app is on this host and needs no cookie of its own
		return
	}
	code, err := s.st.CreateCode(sess.ID, f.App, f.State, f.Next)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	redirect(w, r, s.cfg().Origin(app.Host)+"/.auth/callback?code="+code)
}

type appLink struct {
	key       string
	Name, URL string
	Manage    string // where to manage its people, for those who may
	Access    store.Access
	Extra     []store.Role // those the user has, with their hints
}

func (s *Server) appLinks(userID int64) ([]appLink, error) {
	var out []appLink
	for _, a := range s.cfg().Apps {
		access, err := s.st.Access(userID, a.Key)
		if err != nil {
			return nil, err
		}
		out = append(out, appLink{key: a.Key, Name: a.Name, URL: s.cfg().AppURL(a) + "/", Access: access, Manage: peopleURL(a)})
	}
	return out, nil
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	links, err := s.appLinks(sess.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	var open []appLink
	for _, l := range links {
		if !l.Access.Admin() || !s.cfg().AdminAllowed(clientIP(r)) {
			l.Manage = ""
		}
		if l.Access.Allowed() {
			extras, err := s.st.ExtraRoles(l.key)
			if err != nil {
				s.internal(w, r, err)
				return
			}
			l.Extra = slices.DeleteFunc(extras, func(role store.Role) bool { return !slices.Contains(l.Access.Extra, role.Name) })
			open = append(open, l)
		}
	}
	s.render(w, r, http.StatusOK, "home", page{Title: "Your apps", Section: "home", User: &sess.User, Data: open})
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	p := page{Title: "Change password", Section: "account", User: &sess.User, Flow: s.flow(r), Data: password.MinLength}
	if r.FormValue("ok") != "" {
		p.Notice = "Your password is changed. Your other sessions were signed out."
	}
	s.render(w, r, http.StatusOK, "account", p)
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	f := s.flow(r)
	refuse := func(status int, msg string) {
		s.render(w, r, status, "account", page{Title: "Change password", Section: "account", User: &sess.User,
			Flow: f, Error: msg, Data: password.MinLength})
	}
	current, next := r.PostFormValue("current"), r.PostFormValue("new")
	if next != r.PostFormValue("confirm") {
		refuse(http.StatusUnprocessableEntity, "The two new passwords do not match.")
		return
	}
	if err := password.Check(sess.User.Username, next); err != nil {
		refuse(http.StatusUnprocessableEntity, err.Error())
		return
	}
	if next == current {
		refuse(http.StatusUnprocessableEntity, "Choose a password you are not using now.")
		return
	}
	if msg, err := s.confirm(r, sess, current); err != nil {
		s.internal(w, r, err)
		return
	} else if msg != "" {
		refuse(http.StatusUnauthorized, msg)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	hash, err := password.Hash(ctx, next)
	if err == nil {
		err = s.st.SetPassword(sess.User.ID, hash, 0)
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, sess.User.Username, "password_changed", sess.User.Username, "")
	u := sess.User
	u.Hash, u.MustChange = hash, false
	if err := s.start(w, r, &u); err != nil {
		s.internal(w, r, err)
		return
	}
	if f.App != "" {
		redirect(w, r, f.to("/authorize"))
		return
	}
	redirect(w, r, "/account?ok=1")
}

// confirm re-checks the password of a signed-in user. It returns a message
// for the user if the check did not pass.
func (s *Server) confirm(r *http.Request, sess *store.Session, pw string) (string, error) {
	key := fmt.Sprintf("confirm:%d", sess.User.ID)
	if pw == "" || len(pw) > 4*password.MaxLength {
		return "The current password is not correct.", nil
	}
	wait, err := s.st.Attempt(store.Limit{Key: key, Free: 5})
	if err != nil {
		return "", err
	}
	if wait > 0 {
		return fmt.Sprintf("Too many failed attempts. Try again in %s.", wait.Round(time.Second)), nil
	}
	ok, err := verifyPassword(r.Context(), pw, sess.User.Hash)
	if err != nil {
		return "", err
	}
	if !ok {
		s.audit(r, sess.User.Username, "confirm_failed", sess.User.Username, "")
		return "The current password is not correct.", nil
	}
	return "", s.st.ClearAttempts(key)
}

// ---- app side ----

func (s *Server) appRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.auth/style.css", s.style)
	mux.HandleFunc("GET /.auth/start", s.appStart)
	mux.HandleFunc("GET /.auth/callback", s.appCallback)
	mux.HandleFunc("GET /.auth/logout", s.logoutPage)
	mux.HandleFunc("POST /.auth/logout", s.appLogout)
	return mux
}

func (s *Server) logoutPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "logout", page{Title: "Sign out"})
}

// pageLoad answers 401 to background requests, which cannot show a login form.
func pageLoad(w http.ResponseWriter, r *http.Request) bool {
	mode := r.Header.Get("Sec-Fetch-Mode")
	if mode != "navigate" && !(mode == "" && strings.Contains(r.Header.Get("Accept"), "text/html")) {
		http.Error(w, "sign-in required", http.StatusUnauthorized)
		return false
	}
	return true
}

// pathStart is appStart for apps that have a path. NGINX names the app.
func (s *Server) pathStart(w http.ResponseWriter, r *http.Request) {
	app := s.cfg().App(r.Header.Get("X-Auth-App"))
	if app == nil || app.Path == "" {
		s.fail(w, r, http.StatusNotFound, "Page not found", "There is nothing at this address.")
		return
	}
	if pageLoad(w, r) {
		redirect(w, r, flow{App: app.Key, Next: appNext(app, r.Header.Get("X-Original-URI"))}.to("/authorize"))
	}
}

// appStart is where NGINX sends requests without a valid session.
func (s *Server) appStart(w http.ResponseWriter, r *http.Request) {
	if !pageLoad(w, r) {
		return
	}
	// Reusing the state lets several tabs sign in at once.
	state := s.cookie(r, cookieState)
	if state == "" {
		state = store.NewToken()
	}
	s.setCookie(w, cookieState, state, 3600)
	f := flow{s.cfg().AppByHost(r.Host).Key, store.HashToken(state), safeNext(r.Header.Get("X-Original-URI"))}
	redirect(w, r, s.cfg().Origin(s.cfg().AuthHost)+f.to("/authorize"))
}

func (s *Server) appCallback(w http.ResponseWriter, r *http.Request) {
	app := s.cfg().AppByHost(r.Host)
	state, code := s.cookie(r, cookieState), r.FormValue("code")
	token, next, err := s.st.RedeemCode(code, app.Key, state)
	if errors.Is(err, store.ErrNotFound) {
		// A link, not a redirect: with cookies blocked that would never end.
		s.render(w, r, http.StatusBadRequest, "expired", page{Title: "Sign-in expired", Data: app.Name})
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.setCookie(w, cookieSession, token, int(s.cfg().Max().Seconds()))
	redirect(w, r, s.cfg().Origin(r.Host)+next)
}

// appLogout ends the central session, and with it every app session.
func (s *Server) appLogout(w http.ResponseWriter, r *http.Request) {
	if t := s.cookie(r, cookieSession); t != "" {
		sess, err := s.st.AppSession(t, s.cfg().AppByHost(r.Host).Key)
		if err == nil {
			if err = s.st.EndSession(sess.ID); err == nil {
				s.audit(r, sess.User.Username, "logout", sess.User.Username, "")
			}
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internal(w, r, err)
			return
		}
	}
	s.setCookie(w, cookieSession, "", -1)
	redirect(w, r, s.cfg().Origin(s.cfg().AuthHost)+"/login?out=1")
}

// verify answers NGINX: 200 with identity headers, 401 or 403.
// NGINX treats every other status as an error and denies the request.
func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	app := s.cfg().App(r.Header.Get("X-Auth-App"))
	if app == nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	need := config.Needed(r.Header.Get("X-Auth-Require"), r.Header.Get("X-Original-Method"))
	if need == config.NeedPublic {
		// The app learns nothing about the visitor, signed in or not. A path that
		// NGINX and the app could read differently must not slip through.
		if r.Header.Get("X-Original-Disguised") != "" || !s.sameSite(r, *app) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	token := s.cookie(r, cookieSession)
	if token == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var sess *store.Session
	var err error
	if app.Path == "" {
		sess, err = s.st.AppSession(token, app.Key)
	} else if sess, err = s.st.Session(token); err == nil && sess.User.MustChange {
		err = store.ErrNotFound // a temporary password opens no app
	}
	if errors.Is(err, store.ErrNotFound) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var access store.Access
	if err == nil {
		access, err = s.st.Access(sess.User.ID, app.Key)
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	allowed := access.Allowed() && need != "" && (need == config.NeedAny || access.Any(strings.Split(need, ","))) && s.sameSite(r, *app)
	if !allowed {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if err := s.st.Visit(sess.User.ID, app.Key); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("X-Auth-User", sess.User.Username)
	h.Set("X-Auth-App", app.Key)
	h.Set("X-Auth-General-Roles", access.Global)
	h.Set("X-Auth-App-Roles", strings.Join(access.Roles(), ","))
	h.Set("X-Auth-Sent-Roles", app.SentRoles(access.Roles()))
	w.WriteHeader(http.StatusOK)
}

// sameSite protects the apps against forged requests from other sites,
// including sibling subdomains, which SameSite cookies do not cover.
func (s *Server) sameSite(r *http.Request, app config.App) bool {
	m := r.Header.Get("X-Original-Method")
	if (m == "GET" || m == "HEAD" || m == "OPTIONS") && r.Header.Get("X-Original-Upgrade") == "" {
		return true
	}
	if o := r.Header.Get("Origin"); o != "" {
		return o == s.cfg().Origin(s.cfg().AppHost(app))
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin" || site == "none"
}

// budget caps sign-in attempts per minute from browsers we do not know.
type budget struct {
	mu     sync.Mutex
	max    int
	used   int
	minute int64
}

func (b *budget) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if m := time.Now().Unix() / 60; m != b.minute {
		b.minute, b.used = m, 0
	}
	b.used++
	return b.used <= b.max
}
