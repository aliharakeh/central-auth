package nginx_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"central-auth/internal/config"
	"central-auth/internal/nginx"
	"central-auth/internal/password"
	"central-auth/internal/store"
	"central-auth/internal/web"
)

type live struct {
	t      *testing.T
	st     *store.Store
	sessID int64
	token  string // the central session
	client *http.Client
}

func (l *live) must(err error) {
	l.t.Helper()
	if err != nil {
		l.t.Fatal(err)
	}
}

// cookie signs lina in to an app that has its own host.
func (l *live) cookie(key string) string {
	l.t.Helper()
	code, err := l.st.CreateCode(l.sessID, key, store.HashToken("s"), "/")
	l.must(err)
	token, _, err := l.st.RedeemCode(code, key, "s")
	l.must(err)
	return "__Host-ca_session=" + token
}

func (l *live) send(addr string, hdr ...string) *http.Response {
	l.t.Helper()
	r, _ := http.NewRequest("GET", "https://"+addr, nil)
	for i := 0; i < len(hdr); i += 2 {
		if hdr[i] == "Host" {
			r.Host = hdr[i+1]
		}
		r.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := l.client.Do(r)
	l.must(err)
	return res
}

type request struct {
	name, url string
	hdr       []string
	status    int
	body      string
}

func (l *live) check(requests []request) {
	l.t.Helper()
	for _, c := range requests {
		res := l.send(c.url, c.hdr...)
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != c.status || !strings.Contains(string(b), c.body) {
			l.t.Errorf("%s: got %d %s, want %d %s", c.name, res.StatusCode, b, c.status, c.body)
		}
	}
}

// start runs a real, unprivileged NGINX with the generated config, on a
// random loopback port. It needs CENTRAL_AUTH_NGINX_TEST=1, because NGINX does
// not belong on every development machine.
func start(t *testing.T, authHost string, apps func(upstream string) []config.App) *live {
	t.Helper()
	if os.Getenv("CENTRAL_AUTH_NGINX_TEST") == "" {
		t.Skip("set CENTRAL_AUTH_NGINX_TEST=1 to run NGINX")
	}
	l := &live{t: t}
	must := l.must
	dir := t.TempDir()

	// The app shows what reached it.
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			to := r.URL.Query().Get("to")
			if to == "" {
				to = "http://" + r.Host + "//evil.example/"
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		case "/stream":
			fmt.Fprint(w, "first")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/cookies":
			w.Header().Add("Set-Cookie", "a=1; Path=/")
			w.Header().Add("Set-Cookie", "b=2; Path=/two/x")
			w.Header().Set("Clear-Site-Data", "*")
			w.Header().Set("Service-Worker-Allowed", "/")
		default:
			fmt.Fprintf(w, "path=%s prefix=%s user=%s roles=%s cookie=%s upgrade=%s;", r.URL.Path, r.Header.Get("X-Forwarded-Prefix"), r.Header.Get("X-Auth-User"),
				r.Header.Get("X-Auth-App-Roles"), r.Header.Get("Cookie"), r.Header.Get("Upgrade"))
		}
	}))
	t.Cleanup(app.Close)

	cfg := &config.Config{AuthHost: authHost, Database: filepath.Join(dir, "a.db"),
		PublicListen: "unix:" + dir + "/public.sock", VerifyListen: "unix:" + dir + "/verify.sock", DisableIPv6: true,
		TLS:  config.TLS{Certificate: dir + "/cert.pem", Key: dir + "/key.pem", ACMEWebroot: dir},
		Apps: apps(app.URL)}
	must(cfg.Validate())

	st, err := store.Open(cfg.Database, cfg.Idle(), cfg.Max())
	must(err)
	t.Cleanup(func() { st.Close() })
	l.st = st
	must(st.Seed([]string{"one", "two", "three", "four", "own"}))
	hash, err := password.Hash(context.Background(), "violet tractor lemon sky")
	must(err)
	id, err := st.CreateUser("lina", hash, false, time.Hour)
	must(err)
	must(st.SetPassword(id, hash, 0))
	roles, err := st.Roles()
	must(err)
	var ids []int64
	for _, r := range roles {
		if (r.App == "one" || r.App == "two") && r.Name == "viewer" {
			ids = append(ids, r.ID)
		}
	}
	must(st.SetUserRoles(id, ids))
	u, err := st.UserByID(id)
	must(err)
	central, err := st.CreateSession(u, "127.0.0.1", "test")
	must(err)
	sess, err := st.Session(central)
	must(err)
	l.sessID, l.token = sess.ID, central

	srv, err := web.New(cfg, st)
	must(err)
	for addr, h := range map[string]http.Handler{cfg.PublicListen: srv.Public(), cfg.VerifyListen: srv.Verify()} {
		ln, err := config.Listen(addr)
		must(err)
		hs := &http.Server{Handler: h}
		go hs.Serve(ln)
		t.Cleanup(func() { hs.Close() })
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"*.example.com"}, IPAddresses: []net.IP{net.IPv4(203, 0, 113, 10)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	must(os.WriteFile(cfg.TLS.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	must(os.WriteFile(cfg.TLS.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))

	free, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	addr := free.Addr().String()
	free.Close()
	files, err := nginx.Render(cfg)
	must(err)
	conf := strings.ReplaceAll(files[nginx.HTTPSFile], "listen 443 ", "listen "+addr+" ")
	conf = strings.ReplaceAll(conf, "/var/log/nginx/", dir+"/")
	temp := ""
	for _, n := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		temp += n + "_temp_path " + dir + "/" + n + ";\n"
	}
	user := ""
	if os.Geteuid() == 0 {
		user = "user root;\n" // the temporary directory belongs to root
	}
	main := filepath.Join(dir, "nginx.conf")
	must(os.WriteFile(main, []byte(user+"daemon off;\nerror_log stderr warn;\npid "+dir+"/pid;\nevents {}\nhttp {\naccess_log off;\n"+temp+conf+"}\n"), 0o600))
	cmd := exec.Command("nginx", "-e", "stderr", "-p", dir, "-c", main)
	cmd.Stderr = os.Stderr
	must(cmd.Start())
	t.Cleanup(func() { cmd.Process.Signal(os.Interrupt); cmd.Wait() })

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	l.client = &http.Client{Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			}}}
	return l
}

func TestLive(t *testing.T) {
	l := start(t, "auth.example.com", func(upstream string) []config.App {
		return []config.App{
			{Key: "one", Host: "one.example.com", Upstream: upstream, UpstreamHost: "127.0.0.1",
				Rules: []config.Rule{{Path: "/settings", Roles: []string{"manager"}}}},
			{Key: "two", Host: "two.example.com", Upstream: upstream, PassCookies: true}}
	})
	st, send, one, two := l.st, l.send, l.cookie("one"), l.cookie("two")
	l.check([]request{
		{"no session", "one.example.com/", nil, 401, ""},
		{"no session, browser", "one.example.com/", []string{"Accept", "text/html"}, 303, ""},
		{"forged header without session", "one.example.com/", []string{"X-Auth-User", "admin"}, 401, ""},
		{"session, forged headers", "one.example.com/", []string{"Cookie", one + "; a=1", "X-Auth-User", "admin", "X-Auth-App-Roles", "manager"},
			200, "user=lina roles=viewer cookie= upgrade=;"},
		{"session of another app", "two.example.com/", []string{"Cookie", one}, 401, ""},
		{"path rule", "one.example.com/settings/x", []string{"Cookie", one}, 403, ""},
		{"path rule, encoded", "one.example.com//%73ettings", []string{"Cookie", one}, 403, ""},
		{"app cookies only", "two.example.com/", []string{"Cookie", "a=1; " + two + "; b=2; __Host-ca_state=x"}, 200, "cookie=a=1; b=2 "},
		{"login cookie first", "two.example.com/", []string{"Cookie", two + "; a=1"}, 200, "cookie=a=1 "},
		{"repeated login cookie", "two.example.com/", []string{"Cookie", two + "; a=1; " + two}, 200, "cookie= "},
		{"h2c upgrade", "one.example.com/", []string{"Cookie", one, "Upgrade", "h2c", "Connection", "Upgrade", "Origin", "https://one.example.com"},
			200, "upgrade=;"},
		{"cross-origin websocket", "one.example.com/", []string{"Cookie", one, "Upgrade", "websocket", "Connection", "Upgrade", "Origin", "https://two.example.com"}, 403, ""},
	})
	res := send("one.example.com/redirect", "Cookie", one)
	res.Body.Close()
	if l := res.Header.Get("Location"); l != "https://one.example.com//evil.example/" {
		t.Errorf("redirect: %s", l)
	}
	res = send("one.example.com/stream", "Cookie", one)
	if b, err := bufio.NewReader(res.Body).Peek(5); err != nil || string(b) != "first" {
		t.Errorf("stream: %q %v", b, err)
	}
	res.Body.Close()

	// With the database gone, nothing may open.
	st.Close()
	if res = send("one.example.com/", "Cookie", one); res.StatusCode != 500 {
		t.Errorf("with the service broken: got %d, want 500", res.StatusCode)
	}
	res.Body.Close()
}

// TestLiveIP has no domain: everything is below https://203.0.113.10/.
func TestLiveIP(t *testing.T) {
	const ip = "203.0.113.10"
	l := start(t, ip, func(upstream string) []config.App {
		return []config.App{
			{Key: "one", Path: "/one", Upstream: upstream, Rules: []config.Rule{{Path: "/settings", Roles: []string{"manager"}}}},
			{Key: "two", Path: "/two", Upstream: upstream, UpstreamHost: "localhost", PassCookies: true, KeepPath: true},
			{Key: "three", Path: "/three", Upstream: upstream},
			{Key: "four", Path: "/four", Upstream: upstream, PassCookies: true},
			{Key: "own", Host: "own.example.com", Upstream: upstream}}
	})
	u, err := l.st.UserByName("lina")
	l.must(err)
	roles, err := l.st.Roles()
	l.must(err)
	var ids []int64
	for _, r := range roles {
		if r.App == "one" && r.Name == "viewer" || r.App == "two" && r.Name == "viewer" || r.App == "four" && r.Name == "viewer" {
			ids = append(ids, r.ID)
		}
	}
	l.must(l.st.SetUserRoles(u.ID, ids))
	in := "__Host-ca_session=" + l.token
	html := []string{"Accept", "text/html"}

	l.check([]request{
		{"login page", ip + "/login", nil, 200, "Sign in"},
		{"no session", ip + "/one/", nil, 401, "sign-in required"},
		{"no session, rule", ip + "/one/settings", nil, 401, "sign-in required"},
		{"forged header without session", ip + "/one/", []string{"X-Auth-User", "admin"}, 401, ""},
		{"stripped path", ip + "/one/a/b?c=d", []string{"Cookie", in, "X-Auth-User", "admin", "X-Forwarded-Prefix", "/x"},
			200, "path=/a/b prefix=/one user=lina roles=viewer cookie= upgrade=;"},
		{"kept path", ip + "/two/a", []string{"Cookie", in}, 200, "path=/two/a prefix= user=lina"},
		{"kept path, no slash", ip + "/two", []string{"Cookie", in}, 200, "path=/two prefix="},
		{"no role in this app", ip + "/three/", []string{"Cookie", in}, 403, ""},
		{"path rule", ip + "/one/settings/x", []string{"Cookie", in}, 403, ""},
		{"path rule, encoded", ip + "//one/a/..//%73ettings", []string{"Cookie", in}, 403, ""},
		{"path that only starts alike", ip + "/onerous", []string{"Cookie", in}, 404, "Page not found"},
		{"app cookies only", ip + "/two/", []string{"Cookie", "a=1; __Host-ca_device=x; " + in + "; b=2; __Host-ca_state=x"}, 200, "cookie=a=1; b=2 "},
		{"cross-origin websocket", ip + "/one/", []string{"Cookie", in, "Upgrade", "websocket", "Connection", "Upgrade", "Origin", "https://own.example.com"}, 403, ""},
		{"own websocket", ip + "/one/", []string{"Cookie", in, "Upgrade", "websocket", "Connection", "Upgrade", "Origin", "https://" + ip}, 200, "upgrade=websocket;"},
		{"internal check", ip + "/_central_auth_one", []string{"Cookie", in}, 404, ""},
		{"internal start", ip + "/_central_auth_one_start", html, 404, ""},
		{"app with its own host", "own.example.com/", nil, 401, ""},
		{"address session on another host", "own.example.com/", []string{"Cookie", in}, 401, ""},
	})
	if _, err := l.client.Do(&http.Request{Method: "GET", URL: &url.URL{Scheme: "https", Host: ip, Path: "/login"}, Host: "evil.example"}); err == nil {
		t.Error("an unknown host got an answer")
	}

	for _, c := range []struct{ name, path, want string }{
		{"to the login", "/one/a?b=c", "https://" + ip + "/authorize?app=one&next=%2Fone%2Fa%3Fb%3Dc&state="},
		{"slash added", "/one?b=c", "https://" + ip + "/one/?b=c"},
	} {
		res := l.send(ip+c.path, html...)
		res.Body.Close()
		if got := res.Header.Get("Location"); strings.TrimPrefix(got, "https://"+ip) != strings.TrimPrefix(c.want, "https://"+ip) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	for to, want := range map[string]string{
		"/login": "/one/login", "/one/x": "/one/x", "/one": "/one", "/onerous": "/one/onerous", "/.auth/logout": "/.auth/logout",
		"http://" + ip + "/x": "/one/x", "https://" + ip + "/one/x": "/one/x", "http://127.0.0.1/x": "/one/x",
	} {
		res := l.send(ip+"/one/redirect?to="+url.QueryEscape(to), "Cookie", in)
		res.Body.Close()
		if got := res.Header.Get("Location"); got != "https://"+ip+want {
			t.Errorf("redirect to %s: got %s", to, got)
		}
	}
	for _, to := range []string{"https://other.example/x", "page"} {
		res := l.send(ip+"/one/redirect?to="+url.QueryEscape(to), "Cookie", in)
		res.Body.Close()
		if got := res.Header.Get("Location"); got != to {
			t.Errorf("redirect to %s: got %s", to, got)
		}
	}
	for path, want := range map[string]string{"/one/cookies": "", "/four/cookies": "a=1; Path=/four/|b=2; Path=/four/two/x"} {
		res := l.send(ip+path, "Cookie", in)
		res.Body.Close()
		if got := strings.Join(res.Header.Values("Set-Cookie"), "|"); res.StatusCode != 200 || got != want {
			t.Errorf("%s: got %d, cookies %q, want %q", path, res.StatusCode, got, want)
		}
		if res.Header.Get("Service-Worker-Allowed")+res.Header.Get("Clear-Site-Data") != "" {
			t.Error("an app can reach beyond its path")
		}
	}

	l.st.Close()
	for _, path := range []string{"/one/", "/one/settings", "/two", "/two/"} {
		res := l.send(ip+path, "Cookie", in)
		res.Body.Close()
		if res.StatusCode != 500 {
			t.Errorf("%s with the service broken: got %d, want 500", path, res.StatusCode)
		}
	}
}
