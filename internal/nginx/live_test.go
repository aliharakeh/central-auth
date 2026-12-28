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

// TestLive runs a real, unprivileged NGINX with the generated config, on a
// random loopback port. It needs CENTRAL_AUTH_NGINX_TEST=1, because NGINX does
// not belong on every development machine.
func TestLive(t *testing.T) {
	if os.Getenv("CENTRAL_AUTH_NGINX_TEST") == "" {
		t.Skip("set CENTRAL_AUTH_NGINX_TEST=1 to run NGINX")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()

	// The app shows what reached it.
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "http://"+r.Host+"//evil.example/")
			w.WriteHeader(http.StatusFound)
		case "/stream":
			fmt.Fprint(w, "first")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			fmt.Fprintf(w, "user=%s roles=%s cookie=%s upgrade=%s;", r.Header.Get("X-Auth-User"),
				r.Header.Get("X-Auth-App-Roles"), r.Header.Get("Cookie"), r.Header.Get("Upgrade"))
		}
	}))
	defer app.Close()

	cfg := &config.Config{AuthHost: "auth.example.com", Database: filepath.Join(dir, "a.db"),
		PublicListen: "unix:" + dir + "/public.sock", VerifyListen: "unix:" + dir + "/verify.sock", DisableIPv6: true,
		TLS: config.TLS{Certificate: dir + "/cert.pem", Key: dir + "/key.pem", ACMEWebroot: dir},
		Apps: []config.App{
			{Key: "one", Host: "one.example.com", Upstream: app.URL, UpstreamHost: "127.0.0.1",
				Rules: []config.Rule{{Path: "/settings", Roles: []string{"manager"}}}},
			{Key: "two", Host: "two.example.com", Upstream: app.URL, PassCookies: true}}}
	must(cfg.Validate())

	st, err := store.Open(cfg.Database, cfg.Idle(), cfg.Max())
	must(err)
	defer st.Close()
	must(st.Seed([]string{"one", "two"}))
	hash, err := password.Hash(context.Background(), "violet tractor lemon sky")
	must(err)
	id, err := st.CreateUser("lina", hash, false, time.Hour)
	must(err)
	must(st.SetPassword(id, hash, 0))
	roles, err := st.Roles()
	must(err)
	var ids []int64
	for _, r := range roles {
		if r.App != "" && r.Name == "viewer" {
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
	cookie := func(key string) string {
		code, err := st.CreateCode(sess.ID, key, store.HashToken("s"), "/")
		must(err)
		token, _, err := st.RedeemCode(code, key, "s")
		must(err)
		return "__Host-ca_session=" + token
	}
	one, two := cookie("one"), cookie("two")

	srv, err := web.New(cfg, st)
	must(err)
	for addr, h := range map[string]http.Handler{cfg.PublicListen: srv.Public(), cfg.VerifyListen: srv.Verify()} {
		l, err := config.Listen(addr)
		must(err)
		hs := &http.Server{Handler: h}
		go hs.Serve(l)
		defer hs.Close()
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"*.example.com"}}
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
	defer func() { cmd.Process.Signal(os.Interrupt); cmd.Wait() }()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	client := &http.Client{Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			}}}
	send := func(url string, hdr ...string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest("GET", "https://"+url, nil)
		for i := 0; i < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		res, err := client.Do(r)
		must(err)
		return res
	}

	for _, c := range []struct {
		name, url string
		hdr       []string
		status    int
		body      string
	}{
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
	} {
		res := send(c.url, c.hdr...)
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != c.status || !strings.Contains(string(b), c.body) {
			t.Errorf("%s: got %d %s, want %d %s", c.name, res.StatusCode, b, c.status, c.body)
		}
	}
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
