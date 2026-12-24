// authctl does the few things the dashboard cannot.
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"central-auth/internal/config"
	"central-auth/internal/nginx"
	"central-auth/internal/password"
	"central-auth/internal/store"
)

const usage = `Usage: authctl [-config FILE] COMMAND

  admin create NAME    create an auth admin with a temporary password
  admin recover NAME   re-enable NAME, make it an auth admin, reset its password
  nginx render DIR     write the NGINX files to DIR (does not touch NGINX)
  backup FILE          write a consistent copy of the database to a new file
  doctor               check config, database, permissions and certificate
`

func main() {
	path := flag.String("config", "/etc/central-auth/config.json", "configuration file")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	if err := run(*path, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "authctl:", err)
		os.Exit(1)
	}
}

func run(path string, args []string) error {
	cmd := strings.Join(args[:min(len(args), 2)], " ")
	known := map[string]int{"admin create": 3, "admin recover": 3, "nginx render": 3, "doctor": 1}
	if len(args) == 2 && args[0] == "backup" {
		cmd = "backup"
	} else if n, ok := known[cmd]; !ok || len(args) != n {
		flag.Usage()
		return errors.New("unknown or incomplete command")
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if cmd == "nginx render" {
		return render(cfg, args[2])
	}
	// Files created by root would lock the service out of its own database.
	if os.Geteuid() == 0 {
		return errors.New("do not run this as root; use: sudo -u central-auth authctl ...")
	}
	if cmd == "doctor" {
		if _, err := os.Stat(cfg.Database); err != nil {
			return fmt.Errorf("database: %w", err)
		}
	}
	st, err := store.Open(cfg.Database, cfg.Idle(), cfg.Max())
	if err != nil {
		return err
	}
	defer st.Close()
	switch cmd {
	case "backup":
		if err := st.Backup(args[1]); err != nil {
			return err
		}
		fmt.Println("Backup written to", args[1])
		return nil
	case "doctor":
		return doctor(cfg, st)
	}
	return admin(st, args[1], args[2])
}

func admin(st *store.Store, action, name string) error {
	const tempFor = 24 * time.Hour
	plain := password.Temporary()
	hash, err := password.Hash(context.Background(), plain)
	if err != nil {
		return err
	}
	name = store.NormalizeUsername(name)
	event := "admin_created"
	if action == "create" {
		if _, err := st.CreateUser(name, hash, true, tempFor); err != nil {
			return fmt.Errorf("create %s: %w", name, err)
		}
	} else {
		event = "admin_recovered"
		u, err := st.UserByName(name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		key := store.HashToken(name)
		if err := errors.Join(st.Enable(u.ID), st.SetAdmin(u.ID, true), st.SetPassword(u.ID, hash, tempFor),
			st.ClearAttempts("user:"+key, "device:"+key+":%", fmt.Sprintf("confirm:%d", u.ID))); err != nil {
			return err
		}
	}
	if err := st.Audit("(command line)", event, name, "", ""); err != nil {
		return err
	}
	fmt.Printf("Username:           %s\nTemporary password: %s\n\nIt works for 24 hours and must be changed at first sign-in.\n", name, plain)
	return nil
}

func render(cfg *config.Config, dir string) error {
	files, err := nginx.Render(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, text := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			return err
		}
		fmt.Println("Wrote", p)
	}
	return nil
}

func doctor(cfg *config.Config, st *store.Store) error {
	problems := 0
	report := func(what string, err error) {
		if err != nil {
			problems++
			fmt.Printf("PROBLEM  %s: %v\n", what, err)
			return
		}
		fmt.Printf("ok       %s\n", what)
	}
	report("configuration", nil)
	report("database integrity", st.Check())

	stats, err := st.Stats()
	if err == nil && stats.Admins == 0 {
		err = errors.New("none; run: authctl admin create NAME")
	}
	report("active auth admin", err)

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(cfg.Database)
		if err == nil && fi.Mode().Perm()&0o077 != 0 {
			err = fmt.Errorf("mode is %o, expected 600", fi.Mode().Perm())
		}
		report("database permissions", err)
	}
	for _, l := range []string{cfg.PublicListen, cfg.VerifyListen} {
		report("service reachable at "+l, dial(l))
	}
	for _, a := range cfg.Apps {
		report(a.Key+" only reachable through NGINX", exposed(a.Upstream))
	}
	if cfg.TLS.Certificate != "" && !cfg.DevHTTP {
		report("certificate", certificate(cfg))
	}
	if problems > 0 {
		return fmt.Errorf("%d problem(s) found", problems)
	}
	return nil
}

func dial(addr string) error {
	network := "tcp"
	if p, ok := strings.CutPrefix(addr, "unix:"); ok {
		network, addr = "unix", p
	}
	c, err := net.DialTimeout(network, addr, time.Second)
	if err != nil {
		return err
	}
	return c.Close()
}

// exposed tries the app's port on every non-loopback address of this host.
func exposed(upstream string) error {
	u, err := url.Parse(upstream)
	if err != nil {
		return err
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() {
			continue
		}
		target := net.JoinHostPort(n.IP.String(), u.Port())
		if c, err := net.DialTimeout("tcp", target, 300*time.Millisecond); err == nil {
			c.Close()
			return fmt.Errorf("port answers on %s; make the app listen on 127.0.0.1 only", target)
		}
	}
	return nil
}

func certificate(cfg *config.Config) error {
	b, err := os.ReadFile(cfg.TLS.Certificate)
	if errors.Is(err, os.ErrPermission) {
		fmt.Println("skipped  certificate: this user cannot read it (normal with certbot)")
		return nil
	}
	if err != nil {
		return err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return errors.New("not a PEM file")
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	hosts := []string{cfg.AuthHost}
	for _, a := range cfg.Apps {
		hosts = append(hosts, a.Host)
	}
	for _, h := range hosts {
		if err := crt.VerifyHostname(h); err != nil {
			return err
		}
	}
	if left := time.Until(crt.NotAfter); left < 10*24*time.Hour {
		return fmt.Errorf("expires %s; check that renewal works", crt.NotAfter.Format(time.DateOnly))
	}
	return nil
}
