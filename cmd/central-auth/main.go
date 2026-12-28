// central-auth is the login service and its command-line tool in one program.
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
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"central-auth/deploy"
	"central-auth/internal/config"
	"central-auth/internal/nginx"
	"central-auth/internal/password"
	"central-auth/internal/store"
)

const usage = `Usage: central-auth [-config FILE] COMMAND

  serve                run the service
  admin create NAME    create an auth admin with a temporary password
  admin recover NAME   re-enable NAME, make it an auth admin, reset its password
  nginx render DIR     write the NGINX files to DIR (does not touch NGINX)
  backup FILE          write a consistent copy of the database to a new file
  doctor               check config, database, permissions and certificate
  print WHAT           print a built-in file: config, service or renewal-hook
  version              print the version

`

// commands maps each command to its number of arguments.
var commands = map[string]int{"serve": 0, "admin create": 1, "admin recover": 1, "nginx render": 1,
	"backup": 1, "doctor": 0, "print": 1, "version": 0}

func main() {
	path := flag.String("config", defaultConfig(), "configuration file")
	flag.Usage = func() {
		fmt.Fprint(os.Stderr, usage)
		flag.PrintDefaults()
	}
	flag.Parse()
	if err := run(*path, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "central-auth:", err)
		os.Exit(1)
	}
}

func defaultConfig() string {
	if runtime.GOOS == "windows" {
		return "config.json"
	}
	return "/etc/central-auth/config.json"
}

// parse splits the arguments into a known command and its argument, if any.
func parse(args []string) (cmd, arg string, err error) {
	for n := 1; n <= min(len(args), 2); n++ {
		cmd = strings.Join(args[:n], " ")
		if want, ok := commands[cmd]; ok && len(args) == n+want {
			return cmd, strings.Join(args[n:], ""), nil
		}
	}
	return "", "", errors.New("unknown or incomplete command")
}

func run(path string, args []string) error {
	cmd, arg, err := parse(args)
	if err != nil {
		flag.Usage()
		return err
	}
	switch cmd {
	case "version":
		fmt.Println("central-auth", version())
		return nil
	case "print":
		return printFile(arg)
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	switch cmd {
	case "serve":
		return serve(cfg)
	case "nginx render":
		return render(cfg, arg)
	}
	// Files created by root would lock the service out of its own database.
	if os.Geteuid() == 0 {
		return errors.New("do not run this as root; use: sudo -u central-auth central-auth ...")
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
		if err := st.Backup(arg); err != nil {
			return err
		}
		fmt.Println("Backup written to", arg)
		return nil
	case "doctor":
		return doctor(cfg, st)
	}
	return admin(st, strings.TrimPrefix(cmd, "admin "), arg)
}

func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	return fmt.Sprintf("%s %s %s/%s", info.Main.Version, info.GoVersion, runtime.GOOS, runtime.GOARCH)
}

func printFile(name string) error {
	text, ok := map[string]string{"config": deploy.Config, "service": deploy.Service, "renewal-hook": deploy.RenewalHook}[name]
	if !ok {
		return fmt.Errorf("no built-in file %q; use config, service or renewal-hook", name)
	}
	_, err := fmt.Print(text)
	return err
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
	if !cfg.DisableIPv6 && noIPv6() {
		fmt.Println("\nNote: this machine has no IPv6. If NGINX runs here, set \"disable_ipv6\": true in the config\nand render again, or NGINX will not start.")
	}
	return nil
}

// noIPv6 reports whether the kernel refuses to create IPv6 sockets.
func noIPv6() bool {
	l, err := net.Listen("tcp6", "[::]:0")
	if err == nil {
		l.Close()
	}
	return errors.Is(err, syscall.EAFNOSUPPORT)
}

func doctor(cfg *config.Config, st *store.Store) error {
	problems := 0
	report := func(what string, err error) {
		if errors.Is(err, errSkipped) {
			fmt.Printf("skipped  %s: %v\n", what, err)
			return
		}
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
		err = errors.New("none; run: central-auth admin create NAME")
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

var errSkipped = errors.New("this user cannot read it (normal with certbot)")

func certificate(cfg *config.Config) error {
	b, err := os.ReadFile(cfg.TLS.Certificate)
	if errors.Is(err, os.ErrPermission) {
		return errSkipped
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
	for _, h := range cfg.Hosts() {
		if err := crt.VerifyHostname(h); err != nil {
			return err
		}
	}
	// Certificates for IP addresses last under a week, so 10 days cannot be
	// the limit for every certificate.
	limit := min(10*24*time.Hour, crt.NotAfter.Sub(crt.NotBefore)/3)
	if left := time.Until(crt.NotAfter); left < limit {
		return fmt.Errorf("expires %s; check that renewal works", crt.NotAfter.Format(time.DateOnly))
	}
	return nil
}
