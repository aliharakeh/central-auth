// central-auth is the login service and its command-line tool in one program.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"central-auth/deploy"
	"central-auth/internal/apply"
	"central-auth/internal/config"
	"central-auth/internal/nginx"
	"central-auth/internal/password"
	"central-auth/internal/store"
)

const usage = `Usage: central-auth [-config FILE] COMMAND

  serve                run the service
  admin create NAME    create a super admin with a temporary password
  admin recover NAME   re-enable NAME, make it a super admin, reset its password

  Apps, roles and people, as in the dashboard. FILE describes one app as JSON,
  - reads it from standard input. "print app" shows an example.

  app list             the apps and their addresses (--json)
  app show KEY         one app as such a FILE
  app check FILE       check a FILE. Works without a server too
  app routes APP       who gets in where. APP is a KEY or a FILE that ends in .json
  app routes APP LIST  the same for a list of requests, one per line, such as
                       "GET /api/items app-guest". Fails if a result differs
  app apply FILE       add or change an app and its extra roles. --dry-run only
                       shows the changes, --allow-public permits new public paths
  app remove KEY       take an app away. Its people are kept
  role add KEY NAME [DESCRIPTION]    add an extra role to an app
  role remove KEY NAME               remove it, also from everyone who has it
  user list            all accounts (--json)
  user create NAME     create a guest with a temporary password
  access list KEY      who can open an app, and their roles in it (--json)
  access set NAME KEY ROLES          replace someone's roles in an app, such as
                       app-guest or app-guest,report-editor. "none" removes them

  nginx render DIR     write the NGINX files to DIR (does not touch NGINX)
  apply                put the config and the dashboard's apps into NGINX: write
                       the files, test them and reload NGINX (needs root)
  backup FILE          write a consistent copy of the database to a new file,
                       and the dashboard's apps to FILE.apps.json
  doctor               check config, database, permissions and certificate
  print WHAT           print a built-in file: config, app, service,
                       renewal-hook, apply-service or apply-path
  version              print the version

`

// command says how many arguments a command takes, and which flags.
type command struct {
	min, max int
	flags    []string
}

var commands = map[string]command{"serve": {}, "admin create": {1, 1, nil}, "admin recover": {1, 1, nil}, "nginx render": {1, 1, nil},
	"apply": {}, "backup": {1, 1, nil}, "doctor": {}, "print": {1, 1, nil}, "version": {},
	"app list": {0, 0, []string{"json"}}, "app show": {1, 1, nil}, "app check": {1, 1, nil}, "app routes": {1, 2, nil},
	"app apply": {1, 1, []string{"dry-run", "allow-public"}}, "app remove": {1, 1, nil},
	"role add": {2, 3, nil}, "role remove": {2, 2, nil},
	"user list": {0, 0, []string{"json"}}, "user create": {1, 1, nil},
	"access list": {1, 1, []string{"json"}}, "access set": {3, 3, nil}}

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

// rootInTests is set by tests, which run as root in some containers.
var rootInTests bool

// parse splits the arguments into a known command, its arguments and its flags,
// which can be anywhere after the command.
func parse(all []string) (cmd string, args []string, flags map[string]bool, err error) {
	flags = map[string]bool{}
	for _, a := range all {
		if len(a) > 1 && a[0] == '-' {
			flags[strings.TrimPrefix(a[1:], "-")] = true
		} else {
			args = append(args, a)
		}
	}
	for n := 1; n <= min(len(args), 2); n++ {
		cmd = strings.Join(args[:n], " ")
		c, ok := commands[cmd]
		if !ok || len(args) < n+c.min || len(args) > n+c.max {
			continue
		}
		for f := range flags {
			if !slices.Contains(c.flags, f) {
				return "", nil, nil, fmt.Errorf("%s has no flag --%s", cmd, f)
			}
		}
		return cmd, args[n:], flags, nil
	}
	return "", nil, nil, errors.New("unknown or incomplete command")
}

func run(path string, all []string) error {
	cmd, args, flags, err := parse(all)
	if err != nil {
		flag.Usage()
		return err
	}
	arg := strings.Join(args, " ")
	switch cmd {
	case "version":
		fmt.Println("central-auth", version())
		return nil
	case "print":
		return printFile(arg)
	}
	if cmd == "apply" {
		if os.Geteuid() != 0 {
			return errors.New("this changes NGINX; use: sudo central-auth apply")
		}
		return apply.Run(path, apply.DefaultDirs(path), apply.Exec)
	}
	cfg, err := config.Load(path)
	if cmd == "app check" || cmd == "app routes" && (args[0] == "-" || strings.HasSuffix(args[0], ".json")) {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			cfg, err = nil, nil
		}
		if err != nil {
			return err
		}
		if len(args) == 2 && args[0] == "-" && args[1] == "-" {
			return errors.New("only one of the two can come from standard input")
		}
		return offline(cfg, cmd, args)
	}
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
	if os.Geteuid() == 0 && !rootInTests {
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
		return backupApps(cfg, arg+".apps.json")
	case "doctor":
		return doctor(cfg, st)
	case "admin create", "admin recover", "user create":
		return account(st, cmd, arg)
	}
	return manage(cfg, st, cmd, args, flags)
}

func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	return fmt.Sprintf("%s %s %s/%s", info.Main.Version, info.GoVersion, runtime.GOOS, runtime.GOARCH)
}

func printFile(name string) error {
	text, ok := map[string]string{"config": deploy.Config, "app": deploy.App, "service": deploy.Service, "renewal-hook": deploy.RenewalHook,
		"apply-service": deploy.ApplyService, "apply-path": deploy.ApplyPath}[name]
	if !ok {
		return fmt.Errorf("no built-in file %q; use config, app, service, renewal-hook, apply-service or apply-path", name)
	}
	_, err := fmt.Print(text)
	return err
}

// backupApps copies the apps that were added in the dashboard, if there are any.
func backupApps(cfg *config.Config, file string) error {
	b, err := os.ReadFile(cfg.AppsFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err == nil {
		fmt.Println("Apps written to", file)
	}
	return err
}

func account(st *store.Store, cmd, name string) error {
	const tempFor = 24 * time.Hour
	plain := password.Temporary()
	hash, err := password.Hash(context.Background(), plain)
	if err != nil {
		return err
	}
	name = store.NormalizeUsername(name)
	event, role := "admin_created", store.SuperAdmin
	if cmd == "user create" {
		event, role = "user_created", store.Guest
	}
	if cmd != "admin recover" {
		if _, err := st.CreateUser(name, hash, role, tempFor); err != nil {
			return fmt.Errorf("create %s: %w", name, err)
		}
	} else {
		event = "admin_recovered"
		u, err := st.UserByName(name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		key := store.HashToken(name)
		if err := errors.Join(st.Enable(u.ID), st.SetRole(u.ID, store.SuperAdmin), st.SetPassword(u.ID, hash, tempFor),
			st.ClearAttempts("user:"+key, "device:"+key+":%", fmt.Sprintf("confirm:%d", u.ID))); err != nil {
			return err
		}
	}
	if err := st.Audit(actor, event, name, "", ""); err != nil {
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
		if errors.Is(err, apply.ErrSkipped) {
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
	report("active super admin", err)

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
		report(a.Key+" only reachable through NGINX", apply.Exposed(a.Upstream))
	}
	if cfg.TLS.Certificate != "" && !cfg.DevHTTP {
		report("certificate", apply.Certificate(cfg))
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
