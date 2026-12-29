// Package apply puts the configuration into NGINX. It runs as root, apart from
// the service, whose app list it treats as untrusted input.
package apply

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"central-auth/internal/config"
	"central-auth/internal/nginx"
)

// StatusFile is readable by the service, but only root can write it.
const StatusFile = "/var/lib/central-auth-apply/status.json"

// Status is the result of the last run, for the dashboard.
type Status struct {
	At    int64    `json:"at"`
	Hash  string   `json:"hash"` // of the apps file that was used
	Error string   `json:"error,omitempty"`
	Notes []string `json:"notes,omitempty"`
}

func ReadStatus(file string) (*Status, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var s Status
	return &s, json.Unmarshal(b, &s)
}

// Dirs says where the rendered NGINX files and the status go.
type Dirs struct{ Nginx, State string }

func DefaultDirs(configPath string) Dirs {
	return Dirs{Nginx: filepath.Join(filepath.Dir(configPath), "nginx"), State: filepath.Dir(StatusFile)}
}

// Exec runs a system command and returns its output.
func Exec(args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if len(text) > 500 {
			text = "…" + strings.ToValidUTF8(text[len(text)-500:], "")
		}
		err = fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, text)
	}
	return text, err
}

type runner struct {
	Dirs
	run func(...string) (string, error)
}

// Run writes the NGINX files, tests them, reloads NGINX and reports.
func Run(configPath string, d Dirs, run func(...string) (string, error)) error {
	if err := os.MkdirAll(d.State, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(d.State, 0o755); err != nil { // the umask may have hidden it
		return err
	}
	unlock, err := config.Lock(filepath.Join(d.State, "lock"))
	if err != nil {
		return err
	}
	defer unlock()
	r := runner{d, run}
	// systemd does not notice a change made while this runs, so look again.
	for range 10 {
		var st *Status
		if st, err = r.once(configPath); err != nil {
			return err
		}
		cfg, loadErr := config.Load(configPath)
		if loadErr != nil || cfg.AppsHash == st.Hash {
			break
		}
	}
	return nil
}

func (r runner) once(configPath string) (*Status, error) {
	st := &Status{}
	cfg, err := config.Load(configPath)
	if err == nil {
		st.Hash = cfg.AppsHash
		if err = r.nginx(cfg); err == nil {
			st.Notes = notes(cfg, r.Nginx)
		}
	}
	if err != nil {
		st.Error = err.Error()
	}
	st.At = time.Now().Unix()
	b, e := json.MarshalIndent(st, "", "  ")
	if e == nil {
		e = config.WriteFile(filepath.Join(r.State, "status.json"), b, 0o644)
	}
	if err = errors.Join(err, e); err != nil {
		return nil, err
	}
	fmt.Println("NGINX serves", len(cfg.Apps), "app(s).")
	for _, n := range st.Notes {
		fmt.Println("Note:", n)
	}
	return st, nil
}

func sum(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func content(file string) string {
	b, _ := os.ReadFile(file)
	return string(b)
}

// nginx installs the files only if NGINX accepts them.
func (r runner) nginx(cfg *config.Config) error {
	files, err := nginx.Render(cfg)
	if err != nil {
		return err
	}
	names := []string{nginx.HTTPFile, nginx.HTTPSFile}
	note := filepath.Join(r.State, "nginx")
	want := sum(files[names[0]], files[names[1]])
	old := map[string]string{}
	same := content(note) == want
	for _, n := range names {
		old[n] = content(filepath.Join(r.Nginx, n))
		same = same && old[n] == files[n]
	}
	if same {
		return nil
	}
	if err := os.MkdirAll(r.Nginx, 0o755); err != nil {
		return err
	}
	write := func(m map[string]string) (errs error) {
		for _, n := range names {
			p := filepath.Join(r.Nginx, n)
			if m[n] == "" {
				errs = errors.Join(errs, os.Remove(p))
			} else {
				errs = errors.Join(errs, config.WriteFile(p, []byte(m[n]), 0o644))
			}
		}
		return errs
	}
	err = write(files)
	if err == nil {
		_, err = r.run("nginx", "-t")
	}
	if err == nil {
		_, err = r.run("systemctl", "reload", "nginx")
	}
	if err != nil {
		// Keep a working set on disk, for the next time NGINX starts.
		return errors.Join(err, write(old))
	}
	return config.WriteFile(note, []byte(want), 0o600)
}

// notes lists what an admin should know, although NGINX accepted everything.
func notes(cfg *config.Config, nginxDir string) []string {
	var out []string
	for _, a := range cfg.Apps {
		u, err := url.Parse(a.Upstream)
		if err != nil {
			continue
		}
		c, err := net.DialTimeout("tcp", u.Host, time.Second)
		if err != nil {
			out = append(out, a.Name+": nothing answers on port "+u.Port()+". Is the app running?")
			continue
		}
		c.Close()
		if err := Exposed(a.Upstream); err != nil {
			out = append(out, a.Name+": people can go around the login. "+err.Error()+".")
		}
	}
	if err := Certificate(cfg); err != nil && !errors.Is(err, fs.ErrNotExist) {
		out = append(out, "Certificate: "+err.Error()+". The command for a new one is at the top of "+filepath.Join(nginxDir, nginx.HTTPFile)+".")
	}
	return out
}
