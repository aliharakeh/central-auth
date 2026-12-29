package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Manifest is everything the server has to know about one app, in one file.
type Manifest struct {
	App
	// ExtraRoles are what the app has beside app-admin and app-guest.
	ExtraRoles []ExtraRole `json:"extra_roles,omitempty"`
}

type ExtraRole struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// The fixed roles. Package store has the same names and explains them.
var fixedRoles = []string{"super-admin", "app-admin", "guest", "app-guest"}

// ReadManifest reads and completes a manifest. Whether it fits a server is
// checked by WithManaged.
func ReadManifest(r io.Reader) (*Manifest, error) {
	dec := json.NewDecoder(io.LimitReader(r, 1<<20))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("unexpected data after the app")
	}
	m.Managed = true
	if m.Path == "" && m.Host == "" {
		m.Path = "/" + m.Key
	}
	m.Upstream = Upstream(m.Upstream)
	var errs []error
	if err := m.CheckName(); err != nil {
		errs = append(errs, err)
	}
	seen := map[string]bool{}
	for i, r := range m.ExtraRoles {
		if !NameRE.MatchString(r.Name) || slices.Contains(fixedRoles, r.Name) || seen[r.Name] {
			errs = append(errs, fmt.Errorf("extra_roles: %q is invalid, taken or there twice", r.Name))
		}
		seen[r.Name] = true
		m.ExtraRoles[i].Description = Clip(r.Description)
	}
	return &m, errors.Join(errs...)
}

// ExtraNames lists the names of the extra roles.
func (m Manifest) ExtraNames() []string {
	var out []string
	for _, r := range m.ExtraRoles {
		out = append(out, r.Name)
	}
	return out
}

// Clip shortens a description to what the dashboard shows.
func Clip(d string) string {
	r := []rune(strings.TrimSpace(d))
	return string(r[:min(200, len(r))])
}

// CheckName refuses what Validate accepts, but no new app should have.
func (a App) CheckName() error {
	var errs []error
	if a.Key == "new" {
		errs = append(errs, errors.New(`key: "new" is reserved`))
	}
	if strings.ContainsFunc(a.Name, func(c rune) bool { return c < ' ' }) || len(a.Name) > 200 {
		errs = append(errs, errors.New("name: must be one short line"))
	}
	return errors.Join(errs...)
}

// CheckRoles refuses rules and role names with roles that the app does not have.
func (a App) CheckRoles(extra []string) error {
	known := append([]string{"app-admin", "app-guest", "super-admin"}, extra...)
	var errs []error
	check := func(where, role string) {
		if !slices.Contains(known, role) {
			errs = append(errs, fmt.Errorf("%s: this app has no role %q, only %s", where, role, strings.Join(known, ", ")))
		}
	}
	for _, rule := range a.Rules {
		for _, role := range rule.Roles {
			check("rules", role)
		}
	}
	for _, role := range slices.Sorted(maps.Keys(a.RoleNames)) {
		check("role names", role)
	}
	return errors.Join(errs...)
}

// Upstream turns what people type into the address NGINX uses: "8765",
// "localhost:8765" and "http://localhost:8765/" all mean the same.
func Upstream(local string) string {
	local = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(local), "http://"), "/")
	if _, err := strconv.Atoi(local); err == nil {
		local = "127.0.0.1:" + local
	}
	if port, ok := strings.CutPrefix(local, "localhost:"); ok {
		local = "127.0.0.1:" + port
	}
	return "http://" + local
}

// Standalone returns a configuration with nothing but one app, to check a
// manifest away from the server.
func Standalone(a App) (*Config, error) {
	c := &Config{AuthHost: "auth.invalid", Database: "none", PublicListen: "unix:/a", VerifyListen: "unix:/b"}
	return c.WithManaged([]App{a})
}

// LockApps keeps other processes from changing the apps, and returns the
// configuration with the apps as they are now. Call unlock after saving.
func (c *Config) LockApps() (now *Config, unlock func() error, err error) {
	unlock, err = Lock(strings.TrimSuffix(c.AppsFile(), ".json") + ".lock")
	if err != nil {
		return nil, nil, err
	}
	if now, err = c.Reread(); err != nil {
		unlock()
		return nil, nil, err
	}
	return now, unlock, nil
}

// Reread returns the configuration with the apps file as it is now. It is the
// same one if nothing changed.
func (c *Config) Reread() (*Config, error) {
	apps, sum, err := readApps(c.AppsFile())
	if err != nil || sum == c.AppsHash {
		return c, err
	}
	n, err := c.WithManaged(apps)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.AppsFile(), err)
	}
	n.AppsHash = sum
	return n, nil
}

// Differences lists what changes from one app to another, a line for each
// setting and rule. A nil app has none.
func Differences(old, now *Manifest) ([]string, error) {
	a, err := settings(old)
	if err != nil {
		return nil, err
	}
	b, err := settings(now)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range a {
		if !slices.Contains(b, line) {
			out = append(out, "- "+line)
		}
	}
	for _, line := range b {
		if !slices.Contains(a, line) {
			out = append(out, "+ "+line)
		}
	}
	return out, nil
}

func settings(m *Manifest) ([]string, error) {
	if m == nil {
		return nil, nil
	}
	flat := *m
	flat.Rules, flat.ExtraRoles = nil, nil
	b, err := json.MarshalIndent(flat, "", " ")
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, err
	}
	var out []string
	for k, v := range fields {
		var short bytes.Buffer
		if err := json.Compact(&short, v); err != nil {
			return nil, err
		}
		out = append(out, k+": "+short.String())
	}
	slices.Sort(out)
	for _, r := range m.Rules {
		out = append(out, "rule: "+r.String())
	}
	for _, r := range m.ExtraRoles {
		out = append(out, strings.TrimSuffix("extra role: "+r.Name+" ("+r.Description+")", " ()"))
	}
	return out, nil
}
