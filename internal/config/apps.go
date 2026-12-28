package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

const maxAppsFile = 4 << 20

// AppsFile holds the apps that were added in the dashboard. The service writes
// it, and "central-auth apply" puts them into NGINX.
func (c *Config) AppsFile() string { return filepath.Join(filepath.Dir(c.Database), "apps.json") }

type appsFile struct {
	Apps []App `json:"apps"`
}

// readApps returns no apps if the file does not exist. The file can be written
// by the service and is read by root, so it must be a plain file.
func readApps(file string) ([]App, string, error) {
	fi, err := os.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxAppsFile {
		return nil, "", fmt.Errorf("%s: not a plain file of a sensible size", file)
	}
	f, err := os.OpenInRoot(filepath.Dir(file), filepath.Base(file)) // follows no link out of the folder
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	b := make([]byte, fi.Size())
	if _, err := f.ReadAt(b, 0); err != nil {
		return nil, "", fmt.Errorf("%s: %w", file, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var v appsFile
	if err := dec.Decode(&v); err != nil {
		return nil, "", fmt.Errorf("%s: %w", file, err)
	}
	for i := range v.Apps {
		v.Apps[i].Managed = true
	}
	return v.Apps, hash(b), nil
}

func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// Managed returns the apps that were added in the dashboard.
func (c *Config) Managed() []App {
	var out []App
	for _, a := range c.Apps {
		if a.Managed {
			out = append(out, a)
		}
	}
	return out
}

// WithManaged returns a validated copy in which apps replace the managed ones.
func (c *Config) WithManaged(apps []App) (*Config, error) {
	n := *c
	n.Apps = slices.DeleteFunc(slices.Clone(c.Apps), func(a App) bool { return a.Managed })
	for _, a := range apps {
		a.Managed = true
		n.Apps = append(n.Apps, a)
	}
	return &n, n.Validate()
}

// SaveManaged replaces the apps file in one step and updates AppsHash.
func (c *Config) SaveManaged() error {
	b, err := json.MarshalIndent(appsFile{c.Managed()}, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFile(c.AppsFile(), b, 0o600); err != nil {
		return err
	}
	c.AppsHash = hash(b)
	return nil
}

// WriteFile replaces a file in one step, so that no reader sees half of it.
func WriteFile(file string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}
