package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"central-auth/deploy"
	"central-auth/internal/config"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"serve": "serve|", "doctor": "doctor|", "version": "version|", "print config": "print|config",
		"backup a.db": "backup|a.db", "admin create lina": "admin create|lina", "nginx render out": "nginx render|out",
		"app apply --dry-run x.json": "app apply|x.json", "app apply - -allow-public": "app apply|-", "role add a b c": "role add|a b c",
		"app routes a.json l": "app routes|a.json l", "app apply x --yes": "", "app apply": "", "access set a b": "", "app list --dry-run": "",
		"": "", "serve now": "", "admin": "", "admin create": "", "admin create a b": "", "admin delete a": "", "backup": "", "nope": "",
	} {
		cmd, args, _, err := parse(strings.Fields(in))
		got := cmd + "|" + strings.Join(args, " ")
		if err != nil {
			got = ""
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// A server is installed from these files, so they must be usable as they are.
func TestBuiltInFiles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(deploy.Config), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(p); err != nil {
		t.Error(err)
	}
	for _, text := range []string{deploy.Config, deploy.Service, deploy.RenewalHook} {
		if text == "" || strings.Contains(text, "\r") {
			t.Error("built-in file is empty or has Windows line endings")
		}
	}
	_, args, ok := strings.Cut(deploy.Service, "ExecStart=/usr/local/bin/central-auth -config /etc/central-auth/config.json ")
	args, _, _ = strings.Cut(args, "\n")
	if cmd, _, _, err := parse(strings.Fields(args)); !ok || err != nil || cmd != "serve" {
		t.Errorf("the systemd unit does not start the service: %q", args)
	}
}
