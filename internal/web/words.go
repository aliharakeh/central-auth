package web

import (
	"errors"
	"strings"
	"time"

	"central-auth/internal/store"
)

// Words for the templates: what the program calls something, for people.

var eventWords = map[string]string{
	"login": "Signed in", "logout": "Signed out", "login_failed": "Failed login", "confirm_failed": "Wrong password on a change",
	"access_denied": "Refused by an app", "admin_denied": "Refused by the dashboard",
	"user_created": "Created user", "user_deleted": "Deleted user", "user_disabled": "Disabled user", "user_enabled": "Enabled user",
	"admin_created": "Created admin", "admin_recovered": "Recovered admin",
	"password_reset": "Reset password", "password_changed": "Changed password", "delays_cleared": "Cleared login delays",
	"auth_admin_granted": "Made super admin", "auth_admin_revoked": "Removed super admin", "roles_changed": "Changed access",
	"session_ended": "Ended session", "sessions_ended": "Ended sessions",
	"role_created": "Created role", "role_described": "Described role", "role_deleted": "Deleted role",
	"app_added": "Added app", "app_changed": "Changed app", "app_removed": "Removed app",
}

func eventLabel(name string) string {
	if w := eventWords[name]; w != "" {
		return w
	}
	return label(strings.ReplaceAll(name, "_", "-"))
}

func eventTone(name string) string {
	switch {
	case strings.HasSuffix(name, "_failed"), strings.HasSuffix(name, "_denied"):
		return "bad"
	case strings.HasSuffix(name, "_deleted"), strings.HasSuffix(name, "_removed"), strings.HasSuffix(name, "_disabled"):
		return "warn"
	case name == "login":
		return "ok"
	}
	return ""
}

// roleHint says what a role allows. "" is no role for every app.
func roleHint(role string) string {
	switch role {
	case store.SuperAdmin:
		return "Admin in every app. Also manages users, apps, sessions and everyone's roles."
	case store.Guest:
		return "Opens every app as a guest, also apps added later."
	case store.AppAdmin:
		return "Admin in this app. Also lets guests into it."
	case store.AppGuest:
		return "Opens this app as a guest."
	}
	return "Opens only the apps where they have a role."
}

// roleLabel is how people read a role: "app-admin" is "App admin".
func roleLabel(role string) string {
	if role == "" {
		return "Chosen apps only"
	}
	return label(role)
}

// ago is a time in the words people use. The exact one belongs next to it.
func ago(now, t int64) string {
	switch d := now - t; {
	case t == 0:
		return "Never"
	case d < 60:
		return "Just now"
	case d < 3600:
		return plural(int(d/60), "minute", "minutes") + " ago"
	case d < 86400:
		return plural(int(d/3600), "hour", "hours") + " ago"
	case d < 30*86400:
		return plural(int(d/86400), "day", "days") + " ago"
	}
	return time.Unix(t, 0).UTC().Format("2 Jan 2006")
}

// browserName shortens a User-Agent to what people recognize.
func browserName(agent string) string {
	find := func(pairs ...string) string {
		for i := 0; i < len(pairs); i += 2 {
			if strings.Contains(agent, pairs[i]) {
				return pairs[i+1]
			}
		}
		return ""
	}
	name := find("Edg", "Edge", "OPR/", "Opera", "Firefox/", "Firefox", "FxiOS", "Firefox", "Chrome/", "Chrome", "CriOS", "Chrome", "Safari/", "Safari")
	system := find("Windows", "Windows", "Android", "Android", "iPhone", "iPhone", "iPad", "iPad", "Mac OS X", "macOS", "CrOS", "ChromeOS", "Linux", "Linux")
	switch {
	case agent == "":
		return "Unknown browser"
	case name == "":
		return agent
	case system == "":
		return name
	}
	return name + " on " + system
}

// dict passes several values to a template.
func dict(kv ...any) (map[string]any, error) {
	out := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			return nil, errors.New("dict: a key is not a string")
		}
		out[k] = kv[i+1]
	}
	return out, nil
}
