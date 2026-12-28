---
name: central-auth-connect-app
description: Put a web app behind the central-auth login, read the signed-in user and roles in that app, add sign-out, or restrict parts of an app by role. Use when adding or removing a protected app, editing the apps section of config.json, or writing app code that needs to know who is logged in.
---

# Connect an app to central-auth

The app needs no login code. NGINX checks each request with central-auth and
passes it on with headers that say who the user is.

## 1. Check the app fits

- It must listen on loopback only, such as `127.0.0.1:8765`. Otherwise people can bypass the login.
- It needs its own hostname. Two apps cannot share one.
- If it needs its own cookies (sessions, CSRF tokens, preferences), set `"pass_cookies": true`. Otherwise NGINX removes every cookie. Login cookies never reach the app. The app must identify the user by `X-Auth-User` on every request, never by its own cookie, which can outlive the login.
- The paths `/.auth/` and `/_central_auth` on its hostname are reserved.

## 2. Add it to the config

Add an entry to `apps` in the server's `config.json`:

```json
{
  "key": "reports",
  "name": "Reports",
  "host": "reports.example.com",
  "upstream": "http://127.0.0.1:8770",
  "upstream_host": "127.0.0.1",
  "max_body_mb": 100,
  "rules": [{ "path": "/settings", "roles": ["manager", "admin"] }]
}
```

| Field | Meaning |
|---|---|
| `key` | Permanent id: lowercase letters, digits, dashes. Roles are stored under it, so renaming it loses them |
| `name` | Shown to users. Defaults to `key` |
| `host` | Public hostname |
| `upstream` | `http://`, a loopback IP and a port, with no path |
| `upstream_host` | `Host` header sent to the app. Defaults to `host`. Set it if the app only accepts certain hosts |
| `max_body_mb` | Largest upload. Defaults to 100 |
| `pass_cookies` | `true` lets the app receive its own cookies. Defaults to `false` |
| `rules` | Optional. Requests below `path` need one of `roles`, general or app |

Unknown fields are rejected. The new app starts with the roles `viewer`,
`editor` and `manager`.

To apply it, follow "Apply a config change" in the `central-auth-operate`
skill. The new hostname also needs DNS and a place on the certificate.

## 3. Read the user in the app

| Header | Example | Notes |
|---|---|---|
| `X-Auth-User` | `lina` | Lowercase username |
| `X-Auth-App` | `reports` | The app's `key` |
| `X-Auth-General-Roles` | `staff` | Comma-separated, missing if none |
| `X-Auth-App-Roles` | `editor,viewer` | Comma-separated, missing if none. Only this app's roles |

Python example:

```python
def roles(headers):
    names = headers.get("X-Auth-General-Roles", "") + "," + headers.get("X-Auth-App-Roles", "")
    return {n for n in names.split(",") if n}

if not roles(self.headers) & {"manager", "admin"}:
    self.send_error(403)
```

- Compare whole role names. A substring check would treat `non-admin` as `admin`.
- Refuse the request if `X-Auth-User` is missing.
- Check sensitive actions in the app itself. Path rules are meant for broad sections.
- The headers are only trustworthy because NGINX overwrites them, so step 1's loopback rule matters.
- During development without NGINX, send the headers yourself, for example with `curl -H "X-Auth-User: test"`.

## 4. Behaviour to expect

- Sign-out: link to `/.auth/logout` on the app's own hostname. It signs the user out of every app.
- Background requests without a session get a plain 401. The page should reload itself to reach the login.
- WebSockets, server-sent events and streamed responses work. Other protocol upgrades are not passed on.
- Changes (POST, PUT, DELETE) and WebSockets from another origin, including another app's hostname, get 403.

## 5. Give people access

An auth-admin does this in the dashboard, under Users. A general role opens
every app, and an app role opens one. `auth-admin` only opens the dashboard.
