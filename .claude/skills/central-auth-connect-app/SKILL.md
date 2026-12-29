---
name: central-auth-connect-app
description: Put a web app behind the central-auth login, whether it is your own or a ready-made one, and whether it runs on the login server, in Docker or on another machine. Read the signed-in user and roles in the app, add sign-out, restrict parts by role, and register the app on the server. Use when building an app that should use the central login, adding or removing a protected app, serving an app below a path on an IP address, or writing app code that needs to know who is logged in.
---

# Connect an app to central-auth

central-auth is a login service that runs with NGINX in front of web apps. An app
needs **no login code, no password storage and no user table**: NGINX checks each
request and passes it on with headers that say who the user is.

This folder is self-contained. To use it in an app's own repository, copy the
whole folder to `.claude/skills/central-auth-connect-app/` there.

```text
browser -> https://reports.example.com -> NGINX -> app on 127.0.0.1:8770
                                            |
                                            +-> central-auth: who is this, which roles?
```

Without a domain, or by choice, an app sits below a path on the address of the
login instead: `https://203.0.113.10/reports`. Both work the same, except where
this guide says otherwise.

Where the app runs and who wrote it decide what there is to do:

| The app | Do |
|---|---|
| Your own, on the login server | Steps 1 to 6 |
| In Docker on the login server | The same, with "In Docker" in step 4 |
| On another machine | The same, with "On another machine" in step 4 |
| Ready-made, such as a wiki or a monitoring tool | "Ready-made apps" in place of steps 2 and 3 |
| Only used by other programs on the server | Nothing. Let it listen on `127.0.0.1` and do not register it |

Steps 1 to 3 happen in the app, step 4 on the server, step 5 in the dashboard.

## 1. Settle the basics

Choose these with the user:

| Value | Example | Rules |
|---|---|---|
| Key | `reports` | Lowercase letters, digits, dashes, at most 32 characters. Permanent: roles are stored under it |
| Hostname, or | `reports.example.com` | One per app. Two apps cannot share one. Keeps apps better separated, so prefer it if there is a domain |
| Path | `/reports` | On the login's address, IP or domain. One level: letters, digits, `-` and `_`. Not `/admin`, `/login`, `/logout`, `/account`, `/authorize`, `/static` or `/verify` |
| Port | `8770` | Free on the login server. `sudo ss -ltnp` lists those in use |
| Runs where? | Same server, Docker, another machine | Decides step 4.2 |
| Own cookies? | no | Yes if the app or its framework uses sessions, CSRF cookies or preferences |
| Restricted parts? | `/settings` for `app-admin` | Optional |

The app must follow these rules:

- **Listen on `127.0.0.1` only**, never `0.0.0.0`. Otherwise people can walk around the login and send their own headers. For Docker see step 4.
- With a hostname, serve from its root, not from a sub-path. With a path, see "Apps below a path".
- Do not use the paths `/.auth/` and `/_central_auth`. They belong to the login.
- Remove any login page, password form or user registration of its own.

### Apps below a path

By default NGINX removes the path: a request for `/reports/list` reaches the app
as `/list`, with the header `X-Forwarded-Prefix: /reports`. The app keeps its
routes, but the browser needs the path in every link, form, script and image.
NGINX corrects redirects and cookie paths, not the pages. So the app must do one of these:

| Way | How |
|---|---|
| Relative addresses | `href="list"` and `fetch("api/items")`, without a slash in front |
| Let the framework read `X-Forwarded-Prefix` | Flask: `app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)` from `werkzeug.middleware.proxy_fix`, and `url_for` for every link |
| Set the path at build time, and `"keep_path": true` on the server | Next.js: `basePath: "/reports"`. The app then receives `/reports/list` unchanged |
| Set the path for the built files only | Vite: `base: "/reports/"`. The files are requested without the path, so leave `keep_path` out |

With `keep_path` the app must answer at the path itself. Its own cookies cannot
have a name that starts with `__Host-`. An encoded slash, `%2F`, reaches the app
as `/` unless `keep_path` is set.

Apps on one address share it in the browser: `localStorage` is common to all, so
put the app's key in front of names there. A script in one app can call the others
as the same user. Only put apps there that you trust.

## 2. Read the user in the app

Every request that reaches the app carries:

| Header | Example | Notes |
|---|---|---|
| `X-Auth-User` | `lina` | Lowercase username. Use it as the user's id |
| `X-Auth-App` | `reports` | The app's key |
| `X-Auth-App-Roles` | `app-guest,report-reader` | The roles in this app, separated by commas |
| `X-Auth-General-Roles` | `guest` | `super-admin` or `guest`, the role in the login service. Rarely needed |

Everyone who reaches the app has exactly one of two built-in roles in it:

| Role | Who | In the app |
|---|---|---|
| `app-admin` | The app's admins, and every super admin of the login service | admin part and public part |
| `app-guest` | Everyone else who was added to this app | public part |

They are the same for every app and cannot be changed.
For what only this app knows, it can have extra roles, such as `report-reader`. Create them
under the same name in the dashboard. People hold them on top of `app-guest` or `app-admin`.
Admins do not get them by themselves, so let `app-admin` pass wherever you check for one.

Refuse requests without `X-Auth-User`, and check for an admin before sensitive actions.

Python (Flask):

```python
from flask import Flask, abort, g, request

app = Flask(__name__)

@app.before_request
def identify():
    g.user = request.headers.get("X-Auth-User")
    if not g.user:
        abort(403)
    g.roles = {n for n in request.headers.get("X-Auth-App-Roles", "").split(",") if n}

def require_admin():
    if "app-admin" not in g.roles:
        abort(403)

@app.get("/")
def home():
    return {"user": g.user, "roles": sorted(g.roles)}

@app.post("/reports")
def create():
    require_admin()
    return {"created_by": g.user}

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8770)
```

Node (Express):

```js
const express = require("express");
const app = express();

app.use((req, res, next) => {
  req.user = req.get("X-Auth-User");
  if (!req.user) return res.sendStatus(403);
  req.roles = new Set((req.get("X-Auth-App-Roles") ?? "").split(",").filter(Boolean));
  next();
});

const requireAdmin = (req, res, next) =>
  req.roles.has("app-admin") ? next() : res.sendStatus(403);

app.get("/", (req, res) => res.json({ user: req.user, roles: [...req.roles].sort() }));
app.post("/reports", requireAdmin, (req, res) => res.json({ created_by: req.user }));

app.listen(8770, "127.0.0.1");
```

In any other language, do the same: one check in front of every route.

- Compare whole role names. A substring check would treat `non-admin` as `admin`.
- Guests open the app too, so "is signed in" does not mean "may edit".
- With cookies of its own, the app must still take the user from `X-Auth-User` on every request. Its cookie can outlive the login, and the next person may use the same browser.

## 3. Finish and test the app

**Sign-out:** link to `/.auth/logout`, exactly so, also for an app below a path. It asks for
confirmation and signs the user out of every app.

```html
<a href="/.auth/logout">Sign out</a>
```

**Expired sessions:** page loads go to the login and come back by themselves.
Background requests get a 401, so reload the page:

```js
async function api(url, options) {
  const res = await fetch(url, options);
  if (res.status === 401) location.reload();
  return res;
}
```

**Other origins:** changes (POST, PUT, PATCH, DELETE) and WebSockets that come from
another hostname get 403, including from a sibling app with its own hostname. Call the API from the same hostname.

WebSockets, server-sent events and streamed responses work. Other protocol upgrades do not.

**On your computer** there is no NGINX. Start the app, then this helper, which adds
the headers in NGINX's place. It needs only Python, run from this folder:

```sh
python3 scripts/dev-proxy.py --app http://127.0.0.1:8770 --user lina --role app-guest
```

Open <http://127.0.0.1:9200>. Restart it with another role, such as `app-admin`, to see what others see.
It has no login, so never run it on a server. It does not pass on WebSockets.
Do not add a "test user" switch to the app instead: if it is ever left on, anyone is let in.

Test at least: no headers gives 403, `app-guest` cannot do what is for admins, and `app-admin` can.

### Ready-made apps

An app whose code you cannot change works in one of two ways:

- **It can take the user from a header.** Look in its documentation for "auth proxy", "reverse proxy authentication", "remote user" or "trusted header". Set the header name to `X-Auth-User` there, or set `user_header` in step 4 to the name it expects. Let it trust only requests from the address NGINX connects from: `127.0.0.1`, or in Docker the gateway of the container's network. Usernames arrive in lowercase.
- **It cannot.** Its own login stays, behind the central one. If the app offers it, switch its login off. Then everybody in the app may do everything in it, except where rules in step 4 say otherwise.

If the app can also take roles or groups from a header, set `roles_header` and `role_names`:

```json
"user_header": "Remote-User",
"roles_header": "Remote-Groups",
"role_names": { "app-admin": "Admin", "app-guest": "Viewer" }
```

The app then gets `Remote-Groups: Viewer` for an app guest. An extra role that is not listed is not sent.
If the app accepts only one role, list only `app-admin` and `app-guest`. With one of these headers set, NGINX also
removes other common names, such as `Remote-Email` or `X-Forwarded-User`, that a browser could forge. If the app
trusts yet another header, for example for an email address, switch that off in the app: central-auth
does not send email addresses.

**Rules in place of role checks.** For an app without roles, find out which addresses change things, for
example in the browser's network view, and write rules for them. Safest is `deny_unlisted`,
which opens nothing that you forgot, here with an app that guests may only read:

```json
"deny_unlisted": true,
"rules": [
  { "path": "/", "methods": ["GET"], "roles": ["app-guest"] },
  { "path": "/static", "methods": ["GET"], "roles": ["app-guest"] },
  { "path": "/api", "methods": ["GET"], "roles": ["app-guest"] }
]
```

App admins may do everything there. Buttons that guests may not use stay visible, but give an error.
Rules see the path and the method, nothing else. They do not help if the app changes things by `GET`, or
sends every action to one address, as with GraphQL.

Almost all of them need `"pass_cookies": true`. Below a path, look for a setting
called "base path", "root URL", "sub-path" or "URL prefix". If the app then expects
the path in the requests it receives, also set `"keep_path": true`. An app without
such a setting usually does not work below a path. It needs a hostname, and with it a domain.

`/.auth/logout` signs out centrally. The app's own sign-out button does not.

### Programs that call the app

The login is made for people with a browser. Webhooks, mobile apps and scripts from
outside get a 401, and central-auth has no API keys. For a path that the app protects
itself, for example with a signature or a token, or that may be seen by anyone, add a public rule:

```json
{ "path": "/hooks/github", "methods": ["POST"], "public": true }
```

- It opens exactly this path. With `/` at the end, `/hooks/`, it opens everything below.
- The whole internet can call it, so ask the user first, and make sure that the app checks the request.
- The request carries no user, also not if the visitor is signed in.
- Changes from web pages on other hostnames still get 403. Programs send no `Origin` header, so they pass.
- Paths with `;`, `//` or encoded slashes and dots get 403.

**Do not weaken the generated NGINX files.**

Programs on the same server can call `http://127.0.0.1:8770` directly. That goes
around the login, so they have to send `X-Auth-User` themselves. It also means that
every program on the server is trusted.

## 4. Register the app on the server

Running the app needs `sudo` on the central-auth server, adding it to the login
needs a super admin in the dashboard. Without them, send the server's admin the
values from step 1. **Ask before changing a live server.** A restart of central-auth, needed
only for the config file, makes all apps unavailable for a moment, but keeps people signed in.

1. **DNS:** the app's hostname must point to the server. Skip this if there is a wildcard record, or if the app has a path.

2. **Run the app** so that it answers on a loopback port of the login server.

   **On the server itself**, run it as a service under its own user, not as
   `www-data` or `central-auth`. For example `/etc/systemd/system/reports.service`:

   ```ini
   [Unit]
   Description=Reports app
   After=network.target

   [Service]
   ExecStart=/usr/bin/python3 /opt/reports/app.py
   WorkingDirectory=/opt/reports
   DynamicUser=yes
   StateDirectory=reports
   Restart=on-failure

   [Install]
   WantedBy=multi-user.target
   ```

   It may write only to `/var/lib/reports`. Start it with
   `sudo systemctl enable --now reports`, then check that
   `curl -i -H "X-Auth-User: test" http://127.0.0.1:8770/` answers.

   **In Docker**, the app listens on `0.0.0.0` inside the container, and the
   port is published on loopback only. Without `127.0.0.1:` in front, Docker opens
   the port to the internet, even past `ufw`:

   ```yaml
   services:
     reports:
       build: .
       restart: unless-stopped
       ports: ["127.0.0.1:8770:8770"]
   ```

   **On another machine**, let the app listen on `127.0.0.1` there, and bring its
   port over with an SSH tunnel. `upstream` accepts loopback addresses only,
   because the headers that name the user must not cross a network unprotected.
   On the login server:

   ```sh
   sudo useradd --system --create-home --home-dir /var/lib/app-tunnel --shell /usr/sbin/nologin app-tunnel
   sudo -u app-tunnel mkdir -m 700 /var/lib/app-tunnel/.ssh
   sudo -u app-tunnel ssh-keygen -t ed25519 -N '' -f /var/lib/app-tunnel/.ssh/id_ed25519
   sudo cat /var/lib/app-tunnel/.ssh/id_ed25519.pub
   ```

   On the app's machine, make a user `app-tunnel` with the same `useradd` command,
   and put the key on one line in `/var/lib/app-tunnel/.ssh/authorized_keys`, owned by
   that user, with mode 600. This prefix allows the one port and nothing else:

   ```text
   restrict,port-forwarding,permitopen="127.0.0.1:8770",command="/usr/sbin/nologin" ssh-ed25519 AAAA...
   ```

   Back on the login server, connect once and compare the fingerprint it shows with
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the app's machine:

   ```sh
   sudo -u app-tunnel ssh app-tunnel@APP_MACHINE
   ```

   "This account is currently not available" is the right answer. Then create
   `/etc/systemd/system/reports-tunnel.service` and start it with
   `sudo systemctl enable --now reports-tunnel`:

   ```ini
   [Unit]
   Description=Tunnel to the reports app
   Wants=network-online.target
   After=network-online.target

   [Service]
   User=app-tunnel
   ExecStart=/usr/bin/ssh -N -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L 127.0.0.1:8770:127.0.0.1:8770 app-tunnel@APP_MACHINE
   Restart=always
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```

   The first port is the one on the login server and goes into `upstream`. The
   second is the app's port on its own machine.

3. **Add it in the dashboard:** `https://AUTH_HOST/admin`, Apps, "Add an app".
   Only the name and the local address are needed:

   | Field | Example | Meaning |
   |---|---|---|
   | App name | `reports` | What users see. It also becomes the key and the path, `/reports` |
   | Local address | `http://localhost:8770` | Where the app runs on this server. `8770` alone is enough |

   "More settings" holds the other values from step 1: another path or key, a
   hostname, and the options in the table below. NGINX is updated by itself within
   seconds, without a restart. If the Apps page shows `sudo central-auth apply`, run that on the
   server. Problems, such as an app that does not answer, are shown there too.
   Continue with 4.5 if the app has a new hostname, otherwise with step 5.

   **Or use the command line**, which suits scripts and AI agents. `central-auth print app` shows an example of
   the file. It has the fields of the table below, and `extra_roles` with a `name` and `description` each:

   ```sh
   sudo -u central-auth central-auth app apply - --dry-run < app.json    # shows the changes
   sudo -u central-auth central-auth app apply - < app.json
   ```

   Such an app also appears in the dashboard and can be changed in both places.

   **Or write it into the config file**, to `apps` in `/etc/central-auth/config.json`.
   Use this or the other two for an app. The dashboard and the commands cannot change apps from the file:

   ```json
   {
     "key": "reports",
     "name": "Reports",
     "host": "reports.example.com",
     "upstream": "http://127.0.0.1:8770",
     "rules": [{ "path": "/settings", "roles": ["app-admin"] }]
   }
   ```

   For an app below a path, write `"path": "/reports"` in place of `host`. The
   address in front of it is the `auth_host` at the top of the file. Several apps
   next to each other, with the path in different forms:

   ```json
   "apps": [
     { "key": "reports", "name": "Reports", "path": "/reports", "upstream": "http://127.0.0.1:8770" },
     { "key": "shop", "name": "Shop", "path": "/shop", "upstream": "http://127.0.0.1:8771",
       "keep_path": true, "pass_cookies": true }
   ]
   ```

   | Field | Meaning |
   |---|---|
   | `key`, `name` | From step 1. `name` is what users see and defaults to `key` |
   | `host` or `path` | From step 1. Exactly one of them |
   | `keep_path` | Only with `path`. `true` leaves the path in the requests the app receives |
   | `upstream` | `http://`, a loopback IP and a port, with no path |
   | `pass_cookies` | `true` if the app uses cookies of its own. By default it gets none. It never gets the login cookies |
   | `user_header`, `roles_header`, `role_names` | For ready-made apps: send the user and the roles under other names too. See "Ready-made apps" |
   | `deny_unlisted` | `true` opens paths without a rule only to admins of the app. Then a rule for `/` stands for the home page only, and `/reports` covers `/reports/...` but not `/reports-old` |
   | `rules` | Optional. Requests below the rule's `path` need one of `roles`, `app-admin`, `app-guest`, `super-admin` or extra roles of this app. For an admin part write `app-admin`. Super admins always pass, and app admins unless only `super-admin` is named. The dashboard accepts an extra role here only after it was created. Write it as the app sees it without its own path: `/settings`, not `/reports/settings`. For broad sections; check sensitive actions in the app too |
   | `max_body_mb` | Largest upload in megabytes. Defaults to 100 |
   | `upstream_host` | `Host` header sent to the app. Defaults to the public hostname or IP address. Set it only if the app insists on another, such as `127.0.0.1` |

   A rule can have `methods`, such as `["GET"]`, and then counts only for those. `GET` includes `HEAD`. Or it has
   `"public": true` in place of `roles`. The longest path with a rule for the method decides.
   With `/` at the end, a rule covers only what is below. In the dashboard a rule is
   one line, with `PUBLIC` in capitals for a public one:

   ```text
   /settings app-admin
   POST,PUT,PATCH,DELETE /reports report-editor
   POST /hooks/github PUBLIC
   ```

   To let some people only read, write one rule for `GET` and one without methods, `GET /reports app-guest` and
   `/reports app-admin`. Then no method is forgotten.

   Unknown fields are rejected.

4. **Apply it**, only for the config file:

   ```sh
   sudo central-auth apply && sudo systemctl restart central-auth
   ```

   `apply` checks the config, tests the NGINX files and reloads NGINX. If it reports an
   error, fix it first: the service does not start with a broken config.

5. **Extend the certificate** if the hostname is new. An app with a path needs nothing here. This comes after the reload,
   because NGINX must already answer for the new hostname. This prints the
   command with every hostname. Run it with `sudo` in front, and confirm that the certificate may be updated:

   ```sh
   sudo sed -n '/certbot certonly/,/^$/s/^# *//p' /etc/central-auth/nginx/central-auth-http.conf
   ```

   Then load it and check everything:

   ```sh
   sudo systemctl reload nginx
   sudo -u central-auth central-auth doctor
   ```

   `doctor` also reports an app that answers on a public address of this server. It
   cannot check another machine.

## 5. Give people access

Only super admins can open the new app yet. A
super admin opens `https://AUTH_HOST/admin`, then Apps, this app, "Add people", and
finds people and chooses their role. "Add app" on a user's page does the same from the other side. "Access" shows everyone against every app and changes one
person in one app:

- **App guest**: opens this app, without its admin part.
- **App admin**: admin in this app. Also lets existing users into it as app guests, removes them, and manages the extra roles. They cannot create accounts, appoint other admins, or see other apps.
- **Extra roles** of this app: create them on its page, tab "Roles". Then tick them next to app guest or app admin.

On the command line: `sudo -u central-auth central-auth access set lina reports app-guest,report-reader`.

An app admin does this from the start page, "People and roles" next to the app.

People need an account first. A super admin creates it, as a guest who opens no app until added to one.

Changes count from the next request on.

## 6. Check it

- In a private window, the app's address leads to the login and back to the same page.
- A user who was not added sees "No access".
- `curl -i https://reports.example.com/ -H "X-Auth-User: admin"` answers 401, not the app. Below a path: `curl -i https://203.0.113.10/reports/ -H "X-Auth-User: admin"`.
- From another computer, `http://SERVER_IP:8770` does not answer. If the app runs on another machine, check that machine's address too.

| Symptom | Likely cause |
|---|---|
| Browser warns about the certificate | The hostname is not on it. Do step 4.5 |
| No styles or images, or links lead to "Page not found" | The app is below a path and does not use it. See "Apps below a path" |
| 502 | The app is not running, or listens on another port. For another machine, check `systemctl status reports-tunnel` |
| "No access" | The user was not added to this app |
| 403 on some pages only | A path rule, `deny_unlisted`, the app's own role check, or a request from another hostname |
| Users lose their settings, or forms fail with a CSRF error | The app needs `"pass_cookies": true` |
| The app builds wrong links or refuses the hostname | Check `upstream_host`. The public address is in `X-Forwarded-Host` and `X-Forwarded-Proto` |
| 413 | Upload larger than `max_body_mb` |
