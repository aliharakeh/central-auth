---
name: central-auth-run
description: Build, run, test and change the central-auth service on a development machine. Use when asked to start the app, open the login page or dashboard locally, create a local admin, run the tests, check that a change works, or find where something lives in the code.
---

# Run and develop central-auth

Run every command from the repository root. Go is the only requirement: it
downloads the toolchain pinned in `go.mod`. NGINX, certificates and Docker are
not needed. Node.js is needed only to change the look.

## Check that it works

```sh
bash .claude/skills/central-auth-run/scripts/smoke.sh
```

It builds the program, starts the service on ports 9100 and 9101 with a
throwaway database, signs in, opens the dashboard, then removes everything. It
ends with `smoke test passed`, or prints the failing step and the service log.
On Windows, run it in Git Bash. To test an already built binary,
pass its path as an argument. Do not run it as root: the program refuses, and the test fails.

## Start it for the user

```sh
go run ./cmd/central-auth -config deploy/config.dev.json admin create NAME
go run ./cmd/central-auth -config deploy/config.dev.json serve
```

1. The first command prints a temporary password. Give it to the user. It works for 24 hours and must be changed at first sign-in.
2. The second keeps running, so start it in the background.
3. Open `http://auth.localhost:9000`. Use that exact name: `localhost:9000` and `127.0.0.1:9000` return 421.

Data is kept in `dev.db` and `apps.json` in the current directory. It may hold the user's
accounts, so ask before deleting it. If the name already exists, or its
password is lost, use `admin recover NAME`.

Links to the protected apps do not work in this mode, because they need NGINX. To
see the login with apps below paths, replace an app's `host` with a `path` such as
`/app1` in a copy of the config. To develop an app itself, use `dev-proxy.py` from
the `central-auth-connect-app` skill.

## Test a change

```sh
gofmt -l . && go vet ./... && go test ./...
go test ./internal/web -run '^$' -fuzz FuzzSafeNext -fuzztime 20s   # after touching redirects
go run golang.org/x/vuln/cmd/govulncheck@latest ./...               # after changing dependencies
```

`gofmt -l .` must print nothing. After changing `internal/nginx/*.tmpl` or
`deploy/config.example.json`, regenerate the committed files or a test fails:

```sh
go run ./cmd/central-auth -config deploy/config.example.json nginx render deploy/nginx
```

The look is Tailwind CSS. After changing `internal/web/tailwind.css` or a class in a
template, rebuild the committed `internal/web/style.css`, or a test fails:

```sh
npm ci && npm run css
```

In a disposable container or VM with NGINX installed, also test the generated
files with a real NGINX. The test skips itself without the variable. Do not
install NGINX on the user's own machine for this.

```sh
CENTRAL_AUTH_NGINX_TEST=1 go test -count=1 ./internal/nginx
```

`TestLive` covers apps with their own hostnames, `TestLiveIP` a server with only an
IP address and apps below paths, `TestLiveRules` header names, methods and public paths.

## Where things are

| Path | Contents |
|---|---|
| `cmd/central-auth` | The program: `serve.go` runs the service, `main.go` the commands, `apps.go` those for apps, roles and people |
| `deploy` | Config template, systemd unit and renewal hook, built into the program |
| `build.sh` | Builds the release binaries into `bin/` |
| `internal/config` | Config format and validation. `apps.go` stores the dashboard's apps, `rules.go` resolves path rules, `identity.go` has the header names for ready-made apps, `manifest.go` reads the file of `app apply` |
| `internal/password` | Hashing and password rules |
| `internal/store` | Database schema, users, fixed and extra roles, sessions, login delays, audit log. `usage.go` has the counts for the dashboard |
| `internal/web/auth.go` | Login flow, and `verify`, the check NGINX calls |
| `internal/web/admin.go`, `apps.go` | Dashboard, and its form for apps |
| `internal/web/overview.go`, `access.go` | Overview with its charts, and people against apps |
| `internal/web/people.go` | People and extra roles of one app, the only pages for app admins |
| `internal/web/give.go` | The dialogs that give access: "Add app" to a user, "Add people" to an app |
| `internal/apply` | `central-auth apply`: puts config and apps into NGINX, as root |
| `internal/web/templates` | Pages, without JavaScript. `layout.html` has the shared parts |
| `internal/web/tailwind.css` | Colors and components. `style.css` is built from it, never edit that |
| `internal/nginx` | NGINX file generator |

## Rules to keep

Read `docs/security.md` before changing login, sessions, cookies or `verify`.

- Any error must deny access.
- The four roles in `store.Roles` are fixed: no page may change them. Extra roles belong to one app and are held only together with app guest or app admin. Everything that decides about access goes through `store.Access`.
- Store only hashes of tokens. Never log passwords, tokens or unknown usernames.
- Keep cookies host-only (`__Host-`, no `Domain`).
- Every change goes through POST, so the origin check covers it. Dashboard changes are registered with `post(...)` in `adminRoutes`, which adds the admin check and the password prompt. What app admins may do goes into `peopleRoutes`, which checks the app in the address. Never widen it beyond that app.
- Do not add JavaScript or inline styles. The Content-Security-Policy blocks them. Use `popover`, `details` and SVG attributes, as the pages do. A dialog with a search is opened by the server (`modal`), because the search loads the page again.
- Lists show at most 25 rows (`paginate`). Elsewhere show a count that links to the list.
- The service runs without network and privileges. Whatever needs root belongs into `apply`, which must validate everything the service wrote.
- Whatever changes the apps calls `LockApps` first, in the dashboard and in commands, or one overwrites the other.
- `dev_http` is only for localhost names. Do not loosen that check.

## If a request fails

| Result | Cause |
|---|---|
| 421 | The hostname is not in the config |
| 403 "Request blocked" | A POST without a matching `Origin` header. With curl, add `-H "Origin: http://auth.localhost:9000"` |
| 429 | Login delays. Wait, or use "Clear login delays" on the user's dashboard page |
| 404 on `/admin` | Not a super admin, or outside `admin_allow_cidrs` |
| Redirect to `/account` | A temporary password must be changed first |
| Address already in use | Another copy is running. Find out whose it is before stopping it |
