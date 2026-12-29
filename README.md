# central-auth

One username/password login for several web apps behind NGINX, with an admin
dashboard. One Go program, one SQLite file, no external identity provider.

Everything is in one binary, `central-auth`:

- `central-auth serve` runs the service: login pages, dashboard and NGINX's session check.
- The other commands create the first admin, put the apps into NGINX, make backups and check the setup. Run it without arguments for the list.

NGINX is still needed in front of it to protect the apps.

## Guides

| I want to | Read |
|---|---|
| Try it on my computer | [Below](#try-it-on-your-computer) |
| Set up the service on a server | [Setup guide](docs/install.md) |
| Put an app behind the login | [App guide](.claude/skills/central-auth-connect-app/SKILL.md) |
| Back up, upgrade or fix a server | [Operations guide](.claude/skills/central-auth-operate/SKILL.md) |
| Know how it is protected | [Security design and limits](docs/security.md) |
| Work on this code | [AGENTS.md](AGENTS.md) and [Develop](#develop) |

## Set it up on a server

You need an Ubuntu server and Go on your own computer. A domain is optional: with
only an IP address, the apps are `https://203.0.113.10/app1`, `/app2` and so on.
The address is one setting, `auth_host`, so a domain can come later. In short:

1. Point `auth.example.com` at the server, if you have a domain.
2. Build the program with `./build.sh linux/amd64` and copy it to the server.
3. Install the tools on the server: `sudo apt install nginx certbot`.
4. Write the config, start the service, and get the certificate.
5. Create the first admin.
6. Start your apps, and add each in the dashboard with a name and a local address: `app1` and `http://localhost:8765` become `https://your-address/app1`.

The [setup guide](docs/install.md) has every command. With Claude Code, open this
repository and ask it to "set up central-auth on my server".

## Use it in your apps

The app can run on the same server, in Docker or on another machine, and can be
your own or a ready-made one. An app needs no login code. It listens on `127.0.0.1`, and reads the user and roles
from request headers. The [app guide](.claude/skills/central-auth-connect-app/SKILL.md)
has code for Python and Node, a helper for testing on your computer, and the server steps.

The guide is also a self-contained skill for AI agents. Copy it into the app's repository:

```sh
mkdir -p ../your-app/.claude/skills
cp -r .claude/skills/central-auth-connect-app ../your-app/.claude/skills/
```

Then ask Claude Code there to "put this app behind central-auth". For other
agents, mention the file in the app's `AGENTS.md`.

## Build

This needs [Go](https://go.dev/dl/) 1.21 or newer, which downloads the exact
version it needs.

```sh
./build.sh                # Linux and Windows, 64-bit Intel/AMD, into bin/
./build.sh linux/arm64    # or name the targets you want
```

Each file runs on its own, with nothing to install next to it. On Windows, run
the script in Git Bash.

## Try it on your computer

No NGINX or certificate is needed for the login pages and dashboard:

```text
go run ./cmd/central-auth -config deploy/config.dev.json admin create yourname
go run ./cmd/central-auth -config deploy/config.dev.json serve
```

Open <http://auth.localhost:9000> in Chrome, Edge or Firefox. Opening the
protected apps needs NGINX, so those links do not work in this mode.

## Roles

Four roles are built in. They are always there, and nobody can change or delete them:

| Role | Where | Allows |
|---|---|---|
| Super admin, `super-admin` | this service | Everything in the dashboard: users, passwords, apps, sessions and roles. Is app admin in every app, also ones added later |
| Guest, `guest` | this service | Signs in and sees their apps. Opens none until added to one |
| App admin, `app-admin` | one app | Admin in that app. Adds existing users to it as app guests, removes them, and manages the extra roles of the app |
| App guest, `app-guest` | one app | Opens that app as a guest |

Every account is either a super admin or a guest. Adding a guest to an app makes them its app guest,
unless a super admin chooses app admin. What app guests and app admins see in an app is up to the app.

Each app can also have **extra roles** of its own, such as `report-reader`, for what only that app
knows. Super admins and the app's admins create them on the app's page, tab "Roles", and give
them on top of app guest or app admin. The app decides what they allow.

Only super admins create accounts and appoint super admins and app admins. A new account is a
guest, and can be added to apps while it is created or later on the user's page. "Access" shows everyone
against every app and opens any combination, and an app's page adds several people at once.
App admins find "People and roles" next to their app on the start page.

Apps receive these headers and can trust them, because NGINX overwrites
anything the browser sends under the same names:

```text
X-Auth-User: lina
X-Auth-App: public
X-Auth-App-Roles: app-guest,report-reader
X-Auth-General-Roles: guest
```

`X-Auth-App-Roles` has the roles in this app: `app-admin` or `app-guest`, then the extra ones.
It is the one to read, and super admins arrive with `app-admin`. `X-Auth-General-Roles` has the
role in this service, `super-admin` or `guest`.

Link to `/.auth/logout` on the address of the app to offer sign-out.

## Develop

```text
go test ./...
go test ./internal/web -run '^$' -fuzz FuzzSafeNext -fuzztime 20s
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

`deploy/nginx/` is generated from `deploy/config.example.json`. After changing
either the templates or that file, run:

```text
go run ./cmd/central-auth -config deploy/config.example.json nginx render deploy/nginx
```

`internal/password/common.txt` is derived from [SecLists](https://github.com/danielmiessler/SecLists) (MIT license).
