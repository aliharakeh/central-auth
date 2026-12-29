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

There are four roles, and no others:

| Role | Counts in | Allows |
|---|---|---|
| Super admin, `super-admin` | every app | Admin in every app. Manages users, passwords, apps, sessions and everyone's roles |
| Guest, `guest` | every app, also ones added later | Opens the app as a guest |
| App admin, `app-admin` | one app | Admin in that app. Lets existing users into it as app guests and removes them |
| App guest, `app-guest` | one app | Opens that app as a guest |

A person has at most one role for every app, and at most one in each single app. The
one that allows more counts, so a guest can be the app admin of one app. Without a role
that counts in an app, nobody can open it. What guests and admins see there is up to the app.

Only super admins create accounts and appoint super admins, guests and app admins. They set the role
for every app and the roles in single apps on the user's page. "Access" shows everyone
against every app and opens any combination, and an app's page adds several people at once.
App admins find "People" next to their app on the start page.

Apps receive these headers and can trust them, because NGINX overwrites
anything the browser sends under the same names:

```text
X-Auth-User: lina
X-Auth-App: public
X-Auth-App-Roles: guest,app-admin
X-Auth-General-Roles: guest
```

`X-Auth-App-Roles` has every role that counts in this app, one or two, so it is the one
to read. `X-Auth-General-Roles` repeats the one for every app, if there is one.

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
