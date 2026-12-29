# central-auth

**One login for all your web apps. One file to run.**

You built a handful of useful apps. Now each needs a login, users, passwords and permissions.
central-auth does that part once, for all of them. Put it next to NGINX, add an app in the dashboard,
and only the people you choose can open it. **Your apps need no login code at all.**

## Why you'll want it

- **Stop writing login pages.** An app just reads who is signed in from a request header. It can be your own or a ready-made one, on the same server, in Docker or on another machine.
- **One password for people to remember.** They sign in once and see every app they may use.
- **Add an app in a minute.** Give it a name and a local address, such as `localhost:8765`, and it is live behind the login. No NGINX files to edit.
- **Take access away at once.** Roles are checked on every request, so a change counts from the next click.
- **Yours, and small.** One Go program and one SQLite file. No external identity provider, no separate database server, no monthly bill per user.
- **No domain? No problem.** It also works with only an IP address: `https://203.0.113.10/app1`, `/app2` and so on.

## What's inside

| | |
|---|---|
| 📊 **A clear dashboard** | Logins, how much each app is used, and what needs your attention |
| 🗺️ **Everyone's access on one page** | People down, apps across. Click a cell to change it |
| 🎭 **Simple roles** | Four built-in ones that fit every app, plus your own per app |
| 🤝 **Share the work** | App admins look after the people in their own app, and nothing else |
| 🚦 **Rules per path** | Open `/reports` to everyone in the app, keep `/settings` for its admins, and let a webhook in without a login |
| 🔌 **Fits ready-made apps** | Sends the user and roles under the names an app expects, so its code stays as it is |
| 📜 **Sessions and audit log** | See who is signed in, end a session, and look up who changed what |
| 🧰 **Easy to run** | Built-in backup, a `doctor` command that checks the setup, and guides for every step |
| 🤖 **Ready for AI agents** | Hand Claude Code the folder of an app: it reads the routes, proposes who may use them, and adds the app from the command line |

## Security you don't have to build

- Passwords are hashed with **Argon2id**, and guessing is slowed down per account and address.
- Apps **never see passwords or login cookies**, and a browser cannot forge the user name that an app receives.
- The dashboard has **no JavaScript** and a strict Content-Security-Policy, and asks for the password again before changes after 10 minutes.
- **If anything fails, the door stays closed.** Every error denies access.

It has limits too, such as no second factor yet. The [security design](docs/security.md) lists them openly.

## Roles

Four roles are built in. They are always there, and nobody can change or delete them:

| Role | Where | Allows |
|---|---|---|
| **Super admin** | the whole service | Everything in the dashboard, and admin in every app, also ones added later |
| **Guest** | the whole service | Signs in and sees their apps. Opens none until added to one |
| **App admin** | one app | Admin in that app. Adds guests to it, removes them, and manages its extra roles |
| **App guest** | one app | Opens that app as a guest |

A new account is a guest. Added to an app, a guest becomes its app guest, unless a super admin
chooses app admin. Need more? Give an app **extra roles** of its own, such as `report-reader`. The app decides what they allow.

## Try it in a minute

No NGINX or certificate is needed for the login pages and dashboard:

```text
go run ./cmd/central-auth -config deploy/config.dev.json admin create yourname
go run ./cmd/central-auth -config deploy/config.dev.json serve
```

Open <http://auth.localhost:9000> in Chrome, Edge or Firefox. Opening the
protected apps needs NGINX, so those links do not work in this mode.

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

An app can run on the same server, in Docker or on another machine, and can be
your own or a ready-made one. It listens on `127.0.0.1`, and reads the user and roles
from request headers. The [app guide](.claude/skills/central-auth-connect-app/SKILL.md)
has code for Python and Node, a helper for testing on your computer, and the server steps.

The guide is also a self-contained skill for AI agents. Copy it into the app's repository:

```sh
mkdir -p ../your-app/.claude/skills
cp -r .claude/skills/central-auth-connect-app ../your-app/.claude/skills/
```

Then ask Claude Code there to "put this app behind central-auth". For other
agents, mention the file in the app's `AGENTS.md`.

### Let an AI agent add an app

Open this repository in Claude Code, or in [OpenCode](https://opencode.ai), which finds the same skills, and say: "add the app in ../your-app to central-auth". It finds the
app's routes, writes them down with who may use each, and shows you the changes before it applies them. The same commands work by hand:

```sh
central-auth print app > app.json              # an example to start from
central-auth app check app.json                # is it valid?
central-auth app routes app.json               # who gets in where?
central-auth app apply app.json --dry-run      # what would change?
central-auth app apply app.json
central-auth access set lina reports app-guest
```

A new path without a login is refused unless you allow it with `--allow-public`.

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

## Guides

| I want to | Read |
|---|---|
| Try it on my computer | [Below](#try-it-in-a-minute) |
| Set up the service on a server | [Setup guide](docs/install.md) |
| Put an app behind the login | [App guide](.claude/skills/central-auth-connect-app/SKILL.md) |
| Add an app and manage routes, roles and people from the command line, or let an AI agent do it | [Command guide](.claude/skills/central-auth-manage/SKILL.md) |
| Back up, upgrade or fix a server | [Operations guide](.claude/skills/central-auth-operate/SKILL.md) |
| Know how it is protected | [Security design and limits](docs/security.md) |
| Work on this code | [AGENTS.md](AGENTS.md) and [Develop](#develop) |

## Build

This needs [Go](https://go.dev/dl/) 1.21 or newer, which downloads the exact
version it needs.

```sh
./build.sh                # Linux and Windows, 64-bit Intel/AMD, into bin/
./build.sh linux/arm64    # or name the targets you want
```

Each file runs on its own, with nothing to install next to it. On Windows, run
the script in Git Bash.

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
