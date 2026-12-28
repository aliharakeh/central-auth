# central-auth

One username/password login for several web apps behind NGINX, with an admin
dashboard. One Go program, one SQLite file, no external identity provider.

Everything is in one binary, `central-auth`:

- `central-auth serve` runs the service: login pages, dashboard and NGINX's session check.
- The other commands create the first admin, render the NGINX files, make backups and check the setup. Run it without arguments for the list.

NGINX is still needed in front of it to protect the apps.

## Build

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

- **General roles** count in every app, and open every app.
- **App roles** count in one app only.
- A user with neither cannot open the app.
- **auth-admin** gives access to the dashboard. It is a separate switch on the user, not a role.

Apps receive these headers and can trust them, because NGINX overwrites
anything the browser sends under the same names:

```text
X-Auth-User: lina
X-Auth-App: public
X-Auth-General-Roles: staff
X-Auth-App-Roles: editor,viewer
```

Link to `/.auth/logout` on the app's own host to offer sign-out.

## More

- [Install on a server](docs/install.md)
- [Security design and limits](docs/security.md)
- [Guide for AI agents](AGENTS.md)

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
