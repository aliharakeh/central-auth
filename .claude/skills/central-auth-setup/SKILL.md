---
name: central-auth-setup
description: Set up the central-auth login service itself on a new server, from an empty Ubuntu VPS to a working login page and dashboard, with a domain or only an IP address, including installing Go, NGINX and certbot. Use when asked to install, deploy or set up the authentication service for the first time. Not for adding apps to a running service or operating one.
---

# Set up the central-auth service

`docs/install.md` holds every command. Follow it from top to bottom. This skill
adds what to ask, what to confirm and how to know that each step worked.

## 1. Collect this first

| Question | Used for |
|---|---|
| Is there a domain? Its login hostname, such as `auth.example.com`, or else the public IPv4 address | `auth_host`, DNS, certificate |
| How do you reach the server: SSH address, a user with `sudo`? | Every server step |
| Is the server new, or do other sites run on it? | See "Existing NGINX" |
| Which apps come later, and where do they run: here, in Docker, on another machine? | Tells whether paths are enough. See `central-auth-connect-app` |
| Email address for certificate notices? | certbot |
| Username of the first admin? | `admin create` |
| Dashboard open to everyone or only one network? | `admin_allow_cidrs` |

**Without a domain**, use the IP address as `auth_host` and give apps a `path`
(`https://IP/app1`). `docs/install.md` marks what differs: no DNS, a newer certbot,
another certbot command. Tell the user that such apps are less separated from each
other, and that a domain later means changing only `auth_host` and the certificate.

Without server access, give the user the commands in small steps and ask for the output.

Read-only checks on the server, before changing anything:

```sh
. /etc/os-release && echo "$PRETTY_NAME"; uname -m
sudo ss -ltnp | grep -E ':(80|443) '
ls /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null
cat /proc/net/if_inet6 >/dev/null 2>&1 || echo "no IPv6: set disable_ipv6"
```

## 2. Rules

- Never install NGINX, certbot or certificates on the user's own computer. Only the build happens there.
- Ask before installing packages, changing the firewall or DNS, requesting the certificate, and removing the default site if the server is not new.
- Before touching a firewall, make sure SSH stays allowed.
- Let the user run `admin create` themselves if possible. The temporary password is shown once. Never write it to a file or commit.
- Do not continue after a failed step. Let's Encrypt limits failed attempts, so fix DNS and port 80 before trying again.

## 3. Checkpoints in `docs/install.md`

| After step | Must be true |
|---|---|
| 1 DNS | With a domain, the hostname resolves to the server's address |
| 2 Build | `central-auth version` works on the server. "Exec format error" means the wrong `linux/...` target |
| 3 Tools | `with-http_auth_request_module` is printed |
| 3 Tools, with an IP address | `certbot --version` is 5.4 or newer |
| 5 Service | `systemctl is-active central-auth` prints `active` |
| 6, before certbot | `curl -sI http://AUTH_HOST/` from outside gives `301` to `https://` |
| 6, at the end | `curl -sI https://AUTH_HOST/login` gives `200` |
| 6, dashboard units | `systemctl is-active central-auth-apply.path` prints `active` |
| 7 Admin | `doctor` prints no `PROBLEM` line and exits 0 |

If one fails, use the "Troubleshoot" table in the `central-auth-operate` skill.

## 4. Existing NGINX

- The generated files define the `default_server` for ports 80 and 443. If another site already does, NGINX reports a duplicate. Ask the user which one should give up `default_server`.
- Do not edit the generated files: the next change overwrites them.
- Other sites with their own `server_name` keep working. They are not protected until they are added as apps.

## 5. Finish

Tell the user the login and dashboard addresses, that backups are not automatic,
and that apps come next: they start each app themselves and add it in the dashboard
under Apps, with a name and a local address. The `central-auth-connect-app` skill has the details.
