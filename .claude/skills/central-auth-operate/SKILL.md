---
name: central-auth-operate
description: Configure, back up, restore, upgrade or troubleshoot a running central-auth server, including its NGINX files, certificate and systemd unit. Use when applying a config change, recovering a locked-out admin, or finding out why logins or apps fail there.
---

# Operate central-auth on a server

For a first installation use the `central-auth-setup` skill, and to add an app
use `central-auth-connect-app`.

## Rules

- **Ask the user before** changing a live server, restarting services, requesting certificates or restoring a database. A restart of `central-auth` briefly makes every app unavailable, but keeps people signed in.
- Do not install NGINX or create certificates on the development machine.
- Run `central-auth` as the service user: `sudo -u central-auth central-auth ...`. Only `nginx render` may run as root.
- Do not edit `auth.db` or the rendered NGINX files by hand. Use the dashboard, `central-auth` or `config.json`.
- Temporary passwords are shown once. Pass them to the user and keep them out of files, commits and tickets.

## Commands

| Command | Effect |
|---|---|
| `central-auth admin create NAME` | Creates an auth-admin and prints a temporary password |
| `central-auth admin recover NAME` | Re-enables the account, makes it auth-admin, resets the password and ends its sessions |
| `central-auth nginx render DIR` | Writes the two NGINX files. Does not touch NGINX |
| `central-auth backup FILE` | Copies the database safely while the service runs. Refuses to overwrite |
| `central-auth print WHAT` | Prints a built-in file: `config`, `service` or `renewal-hook` |
| `central-auth version` | Prints the version |
| `central-auth doctor` | Checks config, database, permissions, sockets, exposed apps and certificate. Exits 1 on problems |

`-config FILE` goes before the command. The default is
`/etc/central-auth/config.json`. Everything else about users, roles and
sessions is done in the dashboard at `https://AUTH_HOST/admin`.

## Apply a config change

```sh
sudo cp /etc/central-auth/config.json /etc/central-auth/config.json.bak
# edit /etc/central-auth/config.json, then:
sudo central-auth nginx render /etc/central-auth/nginx   # also validates the config
sudo systemctl restart central-auth
sudo nginx -t && sudo systemctl reload nginx
sudo -u central-auth central-auth doctor
```

If `render` reports an error, fix it before restarting: the service refuses to
start with an invalid config. For a new hostname, now extend the certificate with
the `certbot` command at the top of `central-auth-http.conf` and reload NGINX
again. It cannot be done before the first reload, because NGINX must already
answer for the new hostname.

## Change the address

`auth_host` is the only place that holds the login's hostname or IP address. Apps
with a `path` follow it. To move from the IP address to a domain, follow "Move from
the IP address to a domain" in `docs/install.md`. Everyone has to sign in again.

## Upgrade

1. Run the tests, then build as in step 2 of `docs/install.md`.
2. Back up the database.
3. Keep the old binary, install the new one and restart the service.
4. Render the NGINX files again, test and reload, then run `doctor`.

Compare `central-auth print service` with the installed systemd unit, because it can change between versions.

## Troubleshoot

Start with `doctor`, then the logs:

```sh
sudo systemctl status central-auth
sudo journalctl -u central-auth -n 100 --no-pager
sudo tail -n 50 /var/log/nginx/error.log /var/log/nginx/central-auth.log
```

| Symptom | Likely cause |
|---|---|
| Every app shows 500 | Service stopped, or NGINX cannot open the sockets. `www-data` must be in the `central-auth` group, and NGINX restarted afterwards |
| 502 after login | The app itself is not running on its `upstream` port. If it runs on another machine, its tunnel service is down: `systemctl status KEY-tunnel` |
| "No access" after login | The user has no general role and no role in that app |
| 403 on some pages | A path rule, or a request from another origin |
| "Sign-in expired" | The login took over 30 seconds to return, or cookies are blocked. Open the app again |
| No answer at all, or "empty reply" | The address in the browser is not `auth_host` or an app's `host` |
| Certificate for an IP address has expired | It lasts about six days. Check `sudo certbot renew --dry-run`, and that certbot is 5.4 or newer |
| An app below a path has no styles, or its links lead to "Page not found" | The app does not know its path. See "Apps below a path" in the `central-auth-connect-app` skill |
| 421 | Hostname missing from the config, or the service was not restarted |
| 429 | Login delays or NGINX limits. An admin can clear a user's delays |
| 404 on `/admin` | Not an auth-admin |
| 403 on `/admin` | Outside `admin_allow_cidrs` |
| "attempt to write a readonly database" | Files owned by root. Restore ownership of `/var/lib/central-auth` to `central-auth` |
| NGINX: "Address family not supported" | The server has no IPv6. Set `"disable_ipv6": true`, render, reload. Also remove the packaged default site |
| NGINX reports a duplicate default server | The packaged default site is still enabled |

Who did what is in the dashboard's audit log. See `docs/security.md` for the
protections and their limits.
