---
name: central-auth-operate
description: Configure, back up, restore, upgrade or troubleshoot a running central-auth server, including its NGINX files, certificate and systemd unit. Use when applying a config change, recovering a locked-out admin, or finding out why logins or apps fail there.
---

# Operate central-auth on a server

For a first installation use the `central-auth-setup` skill, and to add an app or change its
routes, roles or people use `central-auth-manage`.

## Rules

- **Ask the user before** changing a live server, restarting services, requesting certificates or restoring a database. A restart of `central-auth` briefly makes every app unavailable, but keeps people signed in.
- Do not install NGINX or create certificates on the development machine.
- Run `central-auth` as the service user: `sudo -u central-auth central-auth ...`. Only `nginx render` and `apply` may run as root.
- Do not edit `auth.db`, `apps.json` or the rendered NGINX files by hand. Use the dashboard, `central-auth` or `config.json`.
- Temporary passwords are shown once. Pass them to the user and keep them out of files, commits and tickets.

## Commands

| Command | Effect |
|---|---|
| `central-auth admin create NAME` | Creates a super admin and prints a temporary password |
| `central-auth admin recover NAME` | Re-enables the account, makes it super admin, resets the password and ends its sessions |
| `central-auth nginx render DIR` | Writes the two NGINX files. Does not touch NGINX |
| `central-auth apply` | As root: writes the NGINX files, tests them and reloads NGINX. If NGINX refuses, it puts the old files back |
| `central-auth backup FILE` | Copies the database safely while the service runs, and the dashboard's apps to `FILE.apps.json`. Refuses to overwrite |
| `central-auth print WHAT` | Prints a built-in file: `config`, `service`, `renewal-hook`, `apply-service` or `apply-path`, or `app`, an example of an app |
| `central-auth version` | Prints the version |
| `central-auth doctor` | Checks config, database, permissions, sockets, exposed apps and certificate. Exits 1 on problems |
| `central-auth app`, `role`, `user`, `access` | Manage apps, their extra roles, accounts and who can open what. See `central-auth-manage` |

`-config FILE` goes before the command. The default is
`/etc/central-auth/config.json`. Sessions, password resets and
the rest are in the dashboard at `https://AUTH_HOST/admin`.

## Apps from the dashboard

The dashboard and `central-auth app` save apps in `/var/lib/central-auth/apps.json`. The service uses
them within a second. NGINX learns of them through `central-auth-apply.path`, which starts
`central-auth apply` as root. The result is on the Apps page and in
`/var/lib/central-auth-apply/status.json`. Apps in `config.json` still work, but can only be
changed there. To move one, save it with
`central-auth app show KEY > app.json`, delete its entry, apply, restart, and add it with `central-auth app apply app.json`.
It cannot be opened in between. The roles in it stay.

## Apply a config change

```sh
sudo cp /etc/central-auth/config.json /etc/central-auth/config.json.bak
# edit /etc/central-auth/config.json, then:
sudo central-auth apply                   # validates the config, updates NGINX
sudo systemctl restart central-auth
sudo -u central-auth central-auth doctor
```

If `apply` reports an error, fix it before restarting: the service refuses to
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
4. Run `sudo central-auth apply`, then `doctor`.
5. If `/etc/systemd/system/central-auth-apply.path` does not exist, install the two units from "Let the dashboard add apps" in `docs/install.md`.

Versions with roles of any name (`viewer`, `editor`, `manager` and your own) are converted when
the service starts. Four roles are fixed now: super admin, guest, app admin and app guest.
System admins become super admins and everyone else a guest. App admins stay, and guests who could open
an app become its app guest. Roles that belonged to one app are kept as
its extra roles. The shared ones, such as `viewer`, and hints for single apps are deleted, so
going back to the old version means restoring the backup.

Then replace old names in path rules, in `config.json` and on each app's "Settings". A rule that still
names an old role is open to admins only. Apps must check the new names too. Upgrade this service
before the apps.

Older versions refuse `user_header`, `roles_header`, `role_names`, `deny_unlisted`, and `methods` or `public` in rules,
and do not start. Before going back, remove them from all apps, in the dashboard and in `config.json`.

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
| An app added in the dashboard gives "Page not found" | NGINX does not know it yet. `systemctl status central-auth-apply.path`, `sudo journalctl -u central-auth-apply -n 20`, or run `sudo central-auth apply` |
| 502 after login | The app itself is not running on its `upstream` port. If it runs on another machine, its tunnel service is down: `systemctl status KEY-tunnel` |
| "No access" after login | The user is a guest who was not added to that app. A role in another app does not count |
| 403 on some pages | A path rule, `deny_unlisted`, or a request from another origin |
| "Sign-in expired" | The login took over 30 seconds to return, or cookies are blocked. Open the app again |
| No answer at all, or "empty reply" | The address in the browser is not `auth_host` or an app's `host` |
| Certificate for an IP address has expired | It lasts about six days. Check `sudo certbot renew --dry-run`, and that certbot is 5.4 or newer |
| An app below a path has no styles, or its links lead to "Page not found" | The app does not know its path. See "Apps below a path" in the `central-auth-connect-app` skill |
| 421 | Hostname missing from the config, or the service was not restarted |
| 429 | Login delays or NGINX limits. An admin can clear a user's delays |
| 404 on `/admin` | Not a super admin. App admins only have "People and roles" of their app, linked on the start page |
| 403 on `/admin` | Outside `admin_allow_cidrs` |
| "attempt to write a readonly database" | Files owned by root. Restore ownership of `/var/lib/central-auth` to `central-auth` |
| NGINX: "Address family not supported" | The server has no IPv6. Set `"disable_ipv6": true` and apply. Also remove the packaged default site |
| NGINX reports a duplicate default server | The packaged default site is still enabled |

Who did what is in the dashboard's audit log. See `docs/security.md` for the
protections and their limits.
