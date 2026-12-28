# Install on Ubuntu or Debian

These steps were run from start to finish on a clean Ubuntu 24.04 with systemd,
NGINX 1.24 and certbot, using a private test certificate authority instead of
Let's Encrypt. The NGINX files also work with NGINX 1.28, which prints a harmless
warning about `listen ... http2`. Debian and IPv6 traffic are untested.

You need NGINX 1.19.4 or newer with `auth_request` (`nginx -V 2>&1 | grep auth_request`),
certbot, and DNS records pointing every hostname at the server.

## 1. Build

On any machine with Go:

```sh
./build.sh linux/amd64    # or linux/arm64
```

Copy `bin/central-auth-linux-amd64` to the server as `central-auth`. It is the
only file you need: it contains the config template and the systemd unit.

## 2. Service

```sh
sudo useradd --system --home-dir /var/lib/central-auth --shell /usr/sbin/nologin central-auth
sudo install -m 755 central-auth /usr/local/bin/
sudo install -d -o root -g central-auth -m 750 /etc/central-auth
central-auth print config > config.json
sudo install -o root -g central-auth -m 640 config.json /etc/central-auth/config.json
sudo nano /etc/central-auth/config.json      # hostnames, apps, dashboard networks
central-auth print service > central-auth.service
sudo install -m 644 central-auth.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now central-auth
```

If the server's kernel has no IPv6 (`cat /proc/net/if_inet6` fails), set
`"disable_ipv6": true` in the config, or NGINX will not start.

Remove NGINX's packaged default site, because the generated files define their
own default server:

```sh
sudo rm /etc/nginx/sites-enabled/default
```

NGINX needs access to the service's sockets. Everything else running as
`www-data` gets that access too, so don't run other apps under that user.

```sh
sudo usermod -aG central-auth www-data
sudo systemctl restart nginx
```

Create the first admin. Never run `central-auth` commands as plain root, except for `nginx render`:

```sh
sudo -u central-auth central-auth admin create yourname
```

## 3. NGINX and certificate

```sh
sudo central-auth nginx render /etc/central-auth/nginx
sudo install -d /var/www/letsencrypt
sudo ln -s /etc/central-auth/nginx/central-auth-http.conf /etc/nginx/conf.d/
sudo nginx -t && sudo systemctl reload nginx
```

Request the certificate with the `certbot` command at the top of
`central-auth-http.conf`. Then switch on HTTPS and automatic reloads:

```sh
sudo ln -s /etc/central-auth/nginx/central-auth-https.conf /etc/nginx/conf.d/
sudo nginx -t && sudo systemctl reload nginx
central-auth print renewal-hook > reload-nginx.sh
sudo install -m 755 reload-nginx.sh /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
sudo certbot renew --dry-run
```

If the server is not reachable from the internet on port 80, use a certbot DNS
plugin or your own CA, and point `tls` in the config at the resulting files.

## 4. Check

```sh
sudo -u central-auth central-auth doctor
```

It also reports apps that answer on a public address. Such apps can be opened
without logging in, so make them listen on `127.0.0.1` only.

Then verify by hand:

- An app opened in a private window leads to the login page and back to the same page.
- `curl -i https://APP/ -H 'X-Auth-User: admin'` does not open the app.
- With the service stopped, apps show an error and do not open.

## Everyday tasks

| Task | How |
|---|---|
| Add an app | Add it to `config.json`, restart `central-auth`, render again, extend the certificate, reload NGINX |
| Let an app use its own cookies | Add `"pass_cookies": true` to the app, restart, render, reload. Login cookies stay hidden from it |
| Require a role for part of an app | Add `"rules": [{"path": "/settings", "roles": ["manager"]}]` to the app, restart, render, reload |
| Limit the dashboard to a VPN | Set `admin_allow_cidrs`, for example `["10.8.0.0/24"]`, restart, render, reload |
| Locked out of the dashboard | `sudo -u central-auth central-auth admin recover NAME` |
| Back up | `sudo -u central-auth central-auth backup /var/lib/central-auth/backup-$(date +%F).db`, then copy it off the server |
| Restore | Stop the service, replace `auth.db`, delete `auth.db-wal` and `auth.db-shm`, start it |

Backups contain password hashes. Keep them as private as the database.
