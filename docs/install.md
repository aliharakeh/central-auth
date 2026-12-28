# Set up central-auth on a server

This takes a fresh Ubuntu server to a working login page at
`https://auth.example.com`, ready for apps to be added. Replace `example.com`
with your domain everywhere.

It was tested on a clean Ubuntu 24.04 with NGINX 1.24, using a private test
certificate authority instead of Let's Encrypt. Debian and IPv6 traffic are untested.

## Before you start

You need:

- A server with Ubuntu 24.04, a public IP address, and a user who can run `sudo`.
- A domain whose DNS records you can edit.
- This repository on your own computer, to build the program. The server does not need it.

What gets installed, and why:

| Tool | Where | Why |
|---|---|---|
| Go 1.21 or newer | Your computer | Builds the program. It downloads the exact version it needs by itself |
| NGINX 1.19.4 or newer | Server | Receives all traffic and asks central-auth about every request |
| certbot | Server | Gets and renews the free HTTPS certificate |
| `central-auth` | Server | The login service: one file, with its database built in |

## 1. Point DNS at the server

Create an `A` record for `auth.example.com` with the server's IPv4 address. Each
app needs a record of its own later. A wildcard record, `*.example.com`, covers all of them.

Add an `AAAA` record only if the server really answers on IPv6.

Check it from your computer. This must print the server's address:

```sh
getent hosts auth.example.com      # on Windows or macOS: nslookup auth.example.com
```

## 2. Build the program on your computer

Install Go: `sudo apt install golang-go` on Ubuntu, `brew install go` on macOS,
or the installer from <https://go.dev/dl/> on Windows (then use Git Bash). Then:

```sh
git clone https://github.com/aliharakeh/central-auth.git
cd central-auth
./build.sh linux/amd64
```

Use `linux/arm64` if `uname -m` on the server prints `aarch64`. Copy the result to the server:

```sh
scp bin/central-auth-linux-amd64 YOU@SERVER:central-auth
```

Everything from here on happens **on the server**, in the directory that holds the copied file.

## 3. Install NGINX and certbot

```sh
sudo apt update
sudo apt install -y nginx certbot
sudo rm -f /etc/nginx/sites-enabled/default
nginx -V 2>&1 | grep -o with-http_auth_request_module
```

The third command removes NGINX's welcome page, which would clash with the
generated files. The last one must print `with-http_auth_request_module`.

If the server has a firewall, open ports 80 and 443, also in your provider's
control panel. With `ufw`: `sudo ufw allow 'Nginx Full'`. Leave every app's port closed.

## 4. Create the service user and the config

```sh
sudo useradd --system --home-dir /var/lib/central-auth --shell /usr/sbin/nologin central-auth
sudo install -m 755 central-auth /usr/local/bin/
sudo install -d -o root -g central-auth -m 750 /etc/central-auth
central-auth print config > config.json
sudo install -o root -g central-auth -m 640 config.json /etc/central-auth/config.json
sudo nano /etc/central-auth/config.json
```

In the editor:

1. Set `auth_host` to your login hostname.
2. Replace the two example apps with an empty list: `"apps": []`. Apps come later.
3. If `cat /proc/net/if_inet6` says there is no such file, add `"disable_ipv6": true,`. Otherwise NGINX will not start.

The rest can stay as it is:

| Setting | Meaning |
|---|---|
| `auth_host` | Hostname of the login page and dashboard |
| `database` | Where accounts, roles and sessions are kept |
| `public_listen`, `verify_listen` | Sockets through which NGINX reaches the service |
| `session_idle_minutes` | Signs people out after this long without activity |
| `session_max_hours` | Signs people out after this long in any case |
| `admin_allow_cidrs` | Networks that may open the dashboard, such as `["10.8.0.0/24"]` for a VPN. Empty means anywhere |
| `disable_ipv6` | `true` leaves IPv6 out of the NGINX files |
| `tls` | Certificate files. The defaults match certbot in step 6 |
| `apps` | The protected apps |

## 5. Start the service

```sh
central-auth print service > central-auth.service
sudo install -m 644 central-auth.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now central-auth
systemctl is-active central-auth
```

The last command must print `active`. If not, `sudo journalctl -u central-auth -n 20` says why.

Let NGINX talk to it. Everything that runs as `www-data` gets the same access,
so do not run other apps under that user.

```sh
sudo usermod -aG central-auth www-data
sudo systemctl restart nginx
```

## 6. Connect NGINX and get the certificate

First plain HTTP, which certbot needs to prove that the hostname is yours:

```sh
sudo central-auth nginx render /etc/central-auth/nginx
sudo install -d /var/www/letsencrypt
sudo ln -s /etc/central-auth/nginx/central-auth-http.conf /etc/nginx/conf.d/
sudo nginx -t && sudo systemctl reload nginx
```

Now the certificate. certbot asks for an email address and for your agreement to its terms:

```sh
sudo certbot certonly --webroot -w /var/www/letsencrypt --cert-name central-auth -d auth.example.com
```

Then HTTPS, and a reload of NGINX after every renewal:

```sh
sudo ln -s /etc/central-auth/nginx/central-auth-https.conf /etc/nginx/conf.d/
sudo nginx -t && sudo systemctl reload nginx
central-auth print renewal-hook > reload-nginx.sh
sudo install -m 755 reload-nginx.sh /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
sudo certbot renew --dry-run
```

If the server cannot be reached from the internet on port 80, use a certbot DNS
plugin or your own CA, and point `tls` in the config at the resulting files.

## 7. Create the first admin and check everything

Run `central-auth` commands as its own user, never as plain root. Only `nginx render` is different.

```sh
sudo -u central-auth central-auth admin create yourname
sudo -u central-auth central-auth doctor
```

`doctor` must show no line that starts with `PROBLEM`. "skipped certificate" is normal.

Open `https://auth.example.com`, sign in with the temporary password and choose
your own. The dashboard is at `https://auth.example.com/admin`.

## 8. Add your apps

Follow the [app guide](../.claude/skills/central-auth-connect-app/SKILL.md) for
each app. It covers the app's code and, in its step 4, the server.

## Everyday tasks

"Apply" means: render, restart, reload, as in step 4 of the app guide.

| Task | How |
|---|---|
| Add an app | [App guide](../.claude/skills/central-auth-connect-app/SKILL.md) |
| Remove an app | Delete its entry from `apps` and apply |
| Add a user | Dashboard, Users, "Create a user". Pass on the temporary password, then tick their roles |
| Limit the dashboard to a VPN | Set `admin_allow_cidrs` and apply |
| Forgotten password | Dashboard, the user's page, "Reset password" |
| Locked out of the dashboard | `sudo -u central-auth central-auth admin recover NAME` |
| Back up | `sudo -u central-auth central-auth backup /var/lib/central-auth/backup-$(date +%F).db`, then copy it off the server |
| Restore | Stop the service, replace `auth.db`, delete `auth.db-wal` and `auth.db-shm`, start it |
| Upgrade, or something is wrong | [Operations guide](../.claude/skills/central-auth-operate/SKILL.md) |

Backups contain password hashes. Keep them as private as the database.
