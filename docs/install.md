# Set up central-auth on a server

This takes a fresh Ubuntu server to a working login page, ready for apps to be
added. It works with a domain, or with only the server's IP address.

## One address for everything

The public address is set in one place: `auth_host` in the config. It is either
a hostname or an IPv4 address. The NGINX files, the login, the links and the
address of every app with a `path` follow from it.

| | Without a domain | With a domain |
|---|---|---|
| `auth_host` | `203.0.113.10`, your server's IP | `auth.example.com` or `example.com` |
| Login and dashboard | `https://203.0.113.10/`, `/admin` | `https://auth.example.com/`, `/admin` |
| App with `"path": "/app1"` | `https://203.0.113.10/app1` | `https://auth.example.com/app1` |
| App with `"host": "app1.example.com"` | Not possible | `https://app1.example.com` |

To start with the IP and move later, change `auth_host` and follow
[Move from the IP address to a domain](#move-from-the-ip-address-to-a-domain).

The commands below use `$ADDRESS`. Set it on your computer and on the server, in
every new terminal:

```sh
ADDRESS=203.0.113.10        # or: ADDRESS=auth.example.com
```

It was tested on a clean Ubuntu 24.04 with NGINX 1.24, using a private test
certificate authority instead of Let's Encrypt. Debian and IPv6 traffic are
untested. So is requesting a certificate for an IP address from Let's Encrypt.

## Before you start

You need:

- A server with Ubuntu 24.04, a public IP address, and a user who can run `sudo`.
- A domain whose DNS records you can edit, or a public IPv4 address that stays the same.
- This repository on your own computer, to build the program. The server does not need it.

What gets installed, and why:

| Tool | Where | Why |
|---|---|---|
| Go 1.21 or newer | Your computer | Builds the program. It downloads the exact version it needs by itself |
| NGINX 1.19.4 or newer | Server | Receives all traffic and asks central-auth about every request |
| certbot | Server | Gets and renews the free HTTPS certificate |
| `central-auth` | Server | The login service: one file, with its database built in |

## 1. Point DNS at the server

Skip this step if you use the IP address.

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
scp bin/central-auth-linux-amd64 "YOU@$ADDRESS:central-auth"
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

**With an IP address** you need certbot 5.4 or newer, and Ubuntu 24.04 packages an
older one. Install it from snap instead:

```sh
sudo apt remove -y certbot
sudo snap install --classic certbot
sudo ln -s /snap/bin/certbot /usr/local/bin/certbot
certbot --version
```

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

1. Set `auth_host` to the value of `$ADDRESS`: a hostname or an IPv4 address, without `https://`.
2. Replace the two example apps with an empty list: `"apps": []`. Apps come later.
3. If `cat /proc/net/if_inet6` says there is no such file, add `"disable_ipv6": true,`. Otherwise NGINX will not start.

The file then looks like this:

```json
{
  "auth_host": "203.0.113.10",
  "database": "/var/lib/central-auth/auth.db",
  "public_listen": "unix:/run/central-auth/public.sock",
  "verify_listen": "unix:/run/central-auth/verify.sock",
  "session_idle_minutes": 30,
  "session_max_hours": 12,
  "admin_allow_cidrs": [],
  "tls": {
    "certificate": "/etc/letsencrypt/live/central-auth/fullchain.pem",
    "key": "/etc/letsencrypt/live/central-auth/privkey.pem",
    "acme_webroot": "/var/www/letsencrypt"
  },
  "apps": []
}
```

With a domain, only the first setting differs. All settings:

| Setting | Meaning |
|---|---|
| `auth_host` | Hostname or IPv4 address of the login page, the dashboard and every app with a `path` |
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

First plain HTTP, which certbot needs to prove that the address is yours:

```sh
sudo central-auth nginx render /etc/central-auth/nginx
sudo install -d /var/www/letsencrypt
sudo ln -s /etc/central-auth/nginx/central-auth-http.conf /etc/nginx/conf.d/
sudo nginx -t && sudo systemctl reload nginx
```

Now the certificate. certbot asks for an email address and for your agreement to its terms:

```sh
# with a domain
sudo certbot certonly --webroot -w /var/www/letsencrypt --cert-name central-auth -d "$ADDRESS"

# with an IP address
sudo certbot certonly --webroot -w /var/www/letsencrypt --cert-name central-auth \
  --preferred-profile shortlived --ip-address "$ADDRESS"
```

A certificate for an IP address lasts only about six days. certbot renews it by
itself, so make sure that the dry run below works.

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

If no certificate can be had for the IP address, make one yourself. Browsers then
show a warning that every user has to accept, and nobody can tell your server
from an impostor, so use this only for a trial:

```sh
sudo install -d /etc/central-auth/tls
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj "/CN=$ADDRESS" -addext "subjectAltName=IP:$ADDRESS" \
  -keyout /etc/central-auth/tls/key.pem -out /etc/central-auth/tls/cert.pem
```

Set `tls.certificate` and `tls.key` to these two files, apply them as under
"Everyday tasks", and link the HTTPS file as above. Leave out the renewal hook.

### Let the dashboard add apps

The login service may not touch NGINX. These two systemd units watch its list of
apps, and update and reload NGINX when the list changes:

```sh
central-auth print apply-service > central-auth-apply.service
central-auth print apply-path > central-auth-apply.path
sudo install -m 644 central-auth-apply.service central-auth-apply.path /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now central-auth-apply.path
sudo central-auth apply
```

The last command must end without an error. Without the units everything still
works, but you run `sudo central-auth apply` yourself after each change in the dashboard.

## 7. Create the first admin and check everything

Run `central-auth` commands as its own user, never as plain root. Only `nginx render` and `apply` are different.

```sh
sudo -u central-auth central-auth admin create yourname
sudo -u central-auth central-auth doctor
```

`doctor` must show no line that starts with `PROBLEM`. "skipped certificate" is normal.

Open `https://$ADDRESS` with your own address in it, sign in with the temporary password and choose
your own. The dashboard is at `/admin` on the same address.

## 8. Add your apps

Start the app on the server yourself, so that it listens on `127.0.0.1` and a port
of its own. Then open the dashboard, **Apps**, **Add an app**, and enter:

| Field | Example |
|---|---|
| App name | `app1` |
| Local address | `http://localhost:8765`, or only `8765` |

That gives `https://203.0.113.10/app1`, behind the login. Then open **Users** and
give people a role in the app. Before that, only super admins can open it. This works
the same with a domain. "More settings" has a hostname of its own for the app,
cookies, upload size, rules for parts of it, and the header names a ready-made app expects.

Whether the app works below a path depends on the app. Read the [app guide](../.claude/skills/central-auth-connect-app/SKILL.md) for
each new app. It covers the app's code, how to run it, and the settings.

| The app runs | How NGINX reaches it |
|---|---|
| On this server | It listens on `127.0.0.1` and a port of its own |
| In Docker on this server | Its port is published as `127.0.0.1:8765:8765` |
| On another machine | An SSH tunnel brings its port to `127.0.0.1` here |

It can be your own app or a ready-made one. The guide has a section for each case.

Apps can also be written into `config.json`. The dashboard shows them but cannot
change them. Without a domain, give each a `path` instead of a `host`:

```json
"auth_host": "203.0.113.10",
"apps": [
  { "key": "app1", "name": "App 1", "path": "/app1", "upstream": "http://127.0.0.1:8765" },
  { "key": "app2", "name": "App 2", "path": "/app2", "upstream": "http://127.0.0.1:8766" }
]
```

These are the entries to change; keep the rest of the file. Apply them as below. Then
`https://203.0.113.10/app1` and `https://203.0.113.10/app2` both ask for a login
first, and one login opens both. New apps on the same address need no new certificate.

Apps on one address are less separated from each other than apps with their own
hostnames. Only put apps there that you trust, see [Limits](security.md#limits).

## Move from the IP address to a domain

1. Point the domain at the server, as in step 1.
2. Change `auth_host` in `/etc/central-auth/config.json` to the hostname. Leave the apps as they are, also those in the dashboard.
3. Apply, as under "Everyday tasks".
4. Set `ADDRESS` to the hostname and request the certificate with the domain command from step 6. Answer yes if certbot asks to replace the old one, then run `sudo systemctl reload nginx`.
5. Run `doctor`.

Until step 4 is done, browsers warn about the certificate. Users, passwords and
roles stay. Everyone signs in again, because cookies belong to an address. The IP
address stops working. With a self-signed certificate, also set `tls` back to the
files in `/etc/letsencrypt/live/central-auth/` after certbot has made them, and
install the renewal hook from step 6.

Later you can give an app its own hostname by replacing `path` with `host`. The
roles in it stay, because they belong to `key`.

## Everyday tasks

"Apply" is needed after a change to `config.json`, not after one in the dashboard:

```sh
sudo central-auth apply && sudo systemctl restart central-auth
```

| Task | How |
|---|---|
| Add an app, from this server, Docker or another machine | Dashboard, Apps, "Add an app". Details: [app guide](../.claude/skills/central-auth-connect-app/SKILL.md) |
| Do the same from the command line, or let an AI agent do it | [Command guide](../.claude/skills/central-auth-manage/SKILL.md) |
| Remove an app | Dashboard, Apps, the app's page, "Remove". For an app in `config.json`: delete its entry and apply |
| Add a user | Dashboard, "New user". "Add app" finds an app and gives a role in it. Then pass on the temporary password |
| Let a user into one more app | Dashboard, the user's page, "Add app" |
| Make someone a super admin | Dashboard, the user's page, "Role in this service", "Super admin" |
| See or change who can open what | Dashboard, Access. Select a cell |
| Let several people into an app | Dashboard, Apps, the app, "Add people" |
| Let someone manage the people of one app | Dashboard, the user's page, that app, "App admin" |
| Limit the dashboard to a VPN | Set `admin_allow_cidrs` and apply |
| Forgotten password | Dashboard, the user's page, "Reset password" |
| Locked out of the dashboard | `sudo -u central-auth central-auth admin recover NAME` |
| Back up | `sudo -u central-auth central-auth backup /var/lib/central-auth/backup-$(date +%F).db`, then copy it off the server, with the `.apps.json` file next to it |
| Restore | Stop the service, replace `auth.db`, delete `auth.db-wal` and `auth.db-shm`, put the `.apps.json` file back as `apps.json`, both owned by `central-auth`, start it, run `sudo central-auth apply` |
| Upgrade, or something is wrong | [Operations guide](../.claude/skills/central-auth-operate/SKILL.md) |

Backups contain password hashes. Keep them as private as the database.
