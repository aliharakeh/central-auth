# Security design

## How a login works

1. NGINX asks the service about every request (`auth_request`).
2. Without a session, the app host sets a state cookie and sends the browser to the login host.
3. After login, the login host issues a code. It works once, for 30 seconds, for one app and one browser.
4. The app host swaps the code for its own cookie.

An app with a `path` shares the login host, so it needs no cookie and no code of
its own: after login the browser returns to the app, and NGINX checks the login
cookie. Every request is still checked for a role that counts in that app.

Cookies hold random 256-bit tokens. Roles stay in the database and are read on
every request, so changes apply immediately. The database stores only SHA-256
hashes of tokens.

## Protections

| Threat | Protection |
|---|---|
| Stolen database | Argon2id (64 MiB, 3 passes) with a random salt per password |
| Password guessing | Growing delays per account and network address, up to 15 minutes; 60 attempts a minute in total from unknown browsers; NGINX limits |
| Locking out a real user by guessing | Browsers that signed in before have a separate allowance |
| Finding out usernames | Same message and same hashing work for every failure |
| One hacked app attacking others | Separate `__Host-` cookie per app with its own host (see Limits for apps with a `path`); login cookies are never forwarded |
| Users forging identity headers | NGINX overwrites them, and passes on WebSocket upgrades only, so no other protocol can tunnel past the check |
| Forged requests from other sites | Origin check on every change, for this service and for the apps |
| Redirect abuse | Only paths on configured apps are accepted |
| Script injection | Escaped templates, no JavaScript, strict Content-Security-Policy |
| Unattended admin browser | Dashboard changes ask for the password again after 10 minutes |
| Hacked login service taking over the server | It has no network and no rights over NGINX. It only writes a list of apps. `central-auth apply` checks that list again as root and accepts only plain names, paths and loopback addresses |
| App admin reaching further | Their pages check the app in the address on every request, and only make existing users app guests there, or remove app guests. They cannot create accounts, reset passwords, or appoint or dismiss admins |
| Service or database failure | Every error denies access |

## Limits

- A super admin can put any port of this server behind the login and open it, also one that was meant to stay private, such as a database interface. Limit the dashboard with `admin_allow_cidrs` if you can.
- Super admins are admins in every app, so a stolen super admin session also opens the apps. Make people who only look after one app its app admin instead.
- The role guest also opens apps that are added later. Use app guest for people who should see chosen apps only.
- An app admin can find out whether a username exists, by letting it into their app. `admin_allow_cidrs` applies to their pages too.
- There is no second factor. A phished or reused password works until it is reset.
- A hacked app can misuse the sessions of people while they use it.
- Apps with a `path` share one browser origin with each other, the login page and the dashboard. The server still checks roles per app, but browsers do not separate the apps: a script in one hacked app can act in the others, and in the dashboard, as the person who has it open. It can also show a convincing login form. NGINX keeps such apps from setting login cookies, clearing the browser's data or installing a service worker for the whole address. Use this only for apps you trust, and give apps their own hostnames once there is a domain.
- A self-signed certificate does not protect against someone who can intercept the connection.
- Root access to the server defeats everything.
- Open WebSocket connections and running downloads continue after logout. New requests are refused.
- Apps receive no cookies unless `pass_cookies` is set. Then they get their own, and NGINX removes the login cookies. Such an app must take the user from `X-Auth-User` on every request, not from its own cookie: that cookie survives a logout, and the next person may use the same browser.
- NGINX's `error.log` can contain a one-time code when a request is refused or fails. It works once, for 30 seconds, in one browser.
- Path rules compare the path as NGINX sees it. Use them for broad sections; apps should check sensitive actions themselves.
- Audit entries are removed after one year.
- The dashboard counts usage. The database keeps which user opened which app on which day, and when last, for 90 days. It records no pages.
