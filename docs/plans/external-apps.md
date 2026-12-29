# Plan: apps whose code we cannot change

Status: steps 1 to 3 are built on a test branch in `central-auth` and `pdf-rag`. Nothing is merged or deployed.

## Goal

1. Put a ready-made app behind central-auth with settings only, without touching its code.
2. Use pdf-rag with another login, or none, without touching its code.

Existing apps and `config.json` files must keep working unchanged.

## What stays as it is

- NGINX asks central-auth about every request. No error may open an app, also not on a public path.
- The `X-Auth-*` headers are always sent, with the same names and values.
- An app without the new settings gets the same access decisions as before.
- Super admins pass every rule. App admins pass every rule that does not name only `super-admin`.

## Step 1: tell each app who the user is, in its own words

New settings of an app, in `config.json` and in the dashboard under "More settings":

| Setting | Example | Meaning |
|---|---|---|
| `user_header` | `Remote-User` | The username is also sent under this name |
| `roles_header` | `Remote-Groups` | The roles are also sent under this name, separated by commas |
| `role_names` | `{"app-admin": "Admin", "app-guest": "Viewer"}` | What the app calls the roles. Roles that are not listed are not sent. Without this setting, all are sent under their own names |

Decisions:

- **Extra headers, not renamed ones.** `X-Auth-*` is always there, so nothing that reads it can break.
- **The service translates, NGINX only copies.** Role names never end up in NGINX files, which keeps them out of reach of injection.
- **NGINX overwrites both headers** on every request, and leaves them out if there is no value.
- **Names that NGINX or HTTP use are refused**, such as `Host`, `Cookie`, `Authorization` and `X-Forwarded-For`.
- **Related headers are cleared.** An app that trusts `Remote-User` often trusts `Remote-Groups` too. If only the first is set here, a browser could send the second. So for these apps NGINX removes the usual names of this kind that are not set.

Not included: email addresses and full names. central-auth does not store them.

## Step 2: finer rules for routes

A rule gets two new, optional fields, and an app one:

| Setting | Meaning |
|---|---|
| `methods` in a rule | The rule counts only for these, such as `["GET"]`. `GET` includes `HEAD` |
| `public: true` in a rule, in place of `roles` | No login needed |
| `deny_unlisted: true` in an app | Paths without a rule are open only to admins of the app |

In the dashboard a rule stays one line:

```text
/settings app-admin
GET /reports app-guest
POST,PUT,PATCH,DELETE /reports report-editor
POST /hooks/github PUBLIC
```

How a request is decided:

1. The longest path with a rule for this method decides.
2. If its rules do not cover the method, the next shorter path does. So a rule for `GET /admin/export` never opens `POST /admin/export`.
3. If nothing is left, everyone in the app may, or with `deny_unlisted` only its admins.

Decisions:

- **Rules that restrict match generously, rules that open match narrowly.** `/settings` also covers `/settings.json`, as before. A public path is exactly that path, or everything below it if it ends with `/`. With `deny_unlisted`, `/reports` covers `/reports` and `/reports/...`, but not `/reports-old`.
- **`/` means the home page only**, and is accepted only for a public home page or with `deny_unlisted`. Otherwise `/ app-admin` would look like it protects the whole app.
- **Public requests still pass through central-auth.** If the service is down, they fail like all others. They never carry a user, also not if the visitor is signed in, and the check against requests from other sites still applies.
- **Public paths with disguised parts are refused**, such as `;`, `//` or an encoded slash. NGINX and the app could read these differently.
- **`PUBLIC` is written in capitals** in the dashboard, because no role can have capitals. An extra role that happens to be named `public` stays a role.
- **The Apps page shows public paths** with a warning color, and the audit log names them.
- **Headers that change the method** (`X-HTTP-Method-Override` and similar) are removed if an app has rules with methods.

## Step 3: pdf-rag works with any login that sends headers

A new optional section `login` in pdf-rag's `config.json`, used with `--login`:

| Setting | Meaning |
|---|---|
| `preset` | `central-auth`, the default, needs nothing else. `custom` uses the settings below |
| `user_header` | Header with the username. Required |
| `roles_header`, `roles_separator` | Header with roles or groups, and what separates them. The separator is a comma by default |
| `admin_roles`, `admin_users` | Who gets the admin part |
| `guest_roles` | Who may ask and search. Without it, everyone the login lets through |
| `sign_out` | Address of the sign-out link. Without it there is no link |

Decisions:

- **No mix of preset and own settings.** With `custom`, none of central-auth's header names count. Another proxy would not remove them from a request, so a browser could forge them.
- **A wrong setting stops the start**, with a message. An ignored typo in `guest_roles` could let everyone in.
- **A header that arrives twice is refused**, because one of the two may come from the browser.
- **Read once at the start**, and not changeable in the web app.

## Test plan

| What | How |
|---|---|
| Settings are validated, injection is refused | `internal/config` tests |
| Order of rules, methods, fallback | Table test on the resolved rules |
| Who gets in, translated roles, public requests | `internal/web` tests of `verify` and of the dashboard form |
| Forged headers, encoded paths, service down | `TestLive` with a real NGINX |
| Old configurations | The existing tests, with the same expectations |
| pdf-rag with central-auth, another login, and none | `tests/test_access.py` |
| Both together | In a browser, with a real NGINX: pdf-rag as it is, with a custom login, and without any role check of its own but with rules |

## Roll out

1. Review and try the branches. Merge central-auth first. The order does not matter technically, because pdf-rag's default is unchanged.
2. On the server: back up, install the binary, restart, `sudo central-auth apply`, `doctor`.
3. Try one ready-made app with a test account before letting people in.

**Going back:** an older central-auth refuses settings it does not know and does not start. Remove the new settings from
all apps first, in the dashboard and in `config.json`.

## Later, only if an app needs it

- **OIDC** ("Sign in with..."), for apps that cannot read a header. It is the largest piece. Compare it with a finished product first.
- **API tokens** for scripts and mobile apps. Until then a public path with the app's own check is the way.
- **Email addresses** of users, for apps that identify people by them.
