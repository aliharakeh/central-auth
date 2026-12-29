# central-auth

Central username/password login for web apps behind NGINX. One Go program,
`central-auth`, holds the service, the command-line tool and the admin dashboard.

Before starting, read the skill that matches the task:

| Task | Skill |
|---|---|
| Run it locally, test it, change its code | `.claude/skills/central-auth-run/SKILL.md` |
| Set up the service on a new server | `.claude/skills/central-auth-setup/SKILL.md` |
| Put an app behind the login, use roles in an app | `.claude/skills/central-auth-connect-app/SKILL.md` |
| Given an app's repository or folder: add it to the login, manage its routes, roles and people | `.claude/skills/central-auth-manage/SKILL.md` |
| Configure, back up, upgrade or troubleshoot a running server | `.claude/skills/central-auth-operate/SKILL.md` |

`central-auth-connect-app` is also copied into the repositories of the apps, so
keep it self-contained: no links to other files of this repository.

The commands for people are in `docs/install.md`. Keep it, the skills and the
code in step when one of them changes.

Always:

- Any error must deny access. Read `docs/security.md` before changing login, sessions or cookies.
- Do not run NGINX or create certificates on the user's development machine. A disposable container or cloud VM is fine.
- Never commit or log passwords, tokens, databases or a server's `config.json`.
- Finish code changes with `go vet ./... && go test ./...`.
