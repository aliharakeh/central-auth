# central-auth

Central username/password login for web apps behind NGINX: a Go service
(`authd`), a command-line tool (`authctl`) and an admin dashboard.

Before starting, read the skill that matches the task:

| Task | Skill |
|---|---|
| Run it locally, test it, change its code | `.claude/skills/central-auth-run/SKILL.md` |
| Put an app behind the login, use roles in an app | `.claude/skills/central-auth-connect-app/SKILL.md` |
| Install, configure, back up or troubleshoot a server | `.claude/skills/central-auth-operate/SKILL.md` |

Always:

- Any error must deny access. Read `docs/security.md` before changing login, sessions or cookies.
- Do not run NGINX or create certificates on the development machine.
- Never commit or log passwords, tokens, databases or a server's `config.json`.
- Finish code changes with `go vet ./... && go test ./...`.
