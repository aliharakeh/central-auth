// Package store keeps users, roles, sessions and the audit log in SQLite.
// Tokens are only ever stored as SHA-256 hashes.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrExists    = errors.New("already exists")
	ErrLastAdmin = errors.New("this is the last active system admin")
	ErrInvalid   = errors.New("invalid value")
)

// UsernameRE keeps usernames safe to place in HTTP headers.
var UsernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{1,63}$`)

const schema = `
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  auth_admin INTEGER NOT NULL DEFAULT 0,
  must_change INTEGER NOT NULL DEFAULT 0,
  temp_expires INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS roles(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app TEXT NOT NULL,            -- '' is a shared role, which can be given in every app
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  UNIQUE(app, name));
CREATE TABLE IF NOT EXISTS grants(  -- a role counts only in the app it was given in
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app TEXT NOT NULL,
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  PRIMARY KEY(user_id, app, role_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS grants_role ON grants(role_id);
CREATE TABLE IF NOT EXISTS role_hints(  -- what a shared role means in one app
  app TEXT NOT NULL,
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  hint TEXT NOT NULL,
  PRIMARY KEY(app, role_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS app_admins(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app TEXT NOT NULL,
  PRIMARY KEY(user_id, app)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sessions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  reauth_at INTEGER NOT NULL,
  ip TEXT NOT NULL,
  user_agent TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS app_sessions(
  token_hash TEXT PRIMARY KEY,
  session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  app TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS app_sessions_session ON app_sessions(session_id);
CREATE TABLE IF NOT EXISTS codes(
  code_hash TEXT PRIMARY KEY,
  session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  app TEXT NOT NULL,
  state_hash TEXT NOT NULL,
  next TEXT NOT NULL,
  expires_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS codes_session ON codes(session_id);
CREATE TABLE IF NOT EXISTS devices(
  token_hash TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  last_used INTEGER NOT NULL,
  PRIMARY KEY(token_hash, user_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS devices_user ON devices(user_id);
CREATE TABLE IF NOT EXISTS throttle(
  key TEXT PRIMARY KEY,
  fails INTEGER NOT NULL,
  next_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  event TEXT NOT NULL,
  target TEXT NOT NULL,
  ip TEXT NOT NULL,
  detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_at ON audit(at);
CREATE TABLE IF NOT EXISTS visits(  -- who opened which app on which day
  day INTEGER NOT NULL,
  app TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  last_at INTEGER NOT NULL,
  PRIMARY KEY(day, app, user_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS visits_user ON visits(user_id);
`

type Store struct {
	db        *sql.DB
	Now       func() time.Time
	Idle, Max time.Duration
	visits    visitLog
}

// Open opens or creates the database, readable only by its owner.
func Open(path string, idle, max time.Duration) (*Store, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite", path+"?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"+
		"&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_pragma=secure_delete(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, Now: time.Now, Idle: idle, Max: max, visits: visitLog{last: map[visitKey]int64{}}}, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) now() int64   { return s.Now().Unix() }

// NewToken returns a 256-bit random token.
func NewToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken is how tokens are represented in the database.
func HashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func one(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

func query[T any](s *Store, scan func(*sql.Rows, *T) error, q string, args ...any) ([]T, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var v T
		if err := scan(rows, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Seed creates the starting roles once, so deleted ones stay deleted, and
// brings a database of an older version up to date.
func (s *Store) Seed(apps []string) error {
	return s.tx(func(tx *sql.Tx) error {
		r, err := tx.Exec(`INSERT OR IGNORE INTO meta(key) VALUES('seeded:general')`)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil {
			return err
		} else if n > 0 {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO roles(app,name) VALUES('','viewer'),('','editor'),('','manager')`); err != nil {
				return err
			}
		}
		if err := migrate(tx, apps); err != nil {
			return err
		}
		return describe(tx)
	})
}

// describe gives the starting roles a hint, once and only where there is none.
func describe(tx *sql.Tx) error {
	r, err := tx.Exec(`INSERT OR IGNORE INTO meta(key) VALUES('seeded:hints')`)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n == 0 {
		return err
	}
	hints := map[string]string{
		"viewer":  "Can open the app and look. Cannot change anything.",
		"editor":  "Can look, and add and change content. Cannot delete it or change settings.",
		"manager": "Can add, change and delete content, and change the settings of the app. Cannot manage people.",
	}
	// Older versions started with these two, whose names promise too much.
	var old bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM meta WHERE key='seeded:')`).Scan(&old); err != nil {
		return err
	}
	if old {
		hints["admin"] = "From an older version. Opens the app, but does not make anyone a system admin or app admin."
		hints["staff"] = "From an older version. Opens the app. The app decides what else it allows."
	}
	for name, hint := range hints {
		if _, err := tx.Exec(`UPDATE roles SET description=? WHERE app='' AND name=? AND description=''`, hint, name); err != nil {
			return err
		}
	}
	return nil
}

// migrate replaces the table user_roles, in which a shared role counted in
// every app. Everyone keeps the access they had to the apps that exist now.
func migrate(tx *sql.Tx, apps []string) error {
	var old int
	if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='user_roles'`).Scan(&old); err != nil || old == 0 {
		return err
	}
	for _, app := range apps {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO grants(user_id,app,role_id)
			SELECT ur.user_id,?,r.id FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE r.app=''`, app); err != nil {
			return err
		}
	}
	for _, q := range []string{
		`INSERT OR IGNORE INTO grants(user_id,app,role_id)
			SELECT ur.user_id,r.app,r.id FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE r.app<>''`,
		// Every app used to start with its own viewer, editor and manager. They
		// are shared roles now, so the untouched copies are merged into those.
		`INSERT OR IGNORE INTO grants(user_id,app,role_id)
			SELECT gr.user_id,gr.app,g.id FROM grants gr JOIN roles r ON r.id=gr.role_id JOIN roles g ON g.app='' AND g.name=r.name
			WHERE r.app<>'' AND r.description='' AND r.name IN ('viewer','editor','manager')`,
		`DELETE FROM roles WHERE app<>'' AND description='' AND name IN ('viewer','editor','manager')
			AND EXISTS(SELECT 1 FROM roles g WHERE g.app='' AND g.name=roles.name)`,
		`DROP TABLE user_roles`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// ---- users ----

type User struct {
	ID          int64
	Username    string
	Hash        string
	AuthAdmin   bool
	MustChange  bool
	TempExpires int64
	Disabled    bool
	Created     int64
}

const userCols = `u.id,u.username,u.password_hash,u.auth_admin,u.must_change,u.temp_expires,u.disabled,u.created_at`

func (u *User) fields() []any {
	return []any{&u.ID, &u.Username, &u.Hash, &u.AuthAdmin, &u.MustChange, &u.TempExpires, &u.Disabled, &u.Created}
}

func (s *Store) user(where string, arg any) (*User, error) {
	var u User
	err := s.db.QueryRow(`SELECT `+userCols+` FROM users u WHERE `+where, arg).Scan(u.fields()...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

func NormalizeUsername(n string) string { return strings.ToLower(strings.TrimSpace(n)) }

func (s *Store) UserByName(n string) (*User, error) {
	return s.user(`u.username=?`, NormalizeUsername(n))
}
func (s *Store) UserByID(id int64) (*User, error) { return s.user(`u.id=?`, id) }

func (s *Store) Users(search string) ([]User, error) {
	return query(s, func(r *sql.Rows, u *User) error { return r.Scan(u.fields()...) },
		`SELECT `+userCols+` FROM users u WHERE instr(u.username,?)>0 ORDER BY u.username`, NormalizeUsername(search))
}

// CreateUser adds an account with a temporary password.
func (s *Store) CreateUser(username, hash string, admin bool, tempFor time.Duration) (int64, error) {
	username = NormalizeUsername(username)
	if !UsernameRE.MatchString(username) {
		return 0, ErrInvalid
	}
	r, err := s.db.Exec(`INSERT INTO users(username,password_hash,auth_admin,must_change,temp_expires,created_at)
		VALUES(?,?,?,1,?,?) ON CONFLICT DO NOTHING`, username, hash, admin, s.now()+int64(tempFor.Seconds()), s.now())
	if err != nil {
		return 0, err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return 0, ErrExists
	}
	return r.LastInsertId()
}

// SetPassword replaces the password and ends every session of the user.
// tempFor > 0 marks it temporary and forgets the user's known browsers.
func (s *Store) SetPassword(id int64, hash string, tempFor time.Duration) error {
	return s.tx(func(tx *sql.Tx) error {
		var expires int64
		if tempFor > 0 {
			expires = s.now() + int64(tempFor.Seconds())
			if _, err := tx.Exec(`DELETE FROM devices WHERE user_id=?`, id); err != nil {
				return err
			}
		}
		if err := one(tx.Exec(`UPDATE users SET password_hash=?,must_change=?,temp_expires=? WHERE id=?`,
			hash, tempFor > 0, expires, id)); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM sessions WHERE user_id=?`, id)
		return err
	})
}

// guarded runs a change and rolls it back if no active system admin would remain.
func (s *Store) guarded(id int64, stmts ...string) error {
	return s.tx(func(tx *sql.Tx) error {
		var isAdmin bool
		err := tx.QueryRow(`SELECT auth_admin AND NOT disabled FROM users WHERE id=?`, id).Scan(&isAdmin)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		for _, q := range stmts {
			if _, err := tx.Exec(q, id); err != nil {
				return err
			}
		}
		if !isAdmin {
			return nil
		}
		var left int
		if err := tx.QueryRow(`SELECT count(*) FROM users WHERE auth_admin AND NOT disabled`).Scan(&left); err != nil {
			return err
		}
		if left == 0 {
			return ErrLastAdmin
		}
		return nil
	})
}

func (s *Store) Disable(id int64) error {
	return s.guarded(id, `UPDATE users SET disabled=1 WHERE id=?`, `DELETE FROM sessions WHERE user_id=?`)
}
func (s *Store) Enable(id int64) error {
	return one(s.db.Exec(`UPDATE users SET disabled=0 WHERE id=?`, id))
}
func (s *Store) DeleteUser(id int64) error { return s.guarded(id, `DELETE FROM users WHERE id=?`) }
func (s *Store) SetAdmin(id int64, on bool) error {
	if on {
		return one(s.db.Exec(`UPDATE users SET auth_admin=1 WHERE id=?`, id))
	}
	return s.guarded(id, `UPDATE users SET auth_admin=0 WHERE id=?`)
}

// ---- roles ----

type Role struct {
	ID          int64
	App         string
	Name        string
	Description string
	Holders     int
}

// roleOrder puts the starting roles in the order of what they allow.
const roleOrder = `app,CASE WHEN app<>'' THEN 0 WHEN name='viewer' THEN 1 WHEN name='editor' THEN 2 WHEN name='manager' THEN 3 ELSE 4 END,name`

func (s *Store) Roles() ([]Role, error) {
	return query(s, func(r *sql.Rows, v *Role) error { return r.Scan(&v.ID, &v.App, &v.Name, &v.Description, &v.Holders) },
		`SELECT id,app,name,description,(SELECT count(DISTINCT user_id) FROM grants WHERE role_id=roles.id) FROM roles ORDER BY `+roleOrder)
}

// AppRoles returns the roles that can be given in the app, shared ones first,
// each with what it means there.
func (s *Store) AppRoles(app string) ([]Role, error) {
	return query(s, func(r *sql.Rows, v *Role) error { return r.Scan(&v.ID, &v.App, &v.Name, &v.Description) },
		`SELECT id,app,name,coalesce((SELECT hint FROM role_hints h WHERE h.role_id=roles.id AND h.app=?1),description)
		FROM roles WHERE app IN ('',?1) ORDER BY `+roleOrder, app)
}

// SetHint says what a shared role means in one app. An empty hint, or the
// usual one, goes back to the role's own description.
func (s *Store) SetHint(app string, roleID int64, hint string) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM role_hints WHERE app=? AND role_id=?`, app, roleID); err != nil || hint == "" {
			return err
		}
		_, err := tx.Exec(`INSERT INTO role_hints(app,role_id,hint) SELECT ?1,id,?3 FROM roles WHERE id=?2 AND app='' AND description<>?3`, app, roleID, hint)
		return err
	})
}

// CreateRole refuses a name that would mean two roles in one app.
func (s *Store) CreateRole(app, name, description string) error {
	err := one(s.db.Exec(`INSERT INTO roles(app,name,description) SELECT ?1,?2,?3
		WHERE NOT EXISTS(SELECT 1 FROM roles WHERE name=?2 AND (app=?1 OR app='' OR ?1=''))`, app, name, description))
	if errors.Is(err, ErrNotFound) {
		return ErrExists
	}
	return err
}
func (s *Store) DescribeRole(id int64, d string) error {
	return one(s.db.Exec(`UPDATE roles SET description=? WHERE id=?`, d, id))
}
func (s *Store) DeleteRole(id int64) error {
	return one(s.db.Exec(`DELETE FROM roles WHERE id=?`, id))
}

// Holder is a user with a role in one app.
type Holder struct {
	ID            int64
	Username, App string
}

func (s *Store) RoleHolders(id int64) ([]Holder, error) {
	return query(s, func(r *sql.Rows, h *Holder) error { return r.Scan(&h.ID, &h.Username, &h.App) },
		`SELECT u.id,u.username,g.app FROM users u JOIN grants g ON g.user_id=u.id WHERE g.role_id=? ORDER BY u.username,g.app`, id)
}

// ---- access to apps ----

// Grant is what a user was given in one app.
type Grant struct {
	App     string
	RoleIDs []int64
	Admin   bool // app admin
}

// Has reports whether the role was given.
func (g Grant) Has(roleID int64) bool { return slices.Contains(g.RoleIDs, roleID) }

// Grant reads what a user was given in one app.
func (s *Store) Grant(userID int64, app string) (Grant, error) {
	g := Grant{App: app}
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM app_admins WHERE user_id=? AND app=?)`, userID, app).Scan(&g.Admin); err != nil {
		return g, err
	}
	var err error
	g.RoleIDs, err = query(s, func(r *sql.Rows, id *int64) error { return r.Scan(id) },
		`SELECT role_id FROM grants WHERE user_id=? AND app=?`, userID, app)
	return g, err
}

func setRoles(tx *sql.Tx, userID int64, g Grant) error {
	if _, err := tx.Exec(`DELETE FROM grants WHERE user_id=? AND app=?`, userID, g.App); err != nil {
		return err
	}
	for _, id := range g.RoleIDs {
		// A role of another app cannot be given here.
		r, err := tx.Exec(`INSERT OR IGNORE INTO grants(user_id,app,role_id) SELECT ?1,?2,id FROM roles WHERE id=?3 AND app IN ('',?2)`, userID, g.App, id)
		if err = one(r, err); errors.Is(err, ErrNotFound) {
			return ErrInvalid
		} else if err != nil {
			return err
		}
	}
	return nil
}

// SetRoles replaces the roles of a user in one app and nothing else.
func (s *Store) SetRoles(userID int64, app string, roleIDs []int64) error {
	return s.tx(func(tx *sql.Tx) error { return setRoles(tx, userID, Grant{App: app, RoleIDs: roleIDs}) })
}

// SetGrants replaces roles and app admins' rights in the given apps.
// What the user has in other apps stays.
func (s *Store) SetGrants(userID int64, grants []Grant) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, g := range grants {
			if err := setRoles(tx, userID, g); err != nil {
				return err
			}
			q := `DELETE FROM app_admins WHERE user_id=? AND app=?`
			if g.Admin {
				q = `INSERT OR IGNORE INTO app_admins(user_id,app) VALUES(?,?)`
			}
			if _, err := tx.Exec(q, userID, g.App); err != nil {
				return err
			}
		}
		return nil
	})
}

// Access is what a user may do in one app.
type Access struct {
	General, App        []string // role names, general ones and the app's own
	AuthAdmin, AppAdmin bool     // both have every role in the app
}

// All reports whether the user has every role without being given any.
func (a Access) All() bool { return a.AuthAdmin || a.AppAdmin }

// Roles returns every role name once.
func (a Access) Roles() []string {
	out := slices.Clone(a.General)
	for _, n := range a.App {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// Allowed reports whether the user can open the app at all.
func (a Access) Allowed() bool { return a.All() || len(a.General)+len(a.App) > 0 }

// Any reports whether one of the wanted roles is held.
func (a Access) Any(want []string) bool {
	return a.All() || slices.ContainsFunc(a.Roles(), func(have string) bool { return slices.Contains(want, have) })
}

func (s *Store) Access(userID int64, app string) (Access, error) {
	var a Access
	err := s.db.QueryRow(`SELECT auth_admin,EXISTS(SELECT 1 FROM app_admins WHERE user_id=users.id AND app=?) FROM users WHERE id=?`,
		app, userID).Scan(&a.AuthAdmin, &a.AppAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	} else if err != nil {
		return a, err
	}
	roles, err := query(s, func(r *sql.Rows, v *Role) error { return r.Scan(&v.App, &v.Name) },
		`SELECT app,name FROM roles WHERE app IN ('',?1) AND (?2 OR id IN (SELECT role_id FROM grants WHERE user_id=?3 AND app=?1)) ORDER BY name`,
		app, a.All(), userID)
	for _, r := range roles {
		if r.App == "" {
			a.General = append(a.General, r.Name)
		} else {
			a.App = append(a.App, r.Name)
		}
	}
	return a, err
}

// ---- sessions ----

type Session struct {
	ID        int64
	User      User
	Created   int64
	LastSeen  int64
	ReauthAt  int64
	IP        string
	UserAgent string
	Apps      string
}

const sessionCols = `s.id,s.created_at,s.last_seen,s.reauth_at,s.ip,s.user_agent,` + userCols
const sessionLive = ` u.disabled=0 AND s.created_at>? AND s.last_seen>? `

func (v *Session) fields() []any {
	return append([]any{&v.ID, &v.Created, &v.LastSeen, &v.ReauthAt, &v.IP, &v.UserAgent}, v.User.fields()...)
}

func (s *Store) liveArgs() (int64, int64) {
	return s.now() - int64(s.Max.Seconds()), s.now() - int64(s.Idle.Seconds())
}

// CreateSession signs a user in. It fails if the account was disabled or its
// password changed since u was read.
func (s *Store) CreateSession(u *User, ip, userAgent string) (string, error) {
	if len(userAgent) > 200 {
		userAgent = strings.ToValidUTF8(userAgent[:200], "")
	}
	token, now := NewToken(), s.now()
	err := one(s.db.Exec(`INSERT INTO sessions(token_hash,user_id,created_at,last_seen,reauth_at,ip,user_agent)
		SELECT ?,id,?,?,?,?,? FROM users WHERE id=? AND disabled=0 AND password_hash=?`,
		HashToken(token), now, now, now, ip, userAgent, u.ID, u.Hash))
	return token, err
}

func (s *Store) session(q string, args ...any) (*Session, error) {
	var v Session
	err := s.db.QueryRow(q, args...).Scan(v.fields()...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	// Writing once a minute is precise enough for the idle timeout.
	if now := s.now(); now-v.LastSeen >= 60 {
		if _, err := s.db.Exec(`UPDATE sessions SET last_seen=? WHERE id=?`, now, v.ID); err != nil {
			return nil, err
		}
	}
	return &v, nil
}

// Session finds a live central session.
func (s *Store) Session(token string) (*Session, error) {
	a, b := s.liveArgs()
	return s.session(`SELECT `+sessionCols+` FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.token_hash=? AND`+sessionLive, HashToken(token), a, b)
}

// AppSession finds the live central session behind one app's cookie.
func (s *Store) AppSession(token, app string) (*Session, error) {
	a, b := s.liveArgs()
	return s.session(`SELECT `+sessionCols+` FROM app_sessions a JOIN sessions s ON s.id=a.session_id
		JOIN users u ON u.id=s.user_id WHERE a.token_hash=? AND a.app=? AND u.must_change=0 AND`+sessionLive,
		HashToken(token), app, a, b)
}

func (s *Store) Sessions(userID int64) ([]Session, error) {
	a, b := s.liveArgs()
	return query(s, func(r *sql.Rows, v *Session) error { return r.Scan(append(v.fields(), &v.Apps)...) },
		`SELECT `+sessionCols+`,coalesce((SELECT group_concat(DISTINCT app) FROM app_sessions WHERE session_id=s.id),'')
		FROM sessions s JOIN users u ON u.id=s.user_id WHERE`+sessionLive+`AND (?=0 OR u.id=?) ORDER BY s.last_seen DESC`,
		a, b, userID, userID)
}

func (s *Store) MarkReauth(id int64) error {
	return one(s.db.Exec(`UPDATE sessions SET reauth_at=? WHERE id=?`, s.now(), id))
}
func (s *Store) EndSession(id int64) error {
	return one(s.db.Exec(`DELETE FROM sessions WHERE id=?`, id))
}
func (s *Store) EndUserSessions(userID int64) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}
func (s *Store) EndAllSessions() error {
	_, err := s.db.Exec(`DELETE FROM sessions`)
	return err
}

// ---- one-time codes ----

const codeLifetime = 30

// CreateCode issues a code that signs one browser in to one app.
func (s *Store) CreateCode(sessionID int64, app, stateHash, next string) (string, error) {
	code := NewToken()
	_, err := s.db.Exec(`INSERT INTO codes(code_hash,session_id,app,state_hash,next,expires_at) VALUES(?,?,?,?,?,?)`,
		HashToken(code), sessionID, app, stateHash, next, s.now()+codeLifetime)
	return code, err
}

// RedeemCode consumes a code and returns an app token and the page to open.
// The code is used up even when app or state do not match.
func (s *Store) RedeemCode(code, app, state string) (token, next string, err error) {
	var ok bool
	err = s.tx(func(tx *sql.Tx) error {
		var gotApp, stateHash string
		var sessionID, expires int64
		e := tx.QueryRow(`DELETE FROM codes WHERE code_hash=? RETURNING session_id,app,state_hash,next,expires_at`,
			HashToken(code)).Scan(&sessionID, &gotApp, &stateHash, &next, &expires)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		} else if e != nil {
			return e
		}
		if gotApp != app || stateHash != HashToken(state) || expires <= s.now() {
			return nil
		}
		ok, token = true, NewToken()
		_, e = tx.Exec(`INSERT INTO app_sessions(token_hash,session_id,app) VALUES(?,?,?)`, HashToken(token), sessionID, app)
		return e
	})
	if err == nil && !ok {
		err = ErrNotFound
	}
	return token, next, err
}

// ---- known browsers and login delays ----

func (s *Store) KnownDevice(token string, userID int64) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM devices WHERE token_hash=? AND user_id=?`, HashToken(token), userID).Scan(&n)
	return n > 0, err
}

func (s *Store) RememberDevice(token string, userID int64) error {
	_, err := s.db.Exec(`INSERT INTO devices(token_hash,user_id,last_used) VALUES(?,?,?)
		ON CONFLICT DO UPDATE SET last_used=excluded.last_used`, HashToken(token), userID, s.now())
	return err
}

// Limit is one login-attempt counter.
type Limit struct {
	Key  string
	Free int // failures allowed before delays start
}

const maxDelay = 15 * 60

// Attempt counts a password attempt before it is checked, so parallel guesses
// cannot slip through. It returns how long to wait if the attempt is refused.
func (s *Store) Attempt(limits ...Limit) (wait time.Duration, err error) {
	now := s.now()
	err = s.tx(func(tx *sql.Tx) error {
		fails := make([]int, len(limits))
		for i, l := range limits {
			var next, updated int64
			e := tx.QueryRow(`SELECT fails,next_at,updated_at FROM throttle WHERE key=?`, l.Key).Scan(&fails[i], &next, &updated)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return e
			}
			if now-updated > 24*3600 {
				fails[i] = 0
			}
			if d := time.Duration(next-now) * time.Second; d > wait {
				wait = d
			}
		}
		if wait > 0 {
			return nil
		}
		for i, l := range limits {
			n := fails[i] + 1
			var delay int64
			if over := n - l.Free; over >= 0 {
				delay = min(int64(5)<<min(over, 10), maxDelay)
			}
			if _, e := tx.Exec(`INSERT INTO throttle(key,fails,next_at,updated_at) VALUES(?,?,?,?)
				ON CONFLICT DO UPDATE SET fails=excluded.fails,next_at=excluded.next_at,updated_at=excluded.updated_at`,
				l.Key, n, now+delay, now); e != nil {
				return e
			}
		}
		return nil
	})
	return wait, err
}

// ClearAttempts forgets counters after a success. Keys ending in % are prefixes.
func (s *Store) ClearAttempts(keys ...string) error {
	for _, k := range keys {
		if _, err := s.db.Exec(`DELETE FROM throttle WHERE key LIKE ?`, k); err != nil {
			return err
		}
	}
	return nil
}

// Refund takes back one counted attempt without resetting the counter.
func (s *Store) Refund(key string) error {
	_, err := s.db.Exec(`UPDATE throttle SET fails=max(fails-1,0),next_at=0 WHERE key=?`, key)
	return err
}

// ---- audit ----

type Event struct {
	ID                               int64
	At                               int64
	Actor, Name, Target, IP, Details string
}

func (s *Store) Audit(actor, event, target, ip, detail string) error {
	_, err := s.db.Exec(`INSERT INTO audit(at,actor,event,target,ip,detail) VALUES(?,?,?,?,?,?)`,
		s.now(), actor, event, target, ip, detail)
	return err
}

type AuditFilter struct {
	User, Event string
	Changes     bool // only what someone changed, without logins and refusals
	From, To    int64
	Before      int64
	Limit       int
}

func (s *Store) AuditLog(f AuditFilter) ([]Event, error) {
	return query(s, func(r *sql.Rows, e *Event) error {
		return r.Scan(&e.ID, &e.At, &e.Actor, &e.Name, &e.Target, &e.IP, &e.Details)
	}, `SELECT id,at,actor,event,target,ip,detail FROM audit
		WHERE (?1='' OR actor=?1 OR target=?1) AND (?2='' OR event=?2)
		AND at>=?3 AND (?4=0 OR at<?4) AND (?5=0 OR id<?5)
		AND (NOT ?7 OR event NOT IN ('login','logout','login_failed','access_denied','admin_denied','confirm_failed')) ORDER BY id DESC LIMIT ?6`,
		NormalizeUsername(f.User), f.Event, f.From, f.To, f.Before, f.Limit, f.Changes)
}

func (s *Store) AuditEvents() ([]string, error) {
	return query(s, func(r *sql.Rows, v *string) error { return r.Scan(v) }, `SELECT DISTINCT event FROM audit ORDER BY event`)
}

// Stats are the numbers on top of the dashboard. "Today" is the last 24 hours,
// "Before" the 24 hours before those.
type Stats struct{ Users, Disabled, Admins, Sessions, SignedIn, FailedToday, FailedBefore int }

// Failed reports whether failed logins rose to a number worth a look.
func (v Stats) Failed() bool { return v.FailedToday >= 10 && v.FailedToday > 2*v.FailedBefore }

func (s *Store) Stats() (v Stats, err error) {
	a, b := s.liveArgs()
	err = s.db.QueryRow(`SELECT
		(SELECT count(*) FROM users WHERE NOT disabled),
		(SELECT count(*) FROM users WHERE disabled),
		(SELECT count(*) FROM users WHERE auth_admin AND NOT disabled),
		(SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE`+sessionLive+`),
		(SELECT count(DISTINCT u.id) FROM sessions s JOIN users u ON u.id=s.user_id WHERE`+sessionLive+`),
		(SELECT count(*) FROM audit WHERE event='login_failed' AND at>?),
		(SELECT count(*) FROM audit WHERE event='login_failed' AND at>? AND at<=?)`, a, b, a, b, s.now()-day, s.now()-2*day, s.now()-day).
		Scan(&v.Users, &v.Disabled, &v.Admins, &v.Sessions, &v.SignedIn, &v.FailedToday, &v.FailedBefore)
	return v, err
}

// ---- maintenance ----

// Prune removes expired rows. Audit entries are kept for a year, visits for 90 days.
func (s *Store) Prune() error {
	a, b := s.liveArgs()
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM sessions WHERE created_at<=? OR last_seen<=?`, []any{a, b}},
			{`DELETE FROM codes WHERE expires_at<=?`, []any{now}},
			{`DELETE FROM throttle WHERE updated_at<?`, []any{now - 86400}},
			{`DELETE FROM devices WHERE last_used<?`, []any{now - 180*86400}},
			{`DELETE FROM audit WHERE at<?`, []any{now - 365*86400}},
			{`DELETE FROM visits WHERE day<?`, []any{(now - visitsSince) / day}},
		} {
			if _, err := tx.Exec(q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	})
}

// Backup writes a consistent copy to a new file.
func (s *Store) Backup(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	_, err = s.db.Exec(`VACUUM INTO ?`, path)
	return err
}

func (s *Store) Check() error {
	var r string
	if err := s.db.QueryRow(`PRAGMA integrity_check`).Scan(&r); err != nil {
		return err
	}
	if r != "ok" {
		return errors.New(r)
	}
	return nil
}
