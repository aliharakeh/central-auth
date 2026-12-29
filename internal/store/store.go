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
	ErrLastAdmin = errors.New("this is the last active super admin")
	ErrInvalid   = errors.New("invalid value")
)

// UsernameRE keeps usernames safe to place in HTTP headers.
var UsernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{1,63}$`)

const schema = `
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  auth_admin INTEGER NOT NULL DEFAULT 0,
  must_change INTEGER NOT NULL DEFAULT 0,
  temp_expires INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS app_roles(  -- app '' is every app. Super admins are in users.auth_admin
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app TEXT NOT NULL,
  role TEXT NOT NULL CHECK(app='' AND role='guest' OR app<>'' AND role IN ('app-admin','app-guest')),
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

// Migrate brings a database of an older version up to date. Those versions had
// roles with free names. Whoever held one could open the app, so they become its
// guest, and app admins stay app admins. A second run changes nothing.
func (s *Store) Migrate(apps []string) error {
	return s.tx(func(tx *sql.Tx) error {
		var err error
		has := func(table string) (found bool) {
			if err == nil {
				err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)`, table).Scan(&found)
			}
			return found
		}
		run := func(q string, args ...any) {
			if err == nil {
				_, err = tx.Exec(q, args...)
			}
		}
		// First, because the inserts below keep what is there.
		if has("app_admins") {
			run(`INSERT OR IGNORE INTO app_roles(user_id,app,role) SELECT user_id,app,'app-admin' FROM app_admins WHERE app<>''`)
		}
		if has("grants") {
			run(`INSERT OR IGNORE INTO app_roles(user_id,app,role) SELECT DISTINCT user_id,app,'app-guest' FROM grants WHERE app<>''`)
		}
		if has("user_roles") { // older still: a shared role counted in every app
			run(`INSERT OR IGNORE INTO app_roles(user_id,app,role)
				SELECT DISTINCT ur.user_id,r.app,'app-guest' FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE r.app<>''`)
			for _, app := range apps {
				run(`INSERT OR IGNORE INTO app_roles(user_id,app,role)
					SELECT DISTINCT ur.user_id,?,'app-guest' FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE r.app=''`, app)
			}
		}
		for _, table := range []string{"app_admins", "grants", "user_roles", "role_hints", "roles", "meta"} {
			run(`DROP TABLE IF EXISTS ` + table)
		}
		return err
	})
}

// ---- users ----

type User struct {
	ID          int64
	Username    string
	Hash        string
	Role        string // SuperAdmin, Guest or "", in every app
	MustChange  bool
	TempExpires int64
	Disabled    bool
	Created     int64
}

// SuperAdmin reports whether the user manages the whole service.
func (u User) SuperAdmin() bool { return u.Role == SuperAdmin }

const globalRole = `CASE WHEN u.auth_admin THEN 'super-admin' ELSE coalesce((SELECT role FROM app_roles WHERE user_id=u.id AND app=''),'') END`

const userCols = `u.id,u.username,u.password_hash,` + globalRole + `,u.must_change,u.temp_expires,u.disabled,u.created_at`

func (u *User) fields() []any {
	return []any{&u.ID, &u.Username, &u.Hash, &u.Role, &u.MustChange, &u.TempExpires, &u.Disabled, &u.Created}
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

// CreateUser adds an account with a temporary password. The role is one for
// every app, or "".
func (s *Store) CreateUser(username, hash, role string, tempFor time.Duration) (id int64, err error) {
	username = NormalizeUsername(username)
	if !UsernameRE.MatchString(username) || !validRole("", role) {
		return 0, ErrInvalid
	}
	err = s.tx(func(tx *sql.Tx) error {
		r, err := tx.Exec(`INSERT INTO users(username,password_hash,auth_admin,must_change,temp_expires,created_at)
			VALUES(?,?,?,1,?,?) ON CONFLICT DO NOTHING`, username, hash, role == SuperAdmin, s.now()+int64(tempFor.Seconds()), s.now())
		if err = one(r, err); errors.Is(err, ErrNotFound) {
			return ErrExists
		} else if err != nil {
			return err
		}
		if id, err = r.LastInsertId(); err != nil || role != Guest {
			return err
		}
		_, err = tx.Exec(addGuest, id)
		return err
	})
	return id, err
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

// guarded runs a change and rolls it back if no active super admin would remain.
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

// ---- roles ----

// These are all the roles there are. Apps receive them under these names.
const (
	SuperAdmin = "super-admin" // manages the service, and is an admin in every app
	Guest      = "guest"       // opens every app
	AppAdmin   = "app-admin"   // an admin in one app, who also lets guests into it
	AppGuest   = "app-guest"   // opens one app
)

// Roles lists them, the most powerful first.
var Roles = []string{SuperAdmin, AppAdmin, Guest, AppGuest}

// validRole reports whether the role can be given in the app, or in every app
// if app is "". No role at all is valid too.
func validRole(app, role string) bool {
	if app == "" {
		return role == "" || role == SuperAdmin || role == Guest
	}
	return role == "" || role == AppAdmin || role == AppGuest
}

const addGuest = `INSERT INTO app_roles(user_id,app,role) VALUES(?,'','guest')`

// SetRole replaces the role a user has in every app. "" takes it away. Roles
// in single apps stay.
func (s *Store) SetRole(id int64, role string) error {
	if !validRole("", role) {
		return ErrInvalid
	}
	stmts := []string{`DELETE FROM app_roles WHERE user_id=? AND app=''`, `UPDATE users SET auth_admin=0 WHERE id=?`}
	switch role {
	case SuperAdmin:
		stmts[1] = `UPDATE users SET auth_admin=1 WHERE id=?`
	case Guest:
		stmts = append(stmts, addGuest)
	}
	return s.guarded(id, stmts...)
}

// SetAppRoles replaces the roles a user has in the given apps, by app. "" takes
// the role away. Other apps stay as they are.
func (s *Store) SetAppRoles(userID int64, roles map[string]string) error {
	return s.tx(func(tx *sql.Tx) error {
		for app, role := range roles {
			if app == "" || !validRole(app, role) {
				return ErrInvalid
			}
			if _, err := tx.Exec(`DELETE FROM app_roles WHERE user_id=? AND app=?`, userID, app); err != nil {
				return err
			}
			if role == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO app_roles(user_id,app,role) VALUES(?,?,?)`, userID, app, role); err != nil {
				return err
			}
		}
		return nil
	})
}

// Access is what a user may do in one app.
type Access struct {
	Global string // SuperAdmin, Guest or ""
	InApp  string // AppAdmin, AppGuest or ""
}

// Admin reports whether the user is an admin in the app.
func (a Access) Admin() bool { return a.Global == SuperAdmin || a.InApp == AppAdmin }

// Allowed reports whether the user can open the app at all.
func (a Access) Allowed() bool { return len(a.Roles()) > 0 }

// Roles returns the roles that count in the app.
func (a Access) Roles() []string {
	return slices.DeleteFunc([]string{a.Global, a.InApp}, func(r string) bool { return r == "" })
}

// Main returns the role that allows the most, or "".
func (a Access) Main() string {
	for _, role := range Roles {
		if role == a.Global || role == a.InApp {
			return role
		}
	}
	return ""
}

// Any reports whether a path that needs one of the wanted roles is open. It is
// for super admins always, and for app admins unless it names only super admins.
func (a Access) Any(want []string) bool {
	if a.Global == SuperAdmin || a.InApp == AppAdmin && slices.ContainsFunc(want, func(r string) bool { return r != SuperAdmin }) {
		return true
	}
	return slices.ContainsFunc(a.Roles(), func(have string) bool { return slices.Contains(want, have) })
}

func (s *Store) Access(userID int64, app string) (Access, error) {
	var a Access
	err := s.db.QueryRow(`SELECT `+globalRole+`,coalesce((SELECT role FROM app_roles WHERE user_id=u.id AND app=? AND app<>''),'')
		FROM users u WHERE u.id=?`, app, userID).Scan(&a.Global, &a.InApp)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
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
