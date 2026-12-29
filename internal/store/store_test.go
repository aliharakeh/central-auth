package store

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "a.db"), 30*time.Minute, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Unix(1_800_000_000, 0)
	s.Now = func() time.Time { return now }
	return s, &now
}

func addUser(t *testing.T, s *Store, name string, admin bool) *User {
	t.Helper()
	role := ""
	if admin {
		role = SuperAdmin
	}
	id, err := s.CreateUser(name, "h", role, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(id, "h", 0); err != nil {
		t.Fatal(err)
	}
	u, _ := s.UserByID(id)
	return u
}

func TestLastAdminIsProtected(t *testing.T) {
	s, _ := open(t)
	a, b := addUser(t, s, "a1", true), addUser(t, s, "b1", true)
	if err := s.Disable(b.ID); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{"disable": s.Disable(a.ID), "delete": s.DeleteUser(a.ID), "demote": s.SetRole(a.ID, ""), "make guest": s.SetRole(a.ID, Guest)} {
		if !errors.Is(err, ErrLastAdmin) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if u, _ := s.UserByID(a.ID); u == nil || u.Disabled || !u.SuperAdmin() {
		t.Error("refused change was not rolled back")
	}
	if err := s.DeleteUser(b.ID); err != nil {
		t.Error("a disabled admin can be deleted:", err)
	}
}

func TestSessionExpiry(t *testing.T) {
	s, now := open(t)
	u := addUser(t, s, "user", false)
	tok, _ := s.CreateSession(u, "", "")
	for range 35 { // stay active: 35 * 20 min is just under 12 h
		*now = now.Add(20 * time.Minute)
		if _, err := s.Session(tok); err != nil {
			t.Fatal("active session ended early at", now.Unix()-1_800_000_000)
		}
	}
	*now = now.Add(21 * time.Minute)
	if _, err := s.Session(tok); !errors.Is(err, ErrNotFound) {
		t.Error("session outlived its maximum")
	}
	tok, _ = s.CreateSession(u, "", "")
	*now = now.Add(31 * time.Minute)
	if _, err := s.Session(tok); !errors.Is(err, ErrNotFound) {
		t.Error("idle session survived")
	}
}

func TestSessionNeedsCurrentPassword(t *testing.T) {
	s, _ := open(t)
	u := addUser(t, s, "user", false)
	if err := s.SetPassword(u.ID, "other", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSession(u, "", ""); !errors.Is(err, ErrNotFound) {
		t.Error("session created from an outdated password check")
	}
}

func TestCodes(t *testing.T) {
	s, now := open(t)
	u := addUser(t, s, "user", false)
	tok, _ := s.CreateSession(u, "", "")
	sess, _ := s.Session(tok)
	issue := func() string {
		c, err := s.CreateCode(sess.ID, "one", HashToken("state"), "/p")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	code := issue()
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 10 {
		wg.Go(func() {
			if _, _, err := s.RedeemCode(code, "one", "state"); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if wins != 1 {
		t.Errorf("code redeemed %d times", wins)
	}
	if _, _, err := s.RedeemCode(issue(), "two", "state"); err == nil {
		t.Error("code worked in another app")
	}
	if _, _, err := s.RedeemCode(issue(), "one", "stolen"); err == nil {
		t.Error("code worked in another browser")
	}
	code = issue()
	*now = now.Add(31 * time.Second)
	if _, _, err := s.RedeemCode(code, "one", "state"); err == nil {
		t.Error("expired code worked")
	}
}

func TestAttemptDelays(t *testing.T) {
	s, now := open(t)
	l := Limit{Key: "user:x", Free: 5}
	var wg sync.WaitGroup
	var mu sync.Mutex
	passed := 0
	for range 30 { // parallel guesses must not slip through
		wg.Go(func() {
			if w, err := s.Attempt(l); err == nil && w == 0 {
				mu.Lock()
				passed++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if passed != 5 {
		t.Errorf("%d parallel attempts passed, want 5", passed)
	}
	passed = 0
	for range 24 * 60 {
		*now = now.Add(time.Minute)
		if w, _ := s.Attempt(l); w == 0 {
			passed++
		}
	}
	if passed > 110 {
		t.Errorf("%d guesses possible in a day", passed)
	}
	if err := s.ClearAttempts("user:x"); err != nil {
		t.Fatal(err)
	}
	if w, _ := s.Attempt(l); w != 0 {
		t.Error("clearing did not help")
	}
}

const oldRoles = `CREATE TABLE meta(key TEXT PRIMARY KEY);
	CREATE TABLE roles(id INTEGER PRIMARY KEY, app TEXT NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', UNIQUE(app, name));`

func checkAccess(t *testing.T, s *Store, id int64, app, want string) {
	t.Helper()
	if a, err := s.Access(id, app); err != nil || strings.Join(a.Roles(), ",") != want {
		t.Errorf("roles in %q: %v %v, want %q", app, a, err, want)
	}
}

func checkNoOldTables(t *testing.T, s *Store) {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name IN ('meta','roles','grants','role_hints','app_admins','user_roles')`).Scan(&n); err != nil || n != 0 {
		t.Error("old tables left:", n, err)
	}
}

// Databases with roles of any name, given per app.
func TestMigration(t *testing.T) {
	s, _ := open(t)
	boss, ada, lina, none := addUser(t, s, "boss", true), addUser(t, s, "ada", false), addUser(t, s, "lina", false), addUser(t, s, "none", false)
	if _, err := s.db.Exec(oldRoles+`
		CREATE TABLE grants(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, app TEXT NOT NULL,
			role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE, PRIMARY KEY(user_id, app, role_id)) WITHOUT ROWID;
		CREATE TABLE role_hints(app TEXT NOT NULL, role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE, hint TEXT NOT NULL,
			PRIMARY KEY(app, role_id)) WITHOUT ROWID;
		CREATE TABLE app_admins(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, app TEXT NOT NULL, PRIMARY KEY(user_id, app)) WITHOUT ROWID;
		INSERT INTO roles(id,app,name) VALUES(1,'','viewer'),(2,'','manager'),(3,'one','app-admin');
		INSERT INTO role_hints VALUES('one',1,'looks');
		INSERT INTO app_admins VALUES(?1,'one');
		INSERT INTO grants VALUES(?1,'one',1),(?1,'two',2),(?2,'one',1),(?2,'one',2),(?2,'one',3)`, ada.ID, lina.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 { // a second start changes nothing
		if err := s.Migrate([]string{"one", "two"}); err != nil {
			t.Fatal(err)
		}
		checkAccess(t, s, boss.ID, "one", SuperAdmin)
		checkAccess(t, s, ada.ID, "one", AppAdmin)
		checkAccess(t, s, ada.ID, "two", AppGuest)
		checkAccess(t, s, lina.ID, "one", AppGuest) // a role that was only named app-admin
		checkAccess(t, s, lina.ID, "two", "")
		checkAccess(t, s, none.ID, "one", "")
		checkNoOldTables(t, s)
	}
}

// Databases from before roles were given per app.
func TestMigrationFromSharedRoles(t *testing.T) {
	s, _ := open(t)
	u, plain := addUser(t, s, "user", false), addUser(t, s, "plain", false)
	if _, err := s.db.Exec(oldRoles+`INSERT INTO roles(id,app,name) VALUES(1,'','staff'),(2,'two','viewer'),(3,'gone','auditor');
		CREATE TABLE user_roles(user_id INTEGER NOT NULL, role_id INTEGER NOT NULL, PRIMARY KEY(user_id, role_id)) WITHOUT ROWID;
		INSERT INTO user_roles VALUES(?1,1),(?1,3),(?2,2)`, u.ID, plain.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate([]string{"one", "two"}); err != nil {
		t.Fatal(err)
	}
	for app, want := range map[string]string{"one": AppGuest, "two": AppGuest, "gone": AppGuest, "later": ""} {
		checkAccess(t, s, u.ID, app, want)
	}
	checkAccess(t, s, plain.ID, "one", "")
	checkAccess(t, s, plain.ID, "two", AppGuest)
	checkNoOldTables(t, s)
}

func TestRoles(t *testing.T) {
	s, _ := open(t)
	addUser(t, s, "boss", true)
	u := addUser(t, s, "user", false)
	set := func(app, role string) error { return s.SetAppRoles(u.ID, map[string]string{app: role}) }
	for _, bad := range [][2]string{{"one", Guest}, {"one", SuperAdmin}, {"one", "editor"}, {"", AppGuest}, {"", ""}} {
		if err := set(bad[0], bad[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, bad := range []string{AppAdmin, AppGuest, "editor"} {
		if err := s.SetRole(u.ID, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s in every app: %v", bad, err)
		}
	}
	if err := s.SetAppRoles(u.ID, map[string]string{"one": AppAdmin, "two": "editor"}); !errors.Is(err, ErrInvalid) {
		t.Error(err)
	}
	checkAccess(t, s, u.ID, "one", "") // nothing was half saved

	if err := errors.Join(set("one", AppAdmin), s.SetRole(u.ID, Guest)); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", "guest,app-admin")
	checkAccess(t, s, u.ID, "two", Guest)
	if a, _ := s.Access(u.ID, "one"); a.Main() != AppAdmin || !a.Admin() {
		t.Error("the app admin is only a guest:", a)
	}
	if a, _ := s.Access(u.ID, "two"); a.Admin() {
		t.Error("admin of the wrong app")
	}
	if err := errors.Join(set("one", AppGuest), s.SetRole(u.ID, SuperAdmin)); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", "super-admin,app-guest")
	checkAccess(t, s, u.ID, "two", SuperAdmin)
	if err := errors.Join(set("one", ""), s.SetRole(u.ID, "")); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", "")
	checkAccess(t, s, u.ID, "two", "")
	if _, err := s.Access(999, "one"); !errors.Is(err, ErrNotFound) {
		t.Error("access of a missing user:", err)
	}
	if err := s.SetRole(999, Guest); !errors.Is(err, ErrNotFound) {
		t.Error("role for a missing user:", err)
	}
	id, err := s.CreateUser("visitor", "h", Guest, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, id, "one", Guest)
}

func TestAny(t *testing.T) {
	for _, c := range []struct {
		have Access
		want string
		open bool
	}{
		{Access{Global: SuperAdmin}, "manager", true},
		{Access{InApp: AppAdmin}, "manager", true}, // a role of an older version
		{Access{InApp: AppAdmin}, "app-admin", true},
		{Access{InApp: AppAdmin}, "super-admin", false},
		{Access{InApp: AppGuest}, "manager", false},
		{Access{InApp: AppGuest}, "app-admin", false},
		{Access{InApp: AppGuest}, "guest", false},
		{Access{InApp: AppGuest}, "app-admin,app-guest", true},
		{Access{Global: Guest}, "guest", true},
		{Access{Global: Guest}, "app-admin", false},
	} {
		if got := c.have.Any(strings.Split(c.want, ",")); got != c.open {
			t.Errorf("%v on %s: %v", c.have, c.want, got)
		}
	}
}

func TestBackupAndPrune(t *testing.T) {
	s, _ := open(t)
	addUser(t, s, "user", true)
	p := filepath.Join(t.TempDir(), "copy.db")
	if err := s.Backup(p); err != nil {
		t.Fatal(err)
	}
	if s.Backup(p) == nil {
		t.Error("backup overwrote a file")
	}
	c, err := Open(p, time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.UserByName("USER"); err != nil {
		t.Error("user missing from backup")
	}
	if err := errors.Join(c.Check(), s.Prune()); err != nil {
		t.Error(err)
	}
}
