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
	role := Guest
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
	for name, err := range map[string]error{"disable": s.Disable(a.ID), "delete": s.DeleteUser(a.ID), "demote": s.SetRole(a.ID, Guest)} {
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
		INSERT INTO roles(id,app,name) VALUES(1,'','viewer'),(2,'','manager'),(3,'one','app-admin'),(4,'one','auditor'),(5,'two','auditor');
		INSERT INTO role_hints VALUES('one',1,'looks');
		INSERT INTO app_admins VALUES(?1,'one');
		INSERT INTO grants VALUES(?1,'one',1),(?1,'two',2),(?2,'one',1),(?2,'one',2),(?2,'one',3),(?2,'one',4)`, ada.ID, lina.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 { // a second start changes nothing
		if err := s.Migrate([]string{"one", "two"}); err != nil {
			t.Fatal(err)
		}
		checkAccess(t, s, boss.ID, "one", AppAdmin)
		checkAccess(t, s, ada.ID, "one", AppAdmin)
		checkAccess(t, s, ada.ID, "two", AppGuest)
		checkAccess(t, s, lina.ID, "one", "app-guest,auditor") // a role that was only named app-admin does not count
		checkAccess(t, s, lina.ID, "two", "")
		checkAccess(t, s, none.ID, "one", "")
		checkNoOldTables(t, s)
		extra, err := s.ExtraRoles("") // shared roles are gone
		if err != nil || len(extra) != 2 || extra[0].App != "one" || extra[0].Name != "auditor" || extra[1].App != "two" {
			t.Error("extra roles:", extra, err)
		}
	}
}

// For a short time, guests could open every app.
func TestMigrationOfGuests(t *testing.T) {
	s, _ := open(t)
	u := addUser(t, s, "user", false)
	if _, err := s.db.Exec(`DROP TABLE app_roles;
		CREATE TABLE app_roles(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, app TEXT NOT NULL, role TEXT NOT NULL,
			PRIMARY KEY(user_id, app)) WITHOUT ROWID;
		INSERT INTO app_roles VALUES(?1,'','guest'),(?1,'one','app-admin')`, u.ID); err != nil {
		t.Fatal(err)
	}
	for _, apps := range [][]string{{"one", "two"}, {"one", "two", "later"}} {
		if err := s.Migrate(apps); err != nil {
			t.Fatal(err)
		}
	}
	checkAccess(t, s, u.ID, "one", AppAdmin)
	checkAccess(t, s, u.ID, "two", AppGuest)
	checkAccess(t, s, u.ID, "later", "")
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
	for app, want := range map[string]string{"one": AppGuest, "two": AppGuest, "gone": "app-guest,auditor", "later": ""} {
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
	set := func(app, role string) error { return s.SetAppRoles(u.ID, map[string]Grant{app: {Role: role}}) }
	for _, bad := range [][2]string{{"one", Guest}, {"one", SuperAdmin}, {"one", "editor"}, {"", AppGuest}, {"", ""}} {
		if err := set(bad[0], bad[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, bad := range []string{AppAdmin, AppGuest, "editor", ""} {
		if err := s.SetRole(u.ID, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s in every app: %v", bad, err)
		}
	}
	if err := s.SetAppRoles(u.ID, map[string]Grant{"one": {Role: AppAdmin}, "two": {Role: "editor"}}); !errors.Is(err, ErrInvalid) {
		t.Error(err)
	}
	checkAccess(t, s, u.ID, "one", "") // nothing was half saved

	if err := set("one", AppGuest); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", AppGuest)
	checkAccess(t, s, u.ID, "two", "") // a guest opens only the apps they were added to
	if err := s.SetRole(u.ID, SuperAdmin); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", AppAdmin)
	checkAccess(t, s, u.ID, "added later", AppAdmin)
	if a, _ := s.Access(u.ID, "one"); a.Main() != SuperAdmin || a.InApp != AppGuest || !a.Admin() {
		t.Error("super admin:", a)
	}
	if err := s.SetRole(u.ID, Guest); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", AppGuest) // as before
	checkAccess(t, s, u.ID, "two", "")
	if _, err := s.Access(999, "one"); !errors.Is(err, ErrNotFound) {
		t.Error("access of a missing user:", err)
	}
	if err := s.SetRole(999, Guest); !errors.Is(err, ErrNotFound) {
		t.Error("role for a missing user:", err)
	}
	if _, err := s.CreateUser("visitor", "h", AppAdmin, time.Hour); !errors.Is(err, ErrInvalid) {
		t.Error("created with a role of an app:", err)
	}
}

func TestExtraRoles(t *testing.T) {
	s, _ := open(t)
	u := addUser(t, s, "user", false)
	for _, name := range Roles { // the fixed ones cannot be made, changed or deleted
		if err := s.CreateRole("one", name, ""); !errors.Is(err, ErrExists) {
			t.Errorf("create %s: %v", name, err)
		}
		if err := errors.Join(s.DescribeRole("one", name, "x"), s.DeleteRole("one", name)); !errors.Is(err, ErrNotFound) {
			t.Errorf("change %s: %v", name, err)
		}
	}
	if err := s.CreateRole("", "auditor", ""); !errors.Is(err, ErrInvalid) {
		t.Error("role without an app:", err)
	}
	if err := errors.Join(s.CreateRole("one", "auditor", "Reads"), s.CreateRole("one", "writer", ""), s.CreateRole("two", "secret", "")); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRole("one", "auditor", ""); !errors.Is(err, ErrExists) {
		t.Error("same name twice:", err)
	}
	set := func(role string, extra ...string) error {
		return s.SetAppRoles(u.ID, map[string]Grant{"one": {role, extra}})
	}
	if err := set(AppGuest, "writer", "auditor", "writer"); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", "app-guest,auditor,writer")
	for _, err := range []error{set(AppGuest, "secret"), set(AppGuest, "nope"), set(AppGuest, Guest), set("", "auditor")} {
		if !errors.Is(err, ErrInvalid) {
			t.Error("accepted a wrong role:", err)
		}
	}
	checkAccess(t, s, u.ID, "one", "app-guest,auditor,writer")
	checkAccess(t, s, u.ID, "two", "")
	if err := errors.Join(set(AppAdmin, "auditor"), s.DeleteRole("one", "auditor")); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", AppAdmin)
	if err := errors.Join(set(AppGuest, "writer"), set(""), set(AppGuest)); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", AppGuest) // the extra role did not come back
	if err := errors.Join(set(AppGuest, "writer"), s.Migrate([]string{"one"})); err != nil {
		t.Fatal(err)
	}
	checkAccess(t, s, u.ID, "one", "app-guest,writer") // a restart keeps it
	g, err := s.Grants()
	if err != nil || g[u.ID]["one"].String() != "app-guest, writer" {
		t.Error(g, err)
	}
	if err := s.DeleteUser(u.ID); err != nil {
		t.Error(err)
	}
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
		{Access{InApp: AppGuest, Extra: []string{"auditor"}}, "auditor", true},
		{Access{InApp: AppGuest, Extra: []string{"auditor"}}, "app-admin", false},
		{Access{Global: Guest, InApp: AppGuest}, "guest", false},
		{Access{Global: Guest}, "app-guest", false},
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
