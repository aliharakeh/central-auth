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
	id, err := s.CreateUser(name, "h", admin, time.Hour)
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
	for name, err := range map[string]error{"disable": s.Disable(a.ID), "delete": s.DeleteUser(a.ID), "demote": s.SetAdmin(a.ID, false)} {
		if !errors.Is(err, ErrLastAdmin) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if u, _ := s.UserByID(a.ID); u == nil || u.Disabled || !u.AuthAdmin {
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

func TestSeedKeepsDeletedRolesDeleted(t *testing.T) {
	s, _ := open(t)
	s.Seed([]string{"one"})
	roles, _ := s.Roles()
	if len(roles) != 3 {
		t.Fatalf("%d starting roles", len(roles))
	}
	s.DeleteRole(roles[0].ID)
	s.Seed([]string{"one"})
	if roles, _ = s.Roles(); len(roles) != 2 {
		t.Error("deleted role came back")
	}
}

// Databases from before roles were given per app.
func TestMigration(t *testing.T) {
	s, _ := open(t)
	u, plain := addUser(t, s, "user", false), addUser(t, s, "plain", false)
	if _, err := s.db.Exec(`INSERT INTO meta(key) VALUES('seeded:'),('seeded:one'),('seeded:two');
		INSERT INTO roles(id,app,name,description) VALUES(1,'','admin',''),(2,'','staff',''),(3,'one','viewer',''),(4,'one','editor',''),
			(5,'two','viewer','reads the shop'),(6,'one','auditor',''),(7,'gone','auditor','');
		CREATE TABLE user_roles(user_id INTEGER NOT NULL, role_id INTEGER NOT NULL, PRIMARY KEY(user_id, role_id)) WITHOUT ROWID;`); err != nil {
		t.Fatal(err)
	}
	for _, role := range []int{2, 4, 6, 7} {
		if _, err := s.db.Exec(`INSERT INTO user_roles VALUES(?,?)`, u.ID, role); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO user_roles VALUES(?,5)`, plain.ID); err != nil {
		t.Fatal(err)
	}
	check := func(id int64, app, want string) {
		t.Helper()
		if a, err := s.Access(id, app); err != nil || strings.Join(a.Roles(), ",") != want {
			t.Errorf("roles in %s: %v %v, want %s", app, a, err, want)
		}
	}
	for range 2 { // a second start changes nothing
		if err := s.Seed([]string{"one", "two"}); err != nil {
			t.Fatal(err)
		}
		check(u.ID, "one", "editor,staff,auditor")
		check(u.ID, "two", "staff")
		check(u.ID, "gone", "auditor")
		check(u.ID, "later", "")
		check(plain.ID, "one", "")
		check(plain.ID, "two", "viewer")
		roles, _ := s.Roles()
		var names []string
		for _, r := range roles {
			names = append(names, r.App+":"+r.Name)
		}
		if got := strings.Join(names, " "); got != ":viewer :editor :manager :admin :staff gone:auditor one:auditor two:viewer" {
			t.Error("roles:", got)
		}
	}
}

func TestHints(t *testing.T) {
	s, _ := open(t)
	s.Seed([]string{"one", "two"})
	hint := func(app string) string {
		t.Helper()
		roles, err := s.AppRoles(app)
		if err != nil || roles[0].Name != "viewer" {
			t.Fatal(roles, err)
		}
		return roles[0].Description
	}
	usual := hint("one")
	roles, _ := s.Roles()
	id := roles[0].ID
	if err := s.SetHint("one", id, "Can ask."); err != nil {
		t.Fatal(err)
	}
	if hint("one") != "Can ask." || hint("two") != usual || usual == "" {
		t.Error("hints:", hint("one"), hint("two"))
	}
	if s.SetHint("one", id, ""); hint("one") != usual {
		t.Error("an empty hint did not restore the usual one")
	}
	s.DescribeRole(id, "")
	if s.Seed(nil); hint("one") != "" {
		t.Error("a removed hint came back")
	}
}

func TestGrantsStayInTheirApp(t *testing.T) {
	s, _ := open(t)
	if err := errors.Join(s.Seed([]string{"one", "two"}), s.CreateRole("two", "secret", "")); err != nil {
		t.Fatal(err)
	}
	u := addUser(t, s, "user", false)
	roles, _ := s.Roles()
	general, secret := roles[0].ID, roles[len(roles)-1].ID
	if err := s.SetRoles(u.ID, "one", []int64{general, secret}); !errors.Is(err, ErrInvalid) {
		t.Error("role of another app:", err)
	}
	if a, _ := s.Access(u.ID, "one"); a.Allowed() {
		t.Error("a refused change was half saved")
	}
	if err := s.SetGrants(u.ID, []Grant{{App: "two", RoleIDs: []int64{secret}, Admin: true}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRoles(u.ID, "two", nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Access(u.ID, "two"); !a.AppAdmin || a.AuthAdmin {
		t.Error("changing roles changed the app admin")
	}
	if a, _ := s.Access(u.ID, "one"); a.Allowed() {
		t.Error("administrator of the wrong app")
	}
	if _, err := s.Access(999, "one"); !errors.Is(err, ErrNotFound) {
		t.Error("access of a missing user:", err)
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
