package web

import (
	"html"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"central-auth/internal/store"
)

// Tailwind writes only the classes it finds, so a forgotten build shows here.
func TestStylesheetIsBuilt(t *testing.T) {
	css := strings.ReplaceAll(string(styleCSS), `\`, "")
	action := regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	class := regexp.MustCompile(`class="([^"]*)"`)
	files, _ := fs.Glob(templateFS, "templates/*.html")
	for _, f := range files {
		b, err := templateFS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range class.FindAllStringSubmatch(action.ReplaceAllString(string(b), " "), -1) {
			for _, c := range strings.Fields(m[1]) {
				if c != "group" && !strings.Contains(css, "."+c) {
					t.Errorf("%s: no style for %q. Run: npm ci && npm run css", f, c)
				}
			}
		}
	}
}

// The policy blocks scripts and style attributes, so they would silently fail.
func TestPagesFitThePolicy(t *testing.T) {
	files, _ := fs.Glob(templateFS, "templates/*.html")
	for _, f := range files {
		b, _ := templateFS.ReadFile(f)
		if m := regexp.MustCompile(`(?i)<script|<style|\sstyle=|\son[a-z]+=`).Find(b); m != nil {
			t.Errorf("%s contains %q", f, m)
		}
	}
}

func TestMapAccess(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	lina, omar := e.user("lina", false, "one:editor"), e.user("omar", false)
	b := e.browser()
	b.login("boss", goodPassword)
	id := func(u *store.User) string { return strconv.FormatInt(u.ID, 10) }
	viewer, editor := e.roleID("", "viewer"), e.roleID("", "editor")
	one := auth + "/admin/apps/one"
	names := func(query string) string {
		var out []string
		for _, m := range regexp.MustCompile(`href="/admin/users/\d+"><span[^>]*>\w</span><span[^>]*>(\w+)<`).FindAllStringSubmatch(b.get(auth+"/admin/access"+query).body, -1) {
			out = append(out, m[1])
		}
		return strings.Join(out, " ")
	}
	want(t, "everyone", names(""), "boss lina omar")
	want(t, "by name", names("?q=LIN"), "lina")
	want(t, "without access", names("?role=none"), "omar")
	want(t, "with access to two", names("?app=two&role=any"), "boss")
	want(t, "by role", names("?role="+editor), "lina")
	want(t, "by role in the other app", names("?app=two&role="+editor), "")

	// From a cell to the page of one person in one app, and back.
	r := b.get(one + "/people/" + id(omar) + "?next=/admin/access?role=none%26page=1")
	want(t, "person without access", r.StatusCode, 200)
	want(t, "way back", strings.Contains(html.UnescapeString(r.body), `name="next" value="/admin/access?role=none&page=1"`), true)
	want(t, "saved", b.post(one+"/people/"+id(omar), "role", viewer, "app_admin", "1", "next", "/admin/access?role=none").loc, auth+"/admin/access?ok=saved&role=none")
	g, _ := e.st.Grant(omar.ID, "one")
	want(t, "app admin and role", g.Admin && len(g.RoleIDs) == 1, true)
	for _, bad := range []string{"https://evil.example/admin/", "//evil.example", "/logout", "/admin/../login", `/admin/\evil`} {
		want(t, "back to "+bad, b.post(one+"/people/"+id(omar), "role", viewer, "next", bad).loc, one+"/people?ok=saved")
	}
	g, _ = e.st.Grant(omar.ID, "one")
	want(t, "no longer app admin", g.Admin, false)

	// Several people at once, all or none.
	two := auth + "/admin/apps/two/people"
	want(t, "offers users without access", strings.Contains(b.get(two+"/add").body, `value="omar"`), true)
	want(t, "one name is wrong", b.post(two, "username", "lina, nobody", "role", viewer).StatusCode, 404)
	g, _ = e.st.Grant(lina.ID, "two")
	want(t, "nobody added", len(g.RoleIDs), 0)
	want(t, "no name", b.post(two, "username", " ", "role", viewer).StatusCode, 422)
	want(t, "ticked and typed", b.post(two, "username", "lina", "username", "omar;", "role", viewer).StatusCode, 303)
	for _, u := range []*store.User{lina, omar} {
		g, _ = e.st.Grant(u.ID, "two")
		want(t, u.Username+" added", len(g.RoleIDs), 1)
	}

	// A new user with access from the start.
	want(t, "created", b.post(auth+"/admin/users", "username", "zoe", "app", "one", "app", "two", "role", "one:"+editor).StatusCode, 200)
	zoe, err := e.st.UserByName("zoe")
	if err != nil {
		t.Fatal(err)
	}
	a1, _ := e.st.Access(zoe.ID, "one")
	a2, _ := e.st.Access(zoe.ID, "two")
	want(t, "only what was ticked", a1.Allowed() && !a2.Allowed(), true)
}

func TestOverviewCountsUsage(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	e.user("lina", false, "one:viewer")
	e.user("omar", false)
	b, l := e.browser(), e.browser()
	b.login("boss", goodPassword)
	l.login("lina", goodPassword)
	l.login("lina", "wrong")
	l.login("lina", goodPassword)
	l.open("one", "/")
	l.check("one", nil)
	l.open("two", "/") // refused, so not a visit
	u, err := e.st.AppUsage(14)
	if err != nil {
		t.Fatal(err)
	}
	want(t, "one person", u["one"].Week, 1)
	want(t, "today", u["one"].Daily[13], 1)
	want(t, "last", u["one"].Last, e.now.Unix())
	_, visited := u["two"]
	want(t, "refused app", visited, false)

	body := b.get(auth + "/admin").body
	for _, s := range []string{"Signed in: 3", "Failed: 1", "2 of 3 users", "1 user cannot open any app", "Only system admins can open two"} {
		want(t, "overview says "+s, strings.Contains(body, s), true)
	}
	want(t, "the user who needs access", strings.Contains(b.get(auth+"/admin/users?show=closed").body, "omar"), true)

	e.now = e.now.Add(8 * 24 * time.Hour)
	u, _ = e.st.AppUsage(14)
	want(t, "a week later", u["one"].Week, 0)
	want(t, "still in the chart", u["one"].Daily[5], 1)
	e.now = e.now.Add(90 * 24 * time.Hour)
	if err := e.st.Prune(); err != nil {
		t.Fatal(err)
	}
	u, _ = e.st.AppUsage(14)
	want(t, "forgotten", len(u), 0)
}

func TestLongListsHavePages(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	for i := range 60 {
		if _, err := e.st.CreateUser("user"+strconv.Itoa(100+i), "x", false, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	b := e.browser()
	b.login("boss", goodPassword)
	for page, text := range map[string]string{"1": "1 to 25 of 61", "3": "51 to 61 of 61", "99": "51 to 61 of 61", "-1": "1 to 25 of 61", "x": "1 to 25 of 61"} {
		want(t, "page "+page, strings.Contains(b.get(auth+"/admin/users?page="+page).body, text), true)
		want(t, "access page "+page, strings.Contains(b.get(auth+"/admin/access?page="+page).body, text), true)
	}
}

func TestLoginChart(t *testing.T) {
	for n, top := range map[int]int{0: 2, 1: 2, 3: 4, 9: 10, 11: 20, 45: 60, 100: 100, 101: 200} {
		want(t, "scale for "+strconv.Itoa(n), niceTop(n), top)
	}
	for _, d := range []store.Day{{OK: 7, Failed: 3}, {OK: 1, Failed: 1000}, {Failed: 5}, {}} {
		b := loginChart([]store.Day{d}).Bars[0]
		if b.FailedY < 0 || b.OKY < 0 || b.OKY+b.OKH > chartHeight {
			t.Errorf("%+v is outside the chart: %+v", d, b)
		}
	}
}

func TestAddAppToUser(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	lina := e.user("lina", false, "one:viewer")
	b := e.browser()
	b.login("boss", goodPassword)
	viewer, editor := e.roleID("", "viewer"), e.roleID("", "editor")
	page := auth + "/admin/users/" + strconv.FormatInt(lina.ID, 10)
	has := func(what, body, s string, exp bool) { t.Helper(); want(t, what, strings.Contains(body, s), exp) }

	body := b.get(page).body
	has("shows her app", body, `name="app" value="one"`, true)
	has("not the others", body, `name="app" value="two"`, false)
	body = b.get(page + "/add").body
	has("offers the other app", body, `name="pick" value="two"`, true)
	has("not the one she has", body, `name="pick" value="one"`, false)
	has("page behind is inert", body, "<header inert", true)
	has("search without a match", b.get(page+"/add?find=zzz").body, "No app matches", true)
	has("search picks a single match", b.get(page+"/add?find=TW").body, `value="two" checked`, true)

	want(t, "no app", b.post(page+"/add", "role", "two:"+viewer).StatusCode, 422)
	want(t, "unknown app", b.post(page+"/add", "pick", "nope", "role", "nope:"+viewer).StatusCode, 422)
	want(t, "role of an app that is not picked", b.post(page+"/add", "pick", "two", "role", "one:"+editor).StatusCode, 422)
	want(t, "added", b.post(page+"/add", "pick", "two", "role", "two:"+viewer, "role", "one:"+editor).loc, page+"?ok=saved")
	want(t, "same role and one more", b.post(page+"/add", "pick", "two", "role", "two:"+viewer, "role", "two:"+editor).StatusCode, 303)
	g, _ := e.st.Grant(lina.ID, "two")
	want(t, "both roles in two", len(g.RoleIDs), 2)
	g, _ = e.st.Grant(lina.ID, "one")
	want(t, "one is unchanged", len(g.RoleIDs) == 1 && strconv.FormatInt(g.RoleIDs[0], 10) == viewer, true)

	want(t, "removed", b.post(page+"/roles", "app", "one", "role", "one:"+editor, "app", "two", "role", "two:"+viewer, "drop", "two").StatusCode, 303)
	a1, _ := e.st.Access(lina.ID, "one")
	a2, _ := e.st.Access(lina.ID, "two")
	want(t, "only from two", strings.Join(a1.Roles(), " ")+"/"+strings.Join(a2.Roles(), " "), "viewer/")
}

func TestAddAppToNewUser(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	b := e.browser()
	b.login("boss", goodPassword)
	viewer, editor := e.roleID("", "viewer"), e.roleID("", "editor")
	page := auth + "/admin/users/new"

	want(t, "dialog keeps the name", strings.Contains(b.get(page+"?username=zoe&add=1").body, `type="hidden" name="username" value="zoe"`), true)
	want(t, "no role", b.get(page+"?username=zoe&done=1&pick=one").StatusCode, 422)
	r := b.get(page + "?username=zoe&done=1&pick=one&role=one:" + editor + "&role=two:" + viewer)
	want(t, "one app", strings.Contains(r.loc, "app=one") && !strings.Contains(r.loc, "two"), true)
	r = b.get(r.loc + "&done=1&pick=two&app_admin=two&role=two:" + viewer)
	body := b.get(r.loc).body
	for _, s := range []string{`name="username" value="zoe"`, `name="app" value="one"`, `name="app" value="two"`,
		`name="role" value="one:` + editor + `" checked`, `name="app_admin" value="two" checked`} {
		want(t, "form has "+s, strings.Contains(body, s), true)
	}
	r = b.get(r.loc + "&drop=two")
	want(t, "two removed", strings.Contains(r.loc, "app=one") && !strings.Contains(r.loc, "two"), true)
	if _, err := e.st.UserByName("zoe"); err == nil {
		t.Error("the user exists before the form was sent")
	}
}

func TestAddPeopleDialog(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	ada := e.user("ada", false, "one:*")
	lina := e.user("lina", false)
	e.user("omar", false)
	for i := range 40 {
		if _, err := e.st.CreateUser("user"+strconv.Itoa(100+i), "x", false, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	b, a := e.browser(), e.browser()
	b.login("boss", goodPassword)
	a.login("ada", goodPassword)
	viewer := e.roleID("", "viewer")
	add := auth + "/admin/apps/one/people/add"
	box := func(body, name string) bool {
		return strings.Contains(body, `type="checkbox" name="username" value="`+name+`"`)
	}

	body := b.get(add).body
	want(t, "a short list", strings.Count(body, `type="checkbox" name="username"`), pageSize)
	want(t, "not who has access", box(body, "ada"), false)
	body = b.get(add + "?find=user139&username=lina&role=" + viewer).body
	want(t, "finds and ticks a full name", strings.Contains(body, `value="user139" checked`), true)
	want(t, "keeps who was ticked", strings.Contains(body, `value="lina" checked`), true)
	want(t, "keeps the role", strings.Contains(body, `name="role" value="`+viewer+`" checked`), true)
	body = b.get(add + "?find=oma").body
	want(t, "part of a name", box(body, "omar") && !box(body, "lina") && !strings.Contains(body, `value="omar" checked`), true)

	people := auth + "/admin/apps/one/people"
	body = b.post(people, "username", "lina").body
	want(t, "error keeps the choice", strings.Contains(body, noRole) && strings.Contains(body, `value="lina" checked`), true)

	// App admins type names, see no accounts and appoint nobody.
	body = a.get(add + "?find=omar&username=lina").body
	want(t, "no accounts for app admins", strings.Contains(body, "omar") || strings.Contains(body, "user1") || strings.Contains(body, "app_admin"), false)
	want(t, "only app admin ticked", a.post(people, "username", "lina", "app_admin", "1").StatusCode, 422)
	want(t, "with a role", a.post(people, "username", "lina", "role", viewer, "app_admin", "1").StatusCode, 303)
	g, _ := e.st.Grant(lina.ID, "one")
	want(t, "is no app admin", g.Admin, false)
	want(t, "system admin appoints", b.post(people, "username", "lina", "app_admin", "1").StatusCode, 303)
	g, _ = e.st.Grant(lina.ID, "one")
	want(t, "is app admin and keeps the role", g.Admin && len(g.RoleIDs) == 1, true)
	want(t, "again by the app admin", a.post(people, "username", "lina ada", "role", viewer).StatusCode, 303)
	g, _ = e.st.Grant(ada.ID, "one")
	want(t, "app admin stays one", g.Admin, true)
}
