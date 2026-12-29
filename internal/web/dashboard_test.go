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
	lina, omar := e.user("lina", false, "one:app-guest"), e.user("omar", false)
	b := e.browser()
	b.login("boss", goodPassword)
	id := func(u *store.User) string { return strconv.FormatInt(u.ID, 10) }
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
	want(t, "by role", names("?role=app-guest"), "lina")
	want(t, "super admins", names("?role=super-admin"), "boss")
	want(t, "by role in the other app", names("?app=two&role=app-guest"), "")

	// From a cell to the page of one person in one app, and back.
	r := b.get(one + "/people/" + id(omar) + "?next=/admin/access?role=none%26page=1")
	want(t, "person without access", r.StatusCode, 200)
	want(t, "way back", strings.Contains(html.UnescapeString(r.body), `name="next" value="/admin/access?role=none&page=1"`), true)
	want(t, "saved", b.post(one+"/people/"+id(omar), "role", "app-admin", "next", "/admin/access?role=none").loc, auth+"/admin/access?ok=saved&role=none")
	want(t, "app admin", e.roles(omar, "one"), "app-admin")
	for _, bad := range []string{"https://evil.example/admin/", "//evil.example", "/logout", "/admin/../login", `/admin/\evil`} {
		want(t, "back to "+bad, b.post(one+"/people/"+id(omar), "role", "app-guest", "next", bad).loc, one+"/people?ok=saved")
	}
	want(t, "no longer app admin", e.roles(omar, "one"), "app-guest")

	// Several people at once, all or none.
	two := auth + "/admin/apps/two/people"
	want(t, "offers users without access", strings.Contains(b.get(two+"/add").body, `value="omar"`), true)
	want(t, "one name is wrong", b.post(two, "username", "lina, nobody", "role", "app-guest").StatusCode, 404)
	want(t, "nobody added", e.roles(lina, "two"), "")
	want(t, "no name", b.post(two, "username", " ").StatusCode, 422)
	want(t, "ticked and typed", b.post(two, "username", "lina", "username", "omar;", "role", "app-guest").StatusCode, 303)
	for _, u := range []*store.User{lina, omar} {
		want(t, u.Username+" added", e.roles(u, "two"), "app-guest")
	}

	// A new user with access from the start.
	want(t, "created", b.post(auth+"/admin/users", "username", "zoe", "app", "one", "app", "two", "role.one", "app-guest").StatusCode, 200)
	zoe, err := e.st.UserByName("zoe")
	if err != nil {
		t.Fatal(err)
	}
	want(t, "only what was chosen", e.roles(zoe, "one")+"/"+e.roles(zoe, "two"), "app-guest/")
	want(t, "a guest", b.post(auth+"/admin/users", "username", "gus", "role", "guest").StatusCode, 200)
	gus, _ := e.st.UserByName("gus")
	want(t, "in every app", e.roles(gus, "one")+"/"+e.roles(gus, "two"), "guest/guest")
	want(t, "unknown role", b.post(auth+"/admin/users", "username", "eve", "role", "editor").StatusCode, 422)
	want(t, "unknown role in an app", b.post(auth+"/admin/users", "username", "eve", "app", "one", "role.one", "editor").StatusCode, 422)
	if _, err := e.st.UserByName("eve"); err == nil {
		t.Error("a refused user was created")
	}
}

func TestOverviewCountsUsage(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	e.user("lina", false, "one:app-guest")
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
	for _, s := range []string{"Signed in: 3", "Failed: 1", "2 of 3 users", "1 user cannot open any app", "Only super admins can open two"} {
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
		if _, err := e.st.CreateUser("user"+strconv.Itoa(100+i), "x", "", time.Hour); err != nil {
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
	lina := e.user("lina", false, "one:app-guest")
	b := e.browser()
	b.login("boss", goodPassword)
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

	has("starts with guest", body, `name="role.two" value="app-guest" checked`, true)

	want(t, "no app", b.post(page+"/add", "role.two", "app-guest").StatusCode, 422)
	want(t, "unknown app", b.post(page+"/add", "pick", "nope", "role.nope", "app-guest").StatusCode, 422)
	want(t, "unknown role", b.post(page+"/add", "pick", "two", "role.two", "editor").StatusCode, 422)
	want(t, "added", b.post(page+"/add", "pick", "two", "role.two", "app-guest", "role.one", "app-admin").loc, page+"?ok=saved")
	want(t, "one is unchanged", e.roles(lina, "one")+"/"+e.roles(lina, "two"), "app-guest/app-guest")

	want(t, "removed", b.post(page+"/roles", "app", "one", "role.one", "app-admin", "app", "two", "role.two", "app-guest", "drop", "two").StatusCode, 303)
	want(t, "only from two", e.roles(lina, "one")+"/"+e.roles(lina, "two"), "app-guest/")
}

func TestAddAppToNewUser(t *testing.T) {
	e := setup(t)
	e.user("boss", true)
	b := e.browser()
	b.login("boss", goodPassword)
	page := auth + "/admin/users/new"

	want(t, "dialog keeps the name", strings.Contains(b.get(page+"?username=zoe&add=1").body, `type="hidden" name="username" value="zoe"`), true)
	want(t, "no app", b.get(page+"?username=zoe&done=1").StatusCode, 422)
	r := b.get(page + "?username=zoe&role=guest&done=1&pick=one&role.one=app-guest&role.two=app-guest")
	want(t, "one app", strings.Contains(r.loc, "app=one") && !strings.Contains(r.loc, "two"), true)
	r = b.get(r.loc + "&done=1&pick=two&role.two=app-admin")
	body := b.get(r.loc).body
	for _, s := range []string{`name="username" value="zoe"`, `name="app" value="one"`, `name="app" value="two"`,
		`name="role.one" value="app-guest" checked`, `name="role.two" value="app-admin" checked`, `name="role" value="guest" checked`} {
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
	ada := e.user("ada", false, "one:app-admin")
	lina := e.user("lina", false)
	e.user("omar", false)
	for i := range 40 {
		if _, err := e.st.CreateUser("user"+strconv.Itoa(100+i), "x", "", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	b, a := e.browser(), e.browser()
	b.login("boss", goodPassword)
	a.login("ada", goodPassword)
	add := auth + "/admin/apps/one/people/add"
	box := func(body, name string) bool {
		return strings.Contains(body, `type="checkbox" name="username" value="`+name+`"`)
	}

	body := b.get(add).body
	want(t, "a short list", strings.Count(body, `type="checkbox" name="username"`), pageSize)
	want(t, "not who has access", box(body, "ada"), false)
	body = b.get(add + "?find=user139&username=lina&role=app-admin").body
	want(t, "finds and ticks a full name", strings.Contains(body, `value="user139" checked`), true)
	want(t, "keeps who was ticked", strings.Contains(body, `value="lina" checked`), true)
	want(t, "keeps the role", strings.Contains(body, `name="role" value="app-admin" checked`), true)
	body = b.get(add + "?find=oma").body
	want(t, "part of a name", box(body, "omar") && !box(body, "lina") && !strings.Contains(body, `value="omar" checked`), true)

	people := auth + "/admin/apps/one/people"
	body = b.post(people, "username", "lina", "username", "nobody").body
	want(t, "error keeps the choice", strings.Contains(body, "nobody was added") && strings.Contains(body, `value="lina" checked`), true)

	// App admins type names, see no accounts and appoint nobody.
	body = a.get(add + "?find=omar&username=lina").body
	want(t, "no accounts for app admins", strings.Contains(body, "omar") || strings.Contains(body, "user1") || strings.Contains(body, `name="role" value="`), false)
	want(t, "not as app admin", a.post(people, "username", "lina", "role", "app-admin").StatusCode, 422)
	want(t, "as guest", a.post(people, "username", "lina").StatusCode, 303)
	want(t, "is guest", e.roles(lina, "one"), "app-guest")
	want(t, "super admin appoints", b.post(people, "username", "lina", "role", "app-admin").StatusCode, 303)
	want(t, "is app admin", e.roles(lina, "one"), "app-admin")
	want(t, "again by the app admin", a.post(people, "username", "lina ada").StatusCode, 303)
	want(t, "app admins stay", e.roles(ada, "one")+"/"+e.roles(lina, "one"), "app-admin/app-admin")

	// A guest of every app can still get a role here.
	gus := e.user("gus", false)
	e.st.SetRole(gus.ID, store.Guest)
	want(t, "offers guests", box(b.get(add+"?find=gu").body, "gus"), true)
}
