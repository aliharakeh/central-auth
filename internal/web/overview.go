package web

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"central-auth/internal/config"
	"central-auth/internal/store"
)

const chartDays, chartHeight = 14, 128 // pixels, h-32 in the template

// bar is one day of the login chart. The script-free page has fixed heights,
// so all positions are computed here.
type bar struct {
	store.Day
	Label          string
	OKY, OKH       int
	FailedY, FailH int
}

type chart struct {
	Bars             []bar
	Top, Half        int
	SumOK, SumFailed int
}

// niceTop is the end of the scale: an even, round number.
func niceTop(n int) int {
	for f := 1; ; f *= 10 {
		for _, step := range []int{2, 4, 6, 10} {
			if n <= step*f {
				return step * f
			}
		}
	}
}

func loginChart(days []store.Day) chart {
	var c chart
	high := 0
	for _, d := range days {
		high = max(high, d.OK+d.Failed)
		c.SumOK += d.OK
		c.SumFailed += d.Failed
	}
	c.Top = niceTop(high)
	c.Half = c.Top / 2
	size := func(n int) int {
		if n == 0 {
			return 0
		}
		return max(3, n*(chartHeight-2)/c.Top)
	}
	for _, d := range days {
		ok, failed := size(d.OK), size(d.Failed)
		b := bar{Day: d, Label: time.Unix(d.Start, 0).UTC().Format("Mon 2 Jan"), OKY: chartHeight - ok, OKH: ok, FailedY: chartHeight - ok - failed, FailH: failed}
		if ok > 0 && failed > 0 {
			b.FailedY -= 2
		}
		c.Bars = append(c.Bars, b)
	}
	return c
}

// spark is one day of the small chart next to an app.
type spark struct{ X, Y, H int }

func sparkline(daily []int) []spark {
	const height = 24
	high := 1
	for _, n := range daily {
		high = max(high, n)
	}
	out := make([]spark, len(daily))
	for i, n := range daily {
		h := 1
		if n > 0 {
			h = max(3, n*height/high)
		}
		out[i] = spark{i * 7, height - h, h}
	}
	return out
}

// appInfo is one app with its people and its usage.
type appInfo struct {
	App            config.App
	People, Given  int // who can open it, and without the system admins
	Percent, Roles int
	Usage          store.Usage
	Spark          []spark
}

func (s *Server) appInfos(d *directory) ([]appInfo, error) {
	usage, err := s.st.AppUsage(chartDays)
	active := 0
	for _, u := range d.users {
		if !u.Disabled {
			active++
		}
	}
	var out []appInfo
	for _, a := range d.apps {
		i := appInfo{App: a, Usage: usage[a.Key]}
		if i.Usage.Daily == nil {
			i.Usage.Daily = make([]int, chartDays)
		}
		i.People, i.Given = d.members(a)
		i.Percent = i.People * 100 / max(1, active)
		for _, role := range d.roles {
			if role.App == a.Key {
				i.Roles++
			}
		}
		i.Spark = sparkline(i.Usage.Daily)
		out = append(out, i)
	}
	return out, err
}

// todo is something an admin may want to look at.
type todo struct{ Tone, Text, Link, Action string }

func (s *Server) todos(d *directory, stats store.Stats, apps []appInfo) []todo {
	var out []todo
	add := func(n int, one, many, tone, link, action string) {
		if n == 1 {
			out = append(out, todo{tone, one, link, action})
		} else if n > 1 {
			out = append(out, todo{tone, fmt.Sprintf(many, n), link, action})
		}
	}
	if note := s.syncStatus(); note != nil {
		out = append(out, todo{"warn", "NGINX and the apps need a look", "/admin/apps", "Open apps"})
	}
	if len(d.apps) == 0 {
		out = append(out, todo{"info", "No app is protected yet", "/admin/apps/new", "Add an app"})
	}
	if stats.Failed() {
		out = append(out, todo{"bad", fmt.Sprintf("Failed logins went up: %d in 24 hours, %d the day before", stats.FailedToday, stats.FailedBefore), "/admin/audit?event=login_failed", "Look at them"})
	}
	var closed, expired int
	for _, u := range d.users {
		if u.Disabled {
			continue
		}
		if len(d.apps) > 0 && len(d.reach(u)) == 0 {
			closed++
		}
		if u.MustChange && u.TempExpires <= s.st.Now().Unix() {
			expired++
		}
	}
	add(closed, "1 user cannot open any app", "%d users cannot open any app", "warn", "/admin/users?show=closed", "Give access")
	add(expired, "1 temporary password ran out unused", "%d temporary passwords ran out unused", "warn", "/admin/users?show=expired", "Reset")
	for _, a := range apps {
		if a.Given == 0 {
			out = append(out, todo{"info", "Only system admins can open " + a.App.Name, "/admin/apps/" + a.App.Key + "/people/add", "Add people"})
		}
	}
	if stats.Admins == 1 && stats.Users > 1 {
		out = append(out, todo{"info", "There is only one system admin. A second one can help if a password is lost", "/admin/users", "Choose one"})
	}
	return out
}

func (s *Server) adminOverview(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	stats, err1 := s.st.Stats()
	days, err2 := s.st.Logins(chartDays)
	changes, err3 := s.st.AuditLog(store.AuditFilter{Changes: true, Limit: 6})
	failed, err4 := s.st.AuditLog(store.AuditFilter{Event: "login_failed", Limit: 6})
	d, err5 := s.directory()
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		s.internal(w, r, err)
		return
	}
	apps, err := s.appInfos(d)
	todos := s.todos(d, stats, apps)
	more := max(0, len(todos)-5)
	shown, pages := paginate(r, apps, 10)
	s.adminPage(w, r, sess, "admin_overview", "Overview", "overview", map[string]any{"Stats": stats, "Chart": loginChart(days),
		"Apps": shown, "AppCount": len(apps), "Pages": pages, "Changes": changes, "Failed": failed, "Todos": todos[:len(todos)-more], "More": todos[len(todos)-more:]}, err)
}
