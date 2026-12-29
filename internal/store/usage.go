package store

import (
	"database/sql"
	"sync"
)

// What the dashboard counts and compares. Nothing here decides about access.

const (
	day         = 86400
	visitEvery  = 5 * 60   // seconds between two writes for one user and app
	visitsSince = 90 * day // how long visits are kept
)

type visitKey struct {
	user int64
	app  string
}

// visitLog remembers what was written, because verify runs on every request.
type visitLog struct {
	mu   sync.Mutex
	last map[visitKey]int64
}

// Visit notes that a user opened an app today.
func (s *Store) Visit(userID int64, app string) error {
	k, now := visitKey{userID, app}, s.now()
	s.visits.mu.Lock()
	last, seen := s.visits.last[k]
	s.visits.mu.Unlock()
	if seen && now-last < visitEvery && now/day == last/day {
		return nil
	}
	if _, err := s.db.Exec(`INSERT INTO visits(day,app,user_id,last_at) VALUES(?,?,?,?)
		ON CONFLICT DO UPDATE SET last_at=excluded.last_at`, now/day, app, userID, now); err != nil {
		return err
	}
	s.visits.mu.Lock()
	s.visits.last[k] = now
	s.visits.mu.Unlock()
	return nil
}

// Usage says how much one app is used.
type Usage struct {
	Daily []int // different users per day, today last
	Week  int   // different users in the last 7 days
	Last  int64 // last visit, 0 if none is known
}

// AppUsage returns the usage of every app that was visited, for some days.
func (s *Store) AppUsage(days int) (map[string]Usage, error) {
	today := s.now() / day
	type row struct {
		app  string
		week int
		last int64
	}
	rows, err := query(s, func(r *sql.Rows, v *row) error { return r.Scan(&v.app, &v.week, &v.last) },
		`SELECT app,count(DISTINCT CASE WHEN day>? THEN user_id END),max(last_at) FROM visits GROUP BY app`, today-7)
	if err != nil {
		return nil, err
	}
	out := map[string]Usage{}
	for _, v := range rows {
		out[v.app] = Usage{Daily: make([]int, days), Week: v.week, Last: v.last}
	}
	type count struct {
		app    string
		day, n int64
	}
	counts, err := query(s, func(r *sql.Rows, v *count) error { return r.Scan(&v.app, &v.day, &v.n) },
		`SELECT app,day,count(*) FROM visits WHERE day>? AND day<=? GROUP BY app,day`, today-int64(days), today)
	for _, c := range counts {
		out[c.app].Daily[int64(days)-1-(today-c.day)] = int(c.n)
	}
	return out, err
}

// LastVisits returns when a user last opened each app.
func (s *Store) LastVisits(userID int64) (map[string]int64, error) {
	return lookup[string](s, `SELECT app,max(last_at) FROM visits WHERE user_id=? GROUP BY app`, userID)
}

// LastLogins returns when each user last signed in, by user ID. The audit log
// knows names only, so an earlier account of the same name does not count.
func (s *Store) LastLogins() (map[int64]int64, error) {
	return lookup[int64](s, `SELECT u.id,max(a.at) FROM audit a JOIN users u ON u.username=a.target
		WHERE a.event='login' AND a.at>=u.created_at GROUP BY u.id`)
}

func lookup[K comparable](s *Store, q string, args ...any) (map[K]int64, error) {
	type row struct {
		k K
		v int64
	}
	rows, err := query(s, func(r *sql.Rows, v *row) error { return r.Scan(&v.k, &v.v) }, q, args...)
	out := map[K]int64{}
	for _, v := range rows {
		out[v.k] = v.v
	}
	return out, err
}

// Day counts the logins of one day, which starts at midnight UTC.
type Day struct {
	Start      int64
	OK, Failed int
}

// Logins returns the last days, today last.
func (s *Store) Logins(days int) ([]Day, error) {
	first := s.now()/day - int64(days) + 1
	out := make([]Day, days)
	for i := range out {
		out[i].Start = (first + int64(i)) * day
	}
	type row struct {
		day        int64
		ok, failed int
	}
	rows, err := query(s, func(r *sql.Rows, v *row) error { return r.Scan(&v.day, &v.ok, &v.failed) },
		`SELECT at/86400,sum(event='login'),sum(event='login_failed') FROM audit WHERE at>=? GROUP BY 1`, first*day)
	for _, v := range rows {
		if i := v.day - first; i < int64(days) {
			out[i].OK, out[i].Failed = v.ok, v.failed
		}
	}
	return out, err
}

// Grants returns what everyone has in single apps, by user and app.
func (s *Store) Grants() (map[int64]map[string]Grant, error) {
	type row struct {
		user             int64
		app, role, extra string
	}
	rows, err := query(s, func(r *sql.Rows, v *row) error { return r.Scan(&v.user, &v.app, &v.role, &v.extra) },
		`SELECT a.user_id,a.app,a.role,coalesce(e.name,'') FROM app_roles a
		LEFT JOIN extra_grants e ON e.user_id=a.user_id AND e.app=a.app ORDER BY e.name`)
	out := map[int64]map[string]Grant{}
	for _, v := range rows {
		if out[v.user] == nil {
			out[v.user] = map[string]Grant{}
		}
		g := out[v.user][v.app]
		g.Role = v.role
		if v.extra != "" {
			g.Extra = append(g.Extra, v.extra)
		}
		out[v.user][v.app] = g
	}
	return out, err
}
