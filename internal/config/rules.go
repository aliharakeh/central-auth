package config

import (
	"cmp"
	"slices"
	"strings"
)

// Rule decides about requests below Path. It either needs one of Roles, or is
// Public. With Methods it counts only for those.
type Rule struct {
	Path    string   `json:"path"`
	Methods []string `json:"methods,omitempty"`
	Roles   []string `json:"roles,omitempty"`
	Public  bool     `json:"public,omitempty"`
}

// String writes a rule in one line: "GET,POST /reports app-guest". A public one
// has PUBLIC in place of the roles, which cannot be a role's name.
func (r Rule) String() string {
	who := strings.Join(r.Roles, ",")
	if r.Public {
		who = NeedPublic
	}
	return strings.TrimSpace(strings.Join(r.Methods, ",") + " " + r.Path + " " + who)
}

// ParseRule reads what String writes. Validate checks the result.
func ParseRule(line string) Rule {
	var r Rule
	words := strings.FieldsFunc(line, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' })
	for len(words) > 0 && !strings.HasPrefix(words[0], "/") {
		r.Methods, words = append(r.Methods, strings.ToUpper(words[0])), words[1:]
	}
	if len(words) == 0 {
		return Rule{Path: line} // refused as a path
	}
	r.Path, r.Roles = words[0], words[1:]
	if len(r.Roles) == 1 && r.Roles[0] == NeedPublic {
		r.Roles, r.Public = nil, true
	}
	return r
}

// Methods that a rule can name.
var Methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// What a Location needs in place of roles. Role names have no capitals.
const (
	NeedPublic = "PUBLIC" // no login
	NeedAny    = "ANY"    // any role in the app

	// adminOnly is store.AppAdmin, which stands for super admins too.
	adminOnly = "app-admin"
)

// Location is an NGINX location inside an app, and what it needs. Exact ones
// cover only Path itself, the others everything that starts with it.
type Location struct {
	Path  string
	Exact bool
	// Need is what "verify" understands: "" for any role in the app, or entries
	// separated by spaces, of which the first for the method counts:
	// "GET,HEAD:app-guest POST:PUBLIC app-admin". No entry, no access.
	Need string
}

// exact reports whether the rule covers only its very path.
func (r Rule) exact() bool {
	return r.Path == "/" || r.Public && !strings.HasSuffix(r.Path, "/")
}

// covers reports whether the rule counts for everything in a location. With
// strict, /a does not cover /ab.
func (r Rule) covers(l Location, strict bool) bool {
	if l.Exact && l.Path == r.Path {
		return true
	}
	if r.exact() {
		return false
	}
	p := r.Path
	if strict && !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return strings.HasPrefix(l.Path, p)
}

// Default is what paths without a rule need.
func (a App) Default() string {
	if a.DenyUnlisted {
		return adminOnly
	}
	return ""
}

// Home is what the home page needs.
func (a App) Home() string { return a.need(Location{Path: "/", Exact: true}) }

// Locations resolves the rules. The longest path with a rule for the method
// decides, and shorter ones decide about the methods it leaves open.
func (a App) Locations() []Location {
	var out []Location
	add := func(path string, exact bool, need string) {
		if !slices.ContainsFunc(out, func(l Location) bool { return l.Path == path && l.Exact == exact }) {
			out = append(out, Location{path, exact, need})
		}
	}
	for _, r := range a.Rules {
		slash := strings.HasSuffix(r.Path, "/")
		if r.exact() || a.DenyUnlisted && !slash {
			add(r.Path, true, a.need(Location{Path: r.Path, Exact: true}))
		}
		switch {
		case r.exact():
		case a.DenyUnlisted && !slash:
			add(r.Path+"/", false, a.need(Location{Path: r.Path + "/"}))
			add(r.Path, false, adminOnly) // /reports-old has no rule, although /reports has
		default:
			add(r.Path, false, a.need(Location{Path: r.Path}))
		}
	}
	return out
}

func (a App) need(l Location) string {
	rules := slices.DeleteFunc(slices.Clone(a.Rules), func(r Rule) bool { return !r.covers(l, a.DenyUnlisted) })
	slices.SortStableFunc(rules, func(x, y Rule) int {
		return cmp.Or(len(y.Path)-len(x.Path), min(len(y.Methods), 1)-min(len(x.Methods), 1))
	})
	var entries []string
	for _, r := range rules {
		who := strings.Join(r.Roles, ",")
		if r.Public {
			who = NeedPublic
		}
		if len(r.Methods) == 0 {
			return strings.Join(append(entries, who), " ")
		}
		methods := r.Methods
		if slices.Contains(methods, "GET") && !slices.Contains(methods, "HEAD") {
			// A rule for HEAD itself, at the same path, comes first.
			if !slices.ContainsFunc(rules, func(o Rule) bool { return o.Path == r.Path && slices.Contains(o.Methods, "HEAD") }) {
				methods = append(slices.Clone(methods), "HEAD")
			}
		}
		entries = append(entries, strings.Join(methods, ",")+":"+who)
	}
	if len(entries) == 0 {
		return a.Default()
	}
	return strings.Join(append(entries, cmp.Or(a.Default(), NeedAny)), " ")
}

// Needed returns the part of Location.Need that counts for a method. It is ""
// if nothing does, and then nobody may pass.
func Needed(need, method string) string {
	if need == "" {
		return NeedAny
	}
	for _, entry := range strings.Fields(need) {
		methods, who, ok := strings.Cut(entry, ":")
		if !ok {
			return entry
		}
		if slices.Contains(strings.Split(methods, ","), method) {
			return who
		}
	}
	return ""
}

// Who says in one word who may send a request, for people and for lists of
// expected results: "PUBLIC", "app-guest" for everyone in the app, "app-admin",
// "super-admin", or the extra roles that open it beside app admins. path is the
// one the app sees.
func (a App) Who(method, path string) string {
	need, found := a.Default(), Location{}
	for _, l := range a.Locations() {
		if l.Exact && l.Path == path {
			need = l.Need
			break
		}
		if !l.Exact && strings.HasPrefix(path, l.Path) && len(l.Path) > len(found.Path) {
			need, found = l.Need, l
		}
	}
	return WhoOf(Needed(need, method))
}

// WhoOf shortens the roles of a rule to those that matter.
func WhoOf(need string) string {
	roles := strings.Split(need, ",")
	switch {
	case need == NeedPublic:
		return need
	case need == NeedAny || slices.Contains(roles, "app-guest"):
		return "app-guest"
	}
	extra := slices.DeleteFunc(slices.Clone(roles), func(r string) bool { return r == "app-admin" || r == "super-admin" })
	switch {
	case len(extra) > 0:
		slices.Sort(extra)
		return strings.Join(slices.Compact(extra), ",")
	case slices.Contains(roles, "app-admin"):
		return "app-admin"
	}
	return "super-admin"
}

// ByMethod reports whether a rule depends on the method.
func (a App) ByMethod() bool {
	return slices.ContainsFunc(a.Rules, func(r Rule) bool { return len(r.Methods) > 0 })
}

// PublicRules are those that need no login.
func (a App) PublicRules() []Rule {
	return slices.DeleteFunc(slices.Clone(a.Rules), func(r Rule) bool { return !r.Public })
}

func (a App) checkRules(bad func(string, ...any)) {
	seen := map[string]bool{}
	for _, r := range a.Rules {
		if !pathRE.MatchString(r.Path) || strings.HasPrefix(r.Path, "/.auth") || strings.HasPrefix(r.Path, "/_central_auth") {
			bad("rules: invalid or reserved path %q", r.Path)
		}
		if r.Path == "/" && !r.Public && !a.DenyUnlisted {
			bad(`rules: "/" means the home page only, so it needs deny_unlisted. To protect everything, use deny_unlisted without a rule for "/"`)
		}
		methods := r.Methods
		if len(methods) == 0 {
			methods = []string{""}
		}
		for _, m := range methods {
			if m != "" && !slices.Contains(Methods, m) {
				bad("rules: %q has an unknown method %q, use %s", r.Path, m, strings.Join(Methods, ", "))
			}
			if seen[m+r.Path] {
				bad("rules: two rules for %q", strings.TrimSpace(m+" "+r.Path))
			}
			seen[m+r.Path] = true
		}
		if r.Public == (len(r.Roles) > 0) {
			bad("rules: %q needs at least one role, or to be public", r.Path)
		}
		for _, role := range r.Roles {
			if !NameRE.MatchString(role) {
				bad("rules: invalid role %q", role)
			}
		}
	}
}
