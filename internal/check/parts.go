// Package check says what a document changes before it holds for anybody: with which live document it conflicts, and what it
// does to each key.
package check

import (
	"slices"
	"strings"
	"sync"

	"github.com/iRavenIO/aviary/go/policy"
	"golang.org/x/text/unicode/norm"
)

// The parts of a document.
const (
	Force    = "force"
	Defaults = "defaults"
	Allow    = "allow"
)

// Setting is a key with its value, in force or in defaults.
type Setting struct {
	Key   string
	Value policy.Value
	// Row is the row of the key table. It has no order for a name that the table does not have.
	Row policy.Key
}

// Parts are the keys of a document, each part in the order of the document.
type Parts struct {
	Force, Defaults []Setting
	Limits          []policy.Limit
}

// PartsOf gives the keys that a policy writes itself.
func PartsOf(p *policy.Policy) Parts {
	return Parts{settingsOf(p.Force()), settingsOf(p.Defaults()), p.Limits()}
}

// nothing is a document without a key.
var nothing = sync.OnceValues(func() (*policy.Policy, error) {
	return policy.Read([]byte("schema: 1\nkind: Policy\nid: nothing\nversion: 1\n"))
})

// Meant gives the keys as a merge takes them: with those that a profile sets. The merge itself is asked, by giving it the
// document with one that says nothing.
func Meant(p *policy.Policy) (Parts, error) {
	empty, err := nothing()
	if err != nil {
		return Parts{}, err
	}
	if same(p.ID(), empty.ID()) {
		// Two documents with one id are not merged, the newer one is taken alone.
		if empty, err = policy.Read([]byte("schema: 1\nkind: Policy\nid: nothing-else\nversion: 1\n")); err != nil {
			return Parts{}, err
		}
	}
	merged, err := policy.MergeLayers(policy.Layer{Policy: p}, policy.Layer{Policy: empty})
	if err != nil {
		return Parts{}, err
	}
	return PartsOf(merged), nil
}

// same compares two names as the merge does, under canonical equivalence of Unicode.
func same(a, b string) bool { return norm.NFD.String(a) == norm.NFD.String(b) }

// rows is the key table by path, with the paths that have a star apart.
var rows = sync.OnceValues(func() (exact map[string]policy.Key, stars []policy.Key) {
	exact = map[string]policy.Key{}
	for _, k := range policy.Keys() {
		if strings.Contains(k.Path, "*") {
			stars = append(stars, k)
		} else {
			exact[k.Path] = k
		}
	}
	return exact, stars
})

func rowOf(names []string) (policy.Key, bool) {
	exact, stars := rows()
	if k, ok := exact[strings.Join(names, ".")]; ok {
		return k, true
	}
	for _, k := range stars {
		if slices.EqualFunc(strings.Split(k.Path, "."), names, func(step, name string) bool { return step == "*" || step == name }) {
			return k, true
		}
	}
	return policy.Key{}, false
}

const environment = "run.env"

func settingsOf(section policy.Value) (out []Setting) {
	var down func(names []string, v policy.Value)
	down = func(names []string, v policy.Value) {
		row, isKey := rowOf(names)
		if isKey && row.Path != environment || v.Kind() != policy.Map {
			out = append(out, Setting{policy.KeyPath(names...).String(), v, row})
			return
		}
		for _, m := range v.Members() {
			below := append(slices.Clone(names), m.Name)
			if isKey {
				// Each variable is a key of its own, as in the merge.
				out = append(out, Setting{policy.KeyPath(below...).String(), m.Value, row})
				continue
			}
			down(below, m.Value)
		}
	}
	for _, m := range section.Members() {
		down([]string{m.Name}, m.Value)
	}
	return out
}

// SettingOf gives the setting of a key.
func SettingOf(all []Setting, key string) (Setting, bool) {
	i := slices.IndexFunc(all, func(s Setting) bool { return same(s.Key, key) })
	if i < 0 {
		return Setting{}, false
	}
	return all[i], true
}

// written gives the limit that is written for exactly this key.
func written(all []policy.Limit, key string) (policy.Limit, bool) {
	i := slices.IndexFunc(all, func(l policy.Limit) bool { return same(l.Key(), key) })
	if i < 0 {
		return policy.Limit{}, false
	}
	return all[i], true
}

// LimitFor gives the limit that holds for a key: the one of the key itself, or else the first one with a star that covers it.
func LimitFor(all []policy.Limit, key string) (policy.Limit, bool) {
	if l, ok := written(all, key); ok {
		return l, true
	}
	i := slices.IndexFunc(all, func(l policy.Limit) bool {
		before, after, star := strings.Cut(norm.NFD.String(l.Key()), "*")
		name := norm.NFD.String(key)
		return star && len(name) > len(before)+len(after) && strings.HasPrefix(name, before) && strings.HasSuffix(name, after)
	})
	if i < 0 {
		return policy.Limit{}, false
	}
	return all[i], true
}

// Outside tells whether a setting breaks the limit that holds for its key.
func Outside(all []policy.Limit, s Setting) bool {
	key := s.Key
	if s.Row.Path == environment {
		// One limit holds for all variables.
		key = environment
	}
	l, found := LimitFor(all, key)
	if !found {
		return false
	}
	if _, patterns := l.Patterns(); patterns && s.Value.Kind() == policy.List {
		return slices.ContainsFunc(s.Value.Items(), func(entry policy.Value) bool { return !l.AllowsEntry(entry) })
	}
	return !l.Allows(s.Value)
}
