package check

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/domain"
)

// SetConflict is a set of groups that people have, and the first key on which its documents cannot hold together.
type SetConflict struct {
	Groups []string `json:"groups"`
	// Count is the number of fetches on the last day the set was seen.
	Count     int64    `json:"count_day"`
	Key       string   `json:"key"`
	Documents [2]Other `json:"documents"`
}

// InSets merges a document of a scope, in each set of groups that holds the scope, with all live documents of that set. It gives
// the sets in which the document is the reason for a conflict. One that is there without it as well is left out, unless the
// document has a part in it.
func InSets(scope string, p *policy.Policy, live []Document, seen []domain.SeenSet) ([]SetConflict, error) {
	var others []Document
	for _, d := range live {
		if d.Scope != scope && !d.Gone && !same(d.ID, p.ID()) {
			others = append(others, d)
		}
	}
	next := Document{Scope: scope, ID: p.ID(), Version: p.Version(), Policy: p}
	known := map[string]*policy.Conflict{}
	out := []SetConflict{}
	for _, s := range seen {
		with := Of(others, s.Groups)
		name := nameOf(with)
		first, done := known[name]
		if !done {
			var err error
			if first, err = caused(next, with); err != nil {
				return nil, err
			}
			known[name] = first
		}
		if first != nil {
			out = append(out, SetConflict{s.Groups, s.Count, first.Path.String(), [2]Other{otherOf(first.Between[0]), otherOf(first.Between[1])}})
		}
	}
	return out, nil
}

// caused gives the first conflict of some documents that is not there without next.
func caused(next Document, with []Document) (*policy.Conflict, error) {
	all, err := together(append(slices.Clone(with), next))
	if err != nil || len(all) == 0 {
		return nil, err
	}
	before, err := together(with)
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		own := func(l policy.Layer) bool { return scopeOf(l) == next.Scope }
		if own(c.Between[0]) || own(c.Between[1]) || !slices.ContainsFunc(before, func(b policy.Conflict) bool { return b.Path.String() == c.Path.String() }) {
			return &c, nil
		}
	}
	return nil, nil
}

// Of gives the documents that somebody in these groups has: theirs and the installation's.
func Of(all []Document, groups []string) []Document {
	var out []Document
	for _, d := range all {
		if !d.Gone && (d.Scope == domain.Installation || slices.Contains(groups, d.Scope)) {
			out = append(out, d)
		}
	}
	return out
}

func nameOf(all []Document) string {
	var out strings.Builder
	for _, d := range all {
		out.WriteString(d.Scope + " ")
	}
	return out.String()
}

// together gives the conflicts of documents that are merged as in an answer.
func together(all []Document) ([]policy.Conflict, error) {
	all = slices.Clone(all)
	slices.SortFunc(all, func(a, b Document) int {
		if first := a.Scope == domain.Installation; first != (b.Scope == domain.Installation) {
			if first {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Scope, b.Scope)
	})
	var layers []policy.Layer
	for _, d := range all {
		layers = append(layers, policy.Layer{Source: source(d.Scope), Policy: d.Policy})
	}
	_, err := policy.MergeLayers(layers...)
	var conflict *policy.ConflictError
	if errors.As(err, &conflict) {
		return conflict.Conflicts, nil
	}
	return nil, err
}

func scopeOf(l policy.Layer) string { return strings.TrimPrefix(l.Source, envelope.GroupSource) }

func otherOf(l policy.Layer) Other { return Other{scopeOf(l), l.Policy.ID(), l.Policy.Version()} }

// Together gives the first conflict of some live documents, and nil when they hold together.
func Together(all []Document) (*domain.Conflict, error) {
	found, err := together(all)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	out := &domain.Conflict{Key: found[0].Path.String()}
	for i, l := range found[0].Between {
		out.Documents[i] = domain.Party{Scope: scopeOf(l), ID: l.Policy.ID(), Version: l.Policy.Version()}
		for _, d := range all {
			if d.Scope == scopeOf(l) {
				out.Documents[i].Actor = d.Actor
			}
		}
	}
	return out, nil
}

// InPairs gives the first conflict of each two live documents that conflict.
func InPairs(live []Document) ([]domain.Conflict, error) {
	var out []domain.Conflict
	for i, a := range live {
		for _, b := range live[i+1:] {
			// Two documents with one id are not merged. SameID finds them.
			if a.Gone || b.Gone || same(a.ID, b.ID) {
				continue
			}
			c, err := Together([]Document{a, b})
			if err != nil {
				return nil, err
			}
			if c != nil {
				out = append(out, *c)
			}
		}
	}
	return out, nil
}
