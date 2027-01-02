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

// InSets merges a document, in each set of groups that holds its scope, with all live documents of that set. It gives
// the sets in which the document is the reason for a conflict. One that is there without it as well is left out, unless the
// document has a part in it.
func InSets(next Document, live []Document, seen []domain.SeenSet) ([]SetConflict, error) {
	var others []Document
	for _, d := range live {
		if _, one := next.shares(d); d.Scope != next.Scope && !d.Gone && !one {
			others = append(others, d)
		}
	}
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

// together gives the conflicts of documents that are merged as in an answer. A block may apply at any time, so all of them count.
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
		for _, b := range d.Blocks {
			layers = append(layers, policy.Layer{Source: source(d.Scope), Policy: b.Policy})
		}
	}
	_, err := policy.MergeLayers(layers...)
	return Causes(layers, err)
}

// Causes gives the conflicts that a merge of these layers ended in, or the error when it is another one. A merge names the base
// of a scope also where a block made the limit narrow. So with blocks each conflict is looked for again: the first party is the
// layer that brings it, and the second one the layer that it takes beside that one.
func Causes(layers []policy.Layer, err error) ([]policy.Conflict, error) {
	var conflict *policy.ConflictError
	if !errors.As(err, &conflict) {
		return nil, err
	}
	scopes := map[string]bool{}
	for _, l := range layers {
		scopes[l.Source] = true
	}
	if len(scopes) == len(layers) {
		return conflict.Conflicts, nil
	}
	out := slices.Clone(conflict.Conflicts)
	for i, c := range out {
		last := brings(layers, c.Path)
		if last < 0 {
			continue
		}
		// The other layers of its own scope come first, so a conflict inside one document is not laid on another.
		one := layers[last]
		rest := slices.Delete(slices.Clone(layers), last, last+1)
		slices.SortStableFunc(rest, func(a, b policy.Layer) int {
			return cmp.Compare(btoi(a.Source != one.Source), btoi(b.Source != one.Source))
		})
		if second := brings(append([]policy.Layer{one}, rest...), c.Path); second > 0 {
			out[i].Between = [2]policy.Layer{rest[second-1], one}
		}
	}
	return out, nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// brings gives the first layer with which the layers up to it conflict on a key, or -1.
func brings(layers []policy.Layer, key policy.Path) int {
	for i := range layers {
		_, err := policy.MergeLayers(layers[:i+1]...)
		var conflict *policy.ConflictError
		if errors.As(err, &conflict) && slices.ContainsFunc(conflict.Conflicts, func(c policy.Conflict) bool { return c.Path.String() == key.String() }) {
			return i
		}
	}
	return -1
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
			if _, one := a.shares(b); a.Gone || b.Gone || one {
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
