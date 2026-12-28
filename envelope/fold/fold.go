// Package fold merges the layers of an answer that apply, folds them with the settings of a run, and checks the result.
//
// It stands beside the package envelope, because it needs github.com/iRavenIO/aviary/go/policy.
package fold

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"golang.org/x/text/unicode/norm"
)

// Run says what is folded.
type Run struct {
	Place policy.Place
	// Agent is true for the run of an agent. Only such a run has the keys of an agent.
	Agent bool
	// Applied are the layers that envelope.Applying gave for this moment.
	Applied []envelope.Applied
	// Own are the documents of the place itself.
	Own []policy.Layer
	// Sent are the documents of the person. They can only make the run stricter.
	Sent []policy.Layer
	// Input has the levels. The level default has to say what the place does when nothing is written, for every key that a
	// policy can limit, such as the size of a machine: only what is written can be held to a limit.
	Input policy.Input
}

// Settings gives the settings of the run. Documents that cannot hold together are envelope.Conflict, and so is a result in
// which a limited key has no value or one outside a limit.
func Settings(r Run) (policy.Folded, error) {
	if r.Place != policy.Mac && r.Place != policy.Cluster {
		return policy.Folded{}, errors.New("fold: the place of the run is not given")
	}
	var layers []policy.Layer
	for _, l := range r.Applied {
		p, err := policy.Read(l.Bytes)
		if err != nil {
			return policy.Folded{}, fmt.Errorf("%w: %q: %w", envelope.LayerUnreadable, l.ID, err)
		}
		layers = append(layers, policy.Layer{Source: l.Source, Policy: p})
	}
	for _, l := range r.Own {
		l.Sent = false
		layers = append(layers, l)
	}
	for _, l := range r.Sent {
		l.Sent = true
		layers = append(layers, l)
	}
	merged, err := policy.MergeLayers(layers...)
	var conflict *policy.ConflictError
	if errors.As(err, &conflict) {
		return policy.Folded{}, fmt.Errorf("%w: %w", envelope.Conflict, err)
	}
	if err != nil {
		return policy.Folded{}, err
	}
	out, err := policy.Fold(merged, r.Input)
	if err != nil {
		return policy.Folded{}, err
	}
	for _, l := range merged.Layers() {
		if err := r.check(l, out.Tree); err != nil {
			return policy.Folded{}, err
		}
	}
	return out, nil
}

// check holds the settings to the limits of one document.
func (r Run) check(l policy.Layer, tree policy.Value) error {
	limits := l.Policy.Limits()
	own := map[string]bool{}
	for _, limit := range limits {
		own[norm.NFD.String(limit.Key())] = true
	}
	for _, limit := range limits {
		key, ok := row(limit.Key())
		if !ok || !key.AppliesIn(r.Place) || key.Part == policy.PartAgent && !r.Agent {
			continue
		}
		name := norm.NFD.String(limit.Key())
		values := find(tree, "", name)
		if len(values) == 0 {
			values = []found{{key: name}}
		}
		for _, f := range values {
			// Beside a limit with a star, the document can have one for a single name. That one holds for the name.
			if f.key != name && own[f.key] {
				continue
			}
			v := f.value
			if v.Kind() == policy.Absent {
				if absentHolds(key, limit) {
					continue
				}
				return fmt.Errorf("%w: %s has a limit in %s (policy %s) and no value", envelope.Conflict, limit.Key(), l.Source, l.Policy.ID())
			}
			if !inside(limit, v) {
				return fmt.Errorf("%w: %s is outside the limit in %s (policy %s)", envelope.Conflict, limit.Key(), l.Source, l.Policy.ID())
			}
		}
	}
	return nil
}

func inside(limit policy.Limit, v policy.Value) bool {
	if _, ok := limit.Patterns(); !ok || v.Kind() != policy.List {
		return limit.Allows(v)
	}
	return !slices.ContainsFunc(v.Items(), func(entry policy.Value) bool { return !limit.AllowsEntry(entry) })
}

// absentHolds says whether a key without a value keeps a limit: its built-in value does, or nothing is stricter than that,
// or it is a list without an entry.
func absentHolds(key policy.Key, limit policy.Limit) bool {
	if key.Unwritten.Kind() == policy.Absent {
		_, isList := limit.Patterns()
		return isList && key.Order == policy.OrderNone
	}
	strictest := len(key.Chains) > 0 && !slices.ContainsFunc(key.Chains, func(c []policy.Value) bool { return !c[0].Equal(key.Unwritten) })
	return strictest || inside(limit, key.Unwritten)
}

var keys = sync.OnceValue(policy.Keys)

// row finds the row of the key table for a key as a limit writes it.
func row(name string) (policy.Key, bool) {
	for _, k := range keys() {
		before, after, star := strings.Cut(k.Path, "*")
		if name == k.Path || star && len(name) > len(before)+len(after) && strings.HasPrefix(name, before) && strings.HasSuffix(name, after) {
			return k, true
		}
	}
	return policy.Key{}, false
}

type found struct {
	key   string
	value policy.Value
}

// find gives the values at a key below at. A star stands for every name, and there is an absent value where the rest is
// missing. A name in the settings may hold dots. Names are compared as the merge does it, under canonical equivalence of
// Unicode, so key is in Normalization Form D, and so are the keys that come out.
func find(v policy.Value, at, key string) []found {
	if key == "" {
		return []found{{strings.TrimSuffix(at, "."), v}}
	}
	var out []found
	for _, m := range v.Members() {
		name := norm.NFD.String(m.Name)
		rest, ok := strings.CutPrefix(key+".", name+".")
		if star, isStar := strings.CutPrefix(key+".", "*."); isStar {
			rest, ok = star, true
		}
		if !ok {
			continue
		}
		rest = strings.TrimSuffix(rest, ".")
		below := find(m.Value, at+name+".", rest)
		if len(below) == 0 {
			below = []found{{key: at + name + "." + rest}}
		}
		out = append(out, below...)
	}
	return out
}
