package check

import (
	"slices"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/internal/parsed"
)

// What a new version does to a key.
const (
	Stricter = "stricter"
	Looser   = "looser"
	New      = "new"
	Gone     = "gone"
	// Changed is for two values of which none is known to be the stricter one.
	Changed = "changed"
)

// Change is a key that the new version writes in another way than the live one.
type Change struct {
	Key    string `json:"key"`
	Part   string `json:"part"`
	Change string `json:"change"`
}

// BlockPart is the part of a change that is about a whole block. Its key is the id of the block.
const BlockPart = "block"

// BlockChanges compares the blocks of a new version with those of the live one. A block that goes loosens.
func BlockChanges(live, next []parsed.Block) ([]Change, error) {
	out := []Change{}
	find := func(all []parsed.Block, id string) int {
		return slices.IndexFunc(all, func(b parsed.Block) bool { return same(b.Policy.ID(), id) })
	}
	for _, b := range next {
		i := find(live, b.Policy.ID())
		if i < 0 {
			out = append(out, Change{b.Policy.ID(), BlockPart, New})
			continue
		}
		keys, err := Changes(live[i].Policy, b.Policy)
		if err != nil {
			return nil, err
		}
		if len(keys) > 0 || string(live[i].When) != string(b.When) {
			out = append(out, Change{b.Policy.ID(), BlockPart, Changed})
		}
	}
	for _, b := range live {
		if find(next, b.Policy.ID()) < 0 {
			out = append(out, Change{b.Policy.ID(), BlockPart, Gone})
		}
	}
	return out, nil
}

// Changes compares a new version with the live one, which is nil for a first version. A profile counts with the keys that
// it sets.
func Changes(live, next *policy.Policy) ([]Change, error) {
	var was, is Parts
	var err error
	if live != nil {
		if was, err = Meant(live); err != nil {
			return nil, err
		}
	}
	if is, err = Meant(next); err != nil {
		return nil, err
	}
	out := settings(Force, was.Force, is.Force)
	out = append(out, settings(Defaults, was.Defaults, is.Defaults)...)
	return append(out, limits(was.Limits, is.Limits)...), nil
}

func settings(part string, was, is []Setting) []Change {
	out := []Change{}
	for _, s := range is {
		before, found := SettingOf(was, s.Key)
		switch {
		case !found:
			out = append(out, Change{s.Key, part, New})
		case !before.Value.Equal(s.Value):
			out = append(out, Change{s.Key, part, between(s.Row, before.Value, s.Value)})
		}
	}
	for _, s := range was {
		if _, found := SettingOf(is, s.Key); !found {
			out = append(out, Change{s.Key, part, Gone})
		}
	}
	return out
}

// between asks go/policy which of two values is the stricter one. A list that is stricter than another one comes back
// unchanged from the merge of the two.
func between(row policy.Key, was, is policy.Value) string {
	first, known := row.Stricter(is, was)
	second, _ := row.Stricter(was, is)
	switch tighter, looser := known && first.Equal(is), known && second.Equal(was); {
	case tighter && !looser:
		return Stricter
	case looser && !tighter:
		return Looser
	}
	return Changed
}

func limits(was, is []policy.Limit) (out []Change) {
	for _, l := range is {
		before, found := written(was, l.Key())
		if !found {
			out = append(out, Change{l.Key(), Allow, New})
			continue
		}
		switch tighter, looser := narrower(l, before), narrower(before, l); {
		case tighter && looser:
			// The first value stands in for a refused one, so another first value is a change.
			if !sameFirst(before, l) {
				out = append(out, Change{l.Key(), Allow, Changed})
			}
		case tighter:
			out = append(out, Change{l.Key(), Allow, Stricter})
		case looser:
			out = append(out, Change{l.Key(), Allow, Looser})
		default:
			out = append(out, Change{l.Key(), Allow, Changed})
		}
	}
	for _, l := range was {
		if _, found := written(is, l.Key()); !found {
			out = append(out, Change{l.Key(), Allow, Gone})
		}
	}
	return out
}

func sameFirst(a, b policy.Limit) bool {
	one, _ := a.Values()
	other, _ := b.Values()
	return len(one) == 0 || len(other) == 0 || one[0].Equal(other[0])
}

// narrower tells whether b allows everything that a allows. A merge of two limits keeps what both allow, so the narrower
// one is the stricter one, whatever order the values have. Patterns are compared as texts: whether one covers another is
// not looked at, so false can also mean that nobody knows.
func narrower(a, b policy.Limit) bool {
	if values, ok := a.Values(); ok {
		return !slices.ContainsFunc(values, func(v policy.Value) bool { return !b.Allows(v) })
	}
	if patterns, ok := a.Patterns(); ok {
		others, ok := b.Patterns()
		return ok && !slices.ContainsFunc(patterns, func(p string) bool {
			return !slices.ContainsFunc(others, func(o string) bool { return same(p, o) })
		})
	}
	low, high, _ := a.Range()
	least, most, ok := b.Range()
	return ok && (least == nil || low != nil && *low >= *least) && (most == nil || high != nil && *high <= *most)
}

// SameLimit tells whether two limits allow the same.
func SameLimit(a, b policy.Limit) bool { return narrower(a, b) && narrower(b, a) }
