package check

import (
	"slices"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/parsed"
)

// Document is a live document.
type Document struct {
	Scope, ID string
	Version   int64
	// Actor saved it last.
	Actor string
	// Gone says that the group of the scope was removed.
	Gone bool
	// Policy is what was read of it. It may be nil for a document that is gone, and for the one of the scope that is checked.
	Policy *policy.Policy
	// Blocks are those of the document, in their order.
	Blocks []parsed.Block
}

// names gives the ids of the base and of the blocks.
func (d Document) names() []string {
	out := []string{d.ID}
	for _, b := range d.Blocks {
		out = append(out, b.Policy.ID())
	}
	return out
}

// shares gives an id that both documents have.
func (d Document) shares(other Document) (string, bool) {
	for _, a := range d.names() {
		if slices.ContainsFunc(other.names(), func(b string) bool { return same(a, b) }) {
			return a, true
		}
	}
	return "", false
}

// Other names the live document on the other side of a conflict.
type Other struct {
	Scope   string `json:"scope"`
	ID      string `json:"id"`
	Version int64  `json:"version"`
}

// Conflict is a key on which the document and a live one cannot both hold.
type Conflict struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
	With   Other  `json:"with"`
	// Block is the id of the block of the document that conflicts. It is empty for its base.
	Block string `json:"block,omitempty"`
}

// Conflicts merges a document in a pair with each live document that a person can have together with it: those of every other
// scope whose group is there. All blocks count, as if each applied. It works in pairs: InSets finds what three documents only
// together cannot agree on. A document that conflicts with itself is not compared with the others.
func Conflicts(next Document, live []Document) ([]Conflict, error) {
	out, err := alone(next)
	if err != nil || len(out) > 0 {
		return out, err
	}
	if out, err = pair(next, Document{}); err != nil || len(out) > 0 {
		return out, err
	}
	out = []Conflict{}
	for _, d := range live {
		// Two documents with one id are not merged. SameID finds them.
		if _, one := next.shares(d); d.Scope == next.Scope || d.Gone || one {
			continue
		}
		all, err := pair(next, d)
		if err != nil {
			return nil, err
		}
		out = append(out, all...)
	}
	return out, nil
}

// alone finds where the base or a block forces a value that its own limit refuses. It can do so by a profile, which the reader of
// a policy does not judge, and then no run can start at a place.
func alone(next Document) (out []Conflict, err error) {
	one := func(p *policy.Policy, block string) error {
		meant, err := Meant(p)
		if err != nil {
			return err
		}
		for _, limit := range meant.Limits {
			s, forced := SettingOf(meant.Force, limit.Key())
			if forced && s.Value.Kind() != policy.List && !limit.Allows(s.Value) {
				out = append(out, Conflict{Key: Allow + "." + s.Key, Reason: "the document itself forces " + shown(s.Value) + ", which this limit refuses",
					With: Other{next.Scope, p.ID(), p.Version()}, Block: block})
			}
		}
		return nil
	}
	if next.Policy != nil {
		if err := one(next.Policy, ""); err != nil {
			return nil, err
		}
	}
	for _, b := range next.Blocks {
		if err := one(b.Policy, b.Policy.ID()); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// pair merges two documents, or one alone when the other has no policy. All blocks count.
func pair(next, d Document) ([]Conflict, error) {
	all := []Document{next}
	if d.Policy != nil {
		all = append(all, d)
	}
	found, err := together(all)
	if err != nil {
		return nil, err
	}
	var out []Conflict
	for _, c := range found {
		mine, other := c.Between[0], c.Between[1]
		if scopeOf(mine) != next.Scope || d.Policy == nil && same(mine.Policy.ID(), next.ID) {
			mine, other = other, mine
		}
		one := Conflict{Key: c.Path.String(), Reason: c.Reason, With: otherOf(other)}
		if id := mine.Policy.ID(); !same(id, next.ID) {
			one.Block = id
		}
		out = append(out, one)
	}
	return out, nil
}

// source names a scope as the layers of an answer do.
func source(scope string) string {
	return envelope.GroupSource + scope
}

// SameID gives the live document of another scope that has an id of next, of its base or of a block, also when its group was
// removed, and the id. For a merge two documents with one id are one document, so a person in both groups would get only one.
func SameID(next Document, live []Document) (Document, string, bool) {
	for _, d := range live {
		if id, one := next.shares(d); one && d.Scope != next.Scope {
			return d, id, true
		}
	}
	return Document{}, "", false
}
