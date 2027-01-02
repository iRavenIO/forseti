package check

import (
	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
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
}

// Conflicts merges a document of a scope in a pair with each live document that a person can have together with it: those of
// every other scope whose group is there. It works in pairs: InSets finds what three documents only together cannot agree on.
func Conflicts(scope string, p *policy.Policy, live []Document) ([]Conflict, error) {
	out := []Conflict{}
	for _, d := range live {
		// Two documents with one id are not merged. SameID finds them.
		if d.Scope == scope || d.Gone || same(d.ID, p.ID()) {
			continue
		}
		all, err := pair(scope, p, d)
		if err != nil {
			return nil, err
		}
		out = append(out, all...)
	}
	return out, nil
}

// pair merges two documents.
func pair(scope string, p *policy.Policy, d Document) ([]Conflict, error) {
	found, err := together([]Document{{Scope: scope, Policy: p}, d})
	if err != nil {
		return nil, err
	}
	var out []Conflict
	for _, c := range found {
		out = append(out, Conflict{c.Path.String(), c.Reason, Other{d.Scope, d.ID, d.Version}})
	}
	return out, nil
}

// source names a scope as the layers of an answer do.
func source(scope string) string {
	return envelope.GroupSource + scope
}

// SameID gives the live document of another scope that has the id of p, also when its group was removed. For a merge two
// documents with one id are one document, so a person in both groups would get only one of them.
func SameID(scope string, p *policy.Policy, live []Document) (Document, bool) {
	for _, d := range live {
		if d.Scope != scope && same(d.ID, p.ID()) {
			return d, true
		}
	}
	return Document{}, false
}
