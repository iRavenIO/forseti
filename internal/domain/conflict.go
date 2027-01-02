package domain

import (
	"slices"
	"strings"
)

// Party is one of the two documents of a conflict. Actor is who saved it last.
type Party struct {
	Scope   string `json:"scope"`
	ID      string `json:"id"`
	Version int64  `json:"version"`
	Actor   string `json:"actor"`
}

// Conflict is a key on which two live documents cannot both hold. Groups is a set of groups that has both, and nil when
// none is known.
type Conflict struct {
	Key       string
	Documents [2]Party
	Groups    []string
}

// About names a conflict. It stays the same when one of the documents gets a new version.
func (c Conflict) About() string {
	scopes := []string{c.Documents[0].Scope, c.Documents[1].Scope}
	slices.Sort(scopes)
	return c.Key + " " + strings.Join(scopes, " ")
}

// SeenSet is a set of groups that somebody had at a fetch, sorted. Count is the number of fetches on the last day it was seen.
type SeenSet struct {
	Groups []string
	Count  int64
}
