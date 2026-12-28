package documents

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/internal/check"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
)

// mostConflicts is how many conflicts are told. One document can conflict on many keys with every group.
const mostConflicts = 100

// live reads all live documents of a kind, with a state of the documents that is not later than they are. The document of a
// removed group is not parsed, nor the one of the scope that is about to be replaced, if one is named: a document that cannot
// be read any more must not stand in the way of the save that replaces it.
func (s *Service) live(ctx context.Context, kind, replaced string) ([]domain.Version, []check.Document, int64, error) {
	all, state, err := s.Store.LiveBytes(ctx, kind)
	if err != nil {
		return nil, nil, 0, err
	}
	var out []check.Document
	for _, v := range all {
		d := check.Document{Scope: v.Scope, ID: v.ID, Version: v.Version, Gone: v.Gone}
		if !v.Gone && v.Scope != replaced {
			if d.Policy, err = s.parsed.Read(domain.Layer{Scope: v.Scope, ID: v.ID, SHA384: v.SHA384, Version: v.Version, Bytes: v.Bytes}); err != nil {
				return nil, nil, 0, err
			}
		}
		out = append(out, d)
	}
	return all, out, state, nil
}

// checkOnly answers what a document would change. It saves nothing.
func (s *Service) checkOnly(w http.ResponseWriter, r *http.Request) error {
	kind, scope, err := placeOf(r)
	if err != nil {
		return err
	}
	if _, err := s.ready(r.Context()); err != nil {
		return err
	}
	if err := s.exists(r.Context(), scope); err != nil {
		return err
	}
	b, err := s.body(w, r)
	if err != nil {
		return err
	}
	type result struct {
		Faults    any              `json:"faults"`
		Warnings  []domain.Fault   `json:"warnings"`
		Conflicts []check.Conflict `json:"conflicts"`
		Changes   []check.Change   `json:"changes"`
		More      any              `json:"more"`
	}
	out := result{Faults: []domain.Fault{}, Warnings: []domain.Fault{}, Conflicts: []check.Conflict{}, Changes: []check.Change{}, More: 0}
	v, err := read(b)
	var invalid *errs.Error
	if errors.As(err, &invalid) && invalid.Code == "policy_invalid" {
		out.Faults, out.More = invalid.Details["faults"], invalid.Details["more"]
		return httpx.JSON(w, http.StatusOK, out)
	}
	if err != nil {
		return err
	}
	out.Warnings = v.Warnings
	next, err := policy.Read(b)
	if err != nil {
		return err
	}
	_, all, _, err := s.live(r.Context(), kind, "")
	if err != nil {
		return err
	}
	var now *policy.Policy
	for _, d := range all {
		if d.Scope != scope {
			continue
		}
		if d.Gone {
			return errs.New("scope_unknown")
		}
		now = d.Policy
	}
	conflicts, err := check.Conflicts(scope, next, all)
	if err != nil {
		return err
	}
	if other, taken := check.SameID(scope, next, all); taken {
		conflicts = append([]check.Conflict{{Key: "id", Reason: "another scope has a document with this id",
			With: check.Other{Scope: other.Scope, ID: other.ID, Version: other.Version}}}, conflicts...)
	}
	out.Conflicts, out.More = bounded(conflicts)
	if out.Changes, err = check.Changes(now, next); err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, out)
}

// bounded gives the first conflicts, and how many are left out.
func bounded(all []check.Conflict) ([]check.Conflict, int) {
	out := []check.Conflict{}
	for i, c := range all {
		if i == mostConflicts {
			return out, len(all) - i
		}
		c.Reason = cut(c.Reason)
		out = append(out, c)
	}
	return out, 0
}

// The words of the parameter accept. Each confirms its own refusal.
const (
	acceptConflicts = "conflicts"
	acceptJump      = "version_jump"
)

// acceptOf reads what the writer confirms.
func acceptOf(r *http.Request) ([]string, error) {
	all, given := r.URL.Query()["accept"]
	if !given {
		return nil, nil
	}
	words := strings.Split(strings.Join(all, ","), ",")
	for _, w := range words {
		if w != acceptConflicts && w != acceptJump {
			return nil, httpx.Invalid("accept")
		}
	}
	return words, nil
}

// farthest is how far above the highest version a new one may be without a confirmation. The version only rises and nothing
// removes one, so a mistyped number would use up those below it for good.
const farthest = 1_000_000

// permitted refuses a document that cannot hold together with a live one. With accept it lets a conflict between two groups
// pass, and tells that there is one.
func permitted(v domain.Version, all []check.Document, accept bool) (conflict bool, err error) {
	next, err := policy.Read(v.Bytes)
	if err != nil {
		return false, err
	}
	found, err := check.Conflicts(v.Scope, next, all)
	if err != nil || len(found) == 0 {
		return false, err
	}
	for _, c := range found {
		if v.Scope == domain.Installation || c.With.Scope == domain.Installation {
			accept = false
		}
	}
	if !accept {
		list, more := bounded(found)
		return false, errs.New("policy_conflict", map[string]any{"conflicts": list, "more": more})
	}
	return true, nil
}

// pairs remembers whether two live documents conflict, for as long as the documents are the same.
type pairs struct {
	mu       sync.Mutex
	known    bool
	of       string
	conflict bool
}

// nameOf names the live documents that a person can have.
func nameOf(all []domain.Version) string {
	var out strings.Builder
	for _, v := range all {
		if !v.Gone {
			out.WriteString(v.Scope + " " + v.SHA384 + "\n")
		}
	}
	return out.String()
}

// InConflict tells whether two live documents of the kind conflict, and in which state of the documents.
func (s *Service) InConflict(ctx context.Context) (bool, int64, error) {
	state, err := s.Store.State(ctx, domain.Run)
	if err != nil {
		return false, 0, err
	}
	list, err := s.Store.Live(ctx, domain.Run)
	if err != nil {
		return false, 0, err
	}
	s.pairs.mu.Lock()
	defer s.pairs.mu.Unlock()
	if s.pairs.known && s.pairs.of == nameOf(list) {
		return s.pairs.conflict, state, nil
	}
	read, all, state, err := s.live(ctx, domain.Run, "")
	if err != nil {
		return false, 0, err
	}
	conflict, err := check.AnyConflict(all)
	if err != nil {
		return false, 0, err
	}
	s.pairs.known, s.pairs.of, s.pairs.conflict = true, nameOf(read), conflict
	return conflict, state, nil
}
