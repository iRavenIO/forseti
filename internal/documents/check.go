package documents

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/internal/check"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/sets"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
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
		d := check.Document{Scope: v.Scope, ID: v.ID, Version: v.Version, Actor: v.Actor, Gone: v.Gone}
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
		setsShown
	}
	out := result{Faults: []domain.Fault{}, Warnings: []domain.Fault{}, Conflicts: []check.Conflict{}, Changes: []check.Change{}, More: 0, setsShown: setsShown{Sets: []check.SetConflict{}}}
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
	seen, left, err := s.Store.SeenSets(r.Context(), kind, scope, sets.Most)
	if err != nil {
		return err
	}
	hit, err := check.InSets(scope, next, all, seen)
	if err != nil {
		return err
	}
	out.setsShown = shownSets(hit, left, authz.Holds(credential.From(r.Context()), seeSets))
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

// What a writer needs to see who is in the sets, and to save what stops them. The second one is the owner's alone.
const (
	seeSets      = "forseti.effective.view"
	overrideSets = "forseti.documents.override"
)

// setsShown says which sets of groups that people have would get no answer.
type setsShown struct {
	// Sets is for administrators: a rare set of groups, and how often it fetched, can show what one person does.
	Sets []check.SetConflict `json:"sets"`
	Hit  int                 `json:"sets_hit"`
	Left int                 `json:"sets_left_out"`
}

func shownSets(hit []check.SetConflict, left int, names bool) setsShown {
	out := setsShown{Sets: []check.SetConflict{}, Hit: len(hit), Left: left}
	if names {
		out.Sets = append(out.Sets, hit[:min(len(hit), mostConflicts)]...)
	}
	return out
}

// writer is who saves, and what that person confirmed.
type writer struct {
	accept []string
	// override is the owner's word that the save may stop people. names says whether the writer may see the sets.
	override, names bool
}

func (w writer) accepts(word string) bool { return slices.Contains(w.accept, word) }

// overrideOf reads whether the writer overrides. Only the owner can.
func overrideOf(r *http.Request, c credential.Caller) (bool, error) {
	all, given := r.URL.Query()["override"]
	switch {
	case !given:
		return false, nil
	case len(all) != 1 || all[0] != "sets":
		return false, httpx.Invalid("override")
	case !authz.Holds(c, overrideSets):
		return false, errs.New("forbidden")
	}
	return true, nil
}

// clash is what a document that is saved all the same conflicts with.
type clash struct {
	// accepted says that two groups' documents conflict and nobody is known to have both, overridden that it stops somebody.
	accepted, overridden bool
	sets, left           int
	found                []domain.Conflict
}

// permitted refuses a document that cannot hold together with a live one. Whoever accepts lets a conflict between two groups
// pass that no seen set holds together. The owner's override lets every one pass.
func (s *Service) permitted(ctx context.Context, v domain.Version, all []check.Document, w writer) (clash, error) {
	next, err := policy.Read(v.Bytes)
	if err != nil {
		return clash{}, err
	}
	pairs, err := check.Conflicts(v.Scope, next, all)
	if err != nil {
		return clash{}, err
	}
	seen, left, err := s.Store.SeenSets(ctx, v.Kind, v.Scope, sets.Most)
	if err != nil {
		return clash{}, err
	}
	hit, err := check.InSets(v.Scope, next, all, seen)
	if err != nil || len(pairs)+len(hit) == 0 {
		return clash{left: left}, err
	}
	stops := len(hit) != 0
	for _, c := range pairs {
		stops = stops || v.Scope == domain.Installation || c.With.Scope == domain.Installation
	}
	if stops && !w.override || !stops && !w.accepts(acceptConflicts) {
		list, more := bounded(pairs)
		shown := shownSets(hit, left, w.names)
		return clash{}, errs.New("policy_conflict", map[string]any{"conflicts": list, "more": more, "sets": shown.Sets, "sets_hit": shown.Hit,
			"sets_left_out": shown.Left})
	}
	return clash{accepted: !stops, overridden: stops, sets: len(hit), left: left, found: toTell(v, all, pairs, hit)}, nil
}

// toTell gives each conflict of a save once, for the alert.
func toTell(v domain.Version, all []check.Document, pairs []check.Conflict, hit []check.SetConflict) []domain.Conflict {
	actors := map[string]string{}
	for _, d := range all {
		actors[d.Scope] = d.Actor
	}
	actors[v.Scope] = v.Actor
	party := func(o check.Other) domain.Party {
		return domain.Party{Scope: o.Scope, ID: o.ID, Version: o.Version, Actor: actors[o.Scope]}
	}
	var out []domain.Conflict
	known := map[string]bool{}
	add := func(c domain.Conflict) {
		if !known[c.About()] {
			known[c.About()] = true
			out = append(out, c)
		}
	}
	for _, c := range hit {
		add(domain.Conflict{Key: c.Key, Documents: [2]domain.Party{party(c.Documents[0]), party(c.Documents[1])}, Groups: c.Groups})
	}
	// Of two documents only the first key is told, as the pass does.
	with := map[string]bool{}
	for _, c := range pairs {
		if !with[c.With.Scope] {
			with[c.With.Scope] = true
			add(domain.Conflict{Key: c.Key, Documents: [2]domain.Party{party(check.Other{Scope: v.Scope, ID: v.ID, Version: v.Version}), party(c.With)}})
		}
	}
	return out
}

// conflicts remembers what the live documents conflict on, for as long as the documents are the same.
type conflicts struct {
	mu    sync.Mutex
	known bool
	of    string
	pairs []domain.Conflict
	// sets has the first conflict of each set of documents that somebody has, and nil for one that holds together.
	sets map[string]*domain.Conflict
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

// ofSet names the documents that somebody in these groups has.
func ofSet(all []domain.Version, groups []string) string {
	var out []string
	for _, v := range all {
		if !v.Gone && (v.Scope == domain.Installation || slices.Contains(groups, v.Scope)) {
			out = append(out, v.Scope)
		}
	}
	return strings.Join(out, " ")
}

// InConflict gives the conflicts of the live documents of the kind: of each two, and of each set of groups that somebody has.
// It also gives the state of the documents in which it looked.
func (s *Service) InConflict(ctx context.Context) ([]domain.Conflict, int64, error) {
	state, err := s.Store.State(ctx, domain.Run)
	if err != nil {
		return nil, 0, err
	}
	list, err := s.Store.Live(ctx, domain.Run)
	if err != nil {
		return nil, 0, err
	}
	seen, _, err := s.Store.SeenSets(ctx, domain.Run, domain.Installation, sets.Most)
	if err != nil {
		return nil, 0, err
	}
	k := &s.conflicts
	k.mu.Lock()
	defer k.mu.Unlock()
	known := k.known && k.of == nameOf(list)
	for _, one := range seen {
		if known {
			_, known = k.sets[ofSet(list, one.Groups)]
		}
	}
	if !known {
		var all []check.Document
		if list, all, state, err = s.live(ctx, domain.Run, ""); err != nil {
			return nil, 0, err
		}
		if err := k.look(list, all, seen); err != nil {
			return nil, 0, err
		}
	}
	out, place := slices.Clone(k.pairs), map[string]int{}
	for i, c := range out {
		place[c.About()] = i
	}
	for _, one := range seen {
		c := k.sets[ofSet(list, one.Groups)]
		if c == nil {
			continue
		}
		i, there := place[c.About()]
		if !there {
			i = len(out)
			place[c.About()], out = i, append(out, *c)
		}
		if out[i].Groups == nil {
			out[i].Groups = one.Groups
		}
	}
	return out, state, nil
}

func (k *conflicts) look(list []domain.Version, all []check.Document, seen []domain.SeenSet) (err error) {
	if name := nameOf(list); !k.known || k.of != name {
		k.known = false
		if k.pairs, err = check.InPairs(all); err != nil {
			return err
		}
		k.known, k.of, k.sets = true, name, map[string]*domain.Conflict{}
	}
	for _, one := range seen {
		name := ofSet(list, one.Groups)
		if _, done := k.sets[name]; done {
			continue
		}
		if k.sets[name], err = check.Together(check.Of(all, one.Groups)); err != nil {
			delete(k.sets, name)
			return err
		}
	}
	return nil
}
