// Package view shows an administrator what a person gets, and which document each value comes from.
package view

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/internal/check"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/effective"
	"github.com/iRavenIO/forseti/internal/groups"
	"github.com/iRavenIO/forseti/internal/parsed"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
)

// People gives what Heimdall publishes of a user. *credential.Verifier is one.
type People interface {
	Published(ctx context.Context, user string) (credential.Published, bool, error)
}

// Views answers the route.
type Views struct {
	Store  effective.Reads
	People People
	// Groups gives the groups that there are. An error says that nobody knows.
	Groups func(ctx context.Context) (map[string]bool, error)
	// State gives the statement that reads the state of a kind, or an error while the database cannot be believed.
	State func(ctx context.Context, kind string) (rq.Stmt, error)
	// Conflict is told when two documents conflict. again asks whether they still do.
	Conflict func(ctx context.Context, kind string, again func(ctx context.Context) (*domain.Conflict, error))

	parsed parsed.Documents
}

// Routes registers the route.
func (s *Views) Routes(rt *authz.Router) {
	rt.Handle("GET /forseti/v1/view/{kind}", s.view, authz.Rule{Permission: "forseti.effective.view"})
}

type layer struct {
	Source  string `json:"source"`
	ID      string `json:"id"`
	Version int64  `json:"version"`
	SHA384  string `json:"sha384"`
}

func (s *Views) view(w http.ResponseWriter, r *http.Request) error {
	ctx, kind := r.Context(), r.PathValue("kind")
	if kind != domain.Run {
		return errs.New("kind_unknown")
	}
	of, named, err := s.groupsOf(r)
	if err != nil {
		return err
	}
	at, err := placeOf(r.URL.Query())
	if err != nil {
		return err
	}
	state, err := s.State(ctx, kind)
	if err != nil {
		return err
	}
	_, _, all, found, err := s.Store.Layers(ctx, state, kind, of)
	if err != nil {
		return err
	}
	if !found {
		// There is no signing key yet, so nobody gets an answer.
		return errs.New("policy_not_ready")
	}
	if named {
		if err := s.exist(ctx, of, all); err != nil {
			return err
		}
	}
	pieces, err := s.parsed.Split(all)
	if err != nil {
		return err
	}
	layers, merged, err := effective.Merge(&s.parsed, pieces)
	if errs.Is(err, "policy_conflict") {
		s.Conflict(ctx, kind, func(ctx context.Context) (*domain.Conflict, error) {
			return effective.InConflict(ctx, s.Store, &s.parsed, state, kind, of)
		})
		c, fault := effective.Between(&s.parsed, all, of)
		var refused *errs.Error
		if fault == nil && c != nil && errors.As(err, &refused) {
			return errs.New("policy_conflict", map[string]any{"key": c.Key, "documents": c.Documents, "groups": of, "more": refused.Details["more"]})
		}
	}
	if err != nil {
		return err
	}
	blocks, applied, err := at.blocks(&s.parsed, pieces)
	if err != nil {
		return err
	}
	if len(applied) > 0 {
		layers = append(layers, applied...)
		// All blocks together have no conflict, so some of them have none.
		if merged, err = policy.MergeLayers(layers...); err != nil {
			return err
		}
	}
	shown, err := effective.Shown(merged)
	if err != nil {
		return err
	}
	from, err := From(layers, merged)
	if err != nil {
		return err
	}
	bases := []layer{}
	for _, l := range pieces {
		if l.When == nil {
			bases = append(bases, layerOf(l))
		}
	}
	w.Header().Set("Cache-Control", "private, no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{"groups": of, "layers": bases, "blocks": blocks, "merged": json.RawMessage(shown), "from": from})
}

// groupsOf gives the groups that are asked for, sorted: those of a user, or those that the request names.
func (s *Views) groupsOf(r *http.Request) (of []string, named bool, err error) {
	q := r.URL.Query()
	users, groupLists := q["user"], q["groups"]
	switch {
	case len(users) == 1 && len(groupLists) == 0:
		if !ids.Valid(users[0], "usr") {
			return nil, false, httpx.Invalid("user")
		}
		p, found, err := s.People.Published(r.Context(), users[0])
		if err != nil {
			return nil, false, err
		}
		if !found {
			// The record of a user who does not exist or is suspended is missing too. None of that says "in no group".
			return nil, false, errs.New("store_unavailable", map[string]any{"store": "heimdall:user"})
		}
		of = slices.Clone(p.Groups)
	case len(groupLists) == 1 && len(users) == 0:
		named = true
		if groupLists[0] == "" {
			break
		}
		of = strings.Split(groupLists[0], ",")
		for _, id := range of {
			if !ids.Valid(id, groups.Prefix) {
				return nil, false, httpx.Invalid("groups")
			}
		}
	default:
		return nil, false, httpx.Invalid("user")
	}
	slices.Sort(of)
	return append([]string{}, slices.Compact(of)...), named, nil
}

// exist refuses a named group that neither has a document nor exists: a mistyped one would be shown as one without rules.
func (s *Views) exist(ctx context.Context, of []string, all []domain.Layer) error {
	without := slices.DeleteFunc(slices.Clone(of), func(id string) bool {
		return slices.ContainsFunc(all, func(l domain.Layer) bool { return l.Scope == id })
	})
	if len(without) == 0 {
		return nil
	}
	there, err := s.Groups(ctx)
	if err != nil {
		return err
	}
	for _, id := range without {
		if !there[id] {
			return errs.New("scope_unknown", map[string]any{"scope": id})
		}
	}
	return nil
}

// Origin names the layers behind a key of the merge.
type Origin struct {
	Key    string   `json:"key"`
	Part   string   `json:"part"`
	Layers []string `json:"layers"`
}

// From finds the layers behind each key of a merge, by comparing the parts of each layer with those of the merge.
func From(layers []policy.Layer, merged *policy.Policy) ([]Origin, error) {
	var each []check.Parts
	for _, l := range layers {
		p, err := check.Meant(l.Policy)
		if err != nil {
			return nil, err
		}
		each = append(each, p)
	}
	// behind names the layers that say exactly what the merge says, or else every layer that has a say: the value is then
	// made from several.
	behind := func(says func(i int, p check.Parts) (has, all bool)) []string {
		var equal, some []string
		for i, p := range each {
			has, all := says(i, p)
			if has {
				some = append(some, layers[i].Source)
			}
			if has && all {
				equal = append(equal, layers[i].Source)
			}
		}
		if len(equal) > 0 {
			return equal
		}
		return append([]string{}, some...)
	}
	// The merge leaves out a preset that is outside the limit of another layer.
	leftOut := func(i int, s check.Setting) bool {
		for j, other := range each {
			if j != i && check.Outside(other.Limits, s) {
				return true
			}
		}
		return false
	}
	out, whole := []Origin{}, check.PartsOf(merged)
	for _, part := range []struct {
		name string
		all  []check.Setting
		of   func(check.Parts) []check.Setting
	}{
		{check.Force, whole.Force, func(p check.Parts) []check.Setting { return p.Force }},
		{check.Defaults, whole.Defaults, func(p check.Parts) []check.Setting { return p.Defaults }},
	} {
		for _, s := range part.all {
			// Lists that are joined, or cut to what they share, are made by every layer that has one.
			joined := s.Row.Order == policy.OrderMore || s.Row.Order == policy.OrderFewer
			out = append(out, Origin{s.Key, part.name, behind(func(i int, p check.Parts) (bool, bool) {
				own, has := check.SettingOf(part.of(p), s.Key)
				has = has && (part.name == check.Force || !leftOut(i, own))
				return has, has && !joined && own.Value.Equal(s.Value)
			})})
		}
	}
	for _, l := range whole.Limits {
		out = append(out, Origin{l.Key(), check.Allow, behind(func(_ int, p check.Parts) (bool, bool) {
			own, has := check.LimitFor(p.Limits, l.Key())
			return has, has && check.SameLimit(own, l)
		})})
	}
	return out, nil
}
