package effective

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/check"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/parsed"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/signed"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

// tries is how often the documents are read when a new epoch begins between the reading and the signature.
const tries = 3

// Reads is what an answer needs of the store.
type Reads interface {
	Layers(ctx context.Context, state rq.Stmt, kind string, groups []string) (epoch, seq int64, all []domain.Layer, found bool, err error)
}

// Signer signs an answer, or says with which key it would. *keeper.Keeper is one.
type Signer interface {
	ReadState(name string) (rq.Stmt, error)
	Kid(ctx context.Context, name string, epoch, seq int64) (string, error)
	Sign(ctx context.Context, typ string, d keeper.Document, epoch, seq int64) ([]byte, error)
}

// Answers gives each caller the documents that hold for that caller, merged and signed.
type Answers struct {
	// Signer is the open signing key, or nil before it is open.
	Signer func() Signer
	Store  Reads
	Cache  cache.Client
	Clock  clock.Clock
	// Hours is how long an answer lives now.
	Hours func() int64
	// Conflict is told when a person gets no answer because two documents conflict. again asks whether they still do.
	Conflict func(ctx context.Context, kind string, again func(ctx context.Context) (*domain.Conflict, error))
	// Waits holds the requests that ask for it, each for at most WaitSeconds.
	Waits       *Waits
	WaitSeconds func() int64
	// Seen is told of each fetch with the groups of the person, and of no person.
	Seen func(ctx context.Context, kind string, groups []string)

	parsed parsed.Documents
}

// Routes registers the route. It takes no name of another person.
func (a *Answers) Routes(rt *authz.Router) {
	rt.Handle("GET /forseti/v1/effective/{kind}", a.answer, callers)
}

func (a *Answers) answer(w http.ResponseWriter, r *http.Request) error {
	ctx, c, kind := r.Context(), credential.From(r.Context()), r.PathValue("kind")
	if kind != domain.Run {
		return errs.New("kind_unknown")
	}
	groups, err := groupsOf(c)
	if err != nil {
		return err
	}
	if err := a.count(ctx, c.User); err != nil {
		return err
	}
	h := w.Header()
	wait := waitOf(r.Header, a.WaitSeconds)
	for {
		hours := a.Hours()
		life := time.Duration(hours) * time.Hour
		// The life is a part of the state: an answer that was made for a shorter one ends before half of the new one is over.
		of := append(slices.Clone(groups), "hours:"+strconv.FormatInt(hours, 10))
		// A 304 names the tag that the client has: a new one would name a later time than the answer that the client holds.
		held := ""
		holds := func(s signedAnswer) bool {
			for tag := range strings.SplitSeq(strings.Join(r.Header.Values("If-None-Match"), ","), ",") {
				if signed.NotModified(tag, s.at, life, s.kid, s.epoch, s.seq, of) {
					held = strings.TrimPrefix(strings.TrimSpace(tag), "W/")
					return true
				}
			}
			return false
		}
		s, err := a.sign(ctx, kind, c.User, groups, life, holds)
		if err == nil || errs.Is(err, "policy_conflict") {
			a.Seen(ctx, kind, groups)
		}
		if err != nil {
			return err
		}
		h.Set("Cache-Control", "private, no-cache")
		h.Set("Vary", "Authorization, Odin-User")
		if held == "" {
			h.Set("ETag", signed.ETag(s.kid, s.epoch, s.seq, of, s.at.Unix()))
			h.Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(s.document)
			return nil
		}
		if wait > 0 {
			end, waited := a.Waits.Hold(ctx, c.User, s.epoch, s.seq, wait)
			wait = 0
			if waited {
				h.Set("Preference-Applied", "wait")
			}
			switch end {
			case changed:
				continue
			case stale:
				return errs.New("credential_stale")
			case cut:
				return nil
			}
		}
		h.Set("ETag", held)
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
}

type signedAnswer struct {
	document   []byte
	kid        string
	epoch, seq int64
	at         time.Time
}

// sign reads what holds for a person and signs it with the epoch and the seq that were read with it. When holds says that the
// client has that answer already, nothing is signed and there is no document. Every check of a full answer was made all the
// same.
func (a *Answers) sign(ctx context.Context, kind, person string, groups []string, life time.Duration, holds func(signedAnswer) bool) (signedAnswer, error) {
	opened := a.Signer()
	if opened == nil {
		return signedAnswer{}, errs.New("policy_not_ready")
	}
	state, err := opened.ReadState(kind)
	if err != nil {
		return signedAnswer{}, err
	}
	for range tries {
		epoch, seq, layers, found, err := a.Store.Layers(ctx, state, kind, groups)
		if err != nil {
			return signedAnswer{}, err
		}
		if !found {
			// There was an epoch when the key was opened, so the database has lost it.
			return signedAnswer{}, errs.New("policy_behind")
		}
		// Whether the store is behind comes before what stands in it.
		kid, err := opened.Kid(ctx, kind, epoch, seq)
		if errors.Is(err, keeper.ErrEpoch) {
			continue
		}
		if err != nil {
			return signedAnswer{}, unsigned(err)
		}
		body, err := a.body(groups, layers)
		if err != nil {
			if errs.Is(err, "policy_conflict") {
				a.Conflict(ctx, kind, func(ctx context.Context) (*domain.Conflict, error) {
					return InConflict(ctx, a.Store, &a.parsed, state, kind, groups)
				})
			}
			return signedAnswer{}, err
		}
		now := a.Clock.Now()
		out := signedAnswer{kid: kid, epoch: epoch, seq: seq, at: now}
		if holds(out) {
			return out, nil
		}
		out.document, err = opened.Sign(ctx, envelope.Type, keeper.Document{Subject: person, Name: kind, IssuedAt: now.Unix(),
			Expires: now.Add(life).Unix(), Body: body}, epoch, seq)
		if errors.Is(err, keeper.ErrEpoch) {
			continue
		}
		if err != nil {
			return signedAnswer{}, unsigned(err)
		}
		// The key may have changed since it was named, and the ETag has to name the one that signed.
		out.kid, err = signerOf(out.document)
		return out, err
	}
	return signedAnswer{}, errs.New("policy_not_ready")
}

// unsigned gives an error of the signature the code that the caller knows.
func unsigned(err error) error {
	switch {
	case errors.Is(err, keeper.ErrBehind), errors.Is(err, keeper.ErrHead), errors.Is(err, keeper.ErrNoEpoch):
		return errs.New("policy_behind")
	case errors.Is(err, keeper.ErrKeyClosed):
		return errs.New("policy_not_ready")
	}
	return err
}

// body makes the body of an answer. No layer is left out: what cannot be read or merged is an error.
func (a *Answers) body(groups []string, all []domain.Layer) ([]byte, error) {
	out := envelope.Answer{Groups: groups}
	all, err := a.parsed.Split(all)
	if err != nil {
		return nil, err
	}
	for _, l := range all {
		out.Layers = append(out.Layers, envelope.Layer{Source: envelope.GroupSource + l.Scope, ID: l.ID, Version: l.Version, SHA384: l.SHA384,
			Bytes: l.Bytes, When: l.When})
	}
	_, merged, err := Merge(&a.parsed, all)
	if err != nil {
		return nil, err
	}
	if out.Merged, err = Shown(merged); err != nil {
		return nil, err
	}
	return out.Body()
}

// Merge merges the layers of a person that have no condition, and gives them with the merge. The layers are those that
// parsed.Documents.Split gives. Documents that cannot hold together are policy_conflict.
func Merge(read *parsed.Documents, all []domain.Layer) (bases []policy.Layer, merged *policy.Policy, err error) {
	var together []policy.Layer
	for _, l := range all {
		p, err := read.Read(l)
		if err != nil {
			return nil, nil, err
		}
		one := policy.Layer{Source: envelope.GroupSource + l.Scope, Policy: p}
		if together = append(together, one); l.When == nil {
			bases = append(bases, one)
		}
	}
	// A block may apply at any time. So the documents have to hold together also when every block does.
	if _, err := policy.MergeLayers(together...); err != nil {
		return nil, nil, conflicting(together, err)
	}
	if merged, err = policy.MergeLayers(bases...); err != nil {
		return nil, nil, conflicting(bases, err)
	}
	return bases, merged, nil
}

// InConflict reads the layers of these groups and gives the conflict between them, or nil. A conflict that needs a document of a
// removed group is none: the pass does not look at those either, and would clear at once what is raised for them.
func InConflict(ctx context.Context, from Reads, read *parsed.Documents, state rq.Stmt, kind string, groups []string) (*domain.Conflict, error) {
	_, _, all, _, err := from.Layers(ctx, state, kind, groups)
	if err != nil {
		return nil, err
	}
	return Between(read, slices.DeleteFunc(all, func(l domain.Layer) bool { return l.Gone }), groups)
}

// Between gives the first conflict of the layers of these groups, as the store has them, with who saved each document last, or
// nil.
func Between(read *parsed.Documents, all []domain.Layer, groups []string) (*domain.Conflict, error) {
	var documents []check.Document
	for _, l := range all {
		d, err := read.Whole(l)
		if err != nil {
			return nil, err
		}
		documents = append(documents, check.Document{Scope: l.Scope, ID: l.ID, Version: l.Version, Actor: l.Actor, Policy: d.Base, Blocks: d.Blocks})
	}
	c, err := check.Together(documents)
	if c != nil {
		c.Groups = groups
	}
	return c, err
}

// conflicting names the key and the two documents of a conflict, and nothing of what they say.
func conflicting(layers []policy.Layer, err error) error {
	found, err := check.Causes(layers, err)
	if err != nil || len(found) == 0 {
		return err
	}
	type document struct {
		Scope   string `json:"scope"`
		ID      string `json:"id"`
		Version int64  `json:"version"`
	}
	first := found[0]
	var documents []document
	for _, l := range first.Between {
		documents = append(documents, document{strings.TrimPrefix(l.Source, envelope.GroupSource), l.Policy.ID(), l.Policy.Version()})
	}
	return errs.New("policy_conflict", map[string]any{"key": first.Path.String(), "documents": documents, "more": len(found) - 1})
}

// Shown is a merged policy for display. The limits are a list, because two of them can be for one key.
func Shown(p *policy.Policy) ([]byte, error) {
	type limit struct {
		Key      string         `json:"key"`
		Values   []policy.Value `json:"values,omitempty"`
		Patterns []string       `json:"patterns,omitzero"`
		Min      *float64       `json:"min,omitempty"`
		Max      *float64       `json:"max,omitempty"`
	}
	limits := []limit{}
	for _, l := range p.Limits() {
		one := limit{Key: l.Key()}
		// A limit has one of three forms. An empty list of patterns allows nothing, so it is shown only where it is the form.
		if values, ok := l.Values(); ok {
			one.Values = values
		} else if patterns, ok := l.Patterns(); ok {
			one.Patterns = append([]string{}, patterns...)
		} else {
			one.Min, one.Max, _ = l.Range()
		}
		limits = append(limits, one)
	}
	return json.Marshal(map[string]any{"force": p.Force(), "defaults": p.Defaults(), "limits": limits})
}

// signerOf reads the kid of the key that signed. The keeper chose it, and the ETag has to name the same one.
func signerOf(document []byte) (string, error) {
	var form struct {
		Protected string `json:"protected"`
	}
	if err := json.Unmarshal(document, &form); err != nil {
		return "", err
	}
	b, err := base64.RawURLEncoding.DecodeString(form.Protected)
	if err != nil {
		return "", err
	}
	var header struct {
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(b, &header); err != nil || header.Kid == "" {
		return "", errors.New("effective: a signed answer names no key")
	}
	return header.Kid, nil
}
