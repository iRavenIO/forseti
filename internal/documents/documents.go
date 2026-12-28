// Package documents keeps the policy documents: it checks each one whole before it is saved, and keeps every version.
package documents

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iRavenIO/forseti/internal/check"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/groups"
	"github.com/iRavenIO/forseti/internal/parsed"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/rq"
)

const (
	mediaType = "application/yaml"
	timeForm  = "2006-01-02T15:04:05.000Z"
	// finishSave is how long a save goes on after its caller has gone.
	finishSave = 30 * time.Second
)

// Keeper is what the package needs of the store.
type Keeper interface {
	Live(ctx context.Context, kind string) ([]domain.Version, error)
	LiveOf(ctx context.Context, kind, scope string) (domain.Version, bool, error)
	Versions(ctx context.Context, kind, scope string) ([]domain.Version, error)
	VersionOf(ctx context.Context, kind, scope string, version int64) (domain.Version, bool, error)
	Highest(ctx context.Context, kind, scope string) (int64, error)
	HighestBelow(ctx context.Context, kind, scope string, version int64) (int64, error)
	Holder(ctx context.Context, kind, id string) (string, error)
	Save(ctx context.Context, v domain.Version, read, state int64, bump rq.Stmt) (bool, error)
	State(ctx context.Context, kind string) (int64, error)
	LiveBytes(ctx context.Context, kind string) ([]domain.Version, int64, error)
}

// Service answers the routes of the documents.
type Service struct {
	Store Keeper
	// Groups gives the groups that there are. An error says that nobody knows, and never that there are none.
	Groups func(ctx context.Context) (map[string]bool, error)
	// MaxBytes is the most bytes a document may have now.
	MaxBytes func() int64
	// Heads gives the published records, or an error while they are not open yet.
	Heads func() (Heads, error)
	Queue queue.Publisher
	// Conflict is told of a save that was accepted although two groups' documents conflict, with the state of the documents.
	Conflict func(ctx context.Context, state int64)

	parsed parsed.Documents
	pairs  pairs
}

// Routes registers the routes. There is none that removes a document or a version.
func (s *Service) Routes(rt *authz.Router) {
	read, write := authz.Rule{Permission: "forseti.documents.read"}, authz.Rule{Permission: "forseti.documents.write"}
	rt.Handle("GET /forseti/v1/kinds", s.listKinds, read)
	rt.Handle("GET /forseti/v1/kinds/{kind}", s.showKind, read)
	rt.Handle("GET /forseti/v1/documents/{kind}", s.list, read)
	rt.Handle("GET /forseti/v1/documents/{kind}/{scope}", s.show, read)
	rt.Handle("GET /forseti/v1/documents/{kind}/{scope}/versions", s.listVersions, read)
	rt.Handle("GET /forseti/v1/documents/{kind}/{scope}/versions/{version}", s.showVersion, read)
	rt.Handle("PUT /forseti/v1/documents/{kind}/{scope}", s.put, write)
	rt.Handle("POST /forseti/v1/documents/{kind}/{scope}/check", s.checkOnly, read)
}

func (s *Service) listKinds(w http.ResponseWriter, _ *http.Request) error {
	return httpx.JSON(w, http.StatusOK, map[string]any{"kinds": kinds})
}

func (s *Service) showKind(w http.ResponseWriter, r *http.Request) error {
	if _, err := kindOf(r); err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"keys": keyTable()})
}

func kindOf(r *http.Request) (string, error) {
	name := r.PathValue("kind")
	if !slices.ContainsFunc(kinds, func(k Kind) bool { return k.Name == name }) {
		return "", errs.New("kind_unknown")
	}
	return name, nil
}

func placeOf(r *http.Request) (kind, scope string, err error) {
	if kind, err = kindOf(r); err != nil {
		return "", "", err
	}
	if scope = r.PathValue("scope"); scope != domain.Installation && !ids.Valid(scope, groups.Prefix) {
		return "", "", errs.New("scope_unknown")
	}
	return kind, scope, nil
}

// exists refuses a scope whose group Heimdall does not know.
func (s *Service) exists(ctx context.Context, scope string) error {
	if scope == domain.Installation {
		return nil
	}
	all, err := s.Groups(ctx)
	if err == nil && !all[scope] {
		err = errs.New("scope_unknown")
	}
	return err
}

// none is the answer for a scope without a document, or without the version that was asked for.
func (s *Service) none(ctx context.Context, kind, scope string) error {
	if _, found, err := s.Store.LiveOf(ctx, kind, scope); err != nil {
		return err
	} else if !found {
		if err := s.exists(ctx, scope); err != nil {
			return err
		}
	}
	return errs.New("document_unknown")
}

// description is a version as the lists show it.
type description struct {
	Scope    string         `json:"scope"`
	ID       string         `json:"id"`
	Version  int64          `json:"version"`
	SHA384   string         `json:"sha384"`
	Size     int64          `json:"size"`
	Warnings []domain.Fault `json:"warnings"`
	Actor    string         `json:"actor"`
	At       string         `json:"at"`
}

func describe(all []domain.Version) []description {
	out := []description{}
	for _, v := range all {
		out = append(out, description{Scope: v.Scope, ID: v.ID, Version: v.Version, SHA384: v.SHA384, Size: v.Size, Warnings: v.Warnings,
			Actor: v.Actor, At: time.UnixMilli(v.At).UTC().Format(timeForm)})
	}
	return out
}

func (s *Service) list(w http.ResponseWriter, r *http.Request) error {
	kind, err := kindOf(r)
	if err != nil {
		return err
	}
	all, err := s.Store.Live(r.Context(), kind)
	if err != nil {
		return err
	}
	type document struct {
		description
		Gone bool `json:"gone"`
	}
	out := []document{}
	for i, d := range describe(all) {
		out = append(out, document{d, all[i].Gone})
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"documents": out})
}

func (s *Service) listVersions(w http.ResponseWriter, r *http.Request) error {
	kind, scope, err := placeOf(r)
	if err != nil {
		return err
	}
	all, err := s.Store.Versions(r.Context(), kind, scope)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return s.none(r.Context(), kind, scope)
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"versions": describe(all)})
}

func (s *Service) show(w http.ResponseWriter, r *http.Request) error {
	kind, scope, err := placeOf(r)
	if err != nil {
		return err
	}
	v, found, err := s.Store.LiveOf(r.Context(), kind, scope)
	if err == nil && !found {
		err = s.none(r.Context(), kind, scope)
	}
	if err != nil {
		return err
	}
	return content(w, r, v)
}

func (s *Service) showVersion(w http.ResponseWriter, r *http.Request) error {
	kind, scope, err := placeOf(r)
	if err != nil {
		return err
	}
	n, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != r.PathValue("version") {
		return errs.New("document_unknown")
	}
	v, found, err := s.Store.VersionOf(r.Context(), kind, scope, n)
	if err == nil && !found {
		err = s.none(r.Context(), kind, scope)
	}
	if err != nil {
		return err
	}
	return content(w, r, v)
}

func etag(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

// content answers the bytes exactly as they came. They are somebody's own and stand on the address of the
// installation, so a browser must never show them as a page.
func content(w http.ResponseWriter, r *http.Request, v domain.Version) error {
	h := w.Header()
	h.Set("Cache-Control", "private, no-cache")
	h.Set("ETag", etag(v.Version))
	for one := range strings.SplitSeq(r.Header.Get("If-None-Match"), ",") {
		if strings.TrimPrefix(strings.TrimSpace(one), "W/") == etag(v.Version) {
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
	}
	sum := sha512.Sum384(v.Bytes)
	h.Set("Repr-Digest", "sha-384=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
	h.Set("Content-Type", mediaType)
	h.Set("Content-Length", strconv.Itoa(len(v.Bytes)))
	h.Set("Content-Disposition", "attachment")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(v.Bytes)
	return nil
}

// named gives the live version that the writer says it read, 0 for a first save.
func named(h http.Header) (int64, error) {
	match, none := h.Values("If-Match"), h.Values("If-None-Match")
	switch {
	case len(match) == 0 && len(none) == 1 && strings.TrimSpace(none[0]) == "*":
		return 0, nil
	case len(match) == 1 && len(none) == 0:
		text := strings.TrimPrefix(strings.TrimSpace(match[0]), "W/")
		if v, err := strconv.ParseInt(strings.Trim(text, `"`), 10, 64); err == nil && v > 0 && etag(v) == text {
			return v, nil
		}
	}
	return 0, errs.New("version_required")
}

// ready gives the published records when they are open and the database is not behind them.
func (s *Service) ready(ctx context.Context) (Heads, error) {
	heads, err := s.Heads()
	if err != nil {
		return nil, err
	}
	behind, err := heads.Behind(ctx)
	if err == nil && behind {
		err = errs.New("policy_behind")
	}
	return heads, err
}

// body reads the document of a request.
func (s *Service) body(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != mediaType {
		return nil, httpx.Invalid("Content-Type")
	}
	most := s.MaxBytes()
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, most))
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return nil, errs.New("document_too_large", map[string]any{"max_bytes": most})
	}
	if err != nil {
		return nil, httpx.Invalid("body")
	}
	return b, nil
}

func (s *Service) put(w http.ResponseWriter, r *http.Request) error {
	c := credential.From(r.Context())
	if c.Kind != credential.User || c.User == "" {
		// A change has a person as its actor. No key writes a document, whatever its scopes are.
		return errs.New("forbidden")
	}
	kind, scope, err := placeOf(r)
	if err != nil {
		return err
	}
	accept, err := acceptOf(r)
	if err != nil {
		return err
	}
	heads, err := s.ready(r.Context())
	if err != nil {
		return err
	}
	if err := s.exists(r.Context(), scope); err != nil {
		return err
	}
	from, err := named(r.Header)
	if err != nil {
		return err
	}
	b, err := s.body(w, r)
	if err != nil {
		return err
	}
	v, err := read(b)
	if err != nil {
		return err
	}
	v.Kind, v.Scope, v.Actor = kind, scope, c.User
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), finishSave)
	defer cancel()
	now, err := s.keep(ctx, heads, v, from, accept)
	if err != nil {
		return err
	}
	w.Header().Set("ETag", etag(now.Version))
	return httpx.JSON(w, http.StatusOK, map[string]any{"kind": now.Kind, "scope": now.Scope, "id": now.ID, "version": now.Version,
		"sha384": now.SHA384, "warnings": now.Warnings})
}

// tries is how often a save is checked again when another document was saved, or a group removed, since the check.
const tries = 5

// save makes v live and answers with what is live then. A save whose bytes are live already writes nothing. Any other is
// checked against the live documents, and is stored only if they are still the same. used are the words of accept that were
// needed.
func (s *Service) save(ctx context.Context, v domain.Version, from int64, accept []string, bump rq.Stmt) (now domain.Version, used []string, err error) {
	for range tries {
		all, parsed, state, err := s.live(ctx, v.Kind, v.Scope)
		if err != nil {
			return v, nil, err
		}
		if i := slices.IndexFunc(all, func(l domain.Version) bool { return l.Scope == v.Scope }); i >= 0 {
			if done, err := standing(v, all[i], from); done || err != nil {
				return s.again(ctx, v, all[i], from, parsed, accept, err)
			}
		}
		conflict, err := permitted(v, parsed, slices.Contains(accept, acceptConflicts))
		if err != nil {
			return v, nil, err
		}
		highest, err := s.Store.Highest(ctx, v.Kind, v.Scope)
		if err != nil {
			return v, nil, err
		}
		jump := jumps(v.Version, highest, from)
		if jump && !slices.Contains(accept, acceptJump) {
			return v, nil, errs.New("version_jump", map[string]any{"version": v.Version, "highest": highest})
		}
		stored, err := s.Store.Save(ctx, v, from, state, bump)
		if err != nil {
			return v, nil, err
		}
		if stored {
			if conflict {
				s.Conflict(ctx, state)
			}
			return v, words(conflict, jump), nil
		}
		live, _, err := s.Store.LiveOf(ctx, v.Kind, v.Scope)
		if err != nil {
			return v, nil, err
		}
		if done, err := standing(v, live, from); done || err != nil {
			return s.again(ctx, v, live, from, parsed, accept, err)
		}
		holder, err := s.Store.Holder(ctx, v.Kind, v.ID)
		if err != nil {
			return v, nil, err
		}
		if holder != "" && holder != v.Scope {
			return v, nil, errs.New("id_taken", map[string]any{"id": v.ID, "scope": holder})
		}
		highest, err = s.Store.Highest(ctx, v.Kind, v.Scope)
		if err != nil {
			return v, nil, err
		}
		if v.Version <= highest {
			return v, nil, errs.New("version_not_higher", map[string]any{"version": v.Version, "highest": highest})
		}
	}
	return v, nil, errs.New("documents_busy")
}

// jumps tells whether a version is far above the highest one. A first version can be any number.
func jumps(version, highest, from int64) bool { return from != 0 && version-highest > farthest }

func words(conflict, jump bool) []string {
	var out []string
	if conflict {
		out = append(out, acceptConflicts)
	}
	if jump {
		out = append(out, acceptJump)
	}
	return out
}

// again answers a save that is live already. Its event may not have been sent, so what was confirmed is worked out anew.
func (s *Service) again(ctx context.Context, v, live domain.Version, from int64, all []check.Document, accept []string, fault error) (domain.Version, []string, error) {
	if fault != nil || len(accept) == 0 {
		return live, nil, fault
	}
	conflict := false
	if slices.Contains(accept, acceptConflicts) {
		// Another document may have changed since. Then the conflict of now counts, and one that cannot be told is left out.
		conflict, _ = permitted(v, all, true)
	}
	jump := false
	if slices.Contains(accept, acceptJump) {
		highest, err := s.Store.HighestBelow(ctx, live.Kind, live.Scope, live.Version)
		if err != nil {
			return live, nil, err
		}
		jump = jumps(live.Version, highest, from)
	}
	return live, words(conflict, jump), nil
}

// standing looks at the live version of the scope, which is the zero Version when there is none. It is true when v is live
// already.
func standing(v, live domain.Version, from int64) (bool, error) {
	switch {
	case live.Gone:
		return false, errs.New("scope_unknown")
	case live.SHA384 == v.SHA384:
		return true, nil
	case live.Version != from:
		return false, errs.New("version_conflict", map[string]any{"version": live.Version})
	}
	return false, nil
}
