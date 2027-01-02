//go:build integration

package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	root "github.com/iRavenIO/forseti"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/effective"
	"github.com/iRavenIO/forseti/internal/ledger/ledgertest"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/install"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/signed"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
	"github.com/iRavenIO/odin/pkg/testkit"
)

const theAnswer = "/forseti/v1/effective/run"

// answers are both services inside the test, on one clock that only the test moves. Nothing makes a pass.
type answers struct {
	*api
	documents  *api
	p, keeping *program
	now        *testkit.FakeClock
	admin      string
}

func serveAnswers(t *testing.T) *answers {
	t.Helper()
	s := prepare(t)
	s.migrate(t)
	now := testkit.Clock(time.Now().Truncate(time.Minute))
	issuer := testkit.NewIssuer(t, s.stack.Cache(), now)
	issuer.Tenant = s.stack.Tenant
	serve := func(service string) (*api, *program) {
		p := s.copyFor(t, service, now, issuer.Base)
		p.settings, p.install = root.Settings(), install.NewReader(p.cache, now)
		web := httptest.NewServer(p.router().Public())
		t.Cleanup(web.Close)
		return &api{setup: s, issuer: issuer, cache: p.cache, base: web.URL}, p
	}
	e, p := serve(answering)
	d, k := serve(keeping)
	return &answers{api: e, documents: d, p: p, keeping: k, now: now, admin: issuer.Token(t, map[string]any{"role": "admin"})}
}

func (a *answers) save(t *testing.T, place, document string, header ...string) {
	t.Helper()
	got := a.documents.call(t, "PUT", place, a.admin, document, header...)
	require.Equal(t, 200, got.status, string(got.body))
}

// groups makes groups, as Heimdall publishes them.
func (a *answers) groups(t *testing.T, all ...string) {
	t.Helper()
	keepEntry(t, a.cache, groupsRecord)
	setEntry(t, a.cache, groupsRecord, map[string]any{"v": 1, "groups": all})
}

// toServer sends what is asked of the base address to the service.
type toServer struct{ host string }

func (s toServer) RoundTrip(q *http.Request) (*http.Response, error) {
	q = q.Clone(q.Context())
	q.URL.Host = s.host
	return http.DefaultTransport.RoundTrip(q)
}

func (a *api) expect(t *testing.T, person string, now time.Time) (envelope.Expect, *http.Client) {
	t.Helper()
	u, err := url.Parse(a.base)
	require.NoError(t, err)
	client := &http.Client{Transport: toServer{u.Host}}
	clock := func() time.Time { return now }
	return envelope.Expect{Base: a.issuer.Base, Tenant: a.stack.Tenant, Person: person, Kind: domain.Run, Now: now,
		Keys: signed.NewKeySets(client, clock).Key, Own: envelope.OwnDocuments(), Read: func(b []byte) (string, int64, error) {
			p, err := policy.Read(b)
			if err != nil {
				return "", 0, err
			}
			return p.ID(), p.Version(), nil
		}}, client
}

// onCluster opens an answer as a service does that reads the published record.
func (a *api) onCluster(t *testing.T, person string, now time.Time, document []byte, groups ...string) (envelope.Opened, error) {
	t.Helper()
	x, _ := a.expect(t, person, now)
	_, record := a.head(t)
	x.OnCluster = &envelope.Cluster{Record: []byte(record), Groups: envelope.InGroups(groups...)}
	return envelope.Open(t.Context(), document, x)
}

// get asks for the answer and opens it.
func (a *answers) get(t *testing.T, token, person string, groups ...string) (answer, envelope.Opened) {
	t.Helper()
	got := a.call(t, "GET", theAnswer, token, "")
	require.Equal(t, 200, got.status, string(got.body))
	opened, err := a.onCluster(t, person, a.now.Now(), got.body, groups...)
	require.NoError(t, err)
	return got, opened
}

func (a *answers) person(t *testing.T, groups ...string) (id, token string) {
	t.Helper()
	id = ids.New("usr")
	return id, a.issuer.Token(t, map[string]any{"sub": id, "groups": groups})
}

func sourcesOf(o envelope.Opened) (out []string) {
	for _, l := range o.Layers {
		out = append(out, l.Source)
	}
	return out
}

func TestAnswer_TheLayersOfAPerson(t *testing.T) {
	a := serveAnswers(t)
	// Before any document there is a signed answer that says so.
	person, token := a.person(t)
	_, opened := a.get(t, token, person)
	require.Empty(t, opened.Layers)
	require.Empty(t, opened.Groups)
	require.Equal(t, 72*time.Hour, opened.Expires.Sub(opened.IssuedAt))

	red, blue, other := "grp_01000000000000000000000000", "grp_02000000000000000000000000", "grp_03000000000000000000000000"
	a.groups(t, red, blue, other)
	first := []string{"If-None-Match", "*"}
	documents := []string{text(1, "allow: { run.vm.cpus: { max: 8 } }\n"), named("red", "2", "allow: { run.vm.cpus: { max: 6 } }\n"),
		named("blue", "3", "force: { run: { network: { mode: allowlist } } }\n")}
	a.save(t, theDocument, documents[0], first...)
	a.save(t, placeOfGroup(blue), documents[2], first...)
	a.save(t, placeOfGroup(red), documents[1], first...)
	a.save(t, placeOfGroup(other), named("other", "1", "force: { run: { vm: { cpus: 2 } } }\n"), first...)

	_, opened = a.get(t, token, person)
	require.Equal(t, []string{"forseti:installation"}, sourcesOf(opened))
	require.Equal(t, documents[0], string(opened.Layers[0].Bytes))

	// The token has the groups in another order.
	person, token = a.person(t, blue, red)
	got, opened := a.get(t, token, person, red, blue)
	require.Equal(t, "application/json", got.header.Get("Content-Type"))
	require.Equal(t, []string{red, blue}, opened.Groups)
	require.Equal(t, []string{"forseti:installation", "forseti:" + red, "forseti:" + blue}, sourcesOf(opened))
	var layers []policy.Layer
	for i, l := range opened.Layers {
		require.Equal(t, documents[i], string(l.Bytes))
		p, err := policy.Read([]byte(documents[i]))
		require.NoError(t, err)
		layers = append(layers, policy.Layer{Source: l.Source, Policy: p})
	}
	merged, err := policy.MergeLayers(layers...)
	require.NoError(t, err)
	var says struct {
		Force, Defaults json.RawMessage
		Limits          []struct {
			Key string
			Max float64
		}
	}
	require.NoError(t, json.Unmarshal(opened.Merged, &says))
	force, err := json.Marshal(merged.Force())
	require.NoError(t, err)
	require.JSONEq(t, `{"run":{"network":{"mode":"allowlist"}}}`, string(force))
	require.JSONEq(t, string(force), string(says.Force))
	require.JSONEq(t, `{}`, string(says.Defaults))
	require.Len(t, says.Limits, len(merged.Limits()))
	for i, l := range merged.Limits() {
		_, most, ok := l.Range()
		require.True(t, ok)
		require.Equal(t, l.Key(), says.Limits[i].Key)
		require.Equal(t, *most, says.Limits[i].Max)
	}

	// A device takes the same answer.
	x, client := a.expect(t, person, a.now.Now())
	marks, err := signed.NewFileMarks(t.TempDir())
	require.NoError(t, err)
	x.OnDevice = &envelope.Device{Marks: marks, Epochs: signed.ReadEpochs(client),
		ClockJumped: func(clock, document time.Time) { t.Errorf("the clock %s is before the answer of %s", clock, document) }}
	device, err := envelope.Open(t.Context(), got.body, x)
	require.NoError(t, err)
	require.Equal(t, opened.Layers, device.Layers)

	// The credential says who is in a group, and the mark of a removed group does not.
	marked, err := a.p.store().MarkGone(t.Context(), red)
	require.NoError(t, err)
	require.True(t, marked)
	_, opened = a.get(t, token, person, red, blue)
	require.Len(t, opened.Layers, 3)
}

func TestAnswer_WhoGetsOne(t *testing.T) {
	a := serveAnswers(t)
	group, person := ids.New("grp"), ids.New("usr")
	a.groups(t, group)
	a.save(t, placeOfGroup(group), named("red", "1", ""), "If-None-Match", "*")
	a.issuer.User(t, person, map[string]any{"groups": []string{group}})
	claims := map[string]any{"sub": person, "groups": []string{group}}
	const scope = "forseti.effective"
	keys := map[string]string{
		"own":     a.issuer.KeyWith(t, map[string]any{"user": person, "groups": []string{group}}, scope),
		"acts":    a.issuer.Key(t, scope, "act_for_user"),
		"nobody":  a.issuer.Key(t, scope),
		"no user": a.issuer.Key(t, scope, "act_for_user"),
		"unscope": a.issuer.KeyWith(t, map[string]any{"user": person}, "forseti.documents.read"),
	}
	t.Cleanup(func() {
		require.NoError(t, a.cache.Del(context.Background(), testkit.UserEntry(person)))
		for _, key := range keys {
			require.NoError(t, a.cache.Del(context.Background(), testkit.KeyEntry(key)))
		}
	})
	for who, token := range map[string]string{"first party": a.issuer.Token(t, claims), "application": a.issuer.AppToken(t, claims, scope), "own key": keys["own"]} {
		_, opened := a.get(t, token, person, group)
		require.Equal(t, []string{"forseti:" + group}, sourcesOf(opened), who)
	}
	got := a.call(t, "GET", theAnswer, keys["acts"], "", "odin-user", person)
	require.Equal(t, 200, got.status, string(got.body))
	opened, err := a.onCluster(t, person, a.now.Now(), got.body, group)
	require.NoError(t, err)
	require.Len(t, opened.Layers, 1)

	for who, token := range map[string]string{
		"an application without the scope": a.issuer.AppToken(t, claims, "openid"),
		"one that is the owner's own":      a.issuer.AppToken(t, map[string]any{"sub": person, "groups": []string{group}, "own_app": true}, "openid"),
		"one whose token tells no groups":  a.issuer.AppToken(t, map[string]any{"sub": person}, scope),
		"a key without a user":             keys["nobody"], "a key without the scope": keys["unscope"],
	} {
		t.Log(who)
		a.refused(t, a.call(t, "GET", theAnswer, token, ""), 403, "forbidden")
	}
	a.refused(t, a.call(t, "GET", theAnswer, keys["no user"], "", "odin-user", ids.New("usr")), 403, "forbidden")
	a.refused(t, a.call(t, "GET", theAnswer, "", ""), 401, "missing_credentials")
	a.refused(t, a.call(t, "GET", "/forseti/v1/effective/other", a.issuer.Token(t, claims), ""), 404, "kind_unknown")
}

func TestAnswer_AConflictIsNotSigned(t *testing.T) {
	a := serveAnswers(t)
	blue, red := "grp_01000000000000000000000000", "grp_02000000000000000000000000"
	a.groups(t, blue, red)
	a.save(t, placeOfGroup(blue), named("blue", "3", "force: { run: { network: { mode: allowlist } } }\n"), "If-None-Match", "*")
	a.save(t, placeOfGroup(red)+"?accept=conflicts", named("red", "7", "force: { run: { network: { mode: agent-mcp } } }\n"), "If-None-Match", "*")
	_, token := a.person(t, red, blue)
	details := a.refused(t, a.call(t, "GET", theAnswer, token, ""), 409, "policy_conflict")
	require.Equal(t, "run.network.mode", details["key"])
	require.Equal(t, []any{map[string]any{"scope": blue, "id": "blue", "version": 3.0},
		map[string]any{"scope": red, "id": "red", "version": 7.0}}, details["documents"])
	// Somebody who is in one of the groups only is not touched.
	person, token := a.person(t, blue)
	_, opened := a.get(t, token, person, blue)
	require.Len(t, opened.Layers, 1)
}

func TestAnswer_NothingIsSignedWithoutTheRecord(t *testing.T) {
	a := serveAnswers(t)
	blue, red := ids.New("grp"), ids.New("grp")
	a.groups(t, blue, red)
	a.save(t, placeOfGroup(blue), named("blue", "1", "force: { run: { network: { mode: allowlist } } }\n"), "If-None-Match", "*")
	a.save(t, placeOfGroup(red)+"?accept=conflicts", named("red", "1", "force: { run: { network: { mode: agent-mcp } } }\n"), "If-None-Match", "*")
	_, token := a.person(t)
	_, between := a.person(t, blue, red)
	behind := func() {
		t.Helper()
		// The one whose documents are in conflict hears of the store first.
		for _, token := range []string{token, between} {
			a.refused(t, a.call(t, "GET", theAnswer, token, ""), 503, "policy_behind")
		}
	}
	_, record := a.head(t)
	require.NoError(t, a.cache.Del(t.Context(), headKey))
	behind()
	require.NoError(t, a.cache.Set(t.Context(), headKey, "no record", 0))
	behind()
	require.NoError(t, a.cache.Set(t.Context(), headKey, record, 0))
	require.Equal(t, 200, a.call(t, "GET", theAnswer, token, "").status)
	_, err := a.db.Exec(t.Context(), rq.Stmt{SQL: "UPDATE forseti_state SET seq = 1"})
	require.NoError(t, err)
	behind()
	a.lose(t)
	behind()
}

func TestAnswer_BeforeTheFirstKey(t *testing.T) {
	a := serveAnswers(t)
	p := &program{service: answering, told: &ledgertest.Book{}, db: a.db, cache: a.cache, queue: a.stack.Queue(), clock: a.now, settings: root.Settings(),
		install: install.NewReader(a.cache, a.now), boot: boot{baseURL: a.issuer.Base, tenant: a.stack.Tenant}}
	p.connect()
	web := httptest.NewServer(p.router().Public())
	defer web.Close()
	_, token := a.person(t)
	early := &api{setup: a.setup, base: web.URL}
	early.refused(t, early.call(t, "GET", theAnswer, token, ""), 503, "policy_not_ready")
}

// between does something once, after the documents were read and before the answer is signed.
type between struct {
	effective.Reads
	do    func()
	reads int
}

func (b *between) Layers(ctx context.Context, state rq.Stmt, kind string, groups []string) (int64, int64, []domain.Layer, bool, error) {
	epoch, seq, all, found, err := b.Reads.Layers(ctx, state, kind, groups)
	if b.reads++; b.reads == 1 {
		b.do()
	}
	return epoch, seq, all, found, err
}

// meanwhile is the same service, in which do happens between the reading and the signature.
func (a *answers) meanwhile(t *testing.T, do func()) (*api, *between) {
	t.Helper()
	b := &between{Reads: a.p.reads, do: do}
	a.p.reads = b
	web := httptest.NewServer(a.p.router().Public())
	t.Cleanup(web.Close)
	return &api{setup: a.setup, issuer: a.issuer, cache: a.cache, base: web.URL}, b
}

func TestAnswer_ASaveBeforeTheSignature(t *testing.T) {
	a := serveAnswers(t)
	a.save(t, theDocument, text(1, ""), "If-None-Match", "*")
	person, token := a.person(t)
	service, _ := a.meanwhile(t, func() { a.save(t, theDocument, text(2, "force: { run: { vm: { cpus: 2 } } }\n"), "If-Match", `"1"`) })
	got := service.call(t, "GET", theAnswer, token, "")
	require.Equal(t, 200, got.status, string(got.body))
	_, err := a.onCluster(t, person, a.now.Now(), got.body)
	require.ErrorIs(t, err, envelope.Stale)
	var form struct{ Payload string }
	require.NoError(t, json.Unmarshal(got.body, &form))
	payload, err := base64.RawURLEncoding.DecodeString(form.Payload)
	require.NoError(t, err)
	var says struct{ Epoch, Seq int64 }
	require.NoError(t, json.Unmarshal(payload, &says))
	require.EqualValues(t, 1, says.Seq)
	h, _ := a.head(t)
	require.EqualValues(t, 2, h.Seq)
}

func TestAnswer_ANewEpochBeforeTheSignature(t *testing.T) {
	a := serveAnswers(t)
	person, token := a.person(t)
	service, reads := a.meanwhile(t, func() {
		_, err := a.p.keys.Begin(t.Context(), "usr_one", "one", effective.Act{Reason: signed.Stolen})
		require.NoError(t, err)
	})
	got := service.call(t, "GET", theAnswer, token, "")
	require.Equal(t, 200, got.status, string(got.body))
	require.Equal(t, 2, reads.reads)
	opened, err := a.onCluster(t, person, a.now.Now(), got.body)
	require.NoError(t, err)
	require.EqualValues(t, 2, opened.Epoch)
}

// signs counts the signatures.
type signs struct {
	effective.Signer
	n *atomic.Int64
}

func (s signs) Sign(ctx context.Context, typ string, d keeper.Document, epoch, seq int64) ([]byte, error) {
	s.n.Add(1)
	return s.Signer.Sign(ctx, typ, d, epoch, seq)
}

// counted is the same service, with the number of answers that it signed.
func (a *answers) counted(t *testing.T) (*api, *atomic.Int64) {
	t.Helper()
	n, signer := new(atomic.Int64), a.p.signer
	a.p.signer = func() effective.Signer { return signs{signer(), n} }
	web := httptest.NewServer(a.p.router().Public())
	t.Cleanup(web.Close)
	return &api{setup: a.setup, issuer: a.issuer, cache: a.cache, base: web.URL}, n
}

func TestAnswer_NotModified(t *testing.T) {
	a := serveAnswers(t)
	service, count := a.counted(t)
	group := ids.New("grp")
	person := ids.New("usr")
	token := func(groups ...string) string {
		return a.issuer.Token(t, map[string]any{"sub": person, "groups": groups})
	}
	ask := func(token, tag string) answer {
		before := count.Load()
		got := service.call(t, "GET", theAnswer, token, "", "If-None-Match", tag)
		if got.status == 200 {
			before++
		}
		require.Equal(t, before, count.Load(), "only a full answer is signed")
		return got
	}
	got, _ := a.get(t, token(), person)
	tag := got.header.Get("ETag")
	require.NotEmpty(t, tag)
	same := ask(token(), tag)
	require.Equal(t, 304, same.status)
	require.Empty(t, same.body)
	require.Equal(t, tag, same.header.Get("ETag"))
	require.Equal(t, tag, ask(token(), `"other", W/`+tag).header.Get("ETag"))
	require.Equal(t, 200, ask(token(group), tag).status)

	a.now.Add(36*time.Hour - time.Second)
	require.Equal(t, 304, ask(token(), tag).status)
	a.now.Add(time.Second)
	got = ask(token(), tag)
	require.Equal(t, 200, got.status)
	tag = got.header.Get("ETag")

	a.admin = a.issuer.Token(t, map[string]any{"role": "admin"})
	a.save(t, theDocument, text(1, ""), "If-None-Match", "*")
	got = ask(token(), tag)
	require.Equal(t, 200, got.status)
	tag = got.header.Get("ETag")
	require.Equal(t, 304, ask(token(), tag).status)
	_, err := a.p.keys.Begin(t.Context(), "usr_one", "one", effective.Act{Reason: signed.Changed})
	require.NoError(t, err)
	got = ask(token(), tag)
	require.Equal(t, 200, got.status)
	// A store that is behind is no reason to keep an answer.
	require.NoError(t, a.cache.Del(t.Context(), headKey))
	a.refused(t, ask(token(), got.header.Get("ETag")), 503, "policy_behind")
}

// An answer that was made for a day is not confirmed when the setting becomes a month.
func TestAnswer_ALongerLifeIsAnotherAnswer(t *testing.T) {
	a := serveAnswers(t)
	person, _ := a.person(t)
	hours := int64(24)
	rt := authz.NewRouter(authz.Deps{Limits: httpx.Limits{Product: product, Cache: a.cache, Clock: a.now}, BaseURL: a.issuer.Base,
		InstallState: a.p.install.Phase, Verifier: a.issuer.Verifier()})
	(&effective.Answers{Signer: a.p.keys.Signer, Store: a.p.reads, Cache: a.cache, Clock: a.now, Hours: func() int64 { return hours },
		Seen: func(context.Context, string, []string) {}}).Routes(rt)
	web := httptest.NewServer(rt.Public())
	defer web.Close()
	service := &api{setup: a.setup, issuer: a.issuer, cache: a.cache, base: web.URL}
	ask := func(tag string) answer {
		return service.call(t, "GET", theAnswer, a.issuer.Token(t, map[string]any{"sub": person}), "", "If-None-Match", tag)
	}
	first := ask("")
	require.Equal(t, 200, first.status, string(first.body))
	tag := first.header.Get("ETag")
	require.Equal(t, 304, ask(tag).status)
	hours = 720
	a.now.Add(25 * time.Hour)
	_, err := a.onCluster(t, person, a.now.Now(), first.body)
	require.ErrorIs(t, err, envelope.Expired)
	got := ask(tag)
	require.Equal(t, 200, got.status)
	_, err = a.onCluster(t, person, a.now.Now(), got.body)
	require.NoError(t, err)
}

// A document whose version the database lost is a fault, and never no document.
func TestAnswer_AVersionThatIsMissing(t *testing.T) {
	a := serveAnswers(t)
	a.save(t, theDocument, text(1, ""), "If-None-Match", "*")
	_, err := a.db.Exec(t.Context(), rq.Stmt{SQL: "DELETE FROM forseti_version"})
	require.NoError(t, err)
	_, token := a.person(t)
	a.refused(t, a.call(t, "GET", theAnswer, token, ""), 500, "internal_error")
}

func TestAnswer_SixtyInAMinute(t *testing.T) {
	a := serveAnswers(t)
	person := ids.New("usr")
	key := a.issuer.KeyWith(t, map[string]any{"user": person}, "forseti.effective")
	t.Cleanup(func() { require.NoError(t, a.cache.Del(context.Background(), testkit.KeyEntry(key))) })
	token := a.issuer.Token(t, map[string]any{"sub": person})
	for i := range 60 {
		// The user's key and the user's session count together.
		require.Equal(t, 200, a.call(t, "GET", theAnswer, []string{token, key}[i%2], "").status, i)
	}
	a.now.Add(59 * time.Second)
	a.refused(t, a.call(t, "GET", theAnswer, token, ""), 429, "rate_limited")
	_, other := a.person(t)
	require.Equal(t, 200, a.call(t, "GET", theAnswer, other, "").status)
	a.now.Add(time.Second)
	require.Equal(t, 200, a.call(t, "GET", theAnswer, token, "").status)
}

// The program itself, with its own clock and settings.
func TestAnswer_TheProgram(t *testing.T) {
	a := serveDocuments(t)
	e := a.serveEffective(t)
	require.Equal(t, 200, a.call(t, "PUT", theDocument, a.token(t, "admin"), text(1, ""), "If-None-Match", "*").status)
	person := ids.New("usr")
	got := e.call(t, "GET", theAnswer, a.issuer.Token(t, map[string]any{"sub": person}), "")
	require.Equal(t, 200, got.status, string(got.body))
	opened, err := e.onCluster(t, person, time.Now(), got.body)
	require.NoError(t, err)
	require.Len(t, opened.Layers, 1)
}
