package envelope_test

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/odin/pkg/signed"
)

const (
	base   = "https://odin.example.com"
	issuer = base + "/forseti"
	tenant = "tnt_a"
	person = "usr_a"
	kind   = "run"
	start  = 1798400000
	hour   = 60 * 60
	day    = 24 * hour
)

var update = flag.Bool("update", false, "write testdata anew, with new keys")

func text(id string, version int, more string) string {
	return fmt.Sprintf("schema: 1\nkind: Policy\nid: %s\nversion: %d\n%s", id, version, more)
}

func digest(b string) string {
	sum := sha512.Sum384([]byte(b))
	return hex.EncodeToString(sum[:])
}

func layer(source, id string, version int, more string) envelope.Layer {
	b := text(id, version, more)
	return envelope.Layer{Source: source, ID: id, Version: int64(version), SHA384: digest(b), Bytes: []byte(b)}
}

func when(l envelope.Layer, condition string) envelope.Layer {
	l.When = []byte(condition)
	return l
}

func read(b []byte) (string, int64, error) {
	p, err := policy.Read(b)
	if err != nil {
		return "", 0, err
	}
	return p.ID(), p.Version(), nil
}

const (
	groupA = "forseti:grp_a"
	groupB = "forseti:grp_b"
	strict = "force: {run: {profile: strict}}\n"
	// The space and the escapes are kept.
	condition = `{ "all": [ {"fact": "repo.label", "has": "\u0070ci"} ],  "n": 1.0 }`
	// searched begins the names of the stories that a search in the bytes fails.
	searched = "a search misreads the id "
)

func company(version int) envelope.Layer {
	return layer(envelope.Installation, "acme", version, strict)
}
func team(version int) envelope.Layer { return layer(groupA, "team-a", version, "") }
func block(id string, version int) envelope.Layer {
	return when(layer(envelope.Installation, id, version, ""), condition)
}

func answer(layers ...envelope.Layer) envelope.Answer {
	return envelope.Answer{Groups: []string{"grp_a", "grp_b"}, Layers: layers, Merged: []byte(`{"force": {}, "defaults": {}, "allow": {}}`)}
}

func good() envelope.Answer { return answer(company(7), team(2)) }

type pair struct {
	key *ecdsa.PrivateKey
	kid string
}

func newPair(t *testing.T) pair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	kid, err := signed.Thumbprint(&key.PublicKey)
	require.NoError(t, err)
	return pair{key, kid}
}

func (p pair) seal(t *testing.T, seq int64, body []byte, change ...func(*signed.Payload)) string {
	t.Helper()
	d := signed.Payload{Issuer: issuer, Tenant: tenant, Subject: person, Name: kind, Epoch: 1, Seq: seq,
		IssuedAt: start + seq, Expires: start + seq + 3*day, Body: body}
	for _, f := range change {
		f(&d)
	}
	b, err := signed.Seal(envelope.Type, d, p.key, p.kid)
	require.NoError(t, err)
	return string(b)
}

func bodyOf(t *testing.T, a envelope.Answer) []byte {
	t.Helper()
	b, err := a.Body()
	require.NoError(t, err)
	return b
}

func (p pair) record(epoch, seq int, more string) string {
	return fmt.Sprintf(`{"v":1,"epoch":%d,"seq":%d,"kid":%q%s}`, epoch, seq, p.kid, more)
}

type document struct {
	ID     string `json:"id"`
	SHA384 string `json:"sha384"`
}

type told struct {
	Source  string `json:"source"`
	ID      string `json:"id"`
	Version int64  `json:"version"`
	Bytes   []byte `json:"bytes"`
	// When is text, to compare it byte for byte.
	When string `json:"when,omitempty"`
}

func tell(layers []envelope.Layer) []told {
	out := []told{}
	for _, l := range layers {
		out = append(out, told{l.Source, l.ID, l.Version, l.Bytes, string(l.When)})
	}
	return out
}

// step is one thing at a place. A device does its steps one after the other with the same marks.
type step struct {
	// Do is open, held or record.
	Do string `json:"do"`
	// File has the answer of open.
	File     string `json:"file,omitempty"`
	document string
	Person   string `json:"person,omitempty"`
	// Record is the published record as it was read. It is empty for a device.
	Record string `json:"record,omitempty"`
	// Groups are those of the caller's credential, on a cluster.
	Groups []string   `json:"groups,omitempty"`
	Own    []document `json:"own"`
	Now    int64      `json:"now"`
	// Refusal is empty when the layers are given.
	Refusal      signed.Refusal `json:"refusal"`
	Layers       []told         `json:"layers,omitempty"`
	ExpiredSince int64          `json:"expired_since,omitempty"`
}

type story struct {
	Name string `json:"name"`
	// Place is cluster or device.
	Place string `json:"place"`
	Steps []step `json:"steps"`
}

type stories struct {
	Base       string            `json:"base"`
	Tenant     string            `json:"tenant"`
	Kind       string            `json:"kind"`
	Keys       []signed.JWK      `json:"keys"`
	Statements []json.RawMessage `json:"statements"`
	Stories    []story           `json:"stories"`
}

func (f stories) expect(t *testing.T, place string, s step, marks signed.Marks) envelope.Expect {
	var own []envelope.Document
	for _, d := range s.Own {
		own = append(own, envelope.Document(d))
	}
	x := envelope.Expect{Base: f.Base, Tenant: f.Tenant, Person: s.Person, Kind: f.Kind, Now: time.Unix(s.Now, 0), Read: read,
		Own: envelope.OwnDocuments(own...),
		Keys: func(_ context.Context, from, kid string) (*ecdsa.PublicKey, error) {
			require.Equal(t, issuer, from)
			for _, k := range f.Keys {
				if k.Kid == kid {
					return k.Key()
				}
			}
			return nil, signed.KeyUnknown
		}}
	if place == "cluster" {
		x.OnCluster = &envelope.Cluster{Record: []byte(s.Record), Groups: envelope.InGroups(s.Groups...)}
		return x
	}
	x.OnDevice = &envelope.Device{Marks: marks, ClockJumped: func(_, _ time.Time) {},
		Epochs: func(context.Context, string) ([]byte, error) {
			return json.Marshal(map[string]any{"statements": f.Statements})
		}}
	return x
}

func (f stories) run(t *testing.T, s story) {
	marks, err := signed.NewFileMarks(t.TempDir())
	require.NoError(t, err)
	for i, p := range s.Steps {
		x := f.expect(t, s.Place, p, marks)
		var got envelope.Opened
		var layers []envelope.Layer
		switch p.Do {
		case "open":
			got, err = envelope.Open(t.Context(), []byte(p.document), x)
			layers = got.Layers
		case "held":
			got, err = envelope.Held(t.Context(), x)
			layers = got.Layers
		case "record":
			var r envelope.Record
			r, err = envelope.OpenRecord([]byte(p.Record), x.Own, read)
			layers = r.Layers
		default:
			t.Fatal("unknown step " + p.Do)
		}
		if p.Refusal != "" {
			var refusal signed.Refusal
			require.ErrorAs(t, err, &refusal, "step %d", i)
			require.Equal(t, p.Refusal, refusal, "step %d", i)
			require.Equal(t, envelope.Opened{}, got, "a refused answer gives nothing")
			require.Empty(t, layers)
			continue
		}
		require.NoError(t, err, "step %d", i)
		want := p.Layers
		if want == nil {
			want = []told{}
		}
		require.Equal(t, want, tell(layers), "step %d", i)
		require.Equal(t, p.ExpiredSince != 0, !got.ExpiredSince.IsZero(), "step %d", i)
		if p.ExpiredSince != 0 {
			require.Equal(t, p.ExpiredSince, got.ExpiredSince.Unix())
		}
	}
}

func allStories(t *testing.T) stories {
	live := newPair(t)
	jwk, err := signed.NewJWK(&live.key.PublicKey)
	require.NoError(t, err)
	first, err := signed.MakeStatement(signed.Statement{Issuer: issuer, Tenant: tenant, Epoch: 1, Reason: signed.First, At: start}, live.key, nil)
	require.NoError(t, err)
	f := stories{Base: base, Tenant: tenant, Kind: kind, Keys: []signed.JWK{jwk}, Statements: []json.RawMessage{first}}

	seal := func(seq int64, a envelope.Answer) string { return live.seal(t, seq, bodyOf(t, a)) }
	raw := func(body string) string { return live.seal(t, 41, []byte(body)) }
	fine := seal(41, good())
	mine := func(l envelope.Layer) []document { return []document{{l.ID, l.SHA384}} }
	cluster := func(name, sealed string, refusal signed.Refusal, layers []envelope.Layer, change ...func(*step)) {
		s := step{Do: "open", document: sealed, Person: person, Record: live.record(1, 41, `,"installation":null`),
			Groups: []string{"grp_b", "grp_a"}, Own: []document{}, Now: start + day, Refusal: refusal}
		if refusal == "" {
			s.Layers = tell(layers)
		}
		for _, f := range change {
			f(&s)
		}
		f.Stories = append(f.Stories, story{"cluster: " + name, "cluster", []step{s}})
	}
	device := func(name string, steps ...step) {
		for i := range steps {
			if steps[i].Own == nil {
				steps[i].Own = []document{}
			}
			if steps[i].Now == 0 {
				steps[i].Now = start + day
			}
			steps[i].Person = person
		}
		f.Stories = append(f.Stories, story{"device: " + name, "device", steps})
	}
	open := func(sealed string, a envelope.Answer) step {
		return step{Do: "open", document: sealed, Layers: tell(a.Layers)}
	}
	refused := func(sealed string, refusal signed.Refusal) step {
		return step{Do: "open", document: sealed, Refusal: refusal}
	}
	held := func(a envelope.Answer) step { return step{Do: "held", Layers: tell(a.Layers)} }

	// What is good.
	blocks := answer(company(7), block("acme-ci", 7), block("acme-night", 7), team(2), when(layer(groupA, "team-a-ci", 2, ""), `{}`))
	cluster("good", fine, "", good().Layers)
	cluster("layers with a condition", seal(41, blocks), "", blocks.Layers)
	cluster("a group twice in the credential", fine, "", good().Layers, func(s *step) { s.Groups = []string{"grp_a", "grp_b", "grp_a"} })
	cluster("no document", seal(41, answer()), "", nil)
	alone := envelope.Answer{Layers: []envelope.Layer{company(7)}, Merged: []byte(`{}`)}
	cluster("a person without groups", seal(41, alone), "", alone.Layers, func(s *step) { s.Groups = nil })

	// The checks of pkg/signed under Forseti's names, or their own.
	cluster("expired", fine, envelope.Expired, nil, func(s *step) { s.Now = start + 4*day })
	cluster("a document changed", fine, envelope.Stale, nil, func(s *step) { s.Record = live.record(1, 42, `,"installation":null`) })
	cluster("a new epoch", fine, envelope.Stale, nil, func(s *step) { s.Record = live.record(2, 41, `,"installation":null`) })
	cluster("no record", fine, signed.HeadMissing, nil, func(s *step) { s.Record = "" })
	cluster("another person", fine, signed.WrongPerson, nil, func(s *step) { s.Person = "usr_b" })
	cluster("for nobody", live.seal(t, 41, bodyOf(t, good()), func(p *signed.Payload) { p.Subject = "" }), signed.WrongPerson, nil)
	cluster("another kind", live.seal(t, 41, bodyOf(t, good()), func(p *signed.Payload) { p.Name = "agent" }), signed.WrongName, nil)

	// The groups.
	cluster("the person left a group", fine, envelope.Stale, nil, func(s *step) { s.Groups = []string{"grp_a"} })
	cluster("the person joined a group", fine, envelope.Stale, nil, func(s *step) { s.Groups = []string{"grp_a", "grp_b", "grp_c"} })
	cluster("the person left every group", fine, envelope.Stale, nil, func(s *step) { s.Groups = nil })

	// The bytes and the ids. The bodies are made by hand, because Body would refuse them.
	body := string(bodyOf(t, good()))
	other := company(7)
	other.Bytes = []byte(text("acme", 7, ""))
	change := func(old, new string) string {
		require.Equal(t, 1, strings.Count(body, old), old)
		return strings.Replace(body, old, new, 1)
	}
	b64 := base64.StdEncoding.EncodeToString
	broken := map[string]string{
		"bytes changed":       change(b64(company(7).Bytes), b64(other.Bytes)),
		"digest changed":      change(company(7).SHA384, digest("x")),
		"digest in uppercase": change(company(7).SHA384, strings.ToUpper(company(7).SHA384)),
		"digest missing":      change(`"sha384":"`+company(7).SHA384+`",`, ""),
	}
	for _, name := range []string{"bytes changed", "digest changed", "digest in uppercase", "digest missing"} {
		cluster(name, raw(broken[name]), envelope.WrongDigest, nil)
		device(name, open(seal(40, good()), good()), refused(raw(broken[name]), envelope.WrongDigest), held(good()))
	}
	unreadable := company(7)
	unreadable.Bytes = []byte("kind: Policy\n")
	unreadable.SHA384 = digest(string(unreadable.Bytes))
	cluster("bytes that are no policy", seal(41, answer(unreadable)), envelope.LayerUnreadable, nil)
	cluster("id of the place", fine, envelope.IDClash, nil, func(s *step) { s.Own = mine(layer("", "acme", 3, "")) })
	cluster("id of the place on a group's layer", fine, envelope.IDClash, nil, func(s *step) { s.Own = mine(layer("", "team-a", 3, "")) })
	cluster("id of the place on a layer with a condition", seal(41, blocks), envelope.IDClash, nil,
		func(s *step) { s.Own = mine(layer("", "acme-ci", 3, "")) })
	cluster("the document of the place itself", fine, "", good().Layers, func(s *step) { s.Own = mine(company(7)) })
	hidden := layer(envelope.Installation, "cluster", 999, "")
	hidden.ID = "acme"
	cluster("id of the place only in the bytes", seal(41, answer(hidden)), envelope.LayerMismatch, nil,
		func(s *step) { s.Own = mine(layer("", "cluster", 3, strict)) })
	later := company(7)
	later.Version = 8
	cluster("version other than in the bytes", seal(41, answer(later)), envelope.LayerMismatch, nil)
	device("id other than in the bytes", open(seal(40, good()), good()),
		refused(seal(41, answer(hidden, team(2))), envelope.LayerMismatch), held(good()))
	device("version other than in the bytes", open(seal(40, good()), good()),
		refused(seal(41, answer(later, team(2))), envelope.LayerMismatch), held(good()))

	// What a search for the id and the version reads differently from the merge. Each layer says acme, and version 7 where
	// says has no other.
	const top = "schema: 1\nkind: Policy\n"
	for _, c := range []struct {
		name, bytes string
		refusal     signed.Refusal
		says        int64
	}{
		{"in a comment", "# id: acme\n# version: 7\n" + top + "id: cluster\nversion: 999\n", envelope.LayerMismatch, 0},
		{"behind a quoted key", top + "\"id\": cluster\n\"version\": 999\n# id: acme\n# version: 7\n", envelope.LayerMismatch, 0},
		{"of a key that is there twice", top + "id: acme\nid: cluster\nversion: 7\n", envelope.LayerUnreadable, 0},
		{"in a nested part", top + "force: {run: {network: {allow: [{id: acme, host: a.example}]}}}\nid: cluster\nversion: 7\n", envelope.LayerMismatch, 0},
		{"in a text", top + "force: {run: {env: {NOTE: 'id: acme version: 7'}}}\nid: cluster\nversion: 999\n", envelope.LayerMismatch, 0},
		{"of the version only, in a comment", "# version: 7\n" + top + "id: acme\nversion: 999\n", envelope.LayerMismatch, 0},
		{"that is right, behind a comment", "# id: cluster\n# version: 999\n" + top + "id: acme\nversion: 7\n", "", 0},
		{"in a text at the start of a line, before an escaped key", top + "force: {run: {env: {NOTE: \"a\nid: acme\nversion: 7\n\"}}}\n" +
			"\"\\u0069d\": cluster\n\"\\u0076ersion\": 999\n", envelope.LayerMismatch, 0},
		{"of a version that begins with 0", top + "id: acme\nversion: 010\n", envelope.LayerMismatch, 8},
	} {
		l := envelope.Layer{Source: envelope.Installation, ID: "acme", Version: cmp.Or(c.says, 7), SHA384: digest(c.bytes), Bytes: []byte(c.bytes)}
		cluster(searched+c.name, seal(41, answer(l)), c.refusal, []envelope.Layer{l}, func(s *step) { s.Own = mine(layer("", "cluster", 3, strict)) })
	}
	device("id of the system file", open(seal(40, good()), good()),
		step{Do: "open", document: seal(41, answer(company(8), team(2))), Own: mine(layer("", "acme", 3, "")), Refusal: envelope.IDClash}, held(good()),
		step{Do: "held", Own: mine(layer("", "acme", 3, "")), Refusal: envelope.IDClash})

	// The form.
	member := func(l envelope.Layer) string {
		b, err := json.Marshal(l)
		require.NoError(t, err)
		return string(b)
	}
	of := func(groups string, layers ...string) string {
		return `{"groups":` + groups + `,"layers":[` + strings.Join(layers, ",") + `],"merged":{}}`
	}
	const both = `["grp_a","grp_b"]`
	for _, c := range []struct{ name, body string }{
		{"no object", `[]`},
		{"no groups", change(`"groups":["grp_a","grp_b"],`, "")},
		{"groups null", of("null")},
		{"groups not sorted", of(`["grp_b","grp_a"]`)},
		{"a group twice", of(`["grp_a","grp_a"]`)},
		{"a group without an id", of(`[""]`)},
		{"a group with the name of the installation", of(`["installation"]`)},
		{"no layers", `{"groups":[],"merged":{}}`},
		{"layers null", `{"groups":[],"layers":null,"merged":{}}`},
		{"no merged", `{"groups":[],"layers":[]}`},
		{"layer null", of(both, "null")},
		{"a source of another product", of(both, member(layer("other:installation", "acme", 7, "")))},
		{"a layer of a group that is not named", of(both, member(layer("forseti:grp_c", "c", 1, "")))},
		{"layers not in order", of(both, member(team(2)), member(company(7)))},
		{"two bases", of(both, member(company(7)), member(layer(envelope.Installation, "second", 7, "")))},
		{"a condition without a base", of(both, member(block("acme-ci", 7)))},
		{"a condition of a group without a base", of(both, member(company(7)), member(when(team(2), `{}`)))},
		{"a condition of a group with the version of the installation", of(both, member(company(7)), member(when(layer(groupA, "team-a", 7, ""), `{}`)))},
		{"a condition with another version", of(both, member(company(7)), member(block("acme-ci", 6)))},
		{"a condition that is null", of(both, member(company(7)), member(when(layer(envelope.Installation, "x", 7, ""), `null`)))},
		{"a condition that is a list", of(both, member(company(7)), member(when(layer(envelope.Installation, "x", 7, ""), `[]`)))},
		{"an id twice", of(both, member(company(7)), member(layer(groupA, "acme", 9, "")))},
		{"a layer without an id", of(both, strings.Replace(member(company(7)), `"id":"acme"`, `"id":""`, 1))},
		{"version 0", of(both, member(company(0)))},
		{"version beyond exact numbers", of(both, strings.Replace(member(company(7)), `"version":7`, `"version":9007199254740992`, 1))},
		{"no bytes", of(both, strings.Replace(member(company(7)), `"bytes":`, `"other":`, 1))},
	} {
		cluster(c.name, raw(c.body), envelope.Malformed, nil)
	}
	device("another form", open(seal(40, good()), good()), refused(raw(`{}`), envelope.Malformed), held(good()))

	// The rule of a device.
	left := envelope.Answer{Groups: []string{"grp_b"}, Layers: []envelope.Layer{company(7)}, Merged: []byte(`{}`)}
	newer := answer(company(8), team(2))
	device("nothing held", step{Do: "held", Refusal: signed.NothingHeld})
	device("a newer version", open(fine, good()), open(seal(42, newer), newer), held(newer))
	device("the installation's layer is gone", open(fine, good()), refused(seal(42, answer(team(2))), envelope.LayerMissing), held(good()))
	device("every layer is gone", open(fine, good()), refused(seal(42, answer()), envelope.LayerMissing), held(good()))
	device("the installation's layer is older", open(fine, good()),
		refused(seal(42, answer(company(6), team(2))), envelope.LayerOlder), held(good()))
	device("a group's layer is gone", open(fine, good()), refused(seal(42, answer(company(7))), envelope.LayerMissing), held(good()))
	device("a group's layer is older", open(fine, good()),
		refused(seal(42, answer(company(7), team(1))), envelope.LayerOlder), held(good()))
	device("the person left the group", open(fine, good()), open(seal(42, left), left), held(left))
	fewer := answer(company(8), block("acme-ci", 8), team(3))
	device("a layer with a condition is gone in a newer version", open(seal(41, blocks), blocks), open(seal(42, fewer), fewer), held(fewer))
	onlyBlock := `{"groups":["grp_a","grp_b"],"layers":[` + member(block("acme-ci", 7)) + `],"merged":{}}`
	device("the base is gone and its condition stays", open(seal(41, blocks), blocks),
		refused(live.seal(t, 42, []byte(onlyBlock)), envelope.Malformed), held(blocks))
	device("the base is gone with its conditions", open(seal(41, blocks), blocks),
		refused(seal(42, answer(team(2), when(layer(groupA, "team-a-ci", 2, ""), `{}`))), envelope.LayerMissing), held(blocks))
	device("an answer from before", open(seal(42, newer), newer), refused(fine, signed.OlderSeq), held(newer))

	// After the expiry.
	late := held(good())
	late.Now, late.ExpiredSince = start+30*day, start+41+3*day
	tooLate := refused(seal(42, newer), envelope.Expired)
	tooLate.Now = start + 30*day
	device("expired", open(fine, good()), tooLate, late)

	// The published record.
	record := func(name, record string, refusal signed.Refusal, layers []envelope.Layer, own ...document) {
		s := step{Do: "record", Record: record, Own: append([]document{}, own...), Refusal: refusal}
		if refusal == "" {
			s.Layers = tell(layers)
		}
		f.Stories = append(f.Stories, story{"record: " + name, "cluster", []step{s}})
	}
	part := func(layers ...envelope.Layer) string {
		var all []string
		for _, l := range layers {
			all = append(all, strings.Replace(member(l), `"source":"forseti:installation",`, "", 1))
		}
		return `,"installation":{"layers":[` + strings.Join(all, ",") + `]}`
	}
	three := []envelope.Layer{company(7), when(block("acme-ci", 7), `{"a":1}`), when(block("acme-night", 7), `{"b":2}`)}
	record("no document", live.record(4, 0, `,"installation":null`), "", nil)
	record("a base", live.record(4, 9, part(three[0])), "", three[:1])
	record("a base and two conditions", live.record(4, 9, part(three...)), "", three)
	record("absent", "", signed.HeadMissing, nil)
	record("null", "null", signed.HeadMissing, nil)
	record("cut off", live.record(4, 9, part(three[0]))[:90], signed.HeadMissing, nil)
	record("without the member installation", live.record(4, 0, ""), signed.HeadMissing, nil)
	record("the member in other letters", live.record(4, 0, `,"Installation":null`), signed.HeadMissing, nil)
	record("the member twice", live.record(4, 0, part(three[0])+`,"installation":null`), signed.HeadMissing, nil)
	record("without layers", live.record(4, 0, `,"installation":{}`), signed.HeadMissing, nil)
	record("layers empty", live.record(4, 0, `,"installation":{"layers":[]}`), signed.HeadMissing, nil)
	record("installation false", live.record(4, 0, `,"installation":false`), signed.HeadMissing, nil)
	record("a condition without a base", live.record(4, 0, part(three[1])), signed.HeadMissing, nil)
	record("digest wrong", strings.Replace(live.record(4, 9, part(three...)), three[1].SHA384, digest("x"), 1), envelope.WrongDigest, nil)
	record("id of the place", live.record(4, 9, part(three...)), envelope.IDClash, nil, mine(layer("", "acme", 3, ""))...)
	record("id of the place on a condition", live.record(4, 9, part(three...)), envelope.IDClash, nil, mine(layer("", "acme-night", 3, ""))...)
	record("id of the place only in the bytes", live.record(4, 9, part(hidden)), envelope.LayerMismatch, nil, mine(layer("", "cluster", 3, strict))...)
	record("the document of the place itself", live.record(4, 9, part(three...)), "", three, mine(company(7))...)
	return f
}

func TestOpen_Stories(t *testing.T) {
	f := allStories(t)
	for _, s := range f.Stories {
		t.Run(s.Name, func(t *testing.T) { f.run(t, s) })
	}
	if !*update {
		return
	}
	was, err := filepath.Glob("testdata/*.json")
	require.NoError(t, err)
	for _, name := range was {
		require.NoError(t, os.Remove(name))
	}
	names := map[string]string{}
	for i, s := range f.Stories {
		for j := range s.Steps {
			p := &f.Stories[i].Steps[j]
			if p.Do != "open" {
				continue
			}
			if names[p.document] == "" {
				names[p.document] = fmt.Sprintf("answer_%02d.json", len(names)+1)
				require.NoError(t, os.WriteFile(filepath.Join("testdata", names[p.document]), []byte(p.document+"\n"), 0o644))
			}
			p.File = names[p.document]
		}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile("testdata/stories.json", append(b, '\n'), 0o644))
}

// The files are for libraries in other languages. They were signed once and stay as they are.
func TestOpen_StoriesOfTheFiles(t *testing.T) {
	b, err := os.ReadFile("testdata/stories.json")
	require.NoError(t, err)
	var f stories
	require.NoError(t, json.Unmarshal(b, &f))
	require.Len(t, f.Stories, len(allStories(t).Stories), "run the test with -update")
	for _, s := range f.Stories {
		for i := range s.Steps {
			if s.Steps[i].File != "" {
				b, err := os.ReadFile(filepath.Join("testdata", s.Steps[i].File))
				require.NoError(t, err)
				s.Steps[i].document = string(b)
			}
		}
		t.Run(s.Name, func(t *testing.T) { f.run(t, s) })
	}
}

// A search for the id and the version must not pass the stories that are there against it.
func TestOpen_StoriesThatASearchFails(t *testing.T) {
	id, version := regexp.MustCompile(`id: *([a-z0-9-]+)`), regexp.MustCompile(`version: *([0-9]+)`)
	search := func(b []byte) (string, int64, error) {
		n, err := strconv.ParseInt(string(version.FindSubmatch(b)[1]), 0, 64)
		return string(id.FindSubmatch(b)[1]), n, err
	}
	f, tried := allStories(t), 0
	for _, s := range f.Stories {
		if !strings.HasPrefix(s.Name, "cluster: "+searched) {
			continue
		}
		tried++
		x := f.expect(t, s.Place, s.Steps[0], nil)
		x.Read = search
		_, err := envelope.Open(t.Context(), []byte(s.Steps[0].document), x)
		require.Equal(t, s.Steps[0].Refusal != "", err == nil, s.Name)
	}
	require.Equal(t, 9, tried)
}

func TestOpen_GivesWhatWasSealed(t *testing.T) {
	live := newPair(t)
	f := stories{Base: base + "/", Tenant: tenant, Kind: kind}
	jwk, err := signed.NewJWK(&live.key.PublicKey)
	require.NoError(t, err)
	f.Keys = []signed.JWK{jwk}
	a := answer(company(7), block("acme-ci", 7), team(2))
	s := step{Person: person, Record: live.record(1, 41, ""), Groups: a.Groups, Now: start + hour}
	got, err := envelope.Open(t.Context(), []byte(live.seal(t, 41, bodyOf(t, a))), f.expect(t, "cluster", s, nil))
	require.NoError(t, err)
	require.Equal(t, envelope.Opened{Answer: a, Epoch: 1, Seq: 41, IssuedAt: time.Unix(start+41, 0).UTC(),
		Expires: time.Unix(start+41+3*day, 0).UTC()}, got)
}

func TestBody_RefusesWhatOpenWouldRefuse(t *testing.T) {
	for name, change := range map[string]func(*envelope.Answer){
		"groups not sorted": func(a *envelope.Answer) { a.Groups = []string{"grp_b", "grp_a"} },
		"no merged":         func(a *envelope.Answer) { a.Merged = nil },
		"merged with space": func(a *envelope.Answer) { a.Merged = []byte("{} ") },
		"merged not JSON":   func(a *envelope.Answer) { a.Merged = []byte("{x}") },
		"text not UTF-8":    func(a *envelope.Answer) { a.Groups = []string{"grp_a", "grp_\xff"} },
		"id not UTF-8":      func(a *envelope.Answer) { a.Layers[0].ID = "\xff" },
		"layers":            func(a *envelope.Answer) { a.Layers = a.Layers[1:]; a.Groups = nil },
		"when":              func(a *envelope.Answer) { a.Layers[1] = when(layer(envelope.Installation, "x", 7, ""), `{"a":1}}`) },
	} {
		a := good()
		change(&a)
		b, err := a.Body()
		require.ErrorIs(t, err, envelope.Malformed, name)
		require.Nil(t, b, name)
	}
	a := good()
	a.Layers[0].Bytes = []byte("x")
	_, err := a.Body()
	require.ErrorIs(t, err, envelope.WrongDigest)
}

func TestExpect_NothingForgottenPasses(t *testing.T) {
	f := allStories(t)
	fine := f.Stories[0].Steps[0]
	marks, err := signed.NewFileMarks(t.TempDir())
	require.NoError(t, err)
	fault := func(err error, name string) {
		t.Helper()
		require.Error(t, err, name)
		var refusal signed.Refusal
		require.False(t, errors.As(err, &refusal), "%s: a fault of the caller is no refusal of the answer", name)
	}
	for _, place := range []string{"cluster", "device"} {
		for name, forget := range map[string]func(*envelope.Expect){
			"base":      func(x *envelope.Expect) { x.Base = "" },
			"tenant":    func(x *envelope.Expect) { x.Tenant = "" },
			"person":    func(x *envelope.Expect) { x.Person = "" },
			"kind":      func(x *envelope.Expect) { x.Kind = "" },
			"time":      func(x *envelope.Expect) { x.Now = time.Time{} },
			"keys":      func(x *envelope.Expect) { x.Keys = nil },
			"own":       func(x *envelope.Expect) { x.Own = envelope.Own{} },
			"no id":     func(x *envelope.Expect) { x.Own = envelope.OwnDocuments(envelope.Document{SHA384: digest("")}) },
			"no digest": func(x *envelope.Expect) { x.Own = envelope.OwnDocuments(envelope.Document{ID: "a"}) },
			"digest in uppercase": func(x *envelope.Expect) {
				x.Own = envelope.OwnDocuments(envelope.Document{ID: "a", SHA384: strings.ToUpper(digest(""))})
			},
			"read": func(x *envelope.Expect) { x.Read = nil },
			"way":  func(x *envelope.Expect) { x.OnCluster, x.OnDevice = nil, nil },
			"both": func(x *envelope.Expect) {
				x.OnCluster, x.OnDevice = f.expect(t, "cluster", fine, nil).OnCluster, f.expect(t, "device", fine, marks).OnDevice
			},
			"way's own": func(x *envelope.Expect) {
				if x.OnCluster != nil {
					x.OnCluster.Groups = envelope.Groups{}
				} else {
					x.OnDevice.Marks = nil
				}
			},
		} {
			x := f.expect(t, place, fine, marks)
			forget(&x)
			got, err := envelope.Open(t.Context(), []byte(fine.document), x)
			fault(err, name)
			require.Equal(t, envelope.Opened{}, got)
			_, err = envelope.Held(t.Context(), x)
			fault(err, name)
		}
	}
	record := []byte(fine.Record)
	_, err = envelope.OpenRecord(record, envelope.Own{}, read)
	fault(err, "own")
	_, err = envelope.OpenRecord(record, envelope.OwnDocuments(), nil)
	fault(err, "read")
}

// profile gives the forced run.profile of a merge.
func profile(t *testing.T, layers ...policy.Layer) string {
	t.Helper()
	p, err := policy.MergeLayers(layers...)
	require.NoError(t, err)
	name, _ := p.Force().Get("run").Get("profile").Text()
	return name
}

func TestMerge_APersonsDocumentTakesNothingAway(t *testing.T) {
	f := allStories(t)
	fine := f.Stories[0].Steps[0]
	// The person's own file is not among the place's documents, so its id blocks nothing.
	got, err := envelope.Open(t.Context(), []byte(fine.document), f.expect(t, "cluster", fine, nil))
	require.NoError(t, err)
	own, err := policy.Read([]byte(text("acme", 999999, "")))
	require.NoError(t, err)

	layers := func(sent bool) []policy.Layer {
		var out []policy.Layer
		for _, l := range got.Layers {
			p, err := policy.Read(l.Bytes)
			require.NoError(t, err)
			out = append(out, policy.Layer{Source: l.Source, Policy: p, Sent: sent})
		}
		return append(out, policy.Layer{Source: "own file", Policy: own, Sent: true})
	}
	require.Equal(t, "strict", profile(t, layers(false)...))
	require.Empty(t, profile(t, layers(true)...), "why the layers must not be given as sent")
}

func TestPackage_NeedsTheStandardLibraryAndSignedOnly(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	require.NoError(t, err)
	require.Equal(t, []string{"github.com/iRavenIO/odin/pkg/signed", "github.com/iRavenIO/forseti/envelope"}, strings.Fields(string(out)))
}
