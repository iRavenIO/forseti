//go:build integration && proof

package app

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/envelope/fold"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/signed"
)

const red, blue = "grp_01000000000000000000000000", "grp_02000000000000000000000000"

// Each place has an address of its own, as in an installation. The open routes count the requests of each address.
const behindProxy = "ODIN_TRUSTED_PROXIES=1"

func address() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return fmt.Sprintf("10.%d.%d.%d", b[0], b[1], b[2])
}

// holds prints the line of a case. The script counts them.
func holds(name string) { fmt.Println("case holds: " + name) }

// stage is both services as programs, and an administrator.
type stage struct {
	documents, effective *api
	admin, owner         string
}

func play(t *testing.T) *stage {
	t.Helper()
	a := serveDocuments(t)
	a.env = append(a.env, behindProxy)
	e := a.serveEffective(t)
	keepEntry(t, a.cache, groupsRecord)
	setEntry(t, a.cache, groupsRecord, map[string]any{"v": 1, "groups": []string{red, blue}})
	return &stage{a, e, a.token(t, "admin"), a.issuer.Token(t, map[string]any{"role": "owner"})}
}

// save saves a document at a place where version was live before, or none.
func (s *stage) save(t *testing.T, place string, was int, document string) {
	t.Helper()
	got := s.put(t, place, "", s.admin, was, document)
	require.Equal(t, 200, got.status, string(got.body))
}

func (s *stage) put(t *testing.T, place, query, token string, was int, document string) answer {
	t.Helper()
	header := []string{"If-None-Match", "*"}
	if was > 0 {
		header = []string{"If-Match", fmt.Sprintf(`"%d"`, was)}
	}
	return s.documents.call(t, "PUT", place+query, token, document, header...)
}

// client is the program forseti-proof, for one person at one place.
type client struct {
	person, token, dir string
	in                 io.Writer
	out                *bufio.Scanner
}

func (s *stage) person(t *testing.T, groups ...string) (id, token string) {
	t.Helper()
	id = ids.New("usr")
	return id, s.documents.issuer.Token(t, map[string]any{"sub": id, "groups": groups})
}

func (s *stage) place(t *testing.T, groups []string, more ...string) *client {
	t.Helper()
	id, token := s.person(t, groups...)
	return s.placeOf(t, id, token, s.effective.base, groups, more...)
}

func (s *stage) placeOf(t *testing.T, id, token, at string, groups []string, more ...string) *client {
	t.Helper()
	return s.placeAt(t, s.documents.issuer.Base, id, token, at, groups, more...)
}

// placeAt is a place of the installation with the address base. Forseti answers it at another one.
func (s *stage) placeAt(t *testing.T, base, id, token, at string, groups []string, more ...string) *client {
	t.Helper()
	c := &client{person: id, token: token, dir: t.TempDir()}
	a := s.documents
	cmd := exec.CommandContext(t.Context(), filepath.Join(os.Getenv("FORSETI_BIN"), "forseti-proof"), append([]string{
		"-base", base, "-at", at, "-from", address(), "-tenant", a.stack.Tenant, "-person", id, "-groups", strings.Join(groups, ","), "-dir", c.dir}, more...)...)
	cmd.Env = append(a.as(answering), "FORSETI_PROOF_TOKEN="+token)
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _, _ = in.Close(), cmd.Wait() })
	c.in, c.out = in, bufio.NewScanner(out)
	return c
}

func (c *client) send(t *testing.T, command string) {
	t.Helper()
	_, err := fmt.Fprintln(c.in, command)
	require.NoError(t, err)
}

func (c *client) reply(t *testing.T) string {
	t.Helper()
	var said []string
	for c.out.Scan() {
		if c.out.Text() == "." {
			return strings.Join(said, "\n")
		}
		said = append(said, c.out.Text())
	}
	require.FailNow(t, "the client ended", strings.Join(said, "\n"))
	return ""
}

// do sends a command and expects each of the words in the reply. An answer that is no refusal must not be taken for one, and
// the other way round.
func (c *client) do(t *testing.T, command string, words ...string) string {
	t.Helper()
	c.send(t, command)
	said := c.reply(t)
	for _, word := range words {
		require.Contains(t, said, word, command)
	}
	refused := strings.Contains(said, "refused: ")
	require.Equal(t, strings.Contains(strings.Join(words, " "), "refused: "), refused, "%s: %s", command, said)
	return said
}

func (c *client) later(t *testing.T, d time.Duration) {
	t.Helper()
	c.do(t, "now "+time.Now().Add(d).UTC().Format(time.RFC3339))
}

func write(t *testing.T, text string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "document")
	require.NoError(t, os.WriteFile(name, []byte(text), 0o600))
	return name
}

const max2 = "allow: { run.vm.cpus: { max: 2 } }\n"

func TestProof_ThePathThatMustWork(t *testing.T) {
	s := play(t)
	s.save(t, theDocument, 0, text(1, "force: { run: { network: { mode: allowlist } } }\nallow: { run.vm.cpus: { max: 8 } }\n"))
	s.save(t, placeOfGroup(red), 0, named("red", "3", max2))
	own := write(t, named("mine", "1", "allow: { run.maxMinutes: { max: 30 } }\n"))
	in, out := s.place(t, []string{red}, "-own", own), s.place(t, nil, "-own", own)
	for _, c := range []*client{in, out} {
		c.do(t, "fetch", "opened: epoch 1")
		c.do(t, "ask run.network.mode open", "refused: ", "rule: run.network.mode in acme version 1 of forseti:installation")
		c.do(t, "ask run.maxMinutes 60", "refused: ", "rule: run.maxMinutes in mine version 1 of person")
	}
	in.do(t, "ask run.vm.cpus 4", "refused: ", "rule: run.vm.cpus in red version 3 of forseti:"+red)
	out.do(t, "ask run.vm.cpus 4", "allowed: run.vm.cpus 4")
	holds("a person in the group is refused and told the rule, and one outside is allowed")
}

func TestProof_NoFailureReadsAsYes(t *testing.T) {
	s := play(t)
	s.save(t, theDocument, 0, text(1, "force: { run: { network: { mode: allowlist } } }\n"))
	s.save(t, placeOfGroup(red), 0, named("red", "1", "allow: { run.vm.cpus: { max: 8 } }\n"))

	c := s.place(t, []string{red})
	c.do(t, "ask run.vm.cpus 1", "refused: signed_nothing_held")
	device := s.place(t, []string{red}, "-device")
	device.do(t, "ask run.vm.cpus 1", "refused: signed_nothing_held")
	holds("nothing held")

	// The answers that somebody kept from before.
	kept := func(c *client) string {
		t.Helper()
		got := s.effective.call(t, "GET", theAnswer, c.token, "")
		require.Equal(t, 200, got.status)
		return write(t, string(got.body))
	}
	first := kept(device)
	device.do(t, "fetch", "opened: ")
	c.do(t, "fetch", "opened: ")
	c.do(t, "ask run.vm.cpus 4", "allowed: ")

	s.save(t, placeOfGroup(red), 1, named("red", "2", max2))
	c.do(t, "ask run.vm.cpus 4", "refused: policy_stale")
	holds("an answer from before a document got stricter, on a cluster")
	device.do(t, "fetch", "opened: ")
	device.do(t, "take "+first, "refused: signed_older_seq")
	device.do(t, "ask run.vm.cpus 4", "refused: ", "red version 2")
	holds("a lower seq")
	c.do(t, "fetch", "opened: ")

	// Each of these is the good answer of another person, kind, or address.
	good := kept(c)
	b, err := os.ReadFile(good)
	require.NoError(t, err)
	var whole map[string]string
	require.NoError(t, json.Unmarshal(b, &whole))
	signature := []byte(whole["signature"])
	signature[0] = map[bool]byte{true: 'B', false: 'A'}[signature[0] == 'A']
	whole["signature"] = string(signature)
	b, err = json.Marshal(whole)
	require.NoError(t, err)
	broken := write(t, string(b))
	for name, one := range map[string]struct {
		c    *client
		file string
		code string
	}{
		"signature": {c, broken, "signed_wrong_signature"},
		"person":    {s.placeOf(t, ids.New("usr"), c.token, s.effective.base, []string{red}), good, "signed_wrong_person"},
		"kind":      {s.placeOf(t, c.person, c.token, s.effective.base, []string{red}, "-device", "-kind", "walk"), good, "signed_wrong_name"},
	} {
		one.c.do(t, "take "+one.file, "refused: "+one.code)
		holds("a wrong " + name)
	}
	s.forged(t)

	clash := write(t, named("red", "1", "allow: { run.vm.cpus: { max: 64 } }\n"))
	s.placeOf(t, c.person, c.token, s.effective.base, []string{red}, "-site", clash).do(t, "fetch", "refused: policy_id_clash")
	_, err = envelope.OpenRecord([]byte(mustHead(t, s)), envelope.OwnDocuments(envelope.Document{ID: "acme", SHA384: digestOf("x")}), readPolicy)
	require.ErrorIs(t, err, envelope.IDClash)
	holds("a layer or the record with the id of the place's own document")

	huge := write(t, named("acme", "999999", ""))
	liar := s.placeOf(t, c.person, c.token, s.effective.base, []string{red}, "-own", huge)
	liar.do(t, "fetch", "opened: ")
	liar.do(t, "ask run.network.mode open", "refused: ", "acme version 1")
	holds("a person's document with the id of a layer and a huge version")

	s.put(t, placeOfGroup(blue), "?accept=conflicts", s.admin, 0, named("blue", "1", "allow: { run.vm.cpus: { min: 4 } }\n"))
	both := s.place(t, []string{red, blue})
	both.do(t, "fetch", "refused: 409 policy_conflict", "run.vm.cpus", `"red"`, `"blue"`)
	both.do(t, "ask run.vm.cpus 1", "refused: signed_nothing_held")
	holds("two documents that cannot hold together")

	// The record goes, and then the database falls below it.
	_, record := s.documents.head(t)
	require.NoError(t, s.documents.cache.Del(t.Context(), headKey))
	c.do(t, "ask run.vm.cpus 1", "refused: signed_head_missing")
	require.NoError(t, s.documents.cache.Set(t.Context(), headKey, record, 0))
	_, err = s.documents.db.Exec(t.Context(), rq.Stmt{SQL: "UPDATE forseti_state SET seq = 1"})
	require.NoError(t, err)
	s.place(t, []string{red}).do(t, "fetch", "refused: 503 policy_behind")
	holds("the record removed, and a database below it")
}

func TestProof_NoDocumentForAPerson(t *testing.T) {
	s := play(t)
	c := s.place(t, nil, "-own", write(t, named("mine", "1", max2)))
	c.do(t, "fetch", "0 layers")
	c.do(t, "ask run.vm.cpus 4", "refused: ", "mine version 1 of person")
	c.do(t, "ask run.network.mode open", "allowed: ")
	holds("no document for the person")
}

func readPolicy(b []byte) (string, int64, error) {
	p, err := policy.Read(b)
	if err != nil {
		return "", 0, err
	}
	return p.ID(), p.Version(), nil
}

func mustHead(t *testing.T, s *stage) string {
	t.Helper()
	_, record := s.documents.head(t)
	return record
}

// forged lets a server with a key of its own stand where Forseti stands, because Forseti signs no wrong answer.
func (s *stage) forged(t *testing.T) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwk, err := signed.NewJWK(&key.PublicKey)
	require.NoError(t, err)
	first, err := signed.MakeStatement(signed.Statement{Issuer: s.documents.issuer.Base + "/forseti", Tenant: s.documents.stack.Tenant, Epoch: 1,
		Reason: signed.First, At: time.Now().Unix()}, key, nil)
	require.NoError(t, err)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []signed.JWK{jwk}, "statements": []json.RawMessage{first}})
	}))
	t.Cleanup(web.Close)
	id, token := s.person(t, red)
	c := s.placeOf(t, id, token, web.URL, []string{red}, "-device")
	now := time.Now().Unix()
	layerOf := func(scope, id string) envelope.Layer {
		b := named(id, "1", "")
		return envelope.Layer{Source: envelope.GroupSource + scope, ID: id, Version: 1, SHA384: digestOf(b), Bytes: []byte(b)}
	}
	// seal signs an answer with these layers, after change had its way with it.
	seal := func(seq int64, change func(*signed.Payload), layers ...envelope.Layer) string {
		body, err := envelope.Answer{Groups: []string{red}, Layers: layers, Merged: []byte("{}")}.Body()
		require.NoError(t, err)
		p := signed.Payload{Issuer: s.documents.issuer.Base + "/forseti", Tenant: s.documents.stack.Tenant, Subject: id,
			Name: "run", Epoch: 1, Seq: seq, IssuedAt: now, Expires: now + 3600, Body: body}
		change(&p)
		b, err := signed.Seal(envelope.Type, p, key, jwk.Kid)
		require.NoError(t, err)
		return write(t, string(b))
	}
	same := func(*signed.Payload) {}
	all, team := layerOf("installation", "acme"), layerOf(red, "red")
	c.do(t, "take "+seal(1, func(p *signed.Payload) { p.Issuer += "s" }, all, team), "refused: signed_wrong_issuer")
	holds("a wrong issuer")
	c.do(t, "take "+seal(1, func(p *signed.Payload) {
		p.Body = []byte(strings.Replace(string(p.Body), team.SHA384, digestOf("x"), 1))
	}, all, team), "refused: policy_wrong_digest")
	holds("a wrong digest of a layer")
	c.do(t, "take "+seal(2, same, all, team), "opened: ")
	c.do(t, "take "+seal(2, func(p *signed.Payload) { p.IssuedAt-- }, all, team), "refused: signed_older_time")
	holds("the same seq with an older time")
	c.do(t, "take "+seal(3, same, all), "refused: policy_layer_missing")
	c.do(t, "ask run.vm.cpus 1", "red version 1", "allowed: ")
	holds("a layer that was held before is missing")
}

// A decision needs no network.
func TestProof_ADecisionNeedsNoNetwork(t *testing.T) {
	s := play(t)
	s.save(t, theDocument, 0, text(1, max2))
	c, device := s.place(t, nil), s.place(t, nil, "-device")
	for _, one := range []*client{c, device} {
		one.do(t, "fetch", "opened: ")
	}
	stop := func(a *api) {
		require.NoError(t, a.running.cmd.Process.Kill())
		_ = a.running.cmd.Wait()
	}
	stop(s.effective)
	for _, one := range []*client{c, device} {
		one.do(t, "fetch", "refused: no answer came")
		one.do(t, "ask run.vm.cpus 2", "allowed: ")
	}
	holds("no answer, and one is held that has not expired")
	stop(s.documents)
	for _, one := range []*client{c, device} {
		one.do(t, "ask run.vm.cpus 2", "allowed: ")
		one.do(t, "ask run.vm.cpus 4", "refused: ", "acme version 1")
	}
	holds("a decision needs no network")
	c.later(t, 100*time.Hour)
	c.do(t, "ask run.vm.cpus 2", "refused: policy_expired")
	holds("the held answer expired, on a cluster")
	device.later(t, 100*time.Hour)
	device.do(t, "ask run.vm.cpus 2", "expired since ", "allowed: ")
	device.do(t, "ask run.vm.cpus 4", "expired since ", "refused: ", "acme version 1")
	holds("the held answer expired, on a device")
}

// Every refusal names the exact rule.
func TestProof_EveryRefusalNamesTheExactRule(t *testing.T) {
	s := play(t)
	s.save(t, theDocument, 0, text(4, "allow: { run.vm.cpus: { max: 8 } }\n"))
	s.save(t, placeOfGroup(red), 0, named("red", "9", max2))
	s.save(t, theDocument, 4, text(5, "allow: { run.vm.cpus: { max: 7 } }\n"))
	c := s.place(t, []string{red})
	c.do(t, "fetch", "opened: ")
	said := c.do(t, "ask run.vm.cpus 4", "refused: ", "rule: run.vm.cpus in red version 9")
	seen := 0
	for line := range strings.SplitSeq(said, "\n") {
		words := strings.Fields(line)
		if words[0] != "layer:" {
			continue
		}
		seen++
		scope, version, digest := strings.TrimPrefix(words[1], envelope.GroupSource), words[4], words[5]
		got := s.documents.call(t, "GET", placeOfGroup(scope)+"/versions/"+version, s.admin, "")
		require.Equal(t, 200, got.status)
		require.Equal(t, digest, digestOf(string(got.body)))
	}
	require.Equal(t, 2, seen)
	holds("every refusal names the exact rule")
}

// A change is checked against every other document first.
func TestProof_AChangeIsCheckedAgainstEveryOther(t *testing.T) {
	s := play(t)
	a := s.documents
	s.save(t, theDocument, 0, text(1, ""))
	s.save(t, placeOfGroup(red), 0, named("red", "1", "force: { run: { network: { mode: blocked } } }\n"+max2))
	clash := named("blue", "1", "allow: { run.vm.cpus: { min: 4 } }\n")
	got := s.put(t, placeOfGroup(blue), "", s.admin, 0, clash)
	a.refused(t, got, 409, "policy_conflict")
	for _, word := range []string{"run.vm.cpus", `"red"`} {
		require.Contains(t, string(got.body), word)
	}
	got = a.call(t, "POST", placeOfGroup(red)+"/check", s.admin, named("red", "2", ""), "Content-Type", "application/yaml")
	require.Equal(t, 200, got.status)
	var said struct {
		Changes []struct{ Key, Change string }
	}
	require.NoError(t, json.Unmarshal(got.body, &said))
	var gone []string
	for _, one := range said.Changes {
		require.Equal(t, "gone", one.Change)
		gone = append(gone, one.Key)
	}
	require.ElementsMatch(t, []string{"run.network.mode", "run.vm.cpus"}, gone)
	holds("a save in conflict is refused, and a withdrawal lists every key that goes")

	// Somebody is in both groups, so a confirmation does not help any more.
	both := s.place(t, []string{red, blue})
	both.do(t, "fetch", "opened: ")
	a.refused(t, s.put(t, placeOfGroup(blue), "?accept=conflicts", s.admin, 0, clash), 409, "policy_conflict")
	got = s.put(t, placeOfGroup(blue), "?override=sets", s.owner, 0, clash)
	require.Equal(t, 200, got.status, string(got.body))
	require.Equal(t, []string{"1"}, a.read(t, "SELECT overridden || '' FROM forseti_version WHERE doc_id = 'blue'"))
	both.do(t, "fetch", "refused: 409 policy_conflict")
	holds("a save that stops a set of groups needs the owner")
}

func TestProof_EachReasonOfANewEpoch(t *testing.T) {
	s := play(t)
	s.save(t, theDocument, 0, text(1, max2))
	device, behind, cluster := s.place(t, nil, "-device"), s.place(t, nil, "-device"), s.place(t, nil)
	begin := func(reason, body string) {
		t.Helper()
		s.effective.begin(t, s.owner, reason, body)
	}
	old := func() string {
		t.Helper()
		got := s.effective.call(t, "GET", theAnswer, device.token, "")
		require.Equal(t, 200, got.status)
		return write(t, string(got.body))
	}
	behind.do(t, "fetch", "opened: epoch 1")
	device.do(t, "fetch", "opened: epoch 1")
	// The public keys are read again at most every 10 seconds, so the clock of each place goes on with each epoch.
	on := func(n int) {
		for _, c := range []*client{device, behind, cluster} {
			c.later(t, time.Duration(n)*15*time.Second)
		}
	}
	before := old()
	begin("changed", because("changed"))
	on(1)
	// A device takes an answer of the old key until it ends. A cluster takes the newest only.
	device.do(t, "take "+before, "opened: epoch 1")
	device.do(t, "ask run.vm.cpus 2", "allowed: ")
	cluster.do(t, "fetch", "opened: epoch 2")
	holds("a new epoch because the key was changed")

	for i, one := range []struct{ reason, body string }{
		{"stolen", because("stolen")}, {"lost", because("lost")}, {"restored", restoredAbove(0)},
	} {
		device.do(t, "fetch", fmt.Sprintf("opened: epoch %d", i+2))
		before := old()
		begin(one.reason, one.body)
		on(i + 2)
		cluster.do(t, "ask run.vm.cpus 2", "refused: ")
		device.do(t, "fetch", fmt.Sprintf("opened: epoch %d", i+3))
		device.do(t, "take "+before, "refused: signed_")
		device.do(t, "ask run.vm.cpus 2", "allowed: ")
		cluster.do(t, "fetch", fmt.Sprintf("opened: epoch %d", i+3))
		holds("a new epoch because the key or the store was " + one.reason)
	}
	behind.do(t, "fetch", "opened: epoch 5")
	behind.do(t, "ask run.vm.cpus 4", "refused: ", "acme version 1")
	holds("a device that is epochs behind comes back in one fetch")
}

func TestProof_Conditions(t *testing.T) {
	s := play(t)
	s.save(t, theDocument, 0, text(1, "allow: { run.vm.cpus: { max: 8 } }\n")+
		guarded("{ fact: repo.labels, has: production }", "live", "1", max2)+
		guarded("{ fact: time.minute, above: 1200 }", "night", "1", "allow: { run.maxMinutes: { max: 60 } }\n"))
	c, device := s.place(t, nil), s.place(t, nil, "-device")
	c.do(t, "fetch", "3 layers")
	device.do(t, "fetch", "3 layers")
	c.do(t, "labels production")
	c.do(t, "ask run.vm.cpus 4", "refused: ", "rule: run.vm.cpus in live version 1")
	holds("a block whose condition is true")
	c.do(t, "labels")
	c.do(t, "ask run.vm.cpus 4", "refused: ", "rule: run.vm.cpus in live version 1")
	// A device may not say what time it is.
	device.do(t, "ask run.maxMinutes 90", "refused: ", "rule: run.maxMinutes in night version 1")
	holds("a block whose fact is missing or comes from a place that may not give it")
	c.do(t, "labels public")
	c.do(t, "ask run.vm.cpus 4", "allowed: ")
	holds("a block whose condition is false")

	// The client holds an answer and waits. It makes one request for the next one.
	c.send(t, "wait")
	require.True(t, c.out.Scan())
	require.Equal(t, "waits", c.out.Text())
	s.save(t, theDocument, 1, text(2, "allow: { run.vm.cpus: { max: 1 } }\n"))
	said := c.reply(t)
	require.Contains(t, said, "opened: ")
	require.Contains(t, said, "requests: 1")
	c.do(t, "ask run.vm.cpus 2", "refused: ", "acme version 2")
	holds("a document is tightened while the client waits")
}

// A condition never opens anything. Ten blocks apply at once, and each of many runs gets the same or something stricter.
func TestProof_AConditionNeverOpensAnything(t *testing.T) {
	s := play(t)
	body := text(1, "allow: { run.vm.cpus: { max: 16 }, run.network.mode: [allowlist, blocked, open] }\n")
	for i, rest := range []string{
		"allow: { run.vm.cpus: { max: 8 } }", "allow: { run.maxMinutes: { max: 120 } }", "force: { features: { browser: false } }",
		"allow: { run.network.mode: [blocked, allowlist] }", "force: { run: { network: { deny: [a.test] } } }",
		"force: { run: { security: { exclude: [\"*.pem\"] } } }", "allow: { run.maxMinutes: { max: 90 } }", "allow: { desktop.idleMinutes: { max: 600 } }",
		"force: { features: { memory: false } }", "allow: { run.network.mode: [blocked, allowlist, open] }",
	} {
		body += guarded("{ fact: place, is: cluster }", fmt.Sprintf("b%d", i), "1", rest+"\n")
	}
	s.save(t, theDocument, 0, body)
	id, token := s.person(t)
	got := s.effective.call(t, "GET", theAnswer, token, "")
	require.Equal(t, 200, got.status)
	opened, err := s.effective.onCluster(t, id, time.Now(), got.body)
	require.NoError(t, err)
	require.Len(t, opened.Layers, 11)
	built := map[string]any{}
	for _, k := range policy.Keys() {
		if k.Unwritten.Kind() != policy.Absent && !strings.Contains(k.Path, "*") {
			put(built, k.Path, k.Unwritten)
		}
	}
	runs, narrowed := 0, map[string]bool{}
	for _, cpus := range []int{1, 4, 12, 64} {
		for _, minutes := range []int{5, 100, 1440} {
			for _, mode := range []string{"blocked", "allowlist", "open"} {
				own := map[string]any{}
				put(own, "run.vm.cpus", cpus)
				put(own, "run.maxMinutes", minutes)
				put(own, "run.network.mode", mode)
				put(own, "run.network.deny", []string{"b.test"})
				of := func(applied []envelope.Applied) policy.Value {
					t.Helper()
					out, err := fold.Settings(fold.Run{Place: policy.Cluster, Agent: true, Applied: applied, Input: policy.Input{Levels: []policy.Settings{
						{Level: policy.LevelDefault, Tree: tree(t, built)}, {Level: policy.LevelGlobal, Tree: tree(t, own)}}}})
					require.NoError(t, err)
					return out.Tree
				}
				with, without := of(envelope.Applying(opened.Layers, envelope.AtCluster, nil)), of([]envelope.Applied{{Layer: opened.Layers[0]}})
				for _, k := range policy.Keys() {
					a, b := with, without
					for name := range strings.SplitSeq(k.Path, ".") {
						a, b = a.Get(name), b.Get(name)
					}
					if a.Equal(b) {
						continue
					}
					stricter, known := k.Stricter(a, b)
					require.True(t, known && stricter.Equal(a), "%s with %d, %d, %s", k.Path, cpus, minutes, mode)
					narrowed[k.Path] = true
				}
				runs++
			}
		}
	}
	require.Equal(t, 36, runs)
	for _, key := range []string{"run.vm.cpus", "run.maxMinutes", "run.network.mode", "run.network.deny", "features.browser"} {
		require.True(t, narrowed[key], key)
	}
	holds("ten blocks at once open nothing")
}

func put(tree map[string]any, key string, value any) {
	names := strings.Split(key, ".")
	for _, name := range names[:len(names)-1] {
		below, ok := tree[name].(map[string]any)
		if !ok {
			below = map[string]any{}
			tree[name] = below
		}
		tree = below
	}
	tree[names[len(names)-1]] = value
}

func tree(t *testing.T, from map[string]any) policy.Value {
	t.Helper()
	b, err := json.Marshal(from)
	require.NoError(t, err)
	v, err := policy.ReadSettings(b)
	require.NoError(t, err)
	return v
}

// A base that forces a value and a block that allows less cannot be saved. A place that gets such layers all the same refuses.
func TestProof_ABlockThatConflictsAtThePlace(t *testing.T) {
	base, block := named("acme", "1", "force: { run: { vm: { cpus: 4 } } }\n"), named("live", "1", max2)
	_, err := fold.Settings(fold.Run{Place: policy.Cluster, Applied: envelope.Applying([]envelope.Layer{
		{Source: envelope.Installation, ID: "acme", Version: 1, SHA384: digestOf(base), Bytes: []byte(base)},
		{Source: envelope.Installation, ID: "live", Version: 1, SHA384: digestOf(block), Bytes: []byte(block), When: []byte(`{"all":[{"fact":"place","is":"cluster"}]}`)},
	}, envelope.AtCluster, nil)})
	require.ErrorIs(t, err, envelope.Conflict)
	require.ErrorContains(t, err, "run.vm.cpus")
	require.ErrorContains(t, err, "live")
	holds("a base that forces a value and a block that allows less")
}
