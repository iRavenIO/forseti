//go:build integration

package app

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/documents"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
)

const theDocument = "/forseti/v1/documents/run/installation"

// api is the service of the documents, and the one who signs the tokens of its callers.
type api struct {
	*setup
	issuer *testkit.Issuer
	cache  cache.Client
	base   string
	// running is the program that answers at base.
	running *running
}

func serveDocuments(t *testing.T) *api {
	t.Helper()
	s := prepare(t)
	s.migrate(t)
	a := &api{setup: s, cache: s.stack.Cache()}
	a.issuer = testkit.NewIssuer(t, a.cache, clock.System{})
	a.issuer.Tenant = s.stack.Tenant
	r := start(t, s.program, keeping, append(s.as(keeping), "ODIN_BASE_URL="+a.issuer.Base))
	r.ready(t)
	go func() {
		for r.lines.Scan() {
		}
	}()
	a.base, a.running = "http://"+r.public, r
	return a
}

func (a *api) token(t *testing.T, role string) string {
	return a.issuer.Token(t, map[string]any{"role": role})
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

func (a answer) refusal(t *testing.T) (code string, details map[string]any) {
	t.Helper()
	var e struct {
		Error struct {
			Code    string         `json:"code"`
			Details map[string]any `json:"details"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(a.body, &e), string(a.body))
	return e.Error.Code, e.Error.Details
}

// ask sends a request. headers are names and values in turn.
func (a *api) ask(method, path, token, body string, headers ...string) (answer, error) {
	q, err := http.NewRequest(method, a.base+path, strings.NewReader(body))
	if err != nil {
		return answer{}, err
	}
	if token != "" {
		q.Header.Set("Authorization", "Bearer "+token)
	}
	if method == http.MethodPut {
		q.Header.Set("Content-Type", "application/yaml")
	}
	for i := 0; i < len(headers); i += 2 {
		q.Header.Set(headers[i], headers[i+1])
	}
	got, err := http.DefaultClient.Do(q)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = got.Body.Close() }()
	b, err := io.ReadAll(got.Body)
	return answer{got.StatusCode, got.Header, b}, err
}

func (a *api) call(t *testing.T, method, path, token, body string, headers ...string) answer {
	t.Helper()
	got, err := a.ask(method, path, token, body, headers...)
	require.NoError(t, err)
	return got
}

func (a *api) refused(t *testing.T, got answer, status int, code string) map[string]any {
	t.Helper()
	is, details := got.refusal(t)
	require.Equal(t, code, is, string(got.body))
	require.Equal(t, status, got.status)
	return details
}

func text(version int, rest string) string {
	return "schema: 1\nkind: Policy\nid: acme\nversion: " + strconv.Itoa(version) + "\n" + rest
}

const everyVersion = "SELECT version || ' ' || sha384 || ' ' || size || ' ' || actor || ' ' || at || ' ' || hex(bytes) FROM forseti_version ORDER BY version"

func TestDocuments_SavedReadAndKept(t *testing.T) {
	a := serveDocuments(t)
	admin, reader := a.token(t, "admin"), a.token(t, "reader")
	a.refused(t, a.call(t, "GET", theDocument, reader, ""), 404, "document_unknown")
	a.refused(t, a.call(t, "GET", theDocument+"/versions", reader, ""), 404, "document_unknown")

	// The bytes hold what a reader and a writer of YAML would change: a comment, an odd space, no line end.
	first := text(7, "# a comment, é\nforce:\n  run: { network:   { mode: allowlist } }\nallow:\n  run.vm.cpus: { max: 8 }")
	saved := a.call(t, "PUT", theDocument, admin, first, "If-None-Match", "*")
	require.Equal(t, 200, saved.status, string(saved.body))
	require.Equal(t, `"7"`, saved.header.Get("ETag"))
	sum := sha512.Sum384([]byte(first))
	digest := hex.EncodeToString(sum[:])
	require.JSONEq(t, `{"kind":"run","scope":"installation","id":"acme","version":7,"sha384":"`+digest+`","warnings":[]}`, string(saved.body))

	got := a.call(t, "GET", theDocument, reader, "")
	require.Equal(t, 200, got.status)
	require.Equal(t, first, string(got.body))
	require.Equal(t, "application/yaml", got.header.Get("Content-Type"))
	require.Equal(t, `"7"`, got.header.Get("ETag"))
	require.Equal(t, "sha-384=:"+base64.StdEncoding.EncodeToString(sum[:])+":", got.header.Get("Repr-Digest"))
	require.Equal(t, []string{digest}, a.read(t, "SELECT sha384 FROM forseti_version"))
	require.Equal(t, 304, a.call(t, "GET", theDocument, reader, "", "If-None-Match", `"7"`).status)

	// Sent again, also with what is no longer the live version, it is one version.
	kept := a.read(t, everyVersion)
	require.Len(t, kept, 1)
	for _, header := range [][]string{{"If-None-Match", "*"}, {"If-Match", `"7"`}, {"If-Match", `"3"`}} {
		again := a.call(t, "PUT", theDocument, admin, first, header...)
		require.Equal(t, 200, again.status, string(again.body))
		require.JSONEq(t, string(saved.body), string(again.body))
	}
	require.Equal(t, kept, a.read(t, everyVersion))

	// Rules are withdrawn by a higher version without a key. Version 7 stays.
	empty := text(8, "")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, empty, "If-Match", `"7"`).status)
	require.Equal(t, empty, string(a.call(t, "GET", theDocument, reader, "").body))
	require.Equal(t, first, string(a.call(t, "GET", theDocument+"/versions/7", reader, "").body))
	require.Equal(t, kept[0], a.read(t, everyVersion)[0])
	for _, n := range []string{"6", "9", "0", "-7", "07", "x", "99999999999999999999"} {
		a.refused(t, a.call(t, "GET", theDocument+"/versions/"+n, reader, ""), 404, "document_unknown")
	}

	// A warning is told and kept.
	warned := a.call(t, "PUT", theDocument, admin, text(9, "allow: { run.vm.cpus: [four] }\n"), "If-Match", `"8"`)
	require.Equal(t, 200, warned.status, string(warned.body))
	require.Contains(t, string(warned.body), `"key":"allow.run.vm.cpus"`)
	var history struct {
		Versions []struct {
			Version  int   `json:"version"`
			Warnings []any `json:"warnings"`
		} `json:"versions"`
	}
	require.NoError(t, json.Unmarshal(a.call(t, "GET", theDocument+"/versions", reader, "").body, &history))
	require.Len(t, history.Versions, 3)
	for i, v := range history.Versions {
		require.Equal(t, 9-i, v.Version)
		require.Len(t, v.Warnings, []int{1, 0, 0}[i])
	}
	var list struct {
		Documents []map[string]any `json:"documents"`
	}
	require.NoError(t, json.Unmarshal(a.call(t, "GET", "/forseti/v1/documents/run", reader, "").body, &list))
	require.Len(t, list.Documents, 1)
	require.EqualValues(t, 9, list.Documents[0]["version"])
	require.Equal(t, "installation", list.Documents[0]["scope"])
}

func TestDocuments_WhatIsRefusedChangesNothing(t *testing.T) {
	a := serveDocuments(t)
	admin := a.token(t, "admin")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(5, ""), "If-None-Match", "*").status)
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(7, ""), "If-Match", `"5"`).status)
	kept := a.read(t, everyVersion)

	details := a.refused(t, a.call(t, "PUT", theDocument, admin, text(8, "force:\n  run:\n    no_such_key: 1\n"), "If-Match", `"7"`), 422, "policy_invalid")
	fault := details["faults"].([]any)[0].(map[string]any)
	require.Equal(t, "force.run.no_such_key", fault["key"])
	require.EqualValues(t, 7, fault["line"])
	require.NotEmpty(t, fault["reason"])

	for _, version := range []int{7, 6, 5, 1} {
		// Another text than any kept one, so that it is no save sent twice.
		details := a.refused(t, a.call(t, "PUT", theDocument, admin, text(version, "# other\n"), "If-Match", `"7"`), 409, "version_not_higher")
		require.EqualValues(t, 7, details["highest"])
	}
	a.refused(t, a.call(t, "PUT", theDocument, admin, text(8, "")), 428, "version_required")
	a.refused(t, a.call(t, "PUT", theDocument, admin, text(8, ""), "If-Match", "*"), 428, "version_required")
	for _, header := range [][]string{{"If-Match", `"5"`}, {"If-Match", `"8"`}, {"If-None-Match", "*"}} {
		details := a.refused(t, a.call(t, "PUT", theDocument, admin, text(8, ""), header...), 409, "version_conflict")
		require.EqualValues(t, 7, details["version"])
	}
	most := 64 << 10
	full := text(8, "#"+strings.Repeat("x", most))
	a.refused(t, a.call(t, "PUT", theDocument, admin, full[:most+1], "If-Match", `"7"`), 413, "document_too_large")
	a.refused(t, a.call(t, "PUT", theDocument, admin, text(8, ""), "If-Match", `"7"`, "Content-Type", "application/json"), 400, "invalid_request")
	a.refused(t, a.call(t, "PUT", "/forseti/v1/documents/other/installation", admin, text(8, ""), "If-None-Match", "*"), 404, "kind_unknown")
	a.refused(t, a.call(t, "PUT", "/forseti/v1/documents/run/grp_a", admin, text(8, ""), "If-None-Match", "*"), 404, "scope_unknown")
	for _, path := range []string{theDocument, theDocument + "/versions", theDocument + "/versions/7", "/forseti/v1/documents/run"} {
		for _, method := range []string{"DELETE", "POST", "PATCH"} {
			require.Contains(t, []int{404, 405}, a.call(t, method, path, admin, "").status, "%s %s", method, path)
		}
	}
	require.Equal(t, kept, a.read(t, everyVersion))
	require.Equal(t, []string{"7"}, a.read(t, "SELECT CAST(live_version AS TEXT) FROM forseti_document"))

	// The floor is above every version that is kept.
	_, err := a.db.Exec(t.Context(), rq.Stmt{SQL: "UPDATE forseti_document SET floor = 20"})
	require.NoError(t, err)
	a.refused(t, a.call(t, "PUT", theDocument, admin, text(20, ""), "If-Match", `"7"`), 409, "version_not_higher")
	// A document of the full size is taken.
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(21, "#"+strings.Repeat("x", most))[:most], "If-Match", `"7"`).status)
	require.Equal(t, []string{"20"}, a.read(t, "SELECT CAST(floor AS TEXT) FROM forseti_document"))
}

func TestDocuments_WhoMayReadAndWrite(t *testing.T) {
	a := serveDocuments(t)
	require.Equal(t, 200, a.call(t, "PUT", theDocument, a.token(t, "owner"), text(1, ""), "If-None-Match", "*").status)
	person := ids.New("usr")
	a.issuer.User(t, person, map[string]any{"role": "owner"})
	keys := map[string]string{
		"read":  a.issuer.Key(t, "forseti.documents.read"),
		"write": a.issuer.Key(t, "forseti.documents.write"),
		"other": a.issuer.Key(t, "forseti.effective"),
		"acts":  a.issuer.Key(t, "forseti.documents.write", "act_for_user"),
		"own":   a.issuer.KeyWith(t, map[string]any{"user": person}, "forseti.documents.write"),
	}
	t.Cleanup(func() {
		require.NoError(t, a.cache.Del(context.Background(), testkit.UserEntry(person)))
		for _, key := range keys {
			require.NoError(t, a.cache.Del(context.Background(), testkit.KeyEntry(key)))
		}
	})
	for _, c := range []struct {
		who, token  string
		read, write int
	}{
		{"nobody", "", 401, 401},
		{"owner", a.token(t, "owner"), 200, 200},
		{"admin", a.token(t, "admin"), 200, 200},
		{"developer", a.token(t, "developer"), 200, 403},
		{"reader", a.token(t, "reader"), 200, 403},
		{"manager", a.issuer.Token(t, map[string]any{"role": "manager"}), 403, 403},
		{"without a role", a.issuer.Token(t, nil), 403, 403},
		{"another application of an owner", a.issuer.AppToken(t, map[string]any{"role": "owner"}, "forseti.documents.read", "forseti.documents.write"), 403, 403},
		{"a key that reads", keys["read"], 200, 403},
		{"a key with the scope to write", keys["write"], 403, 403},
		{"a key that writes and acts for a person", keys["acts"], 403, 403},
		{"a key of a person with the scope to write", keys["own"], 403, 403},
		{"a key of another scope", keys["other"], 403, 403},
	} {
		t.Run(c.who, func(t *testing.T) {
			for _, path := range []string{"/forseti/v1/kinds", "/forseti/v1/kinds/run", "/forseti/v1/documents/run", theDocument, theDocument + "/versions",
				theDocument + "/versions/1"} {
				require.Equal(t, c.read, a.call(t, "GET", path, c.token, "").status, path)
			}
			// The same bytes again: whoever may write gets 200, and nothing is written.
			require.Equal(t, c.write, a.call(t, "PUT", theDocument, c.token, text(1, ""), "If-Match", `"1"`).status)
			require.Equal(t, c.write, a.call(t, "PUT", theDocument, c.token, text(1, ""), "If-Match", `"1"`, "odin-user", person).status)
		})
	}
	require.Len(t, a.read(t, everyVersion), 1)
	reader := a.token(t, "reader")
	a.refused(t, a.call(t, "GET", "/forseti/v1/kinds/other", reader, ""), 404, "kind_unknown")
	a.refused(t, a.call(t, "GET", "/forseti/v1/documents/other", reader, ""), 404, "kind_unknown")
	a.refused(t, a.call(t, "GET", "/forseti/v1/documents/run/grp_a", reader, ""), 404, "scope_unknown")
	var table struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(a.call(t, "GET", "/forseti/v1/kinds/run", reader, "").body, &table))
	require.Len(t, table.Keys, 111)
}

// All writers name the same version, and each has a version of its own that is higher.
func TestDocuments_OfTwoWritersOneWins(t *testing.T) {
	a := serveDocuments(t)
	admin := a.token(t, "admin")
	for round, header := range [][]string{{"If-None-Match", "*"}, {"If-Match", ""}} {
		if round > 0 {
			header[1] = a.call(t, "GET", theDocument, admin, "").header.Get("ETag")
		}
		const writers = 6
		got, faults := make([]answer, writers), make([]error, writers)
		var all sync.WaitGroup
		for i := range writers {
			all.Go(func() { got[i], faults[i] = a.ask("PUT", theDocument, admin, text(10*(round+1)+i, ""), header...) })
		}
		all.Wait()
		won := 0
		for i := range writers {
			require.NoError(t, faults[i])
			if got[i].status == 200 {
				won++
				continue
			}
			a.refused(t, got[i], 409, "version_conflict")
		}
		require.Equal(t, 1, won)
		require.Len(t, a.read(t, everyVersion), round+1)
	}
	live, versions := a.read(t, "SELECT CAST(live_version AS TEXT) FROM forseti_document"), a.read(t, "SELECT CAST(version AS TEXT) FROM forseti_version ORDER BY version")
	require.Equal(t, live[0], slices.Max(versions))
}

func TestDocuments_AJumpIsConfirmed(t *testing.T) {
	a := serveDocuments(t)
	admin := a.token(t, "admin")
	told := a.follow(t)
	save := func(query string, version int, header ...string) answer {
		return a.call(t, "PUT", theDocument+query, admin, text(version, ""), header...)
	}
	const farAbove = 90071992547409
	require.Equal(t, 200, save("", 7, "If-None-Match", "*").status)
	kept := a.read(t, everyVersion)
	for _, version := range []int{1_000_008, farAbove} {
		for _, query := range []string{"", "?accept=conflicts"} {
			details := a.refused(t, save(query, version, "If-Match", `"7"`), 409, "version_jump")
			require.EqualValues(t, 7, details["highest"])
			require.EqualValues(t, version, details["version"])
		}
	}
	a.refused(t, save("?accept=version_jump,all", 1_000_008, "If-Match", `"7"`), 400, "invalid_request")
	// The other refusals come first.
	a.refused(t, save("", farAbove, "If-Match", `"6"`), 409, "version_conflict")
	a.refused(t, save("", farAbove), 428, "version_required")
	require.Equal(t, kept, a.read(t, everyVersion))

	require.Equal(t, 200, save("?accept=version_jump", 1_000_007, "If-Match", `"7"`).status)
	for range 2 { // the second is the same save sent again
		require.Equal(t, 200, save("?accept=conflicts,version_jump", 2_000_008, "If-Match", `"1000007"`).status)
	}
	require.Len(t, a.read(t, everyVersion), len(kept)+2)

	accepted := map[float64]any{}
	require.Eventually(t, func() bool {
		clear(accepted)
		for _, m := range told() {
			if "odin."+m.Type == documents.Changed {
				var d map[string]any
				require.NoError(t, json.Unmarshal(m.Data, &d))
				accepted[d["version"].(float64)] = d["accepted"]
			}
		}
		return len(accepted) == 3
	}, 10*time.Second, 50*time.Millisecond)
	require.Equal(t, map[float64]any{7: nil, 1_000_007: nil, 2_000_008: []any{"version_jump"}}, accepted)
}

func TestDocuments_VersionsMadeFromADate(t *testing.T) {
	a := serveDocuments(t)
	admin := a.token(t, "admin")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(20261228, ""), "If-None-Match", "*").status)
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(20270101, ""), "If-Match", `"20261228"`).status)
}
