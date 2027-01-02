//go:build integration

package app

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/groups"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/testkit"
)

var groupsRecord = cache.Key("heimdall", "groups")

func placeOfGroup(group string) string { return "/forseti/v1/documents/run/" + group }

func named(id, version, rest string) string {
	return "schema: 1\nkind: Policy\nid: " + id + "\nversion: " + version + "\n" + rest
}

// heimdall runs the program heimdall, and gives a function that calls its routes of the groups.
func (a *api) heimdall(t *testing.T) func(method, path, body string) answer {
	t.Helper()
	other := a.runHeimdall(t, a.issuer.Base)("members")
	key := a.issuer.Key(t, "heimdall.groups.write")
	t.Cleanup(func() { require.NoError(t, a.cache.Del(context.Background(), testkit.KeyEntry(key))) })
	return func(method, path, body string) answer {
		return other.call(t, method, "/heimdall/v1/groups"+path, key, body, "Content-Type", "application/json")
	}
}

// runHeimdall makes the tables of the program heimdall, which is cloned beside odin, and gives a function that runs one of its
// services. base is the address that its tokens name.
func (a *api) runHeimdall(t *testing.T, base string) func(service string) *api {
	t.Helper()
	source := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(a.stack.KeyServiceTokenFile()))), "heimdall")
	if _, err := os.Stat(filepath.Join(source, "cmd", "heimdall")); err != nil {
		t.Skip("NOT RUN: there is no heimdall beside odin")
	}
	a.noTablesOf(t, "heimdall")
	keepEntry(t, a.cache, groupsRecord)
	keepEntry(t, a.cache, cache.Key("odin", "settings", "heimdall"))
	setEntry(t, a.cache, cache.Key("odin", "settings", "heimdall"), map[string]any{"v": 1, "values": map[string]any{}})
	program := filepath.Join(t.TempDir(), "heimdall")
	build := exec.Command("go", "build", "-o", program, "./cmd/heimdall")
	build.Dir = source
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))
	env := append(slices.Clone(a.env), "ODIN_BASE_URL="+base, "ODIN_HEIMDALL_DB_URL="+a.stack.Var("ODIN_HEIMDALL_DB_URL"),
		"ODIN_KEYSERVICE_TOKEN_FILE="+a.stack.KeyServiceTokenFile())
	migrate := exec.Command(program, "migrate")
	migrate.Env = env
	out, err = migrate.CombinedOutput()
	require.NoError(t, err, string(out))

	// This version of heimdall sets the subjects of the shared stream to those it knows. Forseti puts its own back.
	a.migrate(t)

	return func(service string) *api {
		t.Helper()
		return a.runService(t, program, service, env)
	}
}

func (a *api) runService(t *testing.T, program, service string, env []string) *api {
	t.Helper()
	r := start(t, program, service, env)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for r.lines.Scan() {
			r.log.WriteString(r.lines.Text() + "\n")
		}
	}()
	a.until(t, "heimdall is ready", func() bool {
		select {
		case <-ended:
			_ = r.cmd.Wait()
			require.FailNow(t, "heimdall ended", "%s%s", r.log.String(), r.faults.String())
		default:
		}
		got, err := http.Get("http://" + r.internal + "/readyz")
		if err != nil {
			return false
		}
		_ = got.Body.Close()
		return got.StatusCode == http.StatusOK
	})
	return &api{setup: a.setup, cache: a.cache, base: "http://" + r.public}
}

// until asks again and again. It has no limit of its own, so a slow machine fails nothing.
func (a *api) until(t *testing.T, what string, is func() bool) {
	t.Helper()
	t.Log("waits until " + what)
	for !is() {
		time.Sleep(200 * time.Millisecond)
	}
}

func (a *api) isGone(t *testing.T, group string) bool {
	return a.gone(t)[group]
}

// gone gives what the list says of each scope.
func (a *api) gone(t *testing.T) map[string]bool {
	t.Helper()
	var list struct {
		Documents []struct {
			Scope string `json:"scope"`
			Gone  *bool  `json:"gone"`
		} `json:"documents"`
	}
	got := a.call(t, "GET", "/forseti/v1/documents/run", a.token(t, "reader"), "")
	require.NoError(t, json.Unmarshal(got.body, &list), string(got.body))
	out := map[string]bool{}
	for _, d := range list.Documents {
		require.NotNil(t, d.Gone)
		out[d.Scope] = *d.Gone
	}
	return out
}

func TestGroups_ADocumentFromTheGroupsBeginToItsEnd(t *testing.T) {
	a := serveDocuments(t)
	heimdall := a.heimdall(t)
	admin, reader := a.token(t, "admin"), a.token(t, "reader")
	made := func(name string) string {
		got := heimdall("POST", "", `{"name":"`+name+`"}`)
		require.Equal(t, 201, got.status, string(got.body))
		var group struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.Unmarshal(got.body, &group))
		require.NotEmpty(t, group.ID)
		return group.ID
	}
	red, blue := made("red"), made("blue")
	first := []string{"If-None-Match", "*"}
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, named("acme", "1", ""), first...).status)

	a.refused(t, a.call(t, "GET", placeOfGroup(red), reader, ""), 404, "document_unknown")
	details := a.refused(t, a.call(t, "PUT", placeOfGroup(red), admin, named("acme", "1", ""), first...), 409, "id_taken")
	require.Equal(t, "installation", details["scope"])
	document := named("red", "3", "# of red\n")
	saved := a.call(t, "PUT", placeOfGroup(red), admin, document, first...)
	require.Equal(t, 200, saved.status, string(saved.body))
	require.Equal(t, document, string(a.call(t, "GET", placeOfGroup(red), reader, "").body))
	require.Equal(t, 200, a.call(t, "PUT", placeOfGroup(blue), admin, named("blue", "1", ""), first...).status)
	// The other way round, and between two groups.
	a.refused(t, a.call(t, "PUT", theDocument, admin, named("red", "2", ""), "If-Match", `"1"`), 409, "id_taken")
	a.refused(t, a.call(t, "PUT", placeOfGroup(blue), admin, named("red", "4", ""), "If-Match", `"1"`), 409, "id_taken")
	// A scope may take an id that nobody has.
	require.Equal(t, 200, a.call(t, "PUT", placeOfGroup(blue), admin, named("azure", "2", ""), "If-Match", `"1"`).status)
	require.Equal(t, map[string]bool{"installation": false, red: false, blue: false}, a.gone(t))

	require.Equal(t, 204, heimdall("DELETE", "/"+red, "").status)
	a.until(t, "the removed group is marked", func() bool { return a.isGone(t, red) })
	require.Equal(t, map[string]bool{"installation": false, red: true, blue: false}, a.gone(t))
	require.Equal(t, document, string(a.call(t, "GET", placeOfGroup(red), reader, "").body))
	require.Equal(t, document, string(a.call(t, "GET", placeOfGroup(red)+"/versions/3", reader, "").body))
	require.Equal(t, 200, a.call(t, "GET", placeOfGroup(red)+"/versions", reader, "").status)
	a.refused(t, a.call(t, "PUT", placeOfGroup(blue), admin, named("red", "3", ""), "If-Match", `"2"`), 409, "id_taken")
	a.refused(t, a.call(t, "PUT", placeOfGroup(red), admin, named("red", "4", ""), "If-Match", `"3"`), 404, "scope_unknown")
	a.refused(t, a.call(t, "PUT", placeOfGroup(red), admin, document, "If-Match", `"3"`), 404, "scope_unknown")
}

func TestGroups_TheRecordSaysWhichThereAre(t *testing.T) {
	a := serveDocuments(t)
	admin, reader := a.token(t, "admin"), a.token(t, "reader")
	there, not := ids.New("grp"), ids.New("grp")
	keepEntry(t, a.cache, groupsRecord)
	setEntry(t, a.cache, groupsRecord, map[string]any{"v": 1, "groups": []string{there}})
	first := []string{"If-None-Match", "*"}
	require.Equal(t, 200, a.call(t, "PUT", placeOfGroup(there), admin, named("there", "1", ""), first...).status)
	for _, path := range []string{placeOfGroup(not), placeOfGroup(not) + "/versions", placeOfGroup(not) + "/versions/1", placeOfGroup("grp_x"), placeOfGroup("Installation")} {
		a.refused(t, a.call(t, "GET", path, reader, ""), 404, "scope_unknown")
	}
	a.refused(t, a.call(t, "PUT", placeOfGroup(not), admin, named("not", "1", ""), first...), 404, "scope_unknown")

	for _, record := range []any{nil, map[string]any{"v": 2, "groups": []string{there}}, map[string]any{"v": 1, "groups": nil}} {
		if record == nil {
			require.NoError(t, a.cache.Del(t.Context(), groupsRecord))
		} else {
			setEntry(t, a.cache, groupsRecord, record)
		}
		require.Equal(t, 503, a.call(t, "GET", placeOfGroup(not), reader, "").status)
		require.Equal(t, 503, a.call(t, "PUT", placeOfGroup(not), admin, named("not", "1", ""), first...).status)
		require.Equal(t, 503, a.call(t, "PUT", placeOfGroup(there), admin, named("there", "2", ""), "If-Match", `"1"`).status)
		// What is kept can be read, and the installation's document can be saved.
		require.Equal(t, 200, a.call(t, "GET", placeOfGroup(there), reader, "").status)
		require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, named("acme", "1", ""), first...).status)
	}
	require.False(t, a.isGone(t, there))
}

// The record still has the group here, as one does that is written after the message.
func TestGroups_TheMessageTwiceIsOnce(t *testing.T) {
	a := serveDocuments(t)
	admin := a.token(t, "admin")
	one, two := ids.New("grp"), ids.New("grp")
	keepEntry(t, a.cache, groupsRecord)
	setEntry(t, a.cache, groupsRecord, map[string]any{"v": 1, "groups": []string{one, two}})
	require.Equal(t, 200, a.call(t, "PUT", placeOfGroup(one), admin, named("one", "1", ""), "If-None-Match", "*").status)
	require.Equal(t, 200, a.call(t, "PUT", placeOfGroup(two), admin, named("two", "1", ""), "If-None-Match", "*").status)
	const rows = "SELECT kind || scope || doc_id || live_version || floor || gone FROM forseti_document ORDER BY scope"
	kept := a.read(t, everyVersion)

	q := a.stack.Queue()
	tell := func(group string) {
		require.NoError(t, q.Publish(t.Context(), groups.Deleted, queue.Actor{}, map[string]any{"group": group}))
	}
	tell(one)
	a.until(t, "the first message is handled", func() bool { return a.isGone(t, one) })
	require.False(t, a.isGone(t, two))
	after := a.read(t, rows)
	tell(one)
	tell("installation")
	tell(two)
	// The messages are handled in their order, so the repeated one is done when the last one is.
	a.until(t, "the last message is handled", func() bool { return a.isGone(t, two) })
	now := a.read(t, rows)
	require.Len(t, now, 2)
	require.True(t, slices.ContainsFunc(now, func(row string) bool { return slices.Contains(after, row) }))
	require.Equal(t, kept, a.read(t, everyVersion))
	a.refused(t, a.call(t, "PUT", placeOfGroup(one), admin, named("one", "2", ""), "If-Match", `"1"`), 404, "scope_unknown")
}
