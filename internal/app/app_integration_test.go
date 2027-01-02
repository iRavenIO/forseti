//go:build integration

// The tests that need tables are all in this package and run one after the other, because the names of the tables are
// fixed. A test that finds tables of Forseti in the stack does not run, so nothing that was there before is changed.
package app

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
)

const migrations = "SELECT number || ' ' || name || ' ' || sha256 || ' ' || applied_at FROM forseti_schema_migration ORDER BY number"

type setup struct {
	stack   *testkit.Env
	db      *rq.DB
	program string
	env     []string
}

// prepare builds the program and gives it an empty database. The tables and the entries that the test sets are removed
// at the end, also when it fails.
func prepare(t *testing.T) *setup {
	t.Helper()
	stack := testkit.Stack(t)
	s := &setup{stack: stack}
	var err error
	s.db, err = rq.Open(stack.Var("ODIN_FORSETI_DB_URL"))
	require.NoError(t, err)
	s.noTablesOf(t, "forseti")

	entries := stack.Cache()
	keepEntry(t, entries, cache.Key("odin", "install"))
	setEntry(t, entries, cache.Key("odin", "install"), map[string]any{"v": 1, "state": "installed", "version": "0.0.0",
		"upgrading_to": "", "tenant": stack.Tenant})
	// This stands in for Odin's config service.
	keepEntry(t, entries, cache.Key("odin", "settings", "forseti"))
	setEntry(t, entries, cache.Key("odin", "settings", "forseti"), map[string]any{"v": 1, "values": map[string]any{}})

	keepEntry(t, entries, headKey)
	require.NoError(t, entries.Del(t.Context(), headKey))

	s.program = filepath.Join(t.TempDir(), "forseti")
	// With the race detector: a program that touches one thing from two sides at once fails here, and not some day.
	out, err := exec.Command("go", "build", "-race", "-o", s.program, "../../cmd/forseti").CombinedOutput()
	require.NoError(t, err, string(out))
	s.env = append(os.Environ(), "ODIN_NAME="+stack.Name().String(), "ODIN_TENANT_ID="+stack.Tenant)
	for _, name := range []string{"ODIN_BASE_URL", "ODIN_FORSETI_DB_URL", "ODIN_CACHE_URL", "ODIN_QUEUE_URL", "ODIN_KEYSERVICE_URL"} {
		s.env = append(s.env, name+"="+stack.Var(name))
	}
	return s
}

// noTablesOf skips the test when the product has tables in the stack, and removes at the end those that the test makes.
func (s *setup) noTablesOf(t *testing.T, product string) {
	t.Helper()
	if found := s.tables(t, product); len(found) != 0 {
		t.Skipf("NOT RUN: the stack already holds %d tables of %s", len(found), product)
	}
	t.Cleanup(func() {
		var drop []rq.Stmt
		for _, name := range s.tables(t, product) {
			drop = append(drop, rq.Stmt{SQL: "DROP TABLE " + name})
		}
		if len(drop) > 0 {
			_, err := s.db.Exec(context.Background(), drop...)
			require.NoError(t, err)
		}
	})
}

func (s *setup) tables(t *testing.T, product string) []string {
	t.Helper()
	return s.read(t, `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '`+product+`\_%' ESCAPE '\' ORDER BY name`)
}

// keepEntry puts a shared entry back at the end with its time to live, or removes the one that the test made.
func keepEntry(t *testing.T, c cache.Client, key string) {
	t.Helper()
	ctx := context.Background()
	was, found, err := c.Get(ctx, key)
	require.NoError(t, err)
	got, err := c.Run(ctx, cache.NewScript("return redis.call('PTTL', KEYS[1])"), []string{key})
	require.NoError(t, err)
	left, ok := got.(int64)
	require.True(t, ok, "the time to live cannot be read")
	t.Cleanup(func() {
		if found {
			require.NoError(t, c.Set(ctx, key, was, time.Duration(max(left, 0))*time.Millisecond))
		} else {
			require.NoError(t, c.Del(ctx, key))
		}
	})
}

func setEntry(t *testing.T, c cache.Client, key string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, c.Set(t.Context(), key, string(b), 0))
}

// read returns the first column of every row.
func (s *setup) read(t *testing.T, sql string) []string {
	t.Helper()
	rows, err := s.db.Query(context.Background(), rq.Strong, rq.Stmt{SQL: sql})
	require.NoError(t, err)
	var out []string
	for rows.Next() {
		var v string
		require.NoError(t, rows.Scan(&v))
		out = append(out, v)
	}
	return out
}

// as is the environment of a service, with the token of the key service that has the rights of that service only.
func (s *setup) as(service string) []string {
	repository := filepath.Dir(filepath.Dir(s.stack.KeyServiceTokenFile()))
	token := s.stack.Var("DEV_FORSETI_" + strings.ToUpper(service) + "_TOKEN_FILE")
	return append(slices.Clone(s.env), "ODIN_KEYSERVICE_TOKEN_FILE="+filepath.Join(repository, token))
}

func (s *setup) migrate(t *testing.T) {
	t.Helper()
	cmd := exec.Command(s.program, Migrate)
	cmd.Env = s.as(keeping)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
}

func TestMigrate_ASecondRunChangesNothing(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	tables, applied := s.tables(t, "forseti"), s.read(t, migrations)
	require.Equal(t, []string{"forseti_alert", "forseti_document", "forseti_epoch", "forseti_restored", "forseti_schema_migration", "forseti_seen_set", "forseti_signing_key",
		"forseti_state", "forseti_version"}, tables)
	require.Len(t, applied, 5)
	s.migrate(t)
	require.Equal(t, tables, s.tables(t, "forseti"))
	require.Equal(t, applied, s.read(t, migrations))
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

type running struct {
	cmd              *exec.Cmd
	lines            *bufio.Scanner
	log, faults      strings.Builder
	public, internal string
}

// start runs a program that serves on two free addresses. It is killed at the end if it still runs.
func start(t *testing.T, program, service string, env []string) *running {
	t.Helper()
	r := &running{public: freeAddress(t), internal: freeAddress(t)}
	r.cmd = exec.CommandContext(t.Context(), program, service)
	r.cmd.Env = append(slices.Clone(env), "ODIN_HTTP_ADDR="+r.public, "ODIN_INTERNAL_ADDR="+r.internal)
	pipe, err := r.cmd.StdoutPipe()
	require.NoError(t, err)
	r.cmd.Stderr = &r.faults
	r.lines = bufio.NewScanner(pipe)
	require.NoError(t, r.cmd.Start())
	t.Cleanup(func() {
		_ = r.cmd.Process.Kill()
		_ = r.cmd.Wait()
	})
	return r
}

// ready waits for the line that says so. The log is read line by line, so that nothing is waited for by the clock.
func (r *running) ready(t *testing.T) {
	t.Helper()
	for {
		if !r.lines.Scan() {
			_ = r.cmd.Wait()
			require.FailNow(t, "the service ended", "%s%s", r.log.String(), r.faults.String())
		}
		r.log.WriteString(r.lines.Text() + "\n")
		if strings.Contains(r.lines.Text(), `"service.ready"`) {
			return
		}
	}
}

func (r *running) stop(t *testing.T) {
	t.Helper()
	require.NoError(t, r.cmd.Process.Signal(syscall.SIGTERM))
	for r.lines.Scan() {
		r.log.WriteString(r.lines.Text() + "\n")
	}
	require.NoError(t, r.cmd.Wait(), "%s%s", r.log.String(), r.faults.String())
}

func call(t *testing.T, method, url, token, body string) (int, []byte) {
	t.Helper()
	q, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	require.NoError(t, err)
	if token != "" {
		q.Header.Set("Authorization", "Bearer "+token)
		q.Header.Set("Content-Type", "application/json")
	}
	answer, err := http.DefaultClient.Do(q)
	require.NoError(t, err)
	defer func() { _ = answer.Body.Close() }()
	b, err := io.ReadAll(answer.Body)
	require.NoError(t, err)
	return answer.StatusCode, b
}

func TestServices_StartReadyAndStopOnSIGTERM(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	for _, service := range Services {
		t.Run(service, func(t *testing.T) {
			r := start(t, s.program, service, s.as(service))
			r.ready(t)
			for url, want := range map[string]int{
				"http://" + r.internal + "/healthz": 200, "http://" + r.internal + "/readyz": 200,
				"http://" + r.internal + "/metrics": 200, "http://" + r.public + "/readyz": 404,
				// The routes of the documents are those of one service only.
				"http://" + r.public + "/forseti/v1/kinds": map[string]int{keeping: 401, answering: 404}[service],
				"http://" + r.public + jwks:                map[string]int{keeping: 404, answering: 200}[service],
			} {
				status, _ := call(t, http.MethodGet, url, "", "")
				require.Equal(t, want, status, url)
			}
			r.stop(t)
		})
	}
}

// The program odin of the same commit as the stack takes the declaration, shows it, and judges a new value by it.
// odin makes the tables of the program odin, and gives a function that starts its service config. locked are the settings that
// the deployment sets. ended is closed when the program ends.
func (s *setup) odin(t *testing.T, issuer *testkit.Issuer) func(locked string) (r *running, ended chan struct{}) {
	t.Helper()
	s.noTablesOf(t, "odin")
	entries := s.stack.Cache()
	for _, name := range [][]string{{"brand"}, {"portal"}, {"products"}, {"install"}, {"settings", "odin"}, {"declared", "odin"}, {"declared", "forseti"}} {
		keepEntry(t, entries, cache.Key("odin", name...))
	}
	program := filepath.Join(t.TempDir(), "odin")
	build := exec.Command("go", "build", "-o", program, "./cmd/odin")
	build.Dir = filepath.Dir(filepath.Dir(s.stack.KeyServiceTokenFile()))
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))
	env := append(slices.Clone(s.env), "ODIN_BASE_URL="+issuer.Base, "ODIN_ODIN_DB_URL="+s.stack.Var("ODIN_ODIN_DB_URL"),
		"ODIN_KEYSERVICE_TOKEN_FILE="+s.stack.KeyServiceTokenFile())
	migrate := exec.Command(program, "migrate")
	migrate.Env = env
	out, err = migrate.CombinedOutput()
	require.NoError(t, err, string(out))
	return func(locked string) (*running, chan struct{}) {
		t.Helper()
		file := filepath.Join(t.TempDir(), "locked.json")
		require.NoError(t, os.WriteFile(file, []byte(locked), 0o600))
		var r *running
		ended := make(chan struct{})
		// This runs after odin was stopped, so its output is whole.
		t.Cleanup(func() {
			if r != nil && t.Failed() {
				<-ended
				t.Logf("odin said:\n%s%s", r.log.String(), r.faults.String())
			}
		})
		r = start(t, program, "config", append(slices.Clone(env), "ODIN_LOCKED_SETTINGS_FILE="+file))
		go func() {
			defer close(ended)
			for r.lines.Scan() {
				r.log.WriteString(r.lines.Text() + "\n")
			}
		}()
		return r, ended
	}
}

func TestSettings_OdinTakesThem(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	owner := testkit.NewIssuer(t, s.stack.Cache(), clock.System{})
	owner.Tenant = s.stack.Tenant
	run := s.odin(t, owner)
	// Nothing stands in for Odin here: without its answer the service does not become ready.
	require.NoError(t, s.stack.Cache().Del(t.Context(), cache.Key("odin", "settings", "forseti")))
	odin, ended := run("{}")

	r := start(t, s.program, keeping, s.as(keeping))
	// Without odin the service would never become ready: it is ended then, and the test fails.
	go func() {
		<-ended
		_ = r.cmd.Process.Kill()
	}()
	r.ready(t)
	token := owner.Token(t, map[string]any{"role": "owner"})
	for name, n := range map[string][3]int{"forseti.effective.hours": {1, 720, 72}, "forseti.documents.max_kib": {1, 256, 64}} {
		url := "http://" + odin.public + "/odin/v1/settings/" + name
		type setting struct {
			Value   int            `json:"value"`
			Default int            `json:"default"`
			Limits  map[string]any `json:"limits"`
		}
		read := func() (got setting) {
			status, body := call(t, http.MethodGet, url, token, "")
			require.Equal(t, 200, status, string(body))
			require.NoError(t, json.Unmarshal(body, &got))
			return got
		}
		got := read()
		require.Equal(t, n[2], got.Default)
		require.Equal(t, n[2], got.Value)
		require.EqualValues(t, n[0], got.Limits["min"])
		require.EqualValues(t, n[1], got.Limits["max"])
		put := func(value int) (int, string) {
			b, err := json.Marshal(map[string]any{"value": value, "if_version": 0})
			require.NoError(t, err)
			status, body := call(t, http.MethodPut, url, token, string(b))
			return status, string(body)
		}
		for _, value := range []int{n[0] - 1, n[1] + 1} {
			status, body := put(value)
			require.Equal(t, 400, status, body)
			require.Contains(t, body, `"setting_invalid"`)
			require.Equal(t, n[2], read().Value)
		}
		status, body := put(n[1])
		require.Equal(t, 200, status, body)
		require.Equal(t, n[1], read().Value)
	}
	r.stop(t)
}
