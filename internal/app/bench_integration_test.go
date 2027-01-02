//go:build integration && bench

package app

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/effective"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
)

func row(what, target, half, most string) {
	fmt.Printf("| %s | %s | %s | %s |\n", what, target, half, most)
}

func millis(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d)/float64(time.Millisecond))
}

// middle gives the middle of the times and the one that 95 of 100 stay under.
func middle(all []time.Duration) (half, most string) {
	slices.Sort(all)
	return millis(all[len(all)/2]), millis(all[len(all)*95/100])
}

// quick are both services as programs without the race detector, which a measurement must not carry.
func quick(t *testing.T) (documents, effective *api) {
	t.Helper()
	a := serveDocuments(t)
	out, err := exec.Command("go", "build", "-o", a.program, "../../cmd/forseti").CombinedOutput()
	require.NoError(t, err, string(out))
	a.stop(t, a.running)
	setEntry(t, a.cache, cache.Key("odin", "settings", "forseti"), map[string]any{"v": 1, "values": map[string]any{
		"forseti.effective.wait_seconds": map[string]any{"value": 50}}})
	r := start(t, a.program, keeping, append(a.as(keeping), "ODIN_BASE_URL="+a.issuer.Base))
	r.ready(t)
	go func() {
		for r.lines.Scan() {
		}
	}()
	a.base, a.running = "http://"+r.public, r
	return a, a.serveEffective(t)
}

func (a *api) stop(t *testing.T, r *running) {
	t.Helper()
	require.NoError(t, r.cmd.Process.Kill())
	_ = r.cmd.Wait()
}

// sized is a document that is filled up with a comment.
func sized(id string, version, size int) string {
	out := named(id, strconv.Itoa(version), "allow: { run.vm.cpus: { max: 8 } }\n")
	for len(out) < size {
		out += "#" + strings.Repeat("x", min(98, max(0, size-len(out)-2))) + "\n"
	}
	return out
}

func (a *api) put(t *testing.T, admin, place string, was int, document string) time.Duration {
	t.Helper()
	header := []string{"If-None-Match", "*"}
	if was > 0 {
		header = []string{"If-Match", fmt.Sprintf(`"%d"`, was)}
	}
	start := time.Now()
	got := a.call(t, "PUT", place, admin, document, header...)
	took := time.Since(start)
	require.Equal(t, 200, got.status, string(got.body))
	return took
}

func (a *api) teams(t *testing.T, n int) (out []string) {
	t.Helper()
	for range n {
		out = append(out, ids.New("grp"))
	}
	slices.Sort(out)
	keepEntry(t, a.cache, groupsRecord)
	setEntry(t, a.cache, groupsRecord, map[string]any{"v": 1, "groups": out})
	return out
}

func TestBench_Answers(t *testing.T) {
	d, e := quick(t)
	admin, groups := d.token(t, "admin"), d.teams(t, 20)
	d.put(t, admin, theDocument, 0, sized("acme", 1, 4<<10))
	for i, g := range groups {
		d.put(t, admin, placeOfGroup(g), 0, sized(fmt.Sprint("team-", i), 1, 4<<10))
	}
	var tokens []string
	for range 50 {
		tokens = append(tokens, d.issuer.Token(t, map[string]any{"sub": ids.New("usr"), "groups": groups[:2]}))
	}
	var all []time.Duration
	size := 0
	for i := range 1000 {
		start := time.Now()
		got := e.call(t, "GET", theAnswer, tokens[i%len(tokens)], "")
		all = append(all, time.Since(start))
		require.Equal(t, 200, got.status)
		size = len(got.body)
	}
	half, most := middle(all)
	row("`GET /forseti/v1/effective/run`, 1,000 calls one after the other", "95 of 100 under 50 ms", half, most)
	row("The size of a usual answer: 3 documents of 4 KiB", "under 50 KiB", fmt.Sprintf("%.1f KiB", float64(size)/(1<<10)), "")

	d.put(t, admin, theDocument, 1, sized("acme", 2, 64<<10))
	for i, g := range groups {
		d.put(t, admin, placeOfGroup(g), 1, sized(fmt.Sprint("team-", i), 2, 64<<10))
	}
	got := e.call(t, "GET", theAnswer, d.issuer.Token(t, map[string]any{"sub": ids.New("usr"), "groups": groups}), "")
	require.Equal(t, 200, got.status)
	row("The size of the largest answer: 21 documents of 64 KiB", "about 1.8 MiB", fmt.Sprintf("%.2f MiB", float64(len(got.body))/(1<<20)), "")
}

func TestBench_Saves(t *testing.T) {
	d, _ := quick(t)
	admin, groups := d.token(t, "admin"), d.teams(t, 200)
	d.put(t, admin, theDocument, 0, text(1, "allow: { run.vm.cpus: { max: 8 } }\n"))
	for i, g := range groups {
		d.put(t, admin, placeOfGroup(g), 0, sized(fmt.Sprint("team-", i), 1, 1<<10))
	}
	version := 1
	saves := func() (half, most string) {
		t.Helper()
		var all []time.Duration
		for range 20 {
			all = append(all, d.put(t, admin, theDocument, version, text(version+1, fmt.Sprintf("allow: { run.vm.cpus: { max: %d } }\n", 4+version%4))))
			version++
		}
		return middle(all)
	}
	half, most := saves()
	row("A save with 200 documents of groups", "under 2 s", half, most)

	now := time.Now().UnixMilli()
	var sets []rq.Stmt
	for i := range 1000 {
		list := []string{groups[i%200], groups[(i+1+i/200)%200], groups[(i+50+i/200)%200]}
		slices.Sort(list)
		sets = append(sets, rq.Stmt{SQL: `INSERT INTO forseti_seen_set (kind, set_hash, "groups", first_seen, last_seen, count_day, tenant_id) VALUES (?, ?, ?, ?, ?, 1, ?)`,
			Args: []any{domain.Run, fmt.Sprintf("%064x", i), `["` + strings.Join(list, `","`) + `"]`, now, now, d.stack.Tenant}})
	}
	_, err := d.db.Exec(t.Context(), sets...)
	require.NoError(t, err)
	half, most = saves()
	row("The same save, checked against 1,000 sets of three groups", "under 5 s", half, most)
}

const many = 5000

// resident is the memory that the system says the program holds.
func (r *running) resident(t *testing.T) float64 {
	t.Helper()
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(r.cmd.Process.Pid)).Output()
	require.NoError(t, err)
	kib, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
	require.NoError(t, err)
	return kib / 1024
}

// people fetch once, each with a name of their own.
func (a *api) people(t *testing.T) (tokens, tags []string) {
	t.Helper()
	tokens, tags = make([]string, many), make([]string, many)
	for i := range tokens {
		tokens[i] = a.issuer.Token(t, map[string]any{"sub": ids.New("usr")})
	}
	each(func(i int) {
		got, err := a.ask("GET", theAnswer, tokens[i], "")
		if err == nil && got.status == 200 {
			tags[i] = got.header.Get("ETag")
		}
	})
	require.NotContains(t, tags, "")
	return tokens, tags
}

// each does something for everybody, 50 at a time.
func each(do func(i int)) {
	var work sync.WaitGroup
	var next atomic.Int64
	for range 50 {
		work.Go(func() {
			for i := int(next.Add(1)) - 1; i < many; i = int(next.Add(1)) - 1 {
				do(i)
			}
		})
	}
	work.Wait()
}

func TestBench_Waiting(t *testing.T) {
	d, e := quick(t)
	admin := d.token(t, "admin")
	d.put(t, admin, theDocument, 0, text(1, ""))
	tokens, tags := e.people(t)
	before := e.running.resident(t)

	var work sync.WaitGroup
	var changed, early, refused, failed atomic.Int64
	var saved atomic.Pointer[time.Time]
	took := make([]time.Duration, many)
	var why atomic.Value
	// A machine takes only so many new connections in one moment.
	slots := make(chan struct{}, 50)
	for i := range many {
		slots <- struct{}{}
		work.Go(func() {
			time.AfterFunc(20*time.Millisecond, func() { <-slots })
			got, err := e.ask("GET", theAnswer, tokens[i], "", "If-None-Match", tags[i], "Prefer", "wait=50")
			// Whoever does not wait yet asks again: the machine did not take the connection, the look below held the last place,
			// or the service failed.
			for saved.Load() == nil && (err != nil || got.header.Get("Preference-Applied") == "") {
				if err == nil && got.status >= 500 {
					failed.Add(1)
				}
				time.Sleep(time.Second)
				got, err = e.ask("GET", theAnswer, tokens[i], "", "If-None-Match", tags[i], "Prefer", "wait=50")
			}
			switch at := saved.Load(); {
			case err != nil || at == nil:
				early.Add(1)
				why.Store(fmt.Sprint(got.status, err))
			case got.status == 200:
				took[changed.Add(1)-1] = time.Since(*at)
			default:
				refused.Add(1)
				why.Store(fmt.Sprintf("%d %s", got.status, got.body))
			}
		})
	}
	// The service holds this many and no more, so one that it does not hold says that all the others wait.
	other := d.issuer.Token(t, map[string]any{"sub": ids.New("usr")})
	tag := e.call(t, "GET", theAnswer, other, "").header.Get("ETag")
	for e.call(t, "GET", theAnswer, other, "", "If-None-Match", tag, "Prefer", "wait=1").header.Get("Preference-Applied") != "" {
		require.Zero(t, early.Load(), "a request did not wait: %v", why.Load())
		// The place stays free for this long, for the client that lost it.
		time.Sleep(time.Second)
	}
	holds := e.running.resident(t)
	now := time.Now()
	saved.Store(&now)
	d.put(t, admin, theDocument, 1, text(2, ""))
	work.Wait()
	require.Zero(t, early.Load())
	row("5,000 clients begin to wait within about 2 seconds: errors of the service", "0", strconv.FormatInt(failed.Load(), 10), "")
	row("5,000 waiting requests on one copy: memory held, and the whole program with them", "under 200 MiB",
		fmt.Sprintf("%.0f MiB", holds-before), fmt.Sprintf("%.0f MiB", holds))
	took = took[:changed.Load()]
	require.NotEmpty(t, took)
	slices.Sort(took)
	row("5,000 waiting requests: from the save to the middle and to the last new answer", "under 6 s", millis(took[len(took)/2]), millis(took[len(took)-1]))
	row("5,000 waiting requests: refused after the save, and have to ask again", "0", strconv.FormatInt(refused.Load(), 10), "")
	if refused.Load() > 0 {
		t.Logf("one of the refusals: %v", why.Load())
	}
}

// counted counts the reads for an answer. Each answer that is signed reads once before it.
type counted struct {
	effective.Reads
	n atomic.Int64
}

func (c *counted) Layers(ctx context.Context, state rq.Stmt, kind string, groups []string) (int64, int64, []domain.Layer, bool, error) {
	c.n.Add(1)
	return c.Reads.Layers(ctx, state, kind, groups)
}

func TestBench_Reconnect(t *testing.T) {
	a := serveAnswers(t)
	a.save(t, theDocument, text(1, ""), "If-None-Match", "*")
	reads := &counted{Reads: a.p.reads}
	a.p.reads = reads
	web := httptest.NewServer(a.p.router().Public())
	t.Cleanup(web.Close)
	a.base = web.URL
	tokens, tags := a.people(t)
	reads.n.Store(0)
	var same atomic.Int64
	each(func(i int) {
		if got, err := a.ask("GET", theAnswer, tokens[i], "", "If-None-Match", tags[i]); err == nil && got.status == 304 {
			same.Add(1)
		}
	})
	require.EqualValues(t, many, same.Load())
	row("5,000 clients come back and all get `304`: answers made and signed", "0", strconv.FormatInt(reads.n.Load(), 10), "")
}
