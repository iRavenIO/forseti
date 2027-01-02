//go:build bench

// Package bench measures the library on the machine that it runs on: what a place does by itself. It compares no time with a
// bound.
package bench

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
)

// middle runs something again and again, and gives the middle time and the one that 95 of 100 stay under. what gets the number
// of the run, so that it can make each run a new one before the clock starts.
func middle(runs int, what func(i int) func()) (half, most time.Duration) {
	var all []time.Duration
	for i := range runs {
		do := what(i)
		start := time.Now()
		do()
		all = append(all, time.Since(start))
	}
	slices.Sort(all)
	return all[runs/2], all[runs*95/100]
}

func row(what, target string, half, most time.Duration) {
	fmt.Printf("| %s | %s | %s | %s |\n", what, target, millis(half), millis(most))
}

func millis(d time.Duration) string {
	return fmt.Sprintf("%.4f ms", float64(d)/float64(time.Millisecond))
}

func document(id, rest string) []byte {
	return []byte("schema: 1\nkind: Policy\nid: " + id + "\nversion: 1\n" + rest)
}

// long is a document of about the size, whose limit names many hosts. The merge has to compare them all.
func long(id string, size int) []byte {
	head := string(document(id, "force: { features: { browser: false } }\nallow:\n  run.vm.cpus: { max: 8 }\n  run.maxMinutes: { max: 120 }\n  run.network.allow:\n    hosts:\n"))
	var hosts strings.Builder
	for i := 0; len(head)+hosts.Len() < size-40; i++ {
		fmt.Fprintf(&hosts, "      - \"*.host-%04d.example.com\"\n", i)
	}
	return []byte(head + hosts.String())
}

func read(t *testing.T, b []byte) *policy.Policy {
	t.Helper()
	p, err := policy.Read(b)
	require.NoError(t, err)
	return p
}

func TestBench_Library(t *testing.T) {
	var layers []policy.Layer
	for i := range 21 {
		layers = append(layers, policy.Layer{Source: fmt.Sprint("forseti:", i), Policy: read(t, long(fmt.Sprint("doc-", i), 8<<10))})
	}
	merged, err := policy.MergeLayers(layers...)
	require.NoError(t, err)
	value, err := policy.ReadSettings([]byte("value: 4\n"))
	require.NoError(t, err)
	key := policy.KeyPath("run", "vm", "cpus")
	half, most := middle(20000, func(int) func() {
		return func() { err = merged.MaySet(key, value.Get("value")) }
	})
	require.NoError(t, err)
	row("One question to the merged policy", "under 0.1 ms", half, most)

	half, most = middle(300, func(int) func() {
		return func() { _, err = policy.MergeLayers(layers...) }
	})
	require.NoError(t, err)
	row("The merge of 21 layers of 8 KiB", "under 5 ms", half, most)

	// Ten blocks of four tests each, and three bases.
	const when = `{"all":[{"fact":"place","is":"cluster"},{"fact":"time.minute","above":60},{"fact":"repo.labels","has":"production"},{"fact":"time.weekday","in":[1,2,3,4,5,6,7]}]}`
	set := func(run int) (out []envelope.Layer) {
		for i := range 3 {
			out = append(out, envelope.Layer{Source: fmt.Sprint("forseti:", i), ID: fmt.Sprint("base-", i), Version: 1, Bytes: long(fmt.Sprintf("base-%d", i), 4<<10)})
		}
		for i := range 10 {
			id := fmt.Sprintf("block-%d-%d", run, i)
			out = append(out, envelope.Layer{Source: "forseti:0", ID: id, Version: 1, When: []byte(when),
				Bytes: document(id, fmt.Sprintf("allow: { run.vm.cpus: { max: %d }, run.maxMinutes: { max: %d } }\n", 8-i%4, 60-i))})
		}
		return out
	}
	// A Wednesday at noon.
	facts := []envelope.Fact{envelope.Clock(time.Date(2027, 1, 6, 12, 0, 0, 0, time.UTC)), envelope.Known(envelope.FromForge, "repo.labels", []string{"production"})}
	first := set(0)
	var applied []envelope.Applied
	half, most = middle(5000, func(int) func() {
		return func() { applied = envelope.Applying(first, envelope.AtCluster, facts) }
	})
	require.Len(t, applied, 13)
	for _, a := range applied[3:] {
		require.Equal(t, envelope.Holds, a.Why, a.Fault)
	}
	row("Which of 10 blocks of 4 tests apply", "under 0.05 ms", half, most)

	half, most = middle(300, func(run int) func() {
		// Nobody has read these documents before.
		fresh := set(run)
		return func() {
			var layers []policy.Layer
			for _, a := range envelope.Applying(fresh, envelope.AtCluster, facts) {
				p, e := policy.Read(a.Bytes)
				if e != nil {
					err = e
					return
				}
				layers = append(layers, policy.Layer{Source: a.Source, Policy: p})
			}
			_, err = policy.MergeLayers(layers...)
		}
	})
	require.NoError(t, err)
	row("The merge of 3 bases and 10 blocks that are seen for the first time, with the reading", "under 5 ms", half, most)
}
