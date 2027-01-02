// Package proof has the first statement of the proof, which needs no service: what the merge of policies may do.
package proof

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/internal/check"
)

// opened names each key that a merge holds less strictly than one of its layers, or not at all. A preset is no rule: a person
// may change it, so it is left out.
func opened(t *testing.T, layers []policy.Layer, merged *policy.Policy) (out []string) {
	t.Helper()
	// Meant reads a document as a merge does, which also writes out what a single document leaves unsaid.
	whole, err := check.Meant(merged)
	require.NoError(t, err)
	for _, l := range layers {
		meant, err := check.Meant(l.Policy)
		require.NoError(t, err)
		for _, s := range meant.Force {
			is, found := check.SettingOf(whole.Force, s.Key)
			if !found {
				out = append(out, l.Source+" force "+s.Key)
				continue
			}
			if is.Value.Equal(s.Value) {
				continue
			}
			if stricter, known := s.Row.Stricter(is.Value, s.Value); !known || !stricter.Equal(is.Value) {
				out = append(out, l.Source+" force "+s.Key)
			}
		}
		for _, limit := range meant.Limits {
			name := limit.Key()
			// A forced value ends the question. It has to be one that the limit allows, or stricter than such a one.
			if is, found := check.SettingOf(whole.Force, name); found {
				// A document can also force by its profile what its own limit leaves out. A place refuses that, and no other layer
				// did it.
				own, both := check.SettingOf(meant.Force, name)
				if !allows(limit, is.Value) && !stricterThanOne(is, limit) && !(both && own.Value.Equal(is.Value)) {
					out = append(out, l.Source+" allow "+name)
				}
				continue
			}
			is, found := check.LimitFor(whole.Limits, name)
			if !found || !inside(is, limit) {
				out = append(out, l.Source+" allow "+name)
			}
		}
	}
	return out
}

// allows also asks for each entry of a list.
func allows(limit policy.Limit, v policy.Value) bool {
	if v.Kind() != policy.List {
		return limit.Allows(v)
	}
	return !slices.ContainsFunc(v.Items(), func(entry policy.Value) bool { return !limit.AllowsEntry(entry) })
}

func stricterThanOne(is check.Setting, limit policy.Limit) bool {
	values, _ := limit.Values()
	return slices.ContainsFunc(values, func(v policy.Value) bool {
		stricter, known := is.Row.Stricter(is.Value, v)
		return known && stricter.Equal(is.Value)
	})
}

// inside says whether the limit of a merge allows nothing that the limit of a layer refuses.
func inside(is, of policy.Limit) bool {
	if values, ok := is.Values(); ok {
		for _, v := range values {
			if !of.Allows(v) {
				return false
			}
		}
		return true
	}
	if patterns, ok := is.Patterns(); ok {
		for _, p := range patterns {
			// A name that the pattern matches stands for it.
			name := strings.ReplaceAll(p, "*", "sample")
			if strings.HasSuffix(name, "/") {
				name += "sample"
			}
			v, err := policy.ReadSettings(fmt.Appendf(nil, "name: %q\n", name))
			if err != nil || !of.AllowsEntry(v.Get("name")) {
				return false
			}
		}
		return true
	}
	low, high, _ := is.Range()
	least, most, isRange := of.Range()
	return isRange && (least == nil || low != nil && *low >= *least) && (most == nil || high != nil && *high <= *most)
}

type vectors struct {
	Cases []struct {
		Name   string
		Layers []struct {
			Source, Policy string
			Sent           bool
		}
	}
	Orders []struct {
		Key             string
		Stricter, Other json.RawMessage
	}
}

func read(t *testing.T) (v vectors) {
	t.Helper()
	b, err := os.ReadFile("testdata/merge.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &v))
	return v
}

func merged(t *testing.T, layers []policy.Layer) *policy.Policy {
	t.Helper()
	out, err := policy.MergeLayers(layers...)
	var conflict *policy.ConflictError
	if errors.As(err, &conflict) {
		return nil
	}
	require.NoError(t, err)
	return out
}

func TestProof_NoLayerOpensWhatAnotherClosed(t *testing.T) {
	v := read(t)
	held := 0
	for _, c := range v.Cases {
		var layers []policy.Layer
		for _, l := range c.Layers {
			// A layer without a policy closes nothing.
			if l.Policy == "" {
				continue
			}
			p, err := policy.Read([]byte(l.Policy))
			require.NoError(t, err, c.Name)
			layers = append(layers, policy.Layer{Source: l.Source, Policy: p, Sent: l.Sent})
		}
		if len(layers) == 0 {
			continue
		}
		if out := merged(t, layers); out != nil {
			require.Empty(t, opened(t, out.Layers(), out), c.Name)
			held++
		}
	}
	require.Greater(t, held, 30)

	// Pairs of documents, made from the two values that the vectors have for each key with an order.
	r := rand.New(rand.NewPCG(27, 1))
	document := func(id string) *policy.Policy {
		for {
			force, allow := map[string]any{}, map[string]any{}
			for range 1 + r.IntN(4) {
				o := v.Orders[r.IntN(len(v.Orders))]
				value := o.Stricter
				if r.IntN(2) == 0 {
					value = o.Other
				}
				if value[0] != '[' && r.IntN(2) == 0 {
					allow[o.Key] = []json.RawMessage{value}
					continue
				}
				put(force, o.Key, value)
			}
			b, err := json.Marshal(map[string]any{"schema": 1, "kind": "Policy", "id": id, "version": 1, "force": force, "allow": allow})
			require.NoError(t, err)
			// Some of these are no policy, such as a limit for a key that can have none.
			if p, err := policy.Read(b); err == nil {
				return p
			}
		}
	}
	pairs, kept := 0, 0
	for ; pairs < 5000; pairs++ {
		layers := []policy.Layer{{Source: "one", Policy: document("one")}, {Source: "two", Policy: document("two")}}
		if out := merged(t, layers); out != nil {
			require.Empty(t, opened(t, layers, out), "pair %d", pairs)
			kept++
		}
	}
	require.Greater(t, kept, 1000)
	fmt.Println("case holds: no layer opens what another closed")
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
