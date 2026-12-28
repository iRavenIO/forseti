package fold_test

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/envelope/fold"
)

// pools has the values that the generated documents give the keys. Every key with an order is there, and some without.
var pools = map[string][]any{
	"access.answerTimeoutSeconds":       {30, 60, 120, 300},
	"access.answers":                    {[]any{"once"}, []any{"once", "session"}, []any{"once", "session", "project"}},
	"access.kinds":                      {[]any{"host"}, []any{"host", "port"}, []any{"host", "root", "ssh"}},
	"agents.codex.enabled":              {true, false},
	"desktop.idleMinutes":               {10, 30, 60},
	"failClosed":                        {true, false},
	"features.browser":                  {true, false},
	"features.containers":               {true, false},
	"features.contextFiles":             {true, false},
	"features.customImages":             {true, false},
	"features.desktopSSH":               {true, false},
	"features.memory":                   {true, false},
	"images.maxAgeDays":                 {7, 14, 30},
	"images.sessionIdleMinutes":         {60, 120, 240},
	"log.heartbeatSeconds":              {15, 60, 120},
	"log.sealPolicy":                    {"hybrid", "pq"},
	"mcp.servers.docs.way":              {"off", "copy", "connect"},
	"run.agent.mcp.allow":               {[]any{"docs"}, []any{"docs", "code"}},
	"run.agent.skipPermissions":         {true, false},
	"run.changes.limits.maxFiles":       {10, 100},
	"run.changes.protected":             {[]any{"a"}, []any{"a", "b"}, []any{"c"}},
	"run.changes.protectedDefaults":     {true, false},
	"run.filesystem.direct.snapshot":    {true, false},
	"run.filesystem.mode":               {"isolated", "direct"},
	"run.filesystem.volumes":            {[]any{}, []any{"/Users/me/shared"}},
	"run.keepRunning":                   {true, false},
	"run.maxMinutes":                    {10, 30, 60, 100},
	"run.network.allowPrivate":          {[]any{}, []any{"10.0.0.0/8"}},
	"run.network.blockAddresses":        {[]any{"203.0.113.0/24"}, []any{"198.51.100.0/24"}},
	"run.network.blockCountries":        {[]any{"KP"}, []any{"KP", "IR"}},
	"run.network.deny":                  {[]any{"a.test"}, []any{"b.test", "c.test"}},
	"run.network.mode":                  {"blocked", "allowlist", "agent-mcp", "open"},
	"run.network.registry.cooldownDays": {0, 7},
	"run.network.tlsPassthrough":        {[]any{}, []any{"a.test"}},
	"run.ports":                         {[]any{}, []any{"8080:80"}, []any{"3000"}},
	"run.profile":                       {"strict", "open-network", "direct", "full-access"},
	"run.restart":                       {"never", "after-restart", "always"},
	"run.security.exclude":              {[]any{"*.pem"}, []any{"a", ".env"}},
	"run.vm.cpus":                       {1, 2, 4, 8},
	"run.vm.memory":                     {"4 GB", "8 GB"},
	"security.terminalFilter":           {true, false},
	"vm.freeSpacePauseGB":               {1, 2, 10},
	"vm.freeSpaceStartGB":               {1, 5, 10, 50, 100},
}

// keysOf gives the row of the key table for each key of the pools.
func keysOf(t *testing.T) (names []string, rows map[string]policy.Key) {
	rows = map[string]policy.Key{}
	ordered := map[string]bool{}
	for _, k := range policy.Keys() {
		if k.Class == policy.ClassPolicy && k.Order != policy.OrderNone {
			ordered[k.Path] = true
		}
		star, _, isStar := strings.Cut(k.Path, "*")
		for name := range pools {
			if name == k.Path || isStar && strings.HasPrefix(name, star) && name[strings.LastIndex(name, "."):] == k.Path[strings.LastIndex(k.Path, "."):] {
				rows[name] = k
				delete(ordered, k.Path)
			}
		}
	}
	require.Empty(t, ordered, "a key with an order has no values in the pools")
	require.Len(t, rows, len(pools))
	for name := range rows {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, rows
}

func digest(b []byte) string {
	sum := sha512.Sum384(b)
	return hex.EncodeToString(sum[:])
}

func at(v policy.Value, key string) policy.Value {
	for name := range strings.SplitSeq(key, ".") {
		v = v.Get(name)
	}
	return v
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

// rules is what a generated document holds.
type rules struct{ force, defaults, allow map[string]any }

func newRules() rules { return rules{map[string]any{}, map[string]any{}, map[string]any{}} }

func (r rules) bytes(t *testing.T, id string) []byte {
	b, err := json.Marshal(map[string]any{"schema": 1, "kind": "Policy", "id": id, "version": 1, "force": r.force,
		"defaults": r.defaults, "allow": r.allow})
	require.NoError(t, err)
	return b
}

func settings(t *testing.T, tree map[string]any) policy.Value {
	b, err := json.Marshal(tree)
	require.NoError(t, err)
	v, err := policy.ReadSettings(b)
	require.NoError(t, err)
	return v
}

// strictest gives the value that stands first in every chain of a key.
func strictest(k policy.Key) (policy.Value, bool) {
	if k.Order != policy.OrderChains || k.Path == "run.profile" {
		return policy.Value{}, false
	}
	first := k.Chains[0][0]
	return first, !slices.ContainsFunc(k.Chains, func(c []policy.Value) bool { return !c[0].Equal(first) })
}

func contains(list []policy.Value, v policy.Value) bool { return slices.ContainsFunc(list, v.Equal) }

func limitOf(p *policy.Policy, key string) (policy.Limit, bool) {
	for _, l := range p.Limits() {
		if l.Key() == key {
			return l, true
		}
	}
	return policy.Limit{}, false
}

// refusedInBlock is the table of what a block may hold. It gives the first key that the block may not have that way.
func refusedInBlock(names []string, rows map[string]policy.Key, block *policy.Policy, bases []*policy.Policy) string {
	if len(block.Defaults().Members()) > 0 {
		return "defaults"
	}
	for _, name := range names {
		k := rows[name]
		if v := at(block.Force(), name); v.Kind() != policy.Absent {
			first, chained := strictest(k)
			adds := k.Order == policy.OrderMore && k.Merge == policy.MergeAdd && !slices.ContainsFunc(v.Items(), func(e policy.Value) bool {
				entry, _ := e.Text()
				return strings.HasPrefix(entry, "!")
			})
			if !adds && !(chained && v.Equal(first)) {
				return name
			}
		}
		limit, ok := limitOf(block, name)
		if !ok {
			continue
		}
		values, isSet := limit.Values()
		least, most, isRange := limit.Range()
		switch {
		case isSet:
			first, chained := strictest(k)
			if !chained || len(values) == 0 || !values[0].Equal(first) {
				return name
			}
			for _, chain := range k.Chains {
				for i, v := range chain {
					if i > 0 && contains(values, v) && !contains(values, chain[i-1]) {
						return name
					}
				}
			}
		case isRange && k.Number && k.Order == policy.OrderLower:
			if least != nil || most == nil {
				return name
			}
		case isRange && k.Number && k.Order == policy.OrderHigher:
			if least == nil || most != nil {
				return name
			}
			for _, b := range bases {
				if l, ok := limitOf(b, name); ok {
					if low, high, isRange := l.Range(); isRange && high != nil && low == nil {
						return name
					}
				}
			}
		default:
			return name
		}
		if isRange && k.Unwritten.Kind() != policy.Absent && !limit.Allows(k.Unwritten) {
			return name
		}
		for _, b := range bases {
			if preset := at(b.Defaults(), name); preset.Kind() != policy.Absent && !limit.Allows(preset) {
				return name
			}
		}
	}
	return ""
}

// looser gives the keys that are looser with the blocks, or that lost their value. Two values of a key can have no order. A
// value that a set of the layers names is then taken: a run may end with any value that the set names.
func looser(names []string, rows map[string]policy.Key, layers []policy.Layer, with, without policy.Folded) []string {
	var out []string
	for _, name := range names {
		k, a, b := rows[name], at(with.Tree, name), at(without.Tree, name)
		if a.Equal(b) {
			continue
		}
		s, known := k.Stricter(a, b)
		named := a.Kind() != policy.Absent && b.Kind() != policy.Absent && slices.ContainsFunc(layers, func(l policy.Layer) bool {
			limit, _ := limitOf(l.Policy, name)
			values, _ := limit.Values()
			return contains(values, a)
		})
		if a.Kind() == policy.Absent || !known && !named || known && !s.Equal(a) {
			out = append(out, fmt.Sprintf("%s: %s with, %s without", name, shown(a), shown(b)))
		}
	}
	return out
}

func shown(v policy.Value) string {
	b, _ := v.MarshalJSON()
	return string(b)
}

type world struct {
	t     *testing.T
	r     *rand.Rand
	names []string
	rows  map[string]policy.Key
}

func (w world) pick(name string) any { return pools[name][w.r.IntN(len(pools[name]))] }

// document makes a base or a document of the person from any keys. It gives nil when the policy cannot be read.
func (w world) document() *rules {
	out := newRules()
	for range w.r.IntN(7) {
		name := w.names[w.r.IntN(len(w.names))]
		k := w.rows[name]
		switch n := w.r.IntN(3); {
		case n == 0:
			put(out.force, name, w.pick(name))
		case n == 1:
			put(out.defaults, name, w.pick(name))
		case k.Number:
			a, b := w.pick(name).(int), w.pick(name).(int)
			out.allow[name] = []any{map[string]any{"min": min(a, b), "max": max(a, b)}, map[string]any{"min": a}, map[string]any{"max": a}}[w.r.IntN(3)]
		case k.Merge == "":
			set := slices.Clone(pools[name])
			w.r.Shuffle(len(set), func(i, j int) { set[i], set[j] = set[j], set[i] })
			out.allow[name] = set[:1+w.r.IntN(len(set))]
		}
	}
	return &out
}

// block makes a block that obeys the table, or gives false when none came out.
func (w world) block(id string, bases []*policy.Policy) ([]byte, bool) {
	out := newRules()
	for range 1 + w.r.IntN(2) {
		name := w.names[w.r.IntN(len(w.names))]
		k := w.rows[name]
		first, chained := strictest(k)
		switch {
		case k.Order == policy.OrderMore:
			put(out.force, name, w.pick(name))
		case chained && w.r.IntN(3) == 0:
			put(out.force, name, first)
		case chained:
			set := slices.Clone(pools[name])
			w.r.Shuffle(len(set), func(i, j int) { set[i], set[j] = set[j], set[i] })
			out.allow[name] = set[:1+w.r.IntN(len(set))]
		case k.Number && k.Order == policy.OrderLower:
			out.allow[name] = map[string]any{"max": w.pick(name)}
		case k.Number && k.Order == policy.OrderHigher:
			out.allow[name] = map[string]any{"min": w.pick(name)}
		}
	}
	b := out.bytes(w.t, id)
	p, err := policy.Read(b)
	if err != nil || len(p.Force().Members())+len(p.Limits()) == 0 {
		return nil, false
	}
	return b, refusedInBlock(w.names, w.rows, p, bases) == ""
}

// levels makes the built-in values and what the person sets.
func (w world) levels() []policy.Settings {
	built := map[string]any{}
	for _, name := range w.names {
		if v := w.rows[name].Unwritten; v.Kind() != policy.Absent {
			put(built, name, v)
		}
	}
	if w.r.IntN(2) == 0 {
		put(built, "run.maxMinutes", 1440)
		put(built, "run.vm.cpus", 4)
		put(built, "run.vm.memory", "8 GB")
	}
	out := []policy.Settings{{Level: policy.LevelDefault, Tree: settings(w.t, built)}}
	for _, l := range []struct {
		letter string
		level  policy.Level
	}{{"G", policy.LevelGlobal}, {"A", policy.LevelAgent}, {"P", policy.LevelProject}, {"R", policy.LevelRun}} {
		tree := map[string]any{}
		for range w.r.IntN(8) {
			if name := w.names[w.r.IntN(len(w.names))]; strings.Contains(w.rows[name].Levels, l.letter) {
				put(tree, name, w.pick(name))
			}
		}
		out = append(out, policy.Settings{Level: l.level, Tree: settings(w.t, tree)})
	}
	return out
}

func readAll(t *testing.T, layers []envelope.Applied) []policy.Layer {
	var out []policy.Layer
	for _, l := range layers {
		p, err := policy.Read(l.Bytes)
		require.NoError(t, err)
		out = append(out, policy.Layer{Source: l.Source, Policy: p})
	}
	return out
}

var conditions = []string{`{"all":[{"fact":"repo.labels","has":"production"}]}`, `{"all":[{"fact":"time.minute","outside":[480,1080]}]}`,
	`{"all":[{"fact":"place","is":"cluster"}]}`, `{"all":[{"fact":"repo.owner","is_not":"acme"}]}`}

func TestBlocks_NeverLoosen(t *testing.T) {
	const cases = 10000
	names, rows := keysOf(t)
	w := world{t, rand.New(rand.NewPCG(14, 28)), names, rows}
	var conflicts, narrowed, left int
	for n := 0; n < cases; {
		var layers []envelope.Layer
		var bases []*policy.Policy
		add := func(source, id string, b []byte, when string) {
			l := envelope.Layer{Source: source, ID: id, Version: 1, SHA384: digest(b), Bytes: b}
			if when != "" {
				l.When = []byte(when)
			}
			layers = append(layers, l)
		}
		for i := range w.r.IntN(4) {
			b := w.document().bytes(t, fmt.Sprintf("base-%d", i))
			if p, err := policy.Read(b); err == nil {
				bases = append(bases, p)
				add(envelope.Installation, p.ID(), b, "")
			}
		}
		count := len(layers)
		for i := range 1 + w.r.IntN(10) {
			id := fmt.Sprintf("block-%d", i)
			if b, ok := w.block(id, bases); ok {
				add(envelope.Installation, id, b, conditions[w.r.IntN(len(conditions))])
			}
		}
		if len(layers) == count {
			continue
		}
		var own []policy.Layer
		if w.r.IntN(2) == 0 {
			if p, err := policy.Read(w.document().bytes(t, "own")); err == nil {
				own = []policy.Layer{{Source: "own file", Policy: p, Sent: true}}
			}
		}
		in := policy.Input{Levels: w.levels()}
		run := fold.Run{Place: []policy.Place{policy.Mac, policy.Cluster}[w.r.IntN(2)], Agent: w.r.IntN(2) == 0, Sent: own, Input: in,
			Applied: envelope.Applying(layers[:count], envelope.AtDevice, nil)}
		without, err := fold.Settings(run)
		if err != nil {
			require.ErrorIs(t, err, envelope.Conflict)
			continue
		}

		n++
		var given []envelope.Fact
		if w.r.IntN(2) == 0 {
			given = append(given, envelope.Known(envelope.FromForge, "repo.labels", [][]string{{}, {"production"}}[w.r.IntN(2)]))
		}
		if w.r.IntN(2) == 0 {
			given = append(given, envelope.Known(envelope.FromGateway, "repo.owner", []string{"acme", "other"}[w.r.IntN(2)]))
		}
		place := []envelope.Place{envelope.AtCluster, envelope.AtDevice}[w.r.IntN(2)]
		applied := envelope.Applying(layers, place, given)
		left += len(layers) - len(applied)
		run.Applied = applied
		with, err := fold.Settings(run)
		if err != nil {
			require.ErrorIs(t, err, envelope.Conflict)
			conflicts++
			continue
		}
		if shown(with.Tree) != shown(without.Tree) {
			narrowed++
		}
		if bad := looser(names, rows, readAll(t, applied), with, without); len(bad) > 0 {
			for _, l := range layers {
				t.Logf("%s %s", l.When, l.Bytes)
			}
			for _, o := range own {
				t.Logf("own %s %s %v", shown(o.Policy.Force()), shown(o.Policy.Defaults()), o.Policy.Limits())
			}
			for _, l := range in.Levels[1:] {
				t.Logf("%s %s", l.Level, shown(l.Tree))
			}
			t.Fatalf("case %d is looser: %s", n, strings.Join(bad, "; "))
		}
	}
	t.Logf("%d cases: %d in conflict, %d narrowed, %d blocks left out", cases, conflicts, narrowed, left)
	require.Greater(t, narrowed, cases/10)
	require.Greater(t, conflicts, cases/100)
	require.Greater(t, left, cases/10)
}

func document(t *testing.T, id, rest string) *policy.Policy {
	t.Helper()
	p, err := policy.Read([]byte("schema: 1\nkind: Policy\nid: " + id + "\nversion: 1\n" + rest))
	require.NoError(t, err)
	return p
}

func applied(id, rest string) envelope.Applied {
	b := []byte("schema: 1\nkind: Policy\nid: " + id + "\nversion: 1\n" + rest)
	return envelope.Applied{Layer: envelope.Layer{Source: envelope.Installation, ID: id, Version: 1, SHA384: digest(b), Bytes: b}}
}

func level(t *testing.T, l policy.Level, text string) policy.Settings {
	t.Helper()
	v, err := policy.ReadSettings([]byte(text))
	require.NoError(t, err)
	return policy.Settings{Level: l, Tree: v}
}

// Each of these blocks once made a run looser. The table refuses it, and the merge without the table shows why.
func TestBlocks_WhatOnceLoosened(t *testing.T) {
	names, rows := keysOf(t)
	for _, c := range []struct{ name, base, block, built, person, key string }{
		{"a forced number", "", "force: {run: {maxMinutes: 60}}", "{}", "{run: {maxMinutes: 30}}", "run.maxMinutes"},
		{"a least number where lower is stricter", "", "allow: {run.maxMinutes: {min: 60}}", "{}", "{run: {maxMinutes: 30}}", "run.maxMinutes"},
		{"a filter that is forced off", "", "force: {security: {terminalFilter: false}}", "{security: {terminalFilter: true}}", "{}", "security.terminalFilter"},
		{"forced ports", "", "force: {run: {ports: ['8080:80']}}", "{}", "{}", "run.ports"},
		{"a forced profile", "", "force: {run: {profile: strict}}", "{}", "{run: {network: {mode: blocked}}}", "run.profile"},
		{"a range without the preset", "defaults: {run: {maxMinutes: 30}}", "allow: {run.maxMinutes: {max: 20}}", "{}", "{}", "run.maxMinutes"},
		{"a set that begins with an open value", "", "allow: {run.network.mode: [open, blocked]}", "{}", "{run: {network: {mode: allowlist}}}", "run.network.mode"},
		{"a set that leaves a value between", "allow: {run.network.mode: [allowlist, open]}", "allow: {run.network.mode: [blocked, open]}", "{}",
			"{run: {network: {mode: allowlist}}}", "run.network.mode"},
		{"a least number beside a most", "allow: {vm.freeSpaceStartGB: {max: 50}}", "allow: {vm.freeSpaceStartGB: {min: 10}}", "{}",
			"{vm: {freeSpaceStartGB: 100}}", "vm.freeSpaceStartGB"},
	} {
		t.Run(c.name, func(t *testing.T) {
			block := c.block + "\n"
			base := document(t, "base", c.base+"\n")
			require.Equal(t, c.key, refusedInBlock(names, rows, document(t, "block", block), []*policy.Policy{base}))

			in := policy.Input{Levels: []policy.Settings{level(t, policy.LevelDefault, c.built), level(t, policy.LevelGlobal, c.person)}}
			tree := func(layers ...policy.Layer) policy.Folded {
				p, err := policy.MergeLayers(layers...)
				require.NoError(t, err)
				out, err := policy.Fold(p, in)
				require.NoError(t, err)
				return out
			}
			with, without := []policy.Layer{{Policy: base}, {Policy: document(t, "block", block)}}, []policy.Layer{{Policy: base}}
			require.NotEmpty(t, looser(names, rows, nil, tree(with...), tree(without...)))
		})
	}
}

func TestBlocks_WhatTheTableTakes(t *testing.T) {
	names, rows := keysOf(t)
	bases := []*policy.Policy{document(t, "base", "defaults: {run: {vm: {cpus: 2}, network: {mode: allowlist}}}\n")}
	for text, refused := range map[string]string{
		"allow: {run.network.mode: [blocked, allowlist]}":             "",
		"allow: {run.network.mode: [blocked, agent-mcp]}":             "run.network.mode",
		"allow: {run.network.mode: [blocked, open, allowlist]}":       "",
		"allow: {run.vm.cpus: {max: 2}}":                              "",
		"allow: {run.vm.cpus: {max: 1}}":                              "run.vm.cpus",
		"allow: {vm.freeSpaceStartGB: {min: 5}}":                      "",
		"allow: {vm.freeSpaceStartGB: {min: 6}}":                      "vm.freeSpaceStartGB",
		"force: {run: {network: {mode: blocked, deny: [a.test]}}}":    "",
		"force: {run: {security: {exclude: ['!a']}}}":                 "run.security.exclude",
		"force: {run: {changes: {protected: ['a', '!b']}}}":           "run.changes.protected",
		"force: {access: {answers: [once]}}":                          "access.answers",
		"defaults: {run: {vm: {cpus: 1}}}":                            "defaults",
		"allow: {run.network.registry.cooldownDays: {max: 7}}":        "run.network.registry.cooldownDays",
		"allow: {run.network.mode: [blocked], run.vm.cpus: {max: 4}}": "run.network.mode",
	} {
		require.Equal(t, refused, refusedInBlock(names, rows, document(t, "block", text+"\n"), bases), text)
	}
}

func TestSettings_ALimitedKeyHasAValueInsideTheLimit(t *testing.T) {
	const cpus = "allow: {run.vm.cpus: {max: 2}}\n"
	for _, c := range []struct {
		name, block, built, person string
		place                      policy.Place
		agent                      bool
		// refused is the key that the refusal names. Without one, key and value say what comes out.
		refused, key, value string
	}{
		{"inside", cpus, "{}", "{run: {vm: {cpus: 1}}}", policy.Cluster, false, "", "run.vm.cpus", "1"},
		{"outside", cpus, "{}", "{run: {vm: {cpus: 8}}}", policy.Cluster, false, "", "run.vm.cpus", "2"},
		{"the built-in value outside", cpus, "{run: {vm: {cpus: 4}}}", "{}", policy.Cluster, false, "", "run.vm.cpus", "2"},
		{"nothing written", cpus, "{}", "{}", policy.Cluster, false, "run.vm.cpus", "", ""},
		{"nothing written, and what then holds is outside", "allow: {run.network.mode: [blocked]}\n", "{}", "{}", policy.Mac, false, "run.network.mode", "", ""},
		{"nothing written, and what then holds is inside", "allow: {run.network.mode: [blocked, open]}\n", "{}", "{}", policy.Mac, false, "", "run.network.mode", "null"},
		{"nothing written, and nothing is stricter", "allow: {failClosed: [false]}\n", "{}", "{}", policy.Mac, false, "", "failClosed", "null"},
		{"a key of a Mac on a Mac", "allow: {features.browser: [false]}\n", "{}", "{}", policy.Mac, true, "features.browser", "", ""},
		{"a key of a Mac on a cluster", "allow: {features.browser: [false]}\n", "{}", "{}", policy.Cluster, true, "", "features.browser", "null"},
		{"a key of an agent with one", "allow: {run.agent.model: [opus]}\n", "{}", "{}", policy.Cluster, true, "run.agent.model", "", ""},
		{"a key of an agent without one", "allow: {run.agent.model: [opus]}\n", "{}", "{}", policy.Cluster, false, "", "run.agent.model", "null"},
		{"a star beside a name", "allow: {'mcp.servers.*.way': ['off'], 'mcp.servers.docs.way': ['off', copy]}\n", "{}", "{mcp: {servers: {docs: {way: copy}}}}", policy.Cluster, true, "", "mcp.servers.docs.way", `"copy"`},
		{"a star beside a name, for another one", "allow: {'agents.*.enabled': [false], 'agents.codex.enabled': [false, true]}\n", "{}",
			"{agents: {codex: {enabled: true}, claude-code: {}}}", policy.Cluster, true, "agents.*.enabled", "", ""},
		{"a name that is outside beside a star", "allow: {'mcp.servers.*.way': ['off', copy], 'mcp.servers.docs.way': ['off']}\n", "{}", "{mcp: {servers: {docs: {way: copy}}}}", policy.Cluster, true, "", "mcp.servers.docs.way", `"off"`},
		{"a profile that goes beyond the limit", "force: {run: {profile: open-network}}\nallow: {run.network.mode: [blocked]}\n", "{}", "{}", policy.Cluster, false, "run.network.mode", "", ""},
		{"a star with one that is inside", "allow: {'mcp.servers.*.way': ['off']}\n", "{}", "{mcp: {servers: {docs: {way: 'off'}}}}", policy.Cluster, true, "", "mcp.servers.docs.way", `"off"`},
		{"a star with one that is outside", "allow: {'agents.*.enabled': [false]}\n", "{}", "{agents: {codex: {enabled: true}}}", policy.Cluster, true, "", "agents.codex.enabled", "false"},
		{"a star with none", "allow: {'agents.*.enabled': [false]}\n", "{}", "{}", policy.Cluster, true, "agents.*.enabled", "", ""},
		{"a list without an entry", "allow: {run.network.allow: {hosts: ['*.a.test']}}\n", "{}", "{}", policy.Cluster, false, "", "run.network.allow", "null"},
		{"a list with an entry that a pattern takes", "allow: {run.network.allow: {hosts: ['*.a.test']}}\n", "{}", "{run: {network: {allow: [{id: x, host: b.a.test}]}}}", policy.Cluster, false, "",
			"run.network.allow", `[{"id":"x","host":"b.a.test"}]`},
		{"a name in composed letters", "allow: {'mcp.servers.*.way': ['off'], \"mcp.servers.cafe\u0301.way\": ['off', copy]}\n", "{}", "{mcp: {servers: {\"caf\u00e9\": {way: copy}}}}", policy.Cluster, true, "",
			"mcp.servers.caf\u00e9.way", `"copy"`},
		{"a name in decomposed letters", "allow: {'mcp.servers.*.way': ['off'], \"mcp.servers.caf\u00e9.way\": ['off', copy]}\n", "{}", "{mcp: {servers: {\"cafe\u0301\": {way: copy}}}}", policy.Cluster, true, "",
			"mcp.servers.cafe\u0301.way", `"copy"`},
		{"a name in decomposed letters that must have a value", "allow: {\"agents.caf\u00e9.enabled\": [false]}\n", "{}", "{agents: {\"cafe\u0301\": {enabled: false}}}", policy.Cluster, true, "",
			"agents.cafe\u0301.enabled", "false"},
		{"a list that nothing limits when it is not written", "allow: {run.agent.mcp.allow: {names: [docs]}}\n", "{}", "{}", policy.Cluster, true, "run.agent.mcp.allow", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := fold.Settings(fold.Run{Place: c.place, Agent: c.agent, Applied: []envelope.Applied{applied("block", c.block)},
				Input: policy.Input{Levels: []policy.Settings{level(t, policy.LevelDefault, c.built), level(t, policy.LevelGlobal, c.person)}}})
			if c.refused != "" {
				require.ErrorIs(t, err, envelope.Conflict)
				require.ErrorContains(t, err, c.refused+" ")
				require.ErrorContains(t, err, "policy block")
				require.Equal(t, policy.Folded{}, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.value, shown(at(got.Tree, c.key)))
		})
	}
}

func TestSettings_TheLayersOfTheAnswerAreNeverSent(t *testing.T) {
	p, err := policy.Read([]byte("schema: 1\nkind: Policy\nid: acme\nversion: 999\n"))
	require.NoError(t, err)
	got, err := fold.Settings(fold.Run{Place: policy.Cluster, Applied: []envelope.Applied{applied("acme", "force: {run: {profile: strict}}\n")},
		Sent: []policy.Layer{{Source: "own file", Policy: p}}})
	require.NoError(t, err)
	require.Equal(t, `"strict"`, shown(at(got.Tree, "run.profile")))

	// The place's own documents are not sent either, whatever the caller says.
	own := document(t, "place", "force: {run: {profile: strict}}\n")
	newer, err := policy.Read([]byte("schema: 1\nkind: Policy\nid: place\nversion: 999\n"))
	require.NoError(t, err)
	got, err = fold.Settings(fold.Run{Place: policy.Cluster, Own: []policy.Layer{{Source: "place", Policy: own, Sent: true}},
		Sent: []policy.Layer{{Source: "own file", Policy: newer}}})
	require.NoError(t, err)
	require.Equal(t, `"strict"`, shown(at(got.Tree, "run.profile")))
}

func TestSettings_Refuses(t *testing.T) {
	four, two := applied("acme", "force: {run: {vm: {cpus: 4}}}\n"), applied("acme-night", "allow: {run.vm.cpus: {max: 2}}\n")
	_, err := fold.Settings(fold.Run{Place: policy.Cluster, Applied: []envelope.Applied{four, two}})
	require.ErrorIs(t, err, envelope.Conflict)
	require.ErrorContains(t, err, "run.vm.cpus")
	require.ErrorContains(t, err, "acme-night")

	_, err = fold.Settings(fold.Run{Applied: []envelope.Applied{four}})
	require.Error(t, err)
	four.Bytes = []byte("x")
	_, err = fold.Settings(fold.Run{Place: policy.Cluster, Applied: []envelope.Applied{four}})
	require.ErrorIs(t, err, envelope.LayerUnreadable)
	_, err = fold.Settings(fold.Run{Place: policy.Cluster, Sent: []policy.Layer{{Source: "own file"}}})
	require.ErrorIs(t, err, policy.ErrNoAnswer)
}
