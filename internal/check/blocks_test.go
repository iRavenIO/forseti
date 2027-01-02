package check

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/parsed"
)

// stream makes a document with a base and one block.
func stream(t *testing.T, scope, id, base, block string) Document {
	t.Helper()
	text := func(id, rest string) string {
		return fmt.Sprintf("schema: 1\nkind: Policy\nid: %s\nversion: 1\n%s\n", id, rest)
	}
	body := text(id, base)
	if block != "" {
		body += "---\nkind: When\nall: [{ fact: time.minute, above: 60 }]\n---\n" + text(id+"-block", block)
	}
	d, err := parsed.Parse([]byte(body))
	require.NoError(t, err)
	return Document{Scope: scope, ID: id, Version: 1, Policy: d.Base, Blocks: d.Blocks}
}

func TestBlocks_WhatABlockMayHold(t *testing.T) {
	red := func(base, block string) Document { return stream(t, "grp_a", "red", base, block) }
	blue := func(rest string) []Document { return []Document{stream(t, "grp_b", "blue", rest, "")} }
	for name, c := range map[string]struct {
		next Document
		live []Document
		says string
	}{
		"a forced number":                      {red("", "force: { run: { maxMinutes: 10 } }"), nil, "never forces a number"},
		"a min where lower is stricter":        {red("", "allow: { run.maxMinutes: { min: 10 } }"), nil, "a max and nothing else"},
		"a set of numbers":                     {red("", "allow: { run.vm.cpus: [1, 2] }"), nil, "cannot hold"},
		"a max where higher is stricter":       {red("", "allow: { vm.freeSpaceStartGB: { max: 10 } }"), nil, "a min and nothing else"},
		"a forced value that is not strictest": {red("", "force: { run: { network: { mode: allowlist } } }"), nil, `only the strictest value of this key, "blocked"`},
		"a forced list where fewer is strict":  {red("", "force: { run: { ports: [\"8080:80\"] } }"), nil, "fewer entries are stricter"},
		"a key without an order":               {red("", "force: { run: { network: { quic: false } } }"), nil, "cannot hold"},
		"a profile":                            {red("", "force: { run: { profile: strict } }"), nil, "cannot hold"},
		"defaults":                             {red("", "defaults: { run: { maxMinutes: 10 } }"), nil, "no defaults"},
		"an exception in exclude":              {red("", "force: { run: { security: { exclude: [\"!keep\"] } } }"), nil, `begins with "!"`},
		"an exception in protected":            {red("", "force: { run: { changes: { protected: [a, \"!keep\"] } } }"), nil, `begins with "!"`},
		"the strictest is not first":           {red("", "allow: { run.network.mode: [open, allowlist, blocked] }"), nil, "the first value"},
		"a stricter value is left out":         {red("", "allow: { run.network.mode: [blocked, open] }"), nil, `leaves out "allowlist"`},
		"a preset of its own base":             {red("defaults: { run: { vm: { cpus: 8 } } }", "allow: { run.vm.cpus: { max: 4 } }"), nil, "the preset 8"},
		"a preset of another base":             {red("", "allow: { run.maxMinutes: { max: 20 } }"), blue("defaults: { run: { maxMinutes: 30 } }"), "grp_b, policy blue"},
		"a min beside a max":                   {red("", "allow: { vm.freeSpaceStartGB: { min: 10 } }"), blue("allow: { vm.freeSpaceStartGB: { max: 50 } }"), "a max without a min"},
		"a base beside a block that is live": {red("defaults: { run: { maxMinutes: 30 } }", ""),
			[]Document{stream(t, "grp_b", "blue", "", "allow: { run.maxMinutes: { max: 20 } }")}, "in the live document of grp_b"},

		"a list that gets entries":   {red("", "force: { run: { network: { deny: [a.test] }, security: { exclude: [\"*.pem\"] } } }"), nil, ""},
		"the strictest value":        {red("", "force: { run: { network: { mode: blocked } } }"), nil, ""},
		"blocked and allowlist":      {red("", "allow: { run.network.mode: [blocked, allowlist] }"), nil, ""},
		"a max":                      {red("defaults: { run: { maxMinutes: 10 } }", "allow: { run.maxMinutes: { max: 20 } }"), nil, ""},
		"a min beside a whole range": {red("", "allow: { vm.freeSpaceStartGB: { min: 1 } }"), blue("allow: { vm.freeSpaceStartGB: { min: 1, max: 50 } }"), ""},
		"a star":                     {red("", "force: { agents: { codex: { enabled: false } } }"), nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			faults, err := Blocks(c.next, c.live, []domain.SeenSet{{Groups: []string{"grp_a", "grp_b"}}})
			require.NoError(t, err)
			if c.says == "" {
				require.Empty(t, faults)
				return
			}
			require.NotEmpty(t, faults)
			var said []string
			for _, f := range faults {
				said = append(said, f.Reason)
			}
			require.Contains(t, strings.Join(said, "\n"), c.says)
			if len(c.next.Blocks) > 0 {
				require.Greater(t, faults[0].Line, 8)
			}
		})
	}
}

// The fold is a second look behind the table. So it gets a block here that the table would refuse.
func TestLoosened_SaysWhatTheFoldSays(t *testing.T) {
	d := stream(t, "grp_a", "red", "allow: { run.network.mode: [allowlist, open] }", "allow: { run.network.mode: [open] }")
	built, err := builtIn([]Document{d})
	require.NoError(t, err)
	strict := stream(t, "grp_b", "blue", "defaults: { run: { network: { mode: allowlist } } }", "")
	found, err := loosened([]beside{{d.Blocks[0], 9}}, []policy.Layer{baseOf(d), baseOf(strict)}, built)
	require.NoError(t, err)
	require.Len(t, found, 1)
	require.Contains(t, found[0].Path.String(), "run.network.mode")
	require.Equal(t, 9, found[0].Line)
}

func TestWarnings(t *testing.T) {
	block := func(tests, rest string) parsed.Block {
		t.Helper()
		d, err := parsed.Parse([]byte("schema: 1\nkind: Policy\nid: a\nversion: 1\n---\nkind: When\nall: [" + tests + "]\n---\nschema: 1\nkind: Policy\nid: b\nversion: 1\n" + rest))
		require.NoError(t, err)
		return d.Blocks[0]
	}
	nowhere := func(string) (envelope.Source, []envelope.Place, bool) { return envelope.FromForge, nil, true }
	for _, c := range []struct {
		tests, rest string
		vouched     func(string) (envelope.Source, []envelope.Place, bool)
		says        []string
	}{
		{"{ fact: repo.labels, has: a }", "", envelope.Vouched, []string{"labels are set by"}},
		{"{ fact: repo.labels, has_not: a }", "", envelope.Vouched, []string{"leaves this block", "labels are set by"}},
		{"{ fact: repo.owner, is_not: a }, { fact: repo.name, not_in: [a] }", "", envelope.Vouched, []string{"leaves this block", "leaves this block"}},
		{"{ fact: time.minute, is_not: 1 }, { fact: place, is: cluster }", "", envelope.Vouched, nil},
		{"{ fact: time.minute, is: 1 }", "", nowhere, []string{"no place gives this fact yet"}},
		{"{ fact: time.minute, is: 1 }", "allow: { run.network.mode: [blocked, agent-mcp, allowlist] }\n", envelope.Vouched, []string{"either \"agent-mcp\" or \"allowlist\""}},
		{"{ fact: time.minute, is: 1 }", "allow: { run.network.mode: [blocked, allowlist] }\n", envelope.Vouched, nil},
	} {
		got := warnings(block(c.tests, c.rest), c.vouched)
		require.Len(t, got, len(c.says), c.tests)
		for i, says := range c.says {
			require.Contains(t, got[i].Reason, says)
			require.Greater(t, got[i].Line, 5)
		}
	}
}

func TestConflicts_OfABlock(t *testing.T) {
	strict := stream(t, "grp_a", "red", "", "force: { run: { network: { mode: blocked } } }")
	open := stream(t, "grp_b", "blue", "allow: { run.network.mode: [allowlist, open] }", "")
	got, err := Conflicts(strict, []Document{open})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "red-block", got[0].Block)
	require.Equal(t, Other{"grp_b", "blue", 1}, got[0].With)
	got, err = Conflicts(open, []Document{strict})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Empty(t, got[0].Block)
	require.Equal(t, Other{"grp_a", "red-block", 1}, got[0].With)

	got, err = Conflicts(stream(t, "grp_a", "red", "allow: { run.network.mode: [allowlist, open] }", "force: { run: { network: { mode: blocked } } }"), nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "grp_a", got[0].With.Scope)

	// It takes both blocks here. The second one brings the conflict.
	two := stream(t, "grp_a", "red", "", "allow: { run.vm.cpus: [1, 2, 3] }")
	two.Blocks = append(two.Blocks, stream(t, "grp_a", "late", "", "allow: { run.vm.cpus: [2, 3, 4] }").Blocks...)
	got, err = Conflicts(two, []Document{stream(t, "grp_b", "blue", "allow: { run.vm.cpus: [1, 4] }", "")})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "late-block", got[0].Block)

	_, id, taken := SameID(stream(t, "grp_c", "red-block", "", ""), []Document{strict})
	require.True(t, taken)
	require.Equal(t, "red-block", id)

	found, err := BlockChanges(strict.Blocks, nil)
	require.NoError(t, err)
	require.Equal(t, []Change{{"red-block", BlockPart, Gone}}, found)
	found, err = BlockChanges(strict.Blocks, strict.Blocks)
	require.NoError(t, err)
	require.Empty(t, found)
	later := stream(t, "grp_a", "red", "", "force: { run: { network: { mode: blocked } } }").Blocks
	later[0].When = []byte(`{"all":[{"fact":"time.minute","above":70}]}`)
	found, err = BlockChanges(strict.Blocks, append(later, open.Blocks...))
	require.NoError(t, err)
	require.Equal(t, []Change{{"red-block", BlockPart, Changed}}, found)
}
