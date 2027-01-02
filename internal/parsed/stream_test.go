package parsed

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
)

const (
	base  = "# ours\nschema: 1\nkind: Policy\nid: eng\nversion: 8\nallow:\n  run.vm.cpus: { max: 8 }\n"
	when  = "kind: When\nzone: Europe/Berlin\nall:\n  - { fact: repo.labels, has: production }\n  - fact: time.minute\n    between: [0, 90]\n"
	block = "schema: 1\nkind: Policy\nid: eng-production\nversion: 8\nallow:\n  run.vm.cpus: { max: 2 }\n"
	other = "schema: 1\nkind: Policy\nid: eng-night\nversion: 8\n"
)

func join(all ...string) []byte { return []byte(strings.Join(all, "---\n")) }

func TestParse_CutsAndKeepsEachByte(t *testing.T) {
	d, err := Parse(join(base, when, block, when, other))
	require.NoError(t, err)
	require.Equal(t, base, string(d.Bytes))
	require.Equal(t, "eng", d.Base.ID())
	require.Len(t, d.Blocks, 2)
	require.Equal(t, block, string(d.Blocks[0].Bytes))
	require.Equal(t, other, string(d.Blocks[1].Bytes))
	require.JSONEq(t, `{"zone":"Europe/Berlin","all":[{"fact":"repo.labels","has":"production"},{"fact":"time.minute","between":[0,90]}]}`, string(d.Blocks[0].When))
	require.Equal(t, []Test{{"repo.labels", "has", 12}, {"time.minute", "between", 13}}, d.Blocks[0].Tests)
	require.Equal(t, 21, d.Blocks[0].LineOf("allow", "run.vm.cpus"))

	// A body with one document stays whole, also with a marker in front of it. Windows ends its lines in another way.
	for _, one := range []string{base, "---\n" + base, "# ours\n\n---\n" + base} {
		d, err := Parse([]byte(one))
		require.NoError(t, err)
		require.Equal(t, one, string(d.Bytes))
		require.Empty(t, d.Blocks)
	}
	d, err = Parse([]byte(strings.ReplaceAll(string(join(base, when, block)), "\n", "\r\n")))
	require.NoError(t, err)
	require.Len(t, d.Blocks, 1)
}

func TestParse_Faults(t *testing.T) {
	whenOf := func(rest string) string { return "kind: When\n" + rest }
	one := func(test string) string { return whenOf("all:\n  - { " + test + " }\n") }
	many := []string{base}
	for i := range 21 {
		many = append(many, when, strings.Replace(block, "eng-production", fmt.Sprintf("b%d", i), 1))
	}
	for name, c := range map[string]struct {
		body []byte
		line int
		says string
	}{
		"a policy without a condition": {join(base, block, when, other), 9, "in front of it comes its condition"},
		"two conditions":               {join(base, when, when, block), 16, "behind a condition"},
		"a condition at the end":       {join(base, when), 9, "no policy stands behind"},
		"a marker at the end":          {join(base, when, block, ""), 23, ""},
		"another version":              {join(base, when, strings.Replace(block, "version: 8", "version: 9", 1)), 19, "the version of the first document, 8"},
		"the same id":                  {join(base, when, strings.Replace(block, "eng-production", "eng", 1)), 18, "the same id"},
		"21 blocks":                    {join(many...), 0, "at most 20"},
		"a fault in a block":           {join(base, when, block+"no: 1\n"), 22, ""},
		"an unknown fact":              {join(base, one("fact: repo.size, above: 1"), block), 11, "no such fact"},
		"another type":                 {join(base, one("fact: repo.owner, above: 1"), block), 11, "does not fit the fact"},
		"no operator":                  {join(base, one("fact: repo.owner"), block), 11, "one fact and one operator"},
		"an unknown operator":          {join(base, one("fact: repo.owner, like: a"), block), 11, "operator is not known"},
		"a host with a port":           {join(base, one(`fact: repo.host, is: "git.example.com:443"`), block), 11, "a form that this part of a remote never has"},
		"an unknown zone":              {join(base, whenOf("zone: Mars/Base\nall: [{ fact: time.minute, above: 1 }]\n"), block), 10, "name of a time zone"},
		"no tests":                     {join(base, whenOf("all: []\n"), block), 10, "1 to 8 tests"},
		"no list":                      {join(base, whenOf(""), block), 9, "1 to 8 tests"},
		"nine tests":                   {join(base, whenOf("all: ["+strings.Repeat("{ fact: time.minute, above: 1 },", 9)+"]\n"), block), 10, "1 to 8 tests"},
		"another member":               {join(base, whenOf("any: []\nall: [{ fact: time.minute, above: 1 }]\n"), block), 10, "only kind, zone and all"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(c.body)
			var invalid *policy.InvalidError
			require.True(t, errors.As(err, &invalid), "%v", err)
			require.Contains(t, invalid.Faults[0].Reason, c.says)
			require.Equal(t, c.line, invalid.Faults[0].Line)
		})
	}
}
