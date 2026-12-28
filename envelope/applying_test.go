package envelope_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
)

// fact is a fact in the file of the cases. The clock has the time in place of a name and a value.
type fact struct {
	Source string `json:"source"`
	Name   string `json:"name,omitempty"`
	Value  any    `json:"value,omitempty"`
	Now    string `json:"now,omitempty"`
}

func (f fact) known(t *testing.T) envelope.Fact {
	if f.Now != "" {
		now, err := time.Parse(time.RFC3339, f.Now)
		require.NoError(t, err)
		return envelope.Clock(now)
	}
	value := f.Value
	if list, ok := value.([]any); ok {
		texts := []string{}
		for _, v := range list {
			texts = append(texts, v.(string))
		}
		value = texts
	}
	return envelope.Known(envelope.Source(f.Source), f.Name, value)
}

// whenCase is a condition as text, because some are no JSON, with what a place knows and what comes of it.
type whenCase struct {
	Name  string         `json:"name"`
	When  string         `json:"when"`
	Place envelope.Place `json:"place"`
	Facts []fact         `json:"facts"`
	// Is is true, false or unknown. The block is left out only for false.
	Is      string   `json:"is"`
	Unknown []string `json:"unknown,omitempty"`
	// Unreadable is a condition that cannot be read. It is unknown whatever the facts are.
	Unreadable bool `json:"unreadable,omitempty"`
}

func (c whenCase) run(t *testing.T) {
	var given []envelope.Fact
	for _, f := range c.Facts {
		given = append(given, f.known(t))
	}
	block := when(layer(envelope.Installation, "acme-block", 7, ""), c.When)
	got := envelope.Applying([]envelope.Layer{company(7), block, team(2)}, c.Place, given)
	want := []envelope.Applied{{Layer: company(7)}, {Layer: team(2)}}
	if c.Is == "false" {
		require.Equal(t, want, got)
		return
	}
	require.Len(t, got, 3)
	require.Equal(t, want, []envelope.Applied{got[0], got[2]})
	require.Equal(t, block, got[1].Layer)
	require.Equal(t, c.Is, string(got[1].Why))
	require.Equal(t, c.Unknown, got[1].Unknown)
	require.Equal(t, c.Unreadable, got[1].Fault != "")
}

func whenCases() []whenCase {
	const monday = "2027-01-04T07:30:00Z"
	var out []whenCase
	add := func(name, when, is string, change ...func(*whenCase)) {
		c := whenCase{Name: name, When: when, Place: envelope.AtCluster, Is: is, Facts: []fact{
			{Source: "clock", Now: monday},
			{Source: "gateway", Name: "repo.host", Value: "git.example.com"},
			{Source: "gateway", Name: "repo.owner", Value: "acme"},
			{Source: "forge", Name: "repo.labels", Value: []any{"production", "Web"}},
		}}
		for _, f := range change {
			f(&c)
		}
		if is == "unknown" && c.Unknown == nil {
			c.Unreadable = true
		}
		out = append(out, c)
	}
	one := func(fact, test string) string { return fmt.Sprintf(`{"all":[{"fact":%q,%s}]}`, fact, test) }
	open := func(facts ...string) func(*whenCase) { return func(c *whenCase) { c.Unknown = facts } }
	with := func(facts ...fact) func(*whenCase) { return func(c *whenCase) { c.Facts = facts } }
	place := func(p envelope.Place) func(*whenCase) { return func(c *whenCase) { c.Place = p } }

	// Each test, true and false, and unknown without the fact.
	for _, c := range []struct{ fact, yes, no string }{
		{"repo.owner", `"is":"acme"`, `"is":"other"`},
		{"repo.owner", `"is_not":"other"`, `"is_not":"acme"`},
		{"time.weekday", `"is":1`, `"is":2`},
		{"time.weekday", `"is_not":2`, `"is_not":1`},
		{"repo.owner", `"in":["other","acme"]`, `"in":["other"]`},
		{"repo.owner", `"not_in":["other"]`, `"not_in":["other","acme"]`},
		{"time.weekday", `"in":[1,2]`, `"in":[6,7]`},
		{"time.weekday", `"not_in":[6,7]`, `"not_in":[1,2]`},
		{"repo.labels", `"has":"production"`, `"has":"test"`},
		{"repo.labels", `"has_not":"test"`, `"has_not":"production"`},
		{"repo.labels", `"any_in":["test","production"]`, `"any_in":["test"]`},
		{"repo.labels", `"none_in":["test"]`, `"none_in":["test","production"]`},
		{"time.minute", `"above":449`, `"above":450`},
		{"time.minute", `"below":451`, `"below":450`},
		{"time.minute", `"between":[450,450]`, `"between":[451,500]`},
		{"time.minute", `"outside":[451,500]`, `"outside":[450,450]`},
	} {
		name := c.fact + " " + strings.ReplaceAll(c.yes, `"`, "")
		add(name, one(c.fact, c.yes), "true")
		add(name+": the other way", one(c.fact, c.no), "false")
		add(name+": without the fact", one(c.fact, c.yes), "unknown", with(), open(c.fact))
	}
	add("a place", one("place", `"is":"cluster"`), "true", with())
	add("another place", one("place", `"is":"device"`), "false", with())

	// Several tests: one that is false decides, then one that is unknown.
	both := `{"all":[{"fact":"repo.owner","is":%q},{"fact":"repo.name","is":"web"},{"fact":"repo.host","is":%q}]}`
	add("one false and one unknown", fmt.Sprintf(both, "acme", "other"), "false")
	add("one true and one unknown", fmt.Sprintf(both, "acme", "git.example.com"), "unknown", open("repo.name"))

	// What the place does not know, or may not say.
	labels := one("repo.labels", `"has":"test"`)
	for _, c := range []struct {
		name  string
		facts []fact
	}{
		{"another type", []fact{{Source: "forge", Name: "repo.labels", Value: "production"}}},
		{"another source", []fact{{Source: "gateway", Name: "repo.labels", Value: []any{"x"}}}},
		{"a source of its own", []fact{{Source: "run", Name: "repo.labels", Value: []any{"x"}}}},
		{"no source", []fact{{Name: "repo.labels", Value: []any{"x"}}}},
		{"two answers", []fact{{Source: "forge", Name: "repo.labels", Value: []any{"x"}}, {Source: "forge", Name: "repo.labels", Value: []any{"y"}}}},
	} {
		add("a fact of "+c.name, labels, "unknown", with(c.facts...), open("repo.labels"))
	}
	add("an empty text", one("repo.owner", `"is":"other"`), "unknown", with(fact{Source: "gateway", Name: "repo.owner", Value: ""}), open("repo.owner"))
	add("a repository without labels", labels, "false", with(fact{Source: "forge", Name: "repo.labels", Value: []any{}}))
	add("a time that is not the clock's", one("time.weekday", `"is":2`), "unknown",
		with(fact{Source: "clock", Name: "time.weekday", Value: 1.0}), open("time.weekday"))
	add("a place that is given as a fact", one("place", `"is":"device"`), "false", with(fact{Source: "clock", Name: "place", Value: "device"}))
	add("a fact that is not in the table", one("repo.stars", `"above":3`), "unknown", open("repo.stars"))
	for _, test := range []string{`"between":[480,1080]`, `"outside":[480,1080]`, `"between":[0,1439]`, `"above":1439`} {
		add("a device and time.minute "+strings.ReplaceAll(test, `"`, ""), one("time.minute", test), "unknown", place(envelope.AtDevice), open("time.minute"))
	}
	add("a device and labels", labels, "unknown", place(envelope.AtDevice), open("repo.labels"))
	add("a device and place", one("place", `"is":"cluster"`), "false", place(envelope.AtDevice))
	add("a place that is not known", one("place", `"is":"cluster"`), "unknown", place("elsewhere"), open("place"))

	// The case of letters. A run can choose how it writes an address.
	add("a text in other letters", one("repo.owner", `"is":"Acme"`), "unknown", open("repo.owner"))
	add("not a text in other letters", one("repo.owner", `"is_not":"Acme"`), "unknown", open("repo.owner"))
	add("a label in other letters", one("repo.labels", `"has":"web"`), "unknown", open("repo.labels"))
	add("no label in other letters", one("repo.labels", `"none_in":["web","test"]`), "unknown", open("repo.labels"))
	add("a label that is there in the right letters too", one("repo.labels", `"any_in":["web","production"]`), "true")

	// The one form of a remote.
	for _, c := range []struct{ fact, value string }{
		{"repo.host", "git.example.com."}, {"repo.host", "git.example.com:443"}, {"repo.host", "me@git.example.com"}, {"repo.host", "git.example.com/"},
		{"repo.owner", "/acme"}, {"repo.owner", "acme/"}, {"repo.owner", "acme//web"}, {"repo.owner", "x/../acme"}, {"repo.owner", "ac%6de"},
		{"repo.owner", "./acme"}, {"repo.owner", "acmé"}, {"repo.owner", "acme\u00a0"},
		{"repo.name", "web.git"}, {"repo.name", "web.GIT"}, {"repo.name", "web/"}, {"repo.name", "web?x"}, {"repo.name", "web\x00"}, {"repo.name", ".."},
		{"repo.host", "git\u3002example.com"}, {"repo.host", "git.example.com\u3002"}, {"repo.host", "\uff47it.example.com"}, {"repo.host", ".git.example.com"},
		{"repo.host", "git..example.com"}, {"repo.host", "git.example.com\x00"}, {"repo.host", "git.example.com\v"}, {"repo.host", "git.example.com\u00a0"},
		{"repo.host", "b\u00fccher.example"}, {"repo.host", "127.1"}, {"repo.host", "2130706433"}, {"repo.host", "0x7f000001"}, {"repo.host", "127.0.0.0x1"}, {"repo.host", "127.0.0.0X1"},
		{"repo.host", "127.0.0.01"}, {"repo.host", "::ffff:127.0.0.1"}, {"repo.host", "0:0:0:0:0:0:0:1"}, {"repo.host", "[::1]"}, {"repo.host", "fe80::1%en0"},
	} {
		add(fmt.Sprintf("another form of a remote: %+q", c.value), one(c.fact, `"is":"other"`), "unknown", with(fact{Source: "gateway", Name: c.fact, Value: c.value}), open(c.fact))
	}
	for _, host := range []string{"127.0.0.1", "::1", "xn--bcher-kva.example", "localhost", "git.1a", "git.example.0xyz"} {
		add("a host in its form: "+host, one("repo.host", fmt.Sprintf(`"is":%q`, host)), "true", with(fact{Source: "gateway", Name: "repo.host", Value: host}))
		add("another host in its form: "+host, one("repo.host", `"is":"other"`), "false", with(fact{Source: "gateway", Name: "repo.host", Value: host}))
	}
	add("an owner with a sign", one("repo.owner", `"is":"other"`), "false", with(fact{Source: "gateway", Name: "repo.owner", Value: "~a-b_c.d"}))
	add("a name that only begins as one with .git", one("repo.name", `"is":"other"`), "false", with(fact{Source: "gateway", Name: "repo.name", Value: "web.github.io"}))
	add("an owner in a group", one("repo.owner", `"is":"acme/web"`), "true", with(fact{Source: "gateway", Name: "repo.owner", Value: "acme/web"}))
	add("another owner in a group", one("repo.owner", `"is":"acme/web"`), "false", with(fact{Source: "gateway", Name: "repo.owner", Value: "acme/app"}))

	// The zone.
	for _, c := range [][2]string{{"January", "2027-01-04T07:30:00Z"}, {"July", "2027-07-05T06:30:00Z"}} {
		name, now := c[0], c[1]
		berlin := `{"zone":"Europe/Berlin","all":[{"fact":"time.minute","%s":[%s]}]}`
		clock := with(fact{Source: "clock", Now: now})
		add("half past eight in Berlin in "+name, fmt.Sprintf(berlin, "between", "480,1080"), "true", clock)
		add("exactly half past eight in Berlin in "+name, fmt.Sprintf(berlin, "between", "510,510"), "true", clock)
		add("outside working hours in Berlin in "+name, fmt.Sprintf(berlin, "outside", "480,1080"), "false", clock)
	}
	sunday := with(fact{Source: "clock", Now: "2027-01-03T23:30:00Z"})
	add("Sunday in UTC", one("time.weekday", `"is":7`), "true", sunday)
	add("Monday in Berlin at the same moment", `{"zone":"Europe/Berlin","all":[{"fact":"time.weekday","is":1}]}`, "true", sunday)

	// What cannot be read. Each would be false if the broken part were passed over.
	const no = `{"fact":"repo.owner","is":"other"}`
	for _, c := range []struct{ name, when string }{
		{"no tests", `{}`},
		{"an empty list of tests", `{"all":[]}`},
		{"tests that are null", `{"all":null}`},
		{"a test that is no object", `{"all":[` + no + `,3]}`},
		{"an empty test", `{"all":[` + no + `,{}]}`},
		{"a test without a fact", `{"all":[` + no + `,{"is":"acme","has":"x"}]}`},
		{"a test without an operator", `{"all":[` + no + `,{"fact":"repo.owner"}]}`},
		{"a test with two operators", `{"all":[{"fact":"repo.owner","is":"other","in":["other"]}]}`},
		{"an operator that is not known", `{"all":[` + no + `,{"fact":"repo.owner","matches":"a*"}]}`},
		{"an operator in other letters", `{"all":[{"fact":"repo.owner","IS":"other"}]}`},
		{"a member that is not known", `{"any":[],"all":[` + no + `]}`},
		{"a member twice", `{"all":[` + no + `],"all":[` + no + `]}`},
		{"a zone that is not known", `{"zone":"Europe/Atlantis","all":[` + no + `]}`},
		{"an empty zone", `{"zone":"","all":[` + no + `]}`},
		{"the zone of the machine", `{"zone":"Local","all":[` + no + `]}`},
		{"a zone that is null", `{"zone":null,"all":[` + no + `]}`},
		{"a zone that is a path", `{"zone":"../etc","all":[` + no + `]}`},
		{"a number for a text", one("repo.owner", `"is":3`)},
		{"a text for a number", one("time.minute", `"above":"3000"`)},
		{"a list for a text", one("repo.owner", `"is":["other"]`)},
		{"an operator of numbers on a text", one("repo.owner", `"above":3`)},
		{"an operator of lists on a text", one("repo.owner", `"has":"other"`)},
		{"an operator of texts on a list", one("repo.labels", `"is":"other"`)},
		{"an empty list to be in", one("repo.owner", `"in":[]`)},
		{"an empty list to share", one("repo.labels", `"any_in":[]`)},
		{"a mixed list", one("repo.owner", `"in":["other",3]`)},
		{"three bounds", one("time.minute", `"between":[1,2,3]`)},
		{"one bound", one("time.minute", `"between":[1]`)},
		{"bounds that are turned round", one("time.minute", `"between":[1080,400]`)},
		{"no value on a fact that is not in the table", `{"all":[` + no + `,{"fact":"repo.stars","above":null}]}`},
		{"a text for a number on such a fact", `{"all":[` + no + `,{"fact":"repo.stars","above":"x"}]}`},
		{"bounds that are turned round on such a fact", `{"all":[` + no + `,{"fact":"repo.stars","between":[3,1]}]}`},
		{"an empty list on such a fact", `{"all":[` + no + `,{"fact":"repo.stars","in":[]}]}`},
		{"a number that is too large on such a fact", `{"all":[` + no + `,{"fact":"repo.stars","is":1e999}]}`},
		{"an operator that is not known on such a fact", `{"all":[` + no + `,{"fact":"repo.stars","matches":3}]}`},
		{"a host with letters that no host in ASCII has", `{"all":[` + no + `,{"fact":"repo.host","is":"b\u00fccher.example"}]}`},
		{"a name with .git in a list", `{"all":[` + no + `,{"fact":"repo.name","not_in":["web","app.git"]}]}`},
		{"a value that is null", one("repo.owner", `"is":null`)},
		{"an empty value", one("repo.owner", `"is":""`)},
		{"a number beyond exact numbers", one("time.minute", `"above":9007199254740992`)},
	} {
		add(c.name, c.when, "unknown")
	}
	return out
}

const whenFile = "testdata/when/cases.json"

func TestApplying_Cases(t *testing.T) {
	cases := whenCases()
	seen := map[string]bool{}
	for _, c := range cases {
		require.False(t, seen[c.Name], c.Name)
		seen[c.Name] = true
		t.Run(c.Name, c.run)
	}
	if *update {
		b, err := json.MarshalIndent(map[string]any{"cases": cases}, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll("testdata/when", 0o755))
		require.NoError(t, os.WriteFile(whenFile, append(b, '\n'), 0o644))
	}
}

// The file is for libraries in other languages.
func TestApplying_CasesOfTheFile(t *testing.T) {
	b, err := os.ReadFile(whenFile)
	require.NoError(t, err)
	var f struct {
		Cases []whenCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(b, &f))
	require.Len(t, f.Cases, len(whenCases()), "run the test with -update")
	for _, c := range f.Cases {
		t.Run(c.Name, c.run)
	}
}

func TestApplying_ADeviceKnowsNoTime(t *testing.T) {
	block := when(layer(envelope.Installation, "acme-block", 7, ""), `{"all":[{"fact":"time.minute","between":[480,1080]}]}`)
	for minute := range 24 * 60 {
		now := time.Date(2027, 1, 4, 0, minute, 0, 0, time.UTC)
		got := envelope.Applying([]envelope.Layer{company(7), block}, envelope.AtDevice, []envelope.Fact{envelope.Clock(now)})
		require.Len(t, got, 2)
		got = envelope.Applying([]envelope.Layer{company(7), block}, envelope.AtCluster, []envelope.Fact{envelope.Clock(now)})
		require.Equal(t, minute >= 480 && minute <= 1080, len(got) == 2, minute)
	}
}

func TestApplying_AForgottenValueIsNotKnown(t *testing.T) {
	block := when(layer(envelope.Installation, "acme-block", 7, ""), `{"all":[{"fact":"repo.labels","has":"x"},{"fact":"time.minute","above":2000}]}`)
	var none []string
	for _, given := range [][]envelope.Fact{nil, {{}}, {envelope.Clock(time.Time{}), envelope.Known(envelope.FromForge, "repo.labels", none)},
		{envelope.Known(envelope.FromForge, "repo.labels", nil)}} {
		got := envelope.Applying([]envelope.Layer{block}, envelope.AtCluster, given)
		require.Len(t, got, 1)
		require.Equal(t, []string{"repo.labels", "time.minute"}, got[0].Unknown)
	}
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

func TestMerge_ABlockCanEndInAConflict(t *testing.T) {
	layers := []envelope.Layer{layer(envelope.Installation, "acme", 7, "force: {run: {vm: {cpus: 4}}}\n"),
		when(layer(envelope.Installation, "acme-night", 7, "allow: {run.vm.cpus: {max: 2}}\n"), `{"all":[{"fact":"time.minute","outside":[480,1080]}]}`)}
	at := func(hour int) error {
		_, err := policy.MergeLayers(readAll(t, envelope.Applying(layers, envelope.AtCluster,
			[]envelope.Fact{envelope.Clock(time.Date(2027, 1, 4, hour, 0, 0, 0, time.UTC))}))...)
		var conflict *policy.ConflictError
		if errors.As(err, &conflict) {
			return fmt.Errorf("%w: %w", envelope.Conflict, err)
		}
		return err
	}
	require.NoError(t, at(12))
	err := at(23)
	require.ErrorIs(t, err, envelope.Conflict)
	require.ErrorContains(t, err, "policy_conflict")
	require.ErrorContains(t, err, "run.vm.cpus")
	require.ErrorContains(t, err, "acme-night")
}

func TestMergeKey_NothingElseIsShared(t *testing.T) {
	block := func(id string) envelope.Layer { return when(layer(envelope.Installation, id, 7, ""), `{}`) }
	applied := func(layers ...envelope.Layer) []envelope.Applied {
		return envelope.Applying(layers, envelope.AtDevice, nil)
	}
	all := applied(company(7), block("a"), block("b"))
	key := envelope.MergeKey(1, 41, all)
	require.Equal(t, key, envelope.MergeKey(1, 41, all))
	for name, other := range map[string]string{
		"seq":            envelope.MergeKey(1, 42, all),
		"epoch":          envelope.MergeKey(2, 41, all),
		"a block fewer":  envelope.MergeKey(1, 41, applied(company(7), block("a"))),
		"another block":  envelope.MergeKey(1, 41, applied(company(7), block("a"), block("c"))),
		"another order":  envelope.MergeKey(1, 41, applied(company(7), block("b"), block("a"))),
		"another person": envelope.MergeKey(1, 41, applied(company(7), block("a"), block("b"), team(2))),
		"other bytes":    envelope.MergeKey(1, 41, applied(layer(envelope.Installation, "acme", 7, ""), block("a"), block("b"))),
	} {
		require.NotEqual(t, key, other, name)
	}
}
