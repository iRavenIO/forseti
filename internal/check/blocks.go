package check

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/parsed"
)

// strictest gives the value that stands first in every chain of a key. A profile has none here: it changes what other keys
// mean.
func strictest(k policy.Key) (policy.Value, bool) {
	if k.Order != policy.OrderChains || k.Path == "run.profile" {
		return policy.Value{}, false
	}
	first := k.Chains[0][0]
	return first, !slices.ContainsFunc(k.Chains, func(c []policy.Value) bool { return !c[0].Equal(first) })
}

func holds(list []policy.Value, v policy.Value) bool { return slices.ContainsFunc(list, v.Equal) }

func shown(v policy.Value) string {
	b, err := v.MarshalJSON()
	if err != nil {
		return "the value"
	}
	return string(b)
}

// rowFor finds the row of the key table for a key as a limit names it.
func rowFor(name string) (policy.Key, bool) {
	for _, k := range policy.Keys() {
		before, after, star := strings.Cut(k.Path, "*")
		if name == k.Path || star && len(name) > len(before)+len(after) && strings.HasPrefix(name, before) && strings.HasSuffix(name, after) {
			return k, true
		}
	}
	return policy.Key{}, false
}

// wrongForced says why a block may not force a value, or nothing.
func wrongForced(s Setting) string {
	k := s.Row
	first, chained := strictest(k)
	switch {
	case k.Order == policy.OrderMore && k.Merge == policy.MergeAdd:
		if k.Path != "run.security.exclude" && k.Path != "run.changes.protected" {
			return ""
		}
		for _, entry := range s.Value.Items() {
			if text, _ := entry.Text(); strings.HasPrefix(text, "!") {
				return "a block adds no entry here that begins with \"!\": a program could read it as an exception"
			}
		}
		return ""
	case chained && s.Value.Equal(first):
		return ""
	case chained:
		return "a block forces only the strictest value of this key, " + shown(first)
	case k.Number && k.Order == policy.OrderLower:
		return "a block never forces a number: it would lift a lower one. Use allow with max"
	case k.Number && k.Order == policy.OrderHigher:
		return "a block never forces a number: it would lower a higher one. Use allow with min"
	case k.Order == policy.OrderFewer:
		return "a block never forces this list, because fewer entries are stricter: it could open what a person closed"
	}
	return "a block cannot hold this key: nobody can say that a value of it only narrows"
}

// wrongLimit says why a block may not have a limit, or nothing.
func wrongLimit(k policy.Key, l policy.Limit) string {
	values, isSet := l.Values()
	least, most, isRange := l.Range()
	first, chained := strictest(k)
	switch {
	case chained && isSet:
		if len(values) == 0 || !values[0].Equal(first) {
			return "the first value of a block's set has to be the strictest one, " + shown(first) + ": it stands in for a refused value"
		}
		for _, chain := range k.Chains {
			for i, v := range chain {
				if i > 0 && holds(values, v) && !holds(values, chain[i-1]) {
					return "the set has " + shown(v) + " and leaves out " + shown(chain[i-1]) + ", which is stricter"
				}
			}
		}
		return ""
	case isRange && k.Number && k.Order == policy.OrderLower:
		if least != nil || most == nil {
			return "a block gives this number a max and nothing else, because lower is stricter"
		}
		return ""
	case isRange && k.Number && k.Order == policy.OrderHigher:
		if least == nil || most != nil {
			return "a block gives this number a min and nothing else, because higher is stricter"
		}
		return ""
	case k.Order == policy.OrderMore:
		return "a block only adds entries to this list, in force"
	}
	return "a block cannot hold this key: nobody can say that a limit of it only narrows"
}

// Either warns of each two values in a set of a block that have no order between them.
func Either(b parsed.Block) (out []policy.Fault) {
	for _, l := range b.Policy.Limits() {
		k, _ := rowFor(l.Key())
		values, _ := l.Values()
		for i, v := range values {
			for _, w := range values[:i] {
				if _, known := k.Stricter(v, w); k.Order == policy.OrderChains && !known {
					out = append(out, faultOf(b, Allow, l.Key(), "a run may end with either "+shown(w)+" or "+shown(v)+": neither is known to be stricter"))
				}
			}
		}
	}
	return out
}

func faultOf(b parsed.Block, part, key, reason string) policy.Fault {
	names := append([]string{part}, strings.Split(key, ".")...)
	return policy.Fault{Path: policy.KeyPath(names...), Line: b.LineOf(part, key), Reason: fmt.Sprintf("block %s: %s", b.Policy.ID(), reason)}
}

// Blocks finds what the blocks of a new document could loosen, and what the blocks of the others could with its base. It looks
// at every key. Then it merges and folds with the built-in values: each block with its own base, beside each other live base and
// block, and beside the bases of each set of groups that somebody has. next is a document that has no fault of its own.
func Blocks(next Document, live []Document, seen []domain.SeenSet) ([]policy.Fault, error) {
	var out []policy.Fault
	others := slices.DeleteFunc(slices.Clone(live), func(d Document) bool { return d.Gone || d.Scope == next.Scope })
	bases := append([]Document{next}, others...)
	for _, b := range next.Blocks {
		found, err := against(b, "", bases)
		if err != nil {
			return nil, err
		}
		out = append(append(out, form(b)...), found...)
	}
	for _, d := range others {
		for _, b := range d.Blocks {
			found, err := against(b, d.Scope, []Document{next})
			if err != nil {
				return nil, err
			}
			out = append(out, found...)
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	var mine []beside
	for _, b := range next.Blocks {
		mine = append(mine, beside{b, b.Before + 1})
	}
	built, err := builtIn(bases)
	if err != nil {
		return nil, err
	}
	look := func(blocks []beside, all ...policy.Layer) bool {
		var found []policy.Fault
		if found, err = loosened(blocks, all, built); err == nil {
			out = append(out, found...)
		}
		return err != nil || len(out) > 0
	}
	own := baseOf(next)
	if look(mine, own) {
		return out, err
	}
	for _, d := range others {
		blocks := mine
		for _, b := range d.Blocks {
			blocks = append(blocks[:len(blocks):len(blocks)], beside{b, 0})
		}
		if look(blocks, own, baseOf(d)) {
			return out, err
		}
		for _, b := range d.Blocks {
			if look(mine, own, baseOf(d), policy.Layer{Source: source(d.Scope), Policy: b.Policy}) {
				return out, err
			}
		}
	}
	known := map[string]bool{}
	for _, s := range seen {
		with := Of(others, s.Groups)
		name := nameOf(with)
		// Forseti asks for the sets of the scope only. Two documents were looked at above.
		if len(with) < 2 || known[name] {
			continue
		}
		known[name] = true
		all := []policy.Layer{own}
		for _, d := range with {
			all = append(all, baseOf(d))
		}
		if look(mine, all...) {
			return out, err
		}
	}
	return nil, nil
}

// beside is a block that is looked at beside some documents, with the line for its faults.
type beside struct {
	parsed.Block
	line int
}

func baseOf(d Document) policy.Layer { return policy.Layer{Source: source(d.Scope), Policy: d.Policy} }

// form holds a block to the key table.
func form(b parsed.Block) (out []policy.Fault) {
	parts := PartsOf(b.Policy)
	for _, s := range parts.Force {
		if why := wrongForced(s); why != "" {
			out = append(out, faultOf(b, Force, s.Key, why))
		}
	}
	for _, s := range parts.Defaults {
		out = append(out, faultOf(b, Defaults, s.Key, "a block has no defaults"))
	}
	for _, l := range parts.Limits {
		k, _ := rowFor(l.Key())
		if why := wrongLimit(k, l); why != "" {
			out = append(out, faultOf(b, Allow, l.Key(), why))
		} else if _, _, isRange := l.Range(); isRange && k.Unwritten.Kind() != policy.Absent && !l.Allows(k.Unwritten) {
			out = append(out, faultOf(b, Allow, l.Key(), "the built-in value "+shown(k.Unwritten)+" is outside this limit, so a person would be left without a value"))
		}
	}
	return out
}

// against looks for what a block takes from the bases: a preset, or the upper end of a number where higher is stricter. of is
// the scope of a block that stands in another document.
func against(b parsed.Block, of string, bases []Document) (out []policy.Fault, err error) {
	add := func(l policy.Limit, reason string) {
		f := faultOf(b, Allow, l.Key(), reason)
		if of != "" {
			f.Line = 0
		}
		out = append(out, f)
	}
	where := ""
	if of != "" {
		where = " (the block is in the live document of " + of + ")"
	}
	for _, l := range b.Policy.Limits() {
		k, _ := rowFor(l.Key())
		for _, d := range bases {
			who := fmt.Sprintf("%s, policy %s%s", d.Scope, d.Policy.ID(), where)
			if have, ok := LimitFor(d.Policy.Limits(), l.Key()); ok && k.Order == policy.OrderHigher {
				if least, most, isRange := have.Range(); isRange && most != nil && least == nil {
					add(l, "a live document gives this number a max without a min, and together the two would lower a higher value: "+who)
				}
			}
			meant, err := Meant(d.Policy)
			if err != nil {
				return nil, err
			}
			for _, s := range meant.Defaults {
				if limit, ok := LimitFor([]policy.Limit{l}, s.Key); ok && !limit.Allows(s.Value) {
					add(l, "the preset "+shown(s.Value)+" is outside this limit and would be dropped: "+who)
				}
			}
		}
	}
	return out, nil
}

// loosened folds some layers, and then the same with each block. It gives the keys that a block makes looser, or leaves without
// a value. Layers that conflict are left out: nobody gets them.
func loosened(blocks []beside, all []policy.Layer, built policy.Value) ([]policy.Fault, error) {
	if len(blocks) == 0 {
		return nil, nil
	}
	without, err := folded(all, built)
	if without == nil || err != nil {
		return nil, err
	}
	var out []policy.Fault
	for _, b := range blocks {
		layers := append(slices.Clone(all), policy.Layer{Source: all[len(all)-1].Source, Policy: b.Policy})
		with, err := folded(layers, built)
		if err != nil {
			return nil, err
		}
		if with == nil {
			continue
		}
		for _, key := range looser(layers, with, without) {
			out = append(out, policy.Fault{Path: policy.KeyPath(strings.Split(key, ".")...), Line: b.line,
				Reason: fmt.Sprintf("block %s: beside %s this key would be looser with the block than without it", b.Policy.ID(), named(all))})
		}
	}
	return out, nil
}

func named(all []policy.Layer) string {
	var out []string
	for _, l := range all {
		out = append(out, l.Policy.ID())
	}
	return strings.Join(out, ", ")
}

// builtIn has the built-in value of each key. A key with a star gets one for each name that a document has.
func builtIn(all []Document) (policy.Value, error) {
	tree := map[string]any{}
	put := func(names []string, v policy.Value) {
		at := tree
		for _, name := range names[:len(names)-1] {
			below, ok := at[name].(map[string]any)
			if !ok {
				below = map[string]any{}
				at[name] = below
			}
			at = below
		}
		at[names[len(names)-1]] = v
	}
	_, stars := rows()
	for _, k := range policy.Keys() {
		if k.Unwritten.Kind() != policy.Absent && !strings.Contains(k.Path, "*") {
			put(strings.Split(k.Path, "."), k.Unwritten)
		}
	}
	star := func(key string) {
		for _, k := range stars {
			before, after, _ := strings.Cut(k.Path, "*")
			if row, ok := rowFor(key); ok && row.Path == k.Path && k.Unwritten.Kind() != policy.Absent {
				put(append(append(strings.Split(strings.TrimSuffix(before, "."), "."), key[len(before):len(key)-len(after)]),
					strings.Split(strings.TrimPrefix(after, "."), ".")...), k.Unwritten)
			}
		}
	}
	for _, d := range all {
		policies := []*policy.Policy{d.Policy}
		for _, b := range d.Blocks {
			policies = append(policies, b.Policy)
		}
		for _, p := range policies {
			parts := PartsOf(p)
			for _, s := range append(slices.Clone(parts.Force), parts.Defaults...) {
				star(s.Key)
			}
			for _, l := range parts.Limits {
				star(l.Key())
			}
		}
	}
	b, err := json.Marshal(tree)
	if err != nil {
		return policy.Value{}, err
	}
	return policy.ReadSettings(b)
}

// folded merges and folds, and gives nil for documents that conflict.
func folded(layers []policy.Layer, built policy.Value) ([]Setting, error) {
	merged, err := policy.MergeLayers(layers...)
	var conflict *policy.ConflictError
	if errors.As(err, &conflict) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out, err := policy.Fold(merged, policy.Input{Levels: []policy.Settings{{Level: policy.LevelDefault, Tree: built}}})
	if err != nil {
		return nil, err
	}
	return append([]Setting{}, settingsOf(out.Tree)...), nil
}

// looser gives the keys that are looser with a block, or that lost their value. Two values can have no order. A value that a
// set of the layers names is then taken: a run may end with any value that the set names, and Either warns of it.
func looser(layers []policy.Layer, with, without []Setting) (out []string) {
	for _, before := range without {
		after, found := SettingOf(with, before.Key)
		if found && after.Value.Equal(before.Value) {
			continue
		}
		stricter, known := before.Row.Stricter(after.Value, before.Value)
		named := slices.ContainsFunc(layers, func(l policy.Layer) bool {
			limit, _ := written(l.Policy.Limits(), before.Key)
			values, _ := limit.Values()
			return holds(values, after.Value)
		})
		if !found || !known && !named || known && !stricter.Equal(after.Value) {
			out = append(out, before.Key)
		}
	}
	return out
}

// Warnings says what the writer of a block has to know of its condition.
func Warnings(b parsed.Block) []policy.Fault { return warnings(b, envelope.Vouched) }

func warnings(b parsed.Block, vouched func(string) (envelope.Source, []envelope.Place, bool)) (out []policy.Fault) {
	absent := []string{"has_not", "is_not", "not_in", "none_in"}
	warn := func(t parsed.Test, reason string) {
		out = append(out, policy.Fault{Path: policy.KeyPath(strings.Split(t.Fact, ".")...), Line: t.Line, Reason: fmt.Sprintf("block %s: %s", b.Policy.ID(), reason)})
	}
	for _, t := range b.Tests {
		if strings.HasPrefix(t.Fact, "repo.") && slices.Contains(absent, t.Operator) {
			warn(t, "whoever can copy the repository or edit its labels leaves this block. Put the rule that must hold into the base, and use the block to add to it")
		}
		if t.Fact == "repo.labels" {
			warn(t, "labels are set by everybody who may edit the repository at the forge")
		}
		if _, places, _ := vouched(t.Fact); len(places) == 0 {
			warn(t, "no place gives this fact yet, so the block applies everywhere")
		}
	}
	return append(out, Either(b)...)
}
