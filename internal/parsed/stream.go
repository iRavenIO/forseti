package parsed

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
)

const (
	mostBlocks = 20
	mostTests  = 8
)

// Document is a saved body: the base, and the blocks after it in their order.
type Document struct {
	Base   *policy.Policy
	Blocks []Block
	// Bytes are those of the base alone.
	Bytes []byte
}

// Block is a policy that takes part only when its condition is not false.
type Block struct {
	Policy *policy.Policy
	Bytes  []byte
	// When is the condition as the package envelope reads it.
	When  jsontext.Value
	Tests []Test
	// Before is the number of lines of the body in front of the policy of the block.
	Before int
}

// Test is one test of a condition, with its line in the body.
type Test struct {
	Fact, Operator string
	Line           int
}

type piece struct {
	bytes  []byte
	before int
}

// cut cuts a body at each line that holds only "---". Such a line in front of the first document belongs to it, so a body with
// one document stays whole. No other byte is taken away.
func cut(body []byte) []piece {
	var out []piece
	from, line, written := 0, 0, false
	now := piece{}
	for at := 0; at < len(body); line++ {
		end := len(body)
		if i := bytes.IndexByte(body[at:], '\n'); i >= 0 {
			end = at + i + 1
		}
		text := strings.TrimRight(string(body[at:end]), "\r\n")
		switch {
		case text == "---" && (written || len(out) > 0):
			now.bytes = body[from:at]
			out = append(out, now)
			from, now, written = end, piece{before: line + 1}, false
		case text != "---" && strings.TrimSpace(text) != "" && !strings.HasPrefix(strings.TrimSpace(text), "#") && text[0] != '%':
			written = true
		}
		at = end
	}
	now.bytes = body[from:]
	return append(out, now)
}

func isWhen(root policy.Value) bool {
	kind, _ := root.Get("kind").Text()
	return kind == "When"
}

// conditional is also true for a piece that cannot be read, so that its fault is told.
func conditional(p piece) bool {
	root, err := policy.ReadSettings(p.bytes)
	return err != nil || isWhen(root)
}

// Parse reads a body whole. A body with a fault is a policy.InvalidError, whose lines are those of the body.
func Parse(body []byte) (*Document, error) {
	pieces := cut(body)
	// Without a condition the body is one document, and the library says what is wrong with a second one.
	if !slices.ContainsFunc(pieces[1:], conditional) {
		pieces = []piece{{bytes: body}}
	}
	out := &Document{Bytes: pieces[0].bytes}
	var err error
	if out.Base, err = policy.Read(pieces[0].bytes); err != nil {
		return nil, moved(err, pieces[0].before)
	}
	if len(pieces) == 1 {
		return out, nil
	}
	var faults []policy.Fault
	wrong := func(line int, key policy.Path, reason string) {
		faults = append(faults, policy.Fault{Path: key, Line: line, Reason: reason})
	}
	ids := map[string]bool{out.Base.ID(): true}
	var when *Block
	for _, p := range pieces[1:] {
		root, err := policy.ReadSettings(p.bytes)
		if err != nil {
			return nil, moved(err, p.before)
		}
		if isWhen(root) {
			if when != nil {
				wrong(p.before+1, policy.Path{}, "a condition stands behind a condition; behind each one comes the policy that it guards")
			}
			when = &Block{}
			for _, f := range when.read(root) {
				f.Line += p.before
				faults = append(faults, f)
			}
			for i := range when.Tests {
				when.Tests[i].Line += p.before
			}
			continue
		}
		if when == nil {
			wrong(p.before+1, policy.Path{}, "a document after the first one is a block: in front of it comes its condition, a document of kind When")
			continue
		}
		block := *when
		when = nil
		block.Bytes, block.Before = p.bytes, p.before
		if block.Policy, err = policy.Read(p.bytes); err != nil {
			return nil, moved(err, p.before)
		}
		if block.Policy.Version() != out.Base.Version() {
			wrong(block.lineOf("version"), policy.KeyPath("version"), fmt.Sprintf("a block has the version of the first document, %d", out.Base.Version()))
		}
		if ids[block.Policy.ID()] {
			wrong(block.lineOf("id"), policy.KeyPath("id"), "another document of this body has the same id")
		}
		ids[block.Policy.ID()] = true
		out.Blocks = append(out.Blocks, block)
	}
	if when != nil {
		wrong(pieces[len(pieces)-1].before+1, policy.Path{}, "no policy stands behind this condition")
	}
	if len(out.Blocks) > mostBlocks {
		wrong(0, policy.Path{}, fmt.Sprintf("there are %d blocks; at most %d are taken", len(out.Blocks), mostBlocks))
	}
	if len(faults) > 0 {
		return nil, &policy.InvalidError{Step: policy.StepMeaning, Faults: faults}
	}
	return out, nil
}

// moved gives the faults of a piece the lines of the body. A fault of a later piece that stands on no line gets its first one.
func moved(err error, before int) error {
	var invalid *policy.InvalidError
	if before == 0 || !errors.As(err, &invalid) {
		return err
	}
	out := &policy.InvalidError{Step: invalid.Step, Faults: slices.Clone(invalid.Faults)}
	for i := range out.Faults {
		out.Faults[i].Line = max(out.Faults[i].Line, 1) + before
	}
	return out
}

// lineOf gives the line in the body of a member of the block's policy.
func (b Block) lineOf(name string) int {
	root, err := policy.ReadSettings(b.Bytes)
	if err != nil {
		return b.Before + 1
	}
	return max(root.Get(name).Line(), 1) + b.Before
}

// LineOf gives the line in the body of a key in a part of the block's policy: force, defaults or allow. Where the key is not
// found as it is named, it is the line of the part.
func (b Block) LineOf(part, key string) int {
	root, err := policy.ReadSettings(b.Bytes)
	if err != nil {
		return b.Before + 1
	}
	at := root.Get(part)
	line := at.Line()
	if v := at.Get(key); v.Kind() != policy.Absent {
		return max(v.Line(), 1) + b.Before
	}
	for name := range strings.SplitSeq(key, ".") {
		if at = at.Get(name); at.Kind() == policy.Absent {
			break
		}
		line = at.Line()
	}
	return max(line, 1) + b.Before
}

// read takes the condition from a document of kind When. The package envelope says whether it can be read, as at the place.
func (b *Block) read(root policy.Value) (faults []policy.Fault) {
	wrong := func(line int, key policy.Path, reason string) {
		faults = append(faults, policy.Fault{Path: key, Line: max(line, 1), Reason: reason})
	}
	for _, m := range root.Members() {
		if m.Name != "kind" && m.Name != "zone" && m.Name != "all" {
			wrong(m.Value.Line(), policy.KeyPath(m.Name), "a condition has only kind, zone and all")
		}
	}
	form := map[string]jsontext.Value{}
	zone := root.Get("zone")
	if zone.Kind() != policy.Absent {
		if err := b.add(form, "zone", zone); err != nil || fault(form, `[{"fact":"place","is":"cluster"}]`) != "" {
			wrong(zone.Line(), policy.KeyPath("zone"), "use the name of a time zone, Europe/Berlin for example")
			delete(form, "zone")
		}
	}
	all := root.Get("all")
	tests := all.Items()
	if all.Kind() != policy.List || len(tests) == 0 || len(tests) > mostTests {
		wrong(max(all.Line(), root.Line()), policy.KeyPath("all"), fmt.Sprintf("use a list of 1 to %d tests", mostTests))
		return faults
	}
	for i, t := range tests {
		key := policy.KeyPath("all", strconv.Itoa(i))
		one := Test{Line: max(t.Line(), 1)}
		one.Fact, _ = t.Get("fact").Text()
		for _, m := range t.Members() {
			if m.Name != "fact" {
				one.Operator = m.Name
			}
		}
		b.Tests = append(b.Tests, one)
		text, err := json.Marshal(t)
		if why := fault(form, "["+string(text)+"]"); err != nil || why != "" {
			wrong(t.Line(), key, strings.TrimPrefix(why, "test 0: "))
			continue
		}
		if _, _, known := envelope.Vouched(one.Fact); !known {
			wrong(t.Line(), key, "there is no such fact")
		}
	}
	if err := b.add(form, "all", all); err != nil {
		wrong(all.Line(), policy.KeyPath("all"), "it cannot be read")
		return faults
	}
	var err error
	if b.When, err = json.Marshal(form, json.Deterministic(true)); err != nil {
		wrong(root.Line(), policy.Path{}, "it cannot be read")
	}
	return faults
}

func (b *Block) add(form map[string]jsontext.Value, name string, v policy.Value) error {
	text, err := json.Marshal(v)
	form[name] = text
	return err
}

// fault asks the package envelope what is wrong with a condition of these tests, in the zone of the form.
func fault(form map[string]jsontext.Value, tests string) string {
	whole := map[string]jsontext.Value{"all": jsontext.Value(tests)}
	if zone, ok := form["zone"]; ok {
		whole["zone"] = zone
	}
	when, err := json.Marshal(whole)
	if err != nil {
		return err.Error()
	}
	for _, a := range envelope.Applying([]envelope.Layer{{When: when}}, envelope.AtCluster, nil) {
		return a.Fault
	}
	return ""
}
