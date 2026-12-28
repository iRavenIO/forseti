package envelope

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// truth is false, unknown or true. The zero value is unknown.
type truth int

const (
	no truth = iota - 1
	unknown
	yes
)

func truthOf(b bool) truth {
	if b {
		return yes
	}
	return no
}

// operators says for each test which facts it takes and what stands behind it. Each second one is the opposite of the one
// in front of it.
var operators = map[string]struct {
	facts    []factType
	operand  func(want any, fact factType) bool
	holds    func(have, want any) truth
	opposite bool
}{
	"is":      {[]factType{text, number, flag}, oneOf, same, false},
	"is_not":  {[]factType{text, number, flag}, oneOf, same, true},
	"in":      {[]factType{text, number}, listOf, listed, false},
	"not_in":  {[]factType{text, number}, listOf, listed, true},
	"has":     {[]factType{texts}, oneText, shares, false},
	"has_not": {[]factType{texts}, oneText, shares, true},
	"any_in":  {[]factType{texts}, someTexts, shares, false},
	"none_in": {[]factType{texts}, someTexts, shares, true},
	"above":   {[]factType{number}, oneOf, func(have, want any) truth { return truthOf(have.(float64) > want.(float64)) }, false},
	"below":   {[]factType{number}, oneOf, func(have, want any) truth { return truthOf(have.(float64) < want.(float64)) }, false},
	"between": {[]factType{number}, bounds, inside, false},
	"outside": {[]factType{number}, bounds, inside, true},
}

func oneOf(want any, fact factType) bool { return typeOf(want) == fact }

func oneText(want any, _ factType) bool { return typeOf(want) == text }

func someTexts(want any, _ factType) bool { return listOf(want, text) }

func listOf(want any, fact factType) bool {
	list, ok := want.([]any)
	return ok && len(list) > 0 && !slices.ContainsFunc(list, func(v any) bool { return typeOf(v) != fact })
}

func bounds(want any, _ factType) bool {
	list, _ := want.([]any)
	return len(list) == 2 && listOf(want, number) && list[0].(float64) <= list[1].(float64)
}

// same compares two values. Forges take names and labels that differ in case only for one, and a run can choose how it
// writes an address. So such a difference is unknown: it never leaves a block out.
func same(have, want any) truth {
	a, isText := have.(string)
	b, _ := want.(string)
	if isText && a != b && strings.EqualFold(a, b) {
		return unknown
	}
	return truthOf(have == want)
}

func listed(have, want any) truth {
	found := no
	for _, v := range want.([]any) {
		found = max(found, same(have, v))
	}
	return found
}

// shares says whether the list of a fact has the text, or one of the texts, of the test.
func shares(have, want any) truth {
	if one, ok := want.(string); ok {
		want = []any{one}
	}
	found := no
	for _, v := range have.([]string) {
		found = max(found, listed(v, want))
	}
	return found
}

func inside(have, want any) truth {
	ends, v := want.([]any), have.(float64)
	return truthOf(ends[0].(float64) <= v && v <= ends[1].(float64))
}

// condition is a list of tests that must all hold.
type condition struct {
	zone  *time.Location
	tests []test
}

type test struct {
	fact, operator string
	want           any
}

// readCondition reads a condition whole. What it does not know is an error, and the block then applies.
func readCondition(when jsontext.Value) (condition, error) {
	var form struct {
		Zone jsontext.Value              `json:"zone"`
		All  []map[string]jsontext.Value `json:"all"`
	}
	if err := json.Unmarshal(when, &form, json.RejectUnknownMembers(true)); err != nil {
		return condition{}, errors.New("the condition has another form")
	}
	if len(form.All) == 0 {
		return condition{}, errors.New("the condition has no tests")
	}
	c := condition{zone: time.UTC}
	if form.Zone != nil {
		name, _ := operand(form.Zone).(string)
		zone, err := time.LoadLocation(name)
		if name == "" || name == "Local" || err != nil {
			return condition{}, errors.New("the time zone is not known")
		}
		c.zone = zone
	}
	for i, members := range form.All {
		t, err := readTest(members)
		if err != nil {
			return condition{}, fmt.Errorf("test %d: %w", i, err)
		}
		c.tests = append(c.tests, t)
	}
	return c, nil
}

func readTest(members map[string]jsontext.Value) (test, error) {
	var t test
	t.fact, _ = operand(members["fact"]).(string)
	if t.fact == "" || len(members) != 2 {
		return test{}, errors.New("it is not one fact and one operator")
	}
	for name, v := range members {
		if name != "fact" {
			t.operator, t.want = name, operand(v)
		}
	}
	o, ok := operators[t.operator]
	if !ok {
		return test{}, errors.New("its operator is not known")
	}
	types := o.facts
	if row, ok := facts[t.fact]; ok {
		types = slices.DeleteFunc(slices.Clone(types), func(typ factType) bool { return typ != row.typ })
	}
	if !slices.ContainsFunc(types, func(typ factType) bool { return o.operand(t.want, typ) }) {
		return test{}, errors.New("its operator or its value does not fit the fact")
	}
	if facts[t.fact].source == FromGateway && !remote(t.fact, t.want) {
		return test{}, errors.New("its value has a form that this part of a remote never has")
	}
	return t, nil
}

// remote says whether each text of a test has the form in which the gateway gives the fact.
func remote(fact string, want any) bool {
	list, ok := want.([]any)
	if !ok {
		list = []any{want}
	}
	return !slices.ContainsFunc(list, func(v any) bool { return !plain(fact, v.(string)) })
}

// operand gives a text, a number, a bool or a list, and nil for every other value.
func operand(v jsontext.Value) any {
	var out any
	if v == nil || json.Unmarshal(v, &out) != nil {
		return nil
	}
	return out
}

// holds asks each test, and gives the names of the facts for which the answer is unknown.
func (c condition) holds(place Place, given []Fact) (truth, []string) {
	all := yes
	var open []string
	for _, t := range c.tests {
		one := unknown
		if have := known(t.fact, place, given, c.zone); have != nil {
			o := operators[t.operator]
			if one = o.holds(have, t.want); o.opposite {
				one = -one
			}
		}
		if one == unknown && !slices.Contains(open, t.fact) {
			open = append(open, t.fact)
		}
		all = min(all, one)
	}
	return all, open
}
