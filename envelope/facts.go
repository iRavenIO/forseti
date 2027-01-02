package envelope

import (
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // the zones, for a machine that has none
)

// Place is where the policy is asked.
type Place string

const (
	AtCluster Place = "cluster"
	AtDevice  Place = "device"
)

// Source is who can vouch for a fact.
type Source string

const (
	// FromClock is the clock of the cluster. Its facts come from Clock only.
	FromClock Source = "clock"
	// FromGateway is the remote that the gateway of the runner itself connects to for the action that is judged. An address
	// that the run, the project or the request states is not that. The gateway gives one form for each remote:
	//   - The host as a name in ASCII ("xn--" for other letters), without a port and without a dot at its end, or as an IP
	//     address in its usual form.
	//   - The owner without a slash around it. An owner in a group has a slash between the two.
	//   - The name without ".git".
	// The owner and the name have letters and digits of ASCII, "-", "_", "." and "~". Any other form is not known, and in a
	// condition it is an error.
	FromGateway Source = "gateway"
	// FromForge is the API of the forge, asked by the runner with its own credential at most 60 seconds ago.
	FromForge Source = "forge"
)

type factType int

const (
	text factType = iota + 1
	number
	flag
	texts
)

// about is a row of the table of facts.
type about struct {
	typ    factType
	source Source
	places []Place
}

// The facts of the kind run. The fact place comes from the call of Applying.
const placeFact = "place"

var facts = map[string]about{
	placeFact:      {typ: text},
	"time.minute":  {number, FromClock, []Place{AtCluster}},
	"time.weekday": {number, FromClock, []Place{AtCluster}},
	"repo.host":    {text, FromGateway, []Place{AtCluster}},
	"repo.owner":   {text, FromGateway, []Place{AtCluster}},
	"repo.name":    {text, FromGateway, []Place{AtCluster}},
	"repo.labels":  {texts, FromForge, []Place{AtCluster}},
}

// Vouched says who vouches for a fact of the kind run, and which places give it. It is false for a name that is no fact. The
// fact place comes from the call of Applying: nobody vouches for it, and every place has it.
func Vouched(name string) (source Source, places []Place, known bool) {
	if name == placeFact {
		return "", []Place{AtCluster, AtDevice}, true
	}
	row, known := facts[name]
	return row.source, slices.Clone(row.places), known
}

// Fact is something that a place knows, together with who vouches for it. What a run, a project, a prompt or a model says
// is not a fact, and there is no source for it.
type Fact struct {
	source Source
	name   string
	value  any
	now    time.Time
}

// Known gives a fact: a string, or a []string. An empty string and a nil list say that nothing is known; a repository
// without labels has a list that is empty and not nil. Leave a fact out when its source did not answer.
func Known(source Source, name string, value any) Fact {
	return Fact{source: source, name: name, value: value}
}

// Clock gives the facts of time: time.minute, from 0 to 1439, and time.weekday, from 1 for Monday to 7 for Sunday. They
// are reckoned in the zone of each condition.
func Clock(now time.Time) Fact { return Fact{source: FromClock, now: now} }

// known finds a fact for a condition in a zone. It is nil when the fact is missing, is given twice, has another type than
// the table says, or comes from a source that this place may not give.
func known(name string, place Place, given []Fact, zone *time.Location) any {
	if name == placeFact {
		if place != AtCluster && place != AtDevice {
			return nil
		}
		return string(place)
	}
	row, ok := facts[name]
	if !ok || !slices.Contains(row.places, place) {
		return nil
	}
	var value any
	for _, f := range given {
		if f.source != row.source || f.source != FromClock && f.name != name {
			continue
		}
		if value != nil {
			return nil
		}
		value = f.value
		if f.source == FromClock {
			value = ofTime(name, f.now, zone)
		}
		if typeOf(value) != row.typ || row.source == FromGateway && !plain(name, value.(string)) {
			return nil
		}
	}
	return value
}

// plain says whether a part of a remote has the one form in which it can be compared. A run can choose how it writes an
// address, and another form of the same remote must not leave a block out. So this names what a part may be.
func plain(name, part string) bool {
	if name == "repo.host" {
		if ip, err := netip.ParseAddr(part); err == nil {
			return ip.String() == part && ip.Zone() == "" && !ip.Is4In6()
		}
		steps := strings.Split(part, ".")
		return !slices.ContainsFunc(steps, func(step string) bool { return !made(step, "-_") }) && !isNumber(steps[len(steps)-1])
	}
	steps := []string{part}
	if name == "repo.owner" {
		steps = strings.Split(part, "/")
	}
	return !slices.ContainsFunc(steps, func(step string) bool { return !made(step, "-_.~") || step == "." || step == ".." }) &&
		(name != "repo.name" || !strings.HasSuffix(strings.ToLower(part), ".git"))
}

// made says whether a text has a character, and only letters and digits of ASCII and the given ones.
func made(text, more string) bool {
	return text != "" && !strings.ContainsFunc(text, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune(more, r)
	})
}

// isNumber says whether the last step of a host makes it another way to write an IP address, such as 127.1 or 0x7f000001.
func isNumber(step string) bool {
	digits, hex := strings.CutPrefix(strings.ToLower(step), "0x")
	return !strings.ContainsFunc(digits, func(r rune) bool { return (r < '0' || r > '9') && (!hex || r < 'a' || r > 'f') })
}

func ofTime(name string, now time.Time, zone *time.Location) any {
	if now.IsZero() {
		return nil
	}
	now = now.In(zone)
	if name == "time.minute" {
		return float64(now.Hour()*60 + now.Minute())
	}
	return float64((now.Weekday()+6)%7 + 1)
}

// typeOf gives 0 for a value that says nothing.
func typeOf(value any) factType {
	switch v := value.(type) {
	case string:
		if v != "" {
			return text
		}
	case float64:
		if math.Abs(v) <= largest {
			return number
		}
	case bool:
		return flag
	case []string:
		if v != nil {
			return texts
		}
	}
	return 0
}
