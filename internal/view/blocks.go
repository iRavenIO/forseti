package view

import (
	"encoding/json"
	"net/url"
	"time"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/parsed"
	"github.com/iRavenIO/odin/pkg/httpx"
)

// place is where the merge is looked at. The zero value is no place: no block takes part then.
type place struct {
	at    envelope.Place
	facts []envelope.Fact
}

// block is a layer with a condition. What comes after the condition is there only for a place.
type block struct {
	layer
	When    json.RawMessage `json:"when"`
	Applies *bool           `json:"applies,omitempty"`
	Why     string          `json:"why,omitempty"`
	Unknown []string        `json:"unknown,omitempty"`
	Fault   string          `json:"fault,omitempty"`
}

func layerOf(l domain.Layer) layer {
	return layer{envelope.GroupSource + l.Scope, l.ID, l.Version, l.SHA384}
}

// placeOf reads the place and the facts of a request. Facts are a JSON object from the name of a fact to its value. The time is
// one moment, "time", because the minute and the weekday of it depend on the zone of each condition.
func placeOf(q url.Values) (place, error) {
	places, given := q["place"], q["facts"]
	if len(places) == 0 && len(given) == 0 {
		return place{}, nil
	}
	if len(places) != 1 || places[0] != string(envelope.AtCluster) && places[0] != string(envelope.AtDevice) {
		return place{}, httpx.Invalid("place")
	}
	out := place{at: envelope.Place(places[0])}
	if len(given) == 0 {
		return out, nil
	}
	var facts map[string]any
	if err := json.Unmarshal([]byte(given[0]), &facts); err != nil || len(given) != 1 {
		return place{}, httpx.Invalid("facts")
	}
	for name, value := range facts {
		if name == "time" {
			text, _ := value.(string)
			now, err := time.Parse(time.RFC3339, text)
			if err != nil {
				return place{}, httpx.Invalid("facts")
			}
			out.facts = append(out.facts, envelope.Clock(now))
			continue
		}
		source, _, known := envelope.Vouched(name)
		if !known || source == "" || source == envelope.FromClock {
			return place{}, httpx.Invalid("facts")
		}
		if list, ok := value.([]any); ok {
			texts := []string{}
			for _, one := range list {
				text, ok := one.(string)
				if !ok {
					return place{}, httpx.Invalid("facts")
				}
				texts = append(texts, text)
			}
			value = texts
		}
		out.facts = append(out.facts, envelope.Known(source, name, value))
	}
	return out, nil
}

// blocks lists the blocks of some layers, and gives those that take part at the place.
func (p place) blocks(read *parsed.Documents, all []domain.Layer) (out []block, applied []policy.Layer, err error) {
	out = []block{}
	for _, l := range all {
		if l.When == nil {
			continue
		}
		one := block{layer: layerOf(l), When: l.When}
		if p.at != "" {
			found := envelope.Applying([]envelope.Layer{{When: l.When}}, p.at, p.facts)
			applies := len(found) > 0
			one.Applies, one.Why = &applies, "false"
			if applies {
				one.Why, one.Unknown, one.Fault = string(found[0].Why), found[0].Unknown, found[0].Fault
				doc, err := read.Read(l)
				if err != nil {
					return nil, nil, err
				}
				applied = append(applied, policy.Layer{Source: one.Source + "#" + l.ID, Policy: doc})
			}
		}
		out = append(out, one)
	}
	return out, applied, nil
}
