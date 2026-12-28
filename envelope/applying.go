package envelope

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"
)

// Why says why a block applies.
type Why string

const (
	// Holds is a condition that is true.
	Holds Why = "true"
	// Unknown is a condition that is neither true nor false, or that cannot be read.
	Unknown Why = "unknown"
)

// Applied is a layer that takes part in the merge.
type Applied struct {
	Layer
	// Why is empty for a base. A place records it with a refusal.
	Why Why
	// Unknown names the facts without which the condition is unknown: missing ones, and those that differ from the condition
	// in the case of letters only.
	Unknown []string
	// Fault says what is wrong with a condition that cannot be read.
	Fault string
}

// Applying gives the layers of an answer or a record that take part in the merge, in their order: every base, and each block
// whose condition is not false. It keeps nothing. A place calls it each time it uses a key, with the facts of that moment.
func Applying(layers []Layer, place Place, given []Fact) []Applied {
	var out []Applied
	for _, l := range layers {
		if l.When == nil {
			out = append(out, Applied{Layer: l})
			continue
		}
		c, err := readCondition(l.When)
		if err != nil {
			out = append(out, Applied{Layer: l, Why: Unknown, Fault: err.Error()})
			continue
		}
		switch is, open := c.holds(place, given); is {
		case yes:
			out = append(out, Applied{Layer: l, Why: Holds})
		case unknown:
			out = append(out, Applied{Layer: l, Why: Unknown, Unknown: open})
		}
	}
	return out
}

// MergeKey names the merge of these layers of an answer or a record, for a place that keeps merged policies. It stands for
// the epoch, the seq and every layer with its bytes, so two people with other groups never share one. A document that the
// place adds to the merge, its own or the person's, has to be named beside it.
func MergeKey(epoch, seq int64, layers []Applied) string {
	h := sha512.New384()
	_, _ = fmt.Fprintf(h, "%d %d", epoch, seq)
	for _, l := range layers {
		_, _ = fmt.Fprintf(h, " %q %q %d %q", l.Source, l.ID, l.Version, l.SHA384)
	}
	return hex.EncodeToString(h.Sum(nil))
}
