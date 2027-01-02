package documents

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/internal/check"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/parsed"
	"github.com/iRavenIO/odin/pkg/errs"
)

// The only kind is the policy of a run, as go/policy reads it. Nothing outside this file knows the form of a document.
const run = domain.Run

var kinds = []Kind{{Name: run, Document: "Policy"}}

// Kind is a schema with a table of keys. Document is the word that a document of the kind has in its member kind.
type Kind struct {
	Name     string `json:"name"`
	Document string `json:"document"`
}

// Key is a row of the key table, in the form of the vectors of go/policy.
type Key struct {
	Key      string `json:"key"`
	Class    string `json:"class"`
	Levels   string `json:"levels"`
	Merge    string `json:"merge,omitempty"`
	Number   bool   `json:"number,omitempty"`
	Applies  string `json:"applies,omitempty"`
	Part     string `json:"part,omitempty"`
	Order    any    `json:"order,omitempty"`
	OrderWhy string `json:"order_why,omitempty"`
}

func keyTable() []Key {
	var out []Key
	for _, k := range policy.Keys() {
		row := Key{Key: k.Path, Class: string(k.Class), Levels: k.Levels, Merge: string(k.Merge), Number: k.Number,
			Applies: string(k.Applies), Part: string(k.Part), OrderWhy: k.OrderWhy}
		switch {
		case k.Order == policy.OrderChains:
			row.Order = k.Chains
		case k.Order != "":
			row.Order = string(k.Order)
		}
		out = append(out, row)
	}
	return out
}

const (
	// mostVersion is the highest number that every JSON reader and go/policy hold exactly. Above it two versions could
	// be read as one.
	mostVersion = 1<<53 - 1
	// mostTold bounds the text of the faults that are told or kept: a short document can have many, each with a long key.
	mostTold = 32 << 10
)

// read checks a document whole and says what it is. A document with a fault gives policy_invalid.
func read(b []byte) (domain.Version, error) {
	d, err := parsed.Parse(b)
	var invalid *policy.InvalidError
	if errors.As(err, &invalid) {
		return domain.Version{}, refused(string(invalid.Step), invalid.Faults)
	}
	if err != nil {
		return domain.Version{}, err
	}
	p := d.Base
	if v := p.Version(); v < 1 || v > mostVersion {
		root, err := policy.ReadSettings(d.Bytes)
		if err != nil {
			return domain.Version{}, err
		}
		return domain.Version{}, refused(string(policy.StepMeaning), []policy.Fault{{Path: policy.KeyPath("version"),
			Line: root.Get("version").Line(), Reason: "use a whole number from 1 to 9007199254740991"}})
	}
	all := slices.Clone(p.Warnings())
	for _, one := range d.Blocks {
		for _, w := range one.Policy.Warnings() {
			w.Line += one.Before
			all = append(all, w)
		}
		all = append(all, check.Warnings(one)...)
	}
	warnings, more := told(all)
	if more > 0 {
		warnings = append(warnings, domain.Fault{Reason: fmt.Sprintf("%d more warnings are left out", more)})
	}
	sum := sha512.Sum384(b)
	return domain.Version{ID: p.ID(), Version: p.Version(), SHA384: hex.EncodeToString(sum[:]), Size: int64(len(b)), Bytes: b, Warnings: warnings}, nil
}

func refused(step string, faults []policy.Fault) error {
	list, more := told(faults)
	return errs.New("policy_invalid", map[string]any{"step": step, "faults": list, "more": more})
}

// told gives the faults in their order until their text is long enough, and how many are left out.
func told(faults []policy.Fault) ([]domain.Fault, int) {
	out, size := []domain.Fault{}, 0
	for i, f := range faults {
		one := domain.Fault{Key: cut(f.Path.String()), Line: f.Line, Reason: cut(f.Reason)}
		b, err := json.Marshal(one)
		if size += len(b); err != nil || size > mostTold {
			return out, len(faults) - i
		}
		out = append(out, one)
	}
	return out, 0
}

// cut keeps the beginning of a text that quotes a long value of the document.
func cut(text string) string {
	const most = 300
	if r := []rune(text); len(r) > most {
		return string(r[:most]) + "..."
	}
	return text
}
