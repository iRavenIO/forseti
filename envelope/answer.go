package envelope

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/iRavenIO/odin/pkg/signed"
)

const (
	// Type is the typ of an answer.
	Type = "forseti-effective+jws"
	// Installation is the source of the installation's layers. Those of a group have GroupSource and its id.
	Installation = GroupSource + installation
	GroupSource  = "forseti:"

	installation = "installation"
	// largest is the highest number that every reader of JSON holds exactly.
	largest = 1<<53 - 1
)

// Answer is what Forseti says about one person.
type Answer struct {
	// Groups are all groups of the person, sorted, also those without a document.
	Groups []string
	// Layers are the installation's, then each group's in the order of Groups. In a scope the base comes first.
	Layers []Layer
	// Merged is a JSON object for display and for a client without a merge of its own. The layers are what counts. It has the
	// bases only. Body writes beside it, in "blocks", the id, the source and the condition of each block that may narrow it.
	Merged jsontext.Value
}

// Layer is one policy document with its exact bytes.
type Layer struct {
	Source  string `json:"source"`
	ID      string `json:"id"`
	Version int64  `json:"version"`
	// SHA384 is the digest of Bytes in lower case hexadecimal digits.
	SHA384 string `json:"sha384"`
	Bytes  []byte `json:"bytes"`
	// When is the condition, a JSON object, of a layer that only narrows. It is nil for the base of a scope.
	When jsontext.Value `json:"when,omitzero"`
}

// Body gives the body to sign, as the payload of a document of the type Type whose name is the kind. An answer of another
// form or with a wrong digest is an error. Body does not read the documents: the caller answers for the id and the version
// of each layer being those in its bytes.
func (a Answer) Body() (jsontext.Value, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	groups, err := json.Marshal(a.Groups)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", Malformed, err)
	}
	out := append([]byte(`{"groups":`), groups...)
	out = append(out, `,"layers":[`...)
	for i, l := range a.Layers {
		if i > 0 {
			out = append(out, ',')
		}
		when := l.When
		l.When = nil
		b, err := json.Marshal(l)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", Malformed, err)
		}
		if when != nil {
			// The library would write the condition anew.
			b = append(bytes.TrimSuffix(b, []byte("}")), `,"when":`...)
			b = append(append(b, when...), '}')
		}
		out = append(out, b...)
	}
	out = append(append(out, `],"merged":`...), a.Merged...)
	return append(append(append(out, `,"blocks":`...), a.blocks()...), '}'), nil
}

// blocks lists the layers that have a condition, beside the merged policy, which leaves them out.
func (a Answer) blocks() []byte {
	out := []byte("[")
	for _, l := range a.Layers {
		if l.When == nil {
			continue
		}
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = append(append(out, `{"id":`...), quoted(l.ID)...)
		out = append(append(out, `,"source":`...), quoted(l.Source)...)
		out = append(append(append(out, `,"when":`...), l.When...), '}')
	}
	return append(out, ']')
}

// quoted gives a text as JSON. The texts were written once before, so they are valid.
func quoted(text string) []byte {
	b, _ := jsontext.AppendQuote(nil, text)
	return b
}

func readAnswer(body jsontext.Value) (Answer, error) {
	var b struct {
		Groups *[]string      `json:"groups"`
		Layers *[]Layer       `json:"layers"`
		Merged jsontext.Value `json:"merged"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return Answer{}, fmt.Errorf("%w: %w", Malformed, err)
	}
	if b.Groups == nil || b.Layers == nil {
		return Answer{}, fmt.Errorf("%w: the groups or the layers are missing", Malformed)
	}
	a := Answer{Groups: *b.Groups, Layers: *b.Layers, Merged: b.Merged}
	if err := a.check(); err != nil {
		return Answer{}, err
	}
	return a, nil
}

// check looks at the form of an answer and at the digests of its layers.
func (a Answer) check() error {
	for i, id := range a.Groups {
		if id == "" || id == installation || i > 0 && id <= a.Groups[i-1] {
			return fmt.Errorf("%w: the groups are not a sorted list of ids", Malformed)
		}
	}
	if !object(a.Merged) {
		return fmt.Errorf("%w: the merged policy is no object", Malformed)
	}
	return checkLayers(a.Layers, a.Groups)
}

func checkLayers(layers []Layer, groups []string) error {
	ids := map[string]bool{}
	last := -1
	var base Layer
	for i, l := range layers {
		wrong := func(why string) error { return fmt.Errorf("%w: layer %d %s", Malformed, i, why) }
		scope, known := scopeOf(l.Source, groups)
		switch {
		case !known:
			return wrong("is of no scope of the answer")
		case scope < last:
			return wrong("is not in the order of the scopes")
		case scope == last && l.When == nil:
			return wrong("is a second base of its scope")
		case scope != last && l.When != nil:
			return wrong("has a condition and no base in front of it")
		case l.When != nil && !object(l.When):
			return wrong("has a condition that is no object")
		case l.When != nil && l.Version != base.Version:
			return wrong("has another version than its base")
		case l.ID == "" || ids[l.ID]:
			return wrong("has no id of its own")
		case l.Version < 1 || l.Version > largest:
			return wrong("has a version out of its range")
		case len(l.Bytes) == 0:
			return wrong("has no bytes")
		}
		if sum := sha512.Sum384(l.Bytes); hex.EncodeToString(sum[:]) != l.SHA384 {
			return fmt.Errorf("%w: layer %d, %q", WrongDigest, i, l.ID)
		}
		if l.When == nil {
			base = l
		}
		ids[l.ID], last = true, scope
	}
	return nil
}

// scopeOf gives the place of a source in the order of the scopes.
func scopeOf(source string, groups []string) (int, bool) {
	if source == Installation {
		return 0, true
	}
	id, ok := strings.CutPrefix(source, GroupSource)
	if !ok {
		return 0, false
	}
	i, ok := slices.BinarySearch(groups, id)
	return i + 1, ok
}

// object says whether v is a JSON object with nothing around it.
func object(v jsontext.Value) bool {
	return len(v) > 1 && v[0] == '{' && v[len(v)-1] == '}' && v.IsValid()
}

// Document is a policy document that the place itself holds.
type Document struct {
	ID string
	// SHA384 is the digest of its exact bytes in lower case hexadecimal digits.
	SHA384 string
}

// Own are the documents that the place itself holds: the policy of a cluster, or the system file of a managed device. A
// person's own file is none of them: with the id of a layer it could block every answer. The zero value is an error, so
// that a list that was forgotten does not pass.
type Own struct {
	documents []Document
	said      bool
}

// OwnDocuments names the place's own documents. Without one it says that the place has none.
func OwnDocuments(documents ...Document) Own { return Own{slices.Clone(documents), true} }

func (o Own) check() error {
	if !o.said {
		return errors.New("envelope: the place's own documents are not given, and OwnDocuments is not said")
	}
	for _, d := range o.documents {
		if b, err := hex.DecodeString(d.SHA384); d.ID == "" || err != nil || len(b) != sha512.Size384 || hex.EncodeToString(b) != d.SHA384 {
			return errors.New("envelope: a document of the place has no id or no digest")
		}
	}
	return nil
}

// ReadFunc reads the bytes of a policy document and gives the id and the version that stand in it. It must be the reader
// that the merge uses: for the kind run it is made from policy.Read. A search of its own for the id can read another one
// than the merge does, and a layer could then take away a document of the place.
type ReadFunc func(document []byte) (id string, version int64, err error)

// checkAtPlace compares the layers with what they hold and with the documents of the place. The merge goes by the id and
// the version inside the bytes. So another id beside them would let a layer take away a document of the place.
func checkAtPlace(layers []Layer, own Own, read ReadFunc) error {
	for i, l := range layers {
		id, version, err := read(bytes.Clone(l.Bytes))
		if err != nil {
			return fmt.Errorf("%w: layer %d, %q: %w", LayerUnreadable, i, l.ID, err)
		}
		if id != l.ID || version != l.Version {
			return fmt.Errorf("%w: layer %d, %q", LayerMismatch, i, l.ID)
		}
		for _, d := range own.documents {
			if d.ID == l.ID && d.SHA384 != l.SHA384 {
				return fmt.Errorf("%w: layer %d, %q", IDClash, i, l.ID)
			}
		}
	}
	return nil
}

// The refusals of this package. A refusal that is not here is one of pkg/signed and keeps its code.
const (
	// Expired is a new answer whose time is over, and on a cluster every one. A device goes on with Held.
	Expired signed.Refusal = "policy_expired"
	// Stale is an answer from before a change of a document, or for other groups than the person has now.
	Stale signed.Refusal = "policy_stale"
	// Malformed is an answer of another form.
	Malformed signed.Refusal = "policy_malformed"
	// WrongDigest is a layer whose digest is not that of its bytes.
	WrongDigest signed.Refusal = "policy_wrong_digest"
	// LayerUnreadable is a layer that the place cannot read as a policy document.
	LayerUnreadable signed.Refusal = "policy_layer_unreadable"
	// LayerMismatch is a layer whose bytes have another id or version than the layer says.
	LayerMismatch signed.Refusal = "policy_layer_mismatch"
	// IDClash is a layer with the id of a document of the place and other bytes.
	IDClash signed.Refusal = "policy_id_clash"
	// Conflict is for a place to give when the merge of the applying layers ends in a conflict. A block can bring one that the
	// bases do not have. The conflict of the merge names the key and the block.
	Conflict signed.Refusal = "policy_conflict"
	// LayerMissing is an answer without the base of a scope that the held answer has and that still holds for the person.
	LayerMissing signed.Refusal = "policy_layer_missing"
	// LayerOlder is an answer with a lower version of such a base than the held one has.
	LayerOlder signed.Refusal = "policy_layer_older"
)
