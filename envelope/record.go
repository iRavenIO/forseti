package envelope

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/iRavenIO/odin/pkg/signed"
)

// Record is what Forseti publishes for a kind.
type Record struct {
	Epoch, Seq int64
	// Layers are the documents of the installation, the base first. There is none only when the record says that the
	// installation never had a document.
	Layers []Layer
}

// OpenRecord gives the installation's documents for work that no person starts, for which there is no answer. The record is
// the value of the cache key forseti:live:<kind> as it was read. A record that is absent, cannot be read or does not say
// whether there is a document is signed.HeadMissing.
//
// The record is not signed. Whoever can write the cache can change it.
func OpenRecord(record []byte, own Own, read ReadFunc) (Record, error) {
	if read == nil {
		return Record{}, errors.New("envelope: there is no way to read a document")
	}
	if err := own.check(); err != nil {
		return Record{}, err
	}
	head, err := signed.ReadHead(record)
	if err != nil {
		return Record{}, err
	}
	var r struct {
		Installation jsontext.Value `json:"installation"`
	}
	if err := json.Unmarshal(record, &r); err != nil || r.Installation == nil {
		return Record{}, fmt.Errorf("%w: it does not say whether the installation has a document", signed.HeadMissing)
	}
	out := Record{Epoch: head.Epoch, Seq: head.Seq}
	if r.Installation.Kind() == 'n' {
		return out, nil
	}
	var i struct {
		Layers []Layer `json:"layers"`
	}
	if err := json.Unmarshal(r.Installation, &i); err != nil || len(i.Layers) == 0 {
		return Record{}, fmt.Errorf("%w: the installation's part has no layers", signed.HeadMissing)
	}
	for n := range i.Layers {
		i.Layers[n].Source = Installation
	}
	err = checkLayers(i.Layers, nil)
	if errors.Is(err, Malformed) {
		return Record{}, fmt.Errorf("%w: %w", signed.HeadMissing, err)
	}
	if err == nil {
		err = checkAtPlace(i.Layers, own, read)
	}
	if err != nil {
		return Record{}, err
	}
	out.Layers = i.Layers
	return out, nil
}
