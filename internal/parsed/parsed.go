// Package parsed reads the documents of the store, and remembers what it read.
package parsed

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/internal/domain"
)

// mostParsed is how many parsed documents are kept.
const mostParsed = 256

// Documents keeps documents that were read, by the digest of their bytes. So none can go stale. The zero value is ready.
type Documents struct {
	mu  sync.Mutex
	all map[string]*Document
}

// Read gives the policy of a layer that is one document, a base or a block.
func (p *Documents) Read(l domain.Layer) (*policy.Policy, error) {
	d, err := p.Whole(l)
	if err != nil {
		return nil, err
	}
	if len(d.Blocks) > 0 {
		return nil, fmt.Errorf("parsed: the document of %s has blocks", l.Scope)
	}
	return d.Base, nil
}

// Whole gives a saved body. The merge goes by the id and the version inside the bytes, so those of the first document have to be
// those of the layer.
func (p *Documents) Whole(l domain.Layer) (*Document, error) {
	sum := sha512.Sum384(l.Bytes)
	digest := hex.EncodeToString(sum[:])
	p.mu.Lock()
	known := p.all[digest]
	p.mu.Unlock()
	if known == nil {
		var err error
		if known, err = Parse(l.Bytes); err != nil {
			return nil, fmt.Errorf("parsed: the document of %s cannot be read: %w", l.Scope, err)
		}
		p.mu.Lock()
		if p.all == nil || len(p.all) >= mostParsed {
			p.all = map[string]*Document{}
		}
		p.all[digest] = known
		p.mu.Unlock()
	}
	if digest != l.SHA384 || known.Base.ID() != l.ID || known.Base.Version() != l.Version {
		return nil, fmt.Errorf("parsed: the document of %s is not the one that the store names", l.Scope)
	}
	return known, nil
}

// Split cuts each saved body into its layers: the base, and its blocks in their order with their conditions. A layer that is one
// document comes out as it is.
func (p *Documents) Split(all []domain.Layer) ([]domain.Layer, error) {
	var out []domain.Layer
	for _, l := range all {
		if l.When != nil {
			out = append(out, l)
			continue
		}
		d, err := p.Whole(l)
		if err != nil {
			return nil, err
		}
		if len(d.Blocks) == 0 {
			out = append(out, l)
			continue
		}
		base := l
		base.Bytes, base.SHA384 = d.Bytes, d.Base.SHA384()
		out = append(out, base)
		for _, b := range d.Blocks {
			block := l
			block.ID, block.Bytes, block.SHA384, block.When = b.Policy.ID(), b.Bytes, b.Policy.SHA384(), b.When
			out = append(out, block)
		}
	}
	return out, nil
}
