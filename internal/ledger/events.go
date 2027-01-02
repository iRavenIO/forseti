// Package ledger tells Vör, the ledger of the installation, of what Forseti did. It sends ids, names from closed lists, numbers and
// digests, and never a document.
package ledger

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/iRavenIO/aviary/go/record"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/signed"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
	"github.com/iRavenIO/vor/send"
	"github.com/iRavenIO/vor/tell"
)

// The acts that Forseti tells of.
const (
	PolicySaved  = "policy.saved"
	EpochStarted = "epoch.started"
)

// Teller is what the package needs of tell.Teller.
type Teller interface {
	Around(ctx context.Context, e send.Event, do func(end *send.Event) error) error
	After(ctx context.Context, events ...send.Event)
}

// Ledger builds the events.
type Ledger struct {
	Teller Teller
	// Installation is the id of the tenant: it vouches for the persons that an event names.
	Installation string
}

// errOther ends the record of a save that came too late: another one was first, and nothing was written.
var errOther = errors.New("ledger: another save was first")

// Saved stores a version between its two records. save tells whether the version was stored. After an error of the store nobody
// knows whether it was.
func (l Ledger) Saved(ctx context.Context, v domain.Version, save func() (bool, error)) (bool, error) {
	err := l.Teller.Around(ctx, l.policy(v), func(*send.Event) error {
		stored, err := save()
		if err == nil && !stored {
			return errOther
		}
		return tell.Unsure(err)
	})
	if errors.Is(err, errOther) {
		return false, nil
	}
	return err == nil, err
}

func (l Ledger) policy(v domain.Version) send.Event {
	attrs := []record.Member{text("kind", v.Kind), text("scope", v.Scope), record.Field("version", record.WholeValue(v.Version)), text("sha384", v.SHA384)}
	if v.Overridden {
		attrs = append(attrs, record.Field("sets_hit", record.WholeValue(v.SetsHit)))
	}
	return send.Event{Action: PolicySaved, Actor: l.person(v.Actor), Targets: []record.Target{{Type: "policy", ID: v.ID}}, Attrs: record.ObjectValue(attrs...)}
}

// Started begins an epoch between its two records. A request that is sent again has the same source_id, and so is the same act.
// refused tells whether an error says for certain that no epoch began.
func (l Ledger) Started(ctx context.Context, person, request string, reason signed.Reason, start func() (keeper.Epoch, error), refused func(error) bool) (began keeper.Epoch, err error) {
	sum := sha256.Sum256([]byte(person + "\n" + request + "\n" + string(reason)))
	e := send.Event{Action: EpochStarted, SourceID: hex.EncodeToString(sum[:16]), Actor: l.person(person), Attrs: record.ObjectValue(text("reason", string(reason)))}
	err = l.Teller.Around(ctx, e, func(end *send.Event) error {
		var err error
		if began, err = start(); err != nil {
			if refused(err) {
				return err
			}
			return tell.Unsure(err)
		}
		end.Attrs = epoch(began.Epoch, began.Reason, began.Kid)
		return nil
	})
	return began, err
}

// First tells of the epoch that a new installation begins by itself. Nobody asked for it, and it was not recorded before. Two
// copies that start together may both tell of it: the source_id is the same.
func (l Ledger) First(ctx context.Context) {
	l.Teller.After(ctx, send.Event{Action: EpochStarted, SourceID: "epoch.1", Actor: &record.Actor{Kind: "system", VouchedBy: "odin", VoucherID: l.Installation},
		Attrs: epoch(1, "first", "")})
}

func epoch(number int64, reason signed.Reason, kid string) record.Value {
	attrs := []record.Member{record.Field("epoch", record.WholeValue(number)), text("reason", string(reason))}
	if kid != "" {
		attrs = append(attrs, text("kid", kid))
	}
	return record.ObjectValue(attrs...)
}

func (l Ledger) person(id string) *record.Actor {
	return &record.Actor{Kind: "person", ID: id, VouchedBy: "odin", VoucherID: l.Installation}
}

func text(name, value string) record.Member { return record.Field(name, record.TextValue(value)) }
