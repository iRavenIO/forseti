package envelope

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iRavenIO/odin/pkg/signed"
)

// Expect is what a place knows before it opens an answer. Every member is needed, and exactly one of the ways.
type Expect struct {
	// Base is the base address of the installation, from the place's own settings and never from the answer.
	Base   string
	Tenant string
	// Person is the one the work is for. An answer is never opened for nobody: see OpenRecord.
	Person string
	// Kind is the kind of the policy: run.
	Kind string
	// Now is the present moment.
	Now time.Time
	// Keys finds Forseti's public keys: the method Key of signed.KeySets.
	Keys signed.KeyFunc
	Own  Own
	Read ReadFunc

	// OnCluster is the way of a service that can read the published record.
	OnCluster *Cluster
	// OnDevice is the way of a program that is often offline.
	OnDevice *Device
}

// Cluster is the way of a service on a cluster: the answer must be the current one, for the groups of now.
type Cluster struct {
	// Record is the value of the cache key forseti:live:<kind> as it was read. Leave it empty when it is absent or could
	// not be read: Open then refuses.
	Record []byte
	Groups Groups
}

// Groups are the groups of the caller's own credential. The zero value is an error, so that a list that was forgotten does
// not pass for a person without groups.
type Groups struct {
	ids  []string
	said bool
}

// InGroups names the groups in any order. Without one it says that the person is in none.
func InGroups(ids ...string) Groups {
	return Groups{slices.Compact(slices.Sorted(slices.Values(ids))), true}
}

// Device is the way of a program on a device. The members are those of signed.Device. The rule for a new answer is this
// package's own.
type Device struct {
	Marks       signed.Marks
	Epochs      signed.EpochsFunc
	ClockJumped func(clock, document time.Time)
}

// Opened is an answer that passed every check.
type Opened struct {
	Answer
	Epoch, Seq        int64
	IssuedAt, Expires time.Time
	// ExpiredSince is when a held answer expired, and zero while it holds. The layers of an expired one stay in force until
	// the device takes a new one.
	ExpiredSince time.Time
}

// Open checks an answer and gives what it says. The error holds a refusal, or says what the caller forgot.
//
// On a device an answer that is refused changes nothing: the one before stays in force, and Held gives it.
func Open(ctx context.Context, document []byte, x Expect) (Opened, error) {
	var broken error
	e, err := x.expect(&broken)
	if err != nil {
		return Opened{}, err
	}
	p, err := signed.Open(ctx, document, e)
	if errors.Is(err, signed.RefusedByRule) {
		return Opened{}, broken
	}
	if err != nil {
		return Opened{}, named(err)
	}
	a, err := x.read(p.Body)
	if err != nil {
		return Opened{}, err
	}
	if x.OnCluster != nil && !slices.Equal(a.Groups, x.OnCluster.Groups.ids) {
		return Opened{}, fmt.Errorf("%w: the person has other groups now", Stale)
	}
	return opened(p, a), nil
}

// Held gives the answer that a device took last for the person, also when it has expired: its layers then stay in force.
// It needs no network. signed.NothingHeld says that the device never took one, and no error says that there is no policy.
func Held(ctx context.Context, x Expect) (Opened, error) {
	var broken error
	e, err := x.expect(&broken)
	if err != nil {
		return Opened{}, err
	}
	h, err := signed.Held(ctx, e)
	if err != nil {
		return Opened{}, named(err)
	}
	a, err := x.read(h.Payload.Body)
	if err != nil {
		return Opened{}, err
	}
	o := opened(h.Payload, a)
	o.ExpiredSince = h.ExpiredSince
	return o, nil
}

func opened(p signed.Payload, a Answer) Opened {
	return Opened{Answer: a, Epoch: p.Epoch, Seq: p.Seq, IssuedAt: time.Unix(p.IssuedAt, 0).UTC(), Expires: time.Unix(p.Expires, 0).UTC()}
}

// expect gives what pkg/signed has to expect. What the rule of a device refused comes back in broken.
func (x Expect) expect(broken *error) (signed.Expect, error) {
	e := signed.Expect{Type: Type, Tenant: x.Tenant, Name: x.Kind, Now: x.Now, Keys: x.Keys, Person: signed.ForPerson(x.Person)}
	base := strings.TrimSuffix(x.Base, "/")
	switch {
	case base == "":
		return e, errors.New("envelope: no base address is expected")
	case x.Person == "":
		return e, errors.New("envelope: no person is expected")
	case x.Read == nil:
		return e, errors.New("envelope: there is no way to read a document")
	case (x.OnCluster == nil) == (x.OnDevice == nil):
		return e, errors.New("envelope: exactly one way is needed")
	case x.OnCluster != nil && !x.OnCluster.Groups.said:
		return e, errors.New("envelope: the groups of the person are not given, and InGroups is not said")
	}
	if err := x.Own.check(); err != nil {
		return e, err
	}
	e.Issuer = base + "/forseti"
	if x.OnCluster != nil {
		e.OnCluster = &signed.Cluster{Head: x.OnCluster.Record}
		return e, nil
	}
	e.OnDevice = &signed.Device{Marks: x.OnDevice.Marks, Epochs: x.OnDevice.Epochs, ClockJumped: x.OnDevice.ClockJumped,
		Rule: func(held, fresh jsontext.Value) error {
			*broken = x.rule(held, fresh)
			return *broken
		}}
	return e, nil
}

func (x Expect) read(body jsontext.Value) (Answer, error) {
	a, err := readAnswer(body)
	if err != nil {
		return Answer{}, err
	}
	if err := checkAtPlace(a.Layers, x.Own, x.Read); err != nil {
		return Answer{}, err
	}
	return a, nil
}

// rule decides whether a device takes a new answer. A broken one must not take the place of the held one. And once a scope
// has a document it always has one, with a version that only rises: rules go away by a higher version with fewer rules. The
// layers with a condition may come and go with a version of their base.
func (x Expect) rule(held, fresh jsontext.Value) error {
	next, err := x.read(fresh)
	if err != nil || held == nil {
		return err
	}
	was, err := readAnswer(held)
	if err != nil {
		return fmt.Errorf("the held answer: %w", err)
	}
	bases := map[string]int64{}
	for _, l := range next.Layers {
		if l.When == nil {
			bases[l.Source] = l.Version
		}
	}
	for _, l := range was.Layers {
		if _, holds := scopeOf(l.Source, next.Groups); l.When != nil || !holds {
			continue
		}
		version, ok := bases[l.Source]
		if !ok {
			return fmt.Errorf("%w: %s", LayerMissing, l.Source)
		}
		if version < l.Version {
			return fmt.Errorf("%w: %s", LayerOlder, l.Source)
		}
	}
	return nil
}

// named gives the refusals that a place shows Forseti's names.
func named(err error) error {
	var refusal signed.Refusal
	errors.As(err, &refusal)
	switch refusal {
	case signed.Expired:
		return fmt.Errorf("%w: %w", Expired, err)
	case signed.Stale:
		return fmt.Errorf("%w: %w", Stale, err)
	}
	return err
}
