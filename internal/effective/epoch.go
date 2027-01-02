package effective

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/signed"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

const (
	// EpochChanged is the message that tells of a new epoch.
	EpochChanged = "odin.forseti.epoch.changed"

	// mostAbove is the highest floor: half of what a version can be. A floor never sinks, so numbers must be left above it.
	mostAbove = 1 << 52
	// epochEnd is an epoch that the keeper never begins above.
	epochEnd = 1 << 32
	// mostKey is the longest Idempotency-Key.
	mostKey = 128
	// finishAct is how long an act goes on after its caller has gone.
	finishAct = 30 * time.Second
)

// Restores is what the act needs of the store.
type Restores interface {
	Restored(request string, versionsAbove, epochAbove, at int64) []rq.Stmt
	AskedFor(ctx context.Context, request string, versionsAbove, epochAbove int64) (bool, error)
}

// Act is what the owner asks for. The two numbers are for the reason restored only.
type Act struct {
	Reason        signed.Reason `json:"reason"`
	VersionsAbove int64         `json:"versions_above"`
	EpochAbove    int64         `json:"epoch_above"`
}

func (a Act) check() error {
	restored := a.Reason == signed.Restored
	switch {
	case !restored && a.Reason != signed.Changed && a.Reason != signed.Stolen && a.Reason != signed.Lost:
		return httpx.Invalid("reason")
	case a.VersionsAbove < 0 || a.VersionsAbove > mostAbove || !restored && a.VersionsAbove != 0:
		return httpx.Invalid("versions_above")
	case a.EpochAbove < 0 || a.EpochAbove >= epochEnd || !restored && a.EpochAbove != 0:
		return httpx.Invalid("epoch_above")
	}
	return nil
}

// requestOf gives the key by which a request that is sent again is known.
func requestOf(h http.Header) (string, error) {
	keys := h.Values("Idempotency-Key")
	if len(keys) != 1 || keys[0] == "" || len(keys[0]) > mostKey ||
		strings.ContainsFunc(keys[0], func(c rune) bool { return c < '!' || c > '~' }) {
		return "", httpx.Invalid("Idempotency-Key")
	}
	return keys[0], nil
}

// startEpoch is the owner's act. It does not use the answers that httpx keeps for a repeated request: they are in the cache,
// and would hold back the end of an act that broke off, or answer for an epoch that a restore took away.
func (k *Keys) startEpoch(w http.ResponseWriter, r *http.Request) error {
	c := credential.From(r.Context())
	if c.Kind != credential.User || c.User == "" {
		// The event names a person. No key begins an epoch, whatever its scopes are.
		return errs.New("forbidden")
	}
	request, err := requestOf(r.Header)
	if err != nil {
		return err
	}
	var a Act
	if err := httpx.Decode(r, &a, 0); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), finishAct)
	defer cancel()
	began, err := k.Begin(ctx, c.User, request, a)
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"epoch": began.Epoch, "reason": began.Reason, "kid": began.Kid})
}

// Begin begins an epoch. After an error the same request can be sent again: it finishes what is missing, and makes no second
// epoch.
func (k *Keys) Begin(ctx context.Context, person, request string, a Act) (keeper.Epoch, error) {
	if err := a.check(); err != nil {
		return keeper.Epoch{}, err
	}
	opened := k.keeper.Load()
	if opened == nil {
		return keeper.Epoch{}, errs.New("policy_not_ready")
	}
	hook := keeper.NoHook()
	if a.Reason == signed.Restored {
		hook = keeper.WithHook(k.Store.Restored(request, a.VersionsAbove, a.EpochAbove, k.Clock.Now().UnixMilli())...)
	}
	return k.Ledger.Started(ctx, person, request, a.Reason, func() (keeper.Epoch, error) {
		began, err := opened.Start(ctx, a.Reason, a.EpochAbove, person, request, hook)
		if err != nil {
			return began, refusal(err)
		}
		// The keeper gives back the epoch that this request began before, whatever is asked for now.
		same := began.Actor == person
		if same && a.Reason == signed.Restored {
			if same, err = k.Store.AskedFor(ctx, request, a.VersionsAbove, a.EpochAbove); err != nil {
				return began, err
			}
		}
		if !same {
			return began, errs.New("idempotency_conflict")
		}
		return began, nil
	}, refused)
}

var refusals = []struct {
	is   error
	code string
}{
	{keeper.ErrOldKey, "old_key_closed"},
	{keeper.ErrBehind, "policy_behind"},
	{keeper.ErrNoEpoch, "policy_not_ready"},
	{keeper.ErrRequest, "idempotency_conflict"},
	{keeper.ErrNoNumber, "epoch_too_high"},
}

// refused tells whether the keeper refused, and so began no epoch.
func refused(err error) bool {
	for _, known := range refusals {
		if errs.Is(err, known.code) {
			return true
		}
	}
	return false
}

// refusal gives an error of the keeper the code that the caller can act on.
func refusal(err error) error {
	for _, known := range refusals {
		if errors.Is(err, known.is) {
			return errs.New(known.code)
		}
	}
	return err
}

// tell publishes that an epoch began.
func (k *Keys) tell(ctx context.Context, began keeper.Epoch) error {
	return k.Queue.Publish(ctx, EpochChanged, queue.Actor{Kind: credential.User, ID: began.Actor},
		map[string]any{"epoch": began.Epoch, "reason": began.Reason, "by": began.Actor})
}
