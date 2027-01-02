// Package effective gives a signed-in person the documents that hold for that person, signed.
package effective

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	root "github.com/iRavenIO/forseti"
	_ "github.com/iRavenIO/forseti/internal/domain" // registers the errors
	"github.com/iRavenIO/forseti/internal/ledger"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

// SealKey is the name of the key in the key service that seals the signing key. Only this service may open with it.
const SealKey = "odin-forseti-signing"

// Keys is the signing key of this copy, and the two public routes that tell of it.
type Keys struct {
	Store Restores
	Queue queue.Publisher
	Clock clock.Clock
	// Ledger is told of each epoch before it begins, and after.
	Ledger ledger.Ledger

	keeper atomic.Pointer[keeper.Keeper]
}

// Open makes the signing key if there is none, and opens it. A key that does not open is no error: then nothing can be
// signed, and the public routes answer.
func (k *Keys) Open(ctx context.Context, base keeper.ReaderConfig, sealer keeper.Sealer, baseURL, tenant string) error {
	opened, err := keeper.Open(ctx, keeper.Config{
		ReaderConfig: base, Sealer: sealer, Clock: k.Clock,
		SealKey: SealKey, Issuer: issuer(baseURL), Tenant: tenant, IDPrefix: "fsk",
		Keep: root.MostHours * time.Hour, OnEpoch: k.tell,
	})
	if err != nil {
		return err
	}
	k.keeper.Store(opened)
	return nil
}

// issuer is what stands in every signed document. A slash at the end of the base address is no part of it: the first
// statement is kept for good.
func issuer(baseURL string) string { return strings.TrimRight(baseURL, "/") + "/forseti" }

// Reader is the reader of the published records, or nil before the key is open.
func (k *Keys) Reader() *keeper.Reader {
	if opened := k.keeper.Load(); opened != nil {
		return opened.Reader
	}
	return nil
}

// Signer is the open signing key, or nil before it is open.
func (k *Keys) Signer() Signer {
	if opened := k.keeper.Load(); opened != nil {
		return opened
	}
	return nil
}

// Pass writes the published records again, and ends the old key of a planned change when its time is over. A reader does only
// the first.
func (k *Keys) Pass(ctx context.Context) error {
	if opened := k.keeper.Load(); opened != nil {
		return opened.Pass(ctx)
	}
	return nil
}

// Routes registers the routes. The two that publish are open to anyone.
func (k *Keys) Routes(rt *authz.Router) {
	open := authz.Rule{AllowAnonymous: true}
	rt.Handle("GET /forseti/.well-known/jwks.json", k.with((*keeper.Keeper).Keys), open)
	rt.Handle("GET /forseti/.well-known/epochs", k.with((*keeper.Keeper).Epochs), open)
	rt.Handle("POST /forseti/v1/acts/epoch", k.startEpoch, authz.Rule{Permission: "forseti.epoch.start"})
}

// with answers through the keeper. Before it is open the answer is "not ready yet", and never an empty list.
func (k *Keys) with(handler func(*keeper.Keeper) httpx.HandlerFunc) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		opened := k.keeper.Load()
		if opened == nil {
			return errs.New("policy_not_ready")
		}
		return handler(opened)(w, r)
	}
}
