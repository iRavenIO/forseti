//go:build integration

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/record"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/iRavenIO/vor/send/sendtest"
)

// Both services as programs, in an installation that has Vör: what they did is there with its receipt. Without a folder that
// can be written, nothing is done that had to be recorded.
func TestLedger_WhatIsSavedAndSignedIsTold(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	a := &api{setup: s, cache: s.stack.Cache()}
	a.issuer = testkit.NewIssuer(t, a.cache, clock.System{})
	a.issuer.Tenant = s.stack.Tenant
	entry := func(products ...string) {
		setEntry(t, a.cache, cache.Key("odin", "install"), map[string]any{"v": 1, "state": "installed", "version": "0.0.0", "upgrading_to": "",
			"tenant": s.stack.Tenant, "products": products})
	}
	entry("heimdall", "odin", "vor")
	token := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(token, []byte(sendtest.Token), 0o600))
	serve := func(service, address, dir string) *api {
		r := start(t, s.program, service, append(s.as(service), "ODIN_BASE_URL="+a.issuer.Base, "ODIN_VOR_URL="+address, "ODIN_VOR_DIR="+dir, "ODIN_VOR_TOKEN_FILE="+token))
		r.ready(t)
		go func() {
			for r.lines.Scan() {
			}
		}()
		return &api{setup: s, cache: a.cache, issuer: a.issuer, base: "http://" + r.public, running: r}
	}
	vorOf := func() *sendtest.Vor {
		v := sendtest.New(t)
		v.Audience = a.issuer.Base
		return v
	}
	keeps, signs := vorOf(), vorOf()
	documents := serve(keeping, keeps.URL, filepath.Join(t.TempDir(), "vor"))
	effective := serve(answering, signs.URL, filepath.Join(t.TempDir(), "vor"))
	owner := a.token(t, "owner")
	const place = theDocument
	require.Equal(t, 200, documents.call(t, "PUT", place, owner, text(1, ""), "If-None-Match", "*").status)
	require.Equal(t, 200, documents.call(t, "PUT", place, owner, text(1, ""), "If-None-Match", "*").status, "a save that is live already")
	effective.begin(t, owner, "one", because("stolen"))
	other := a.issuer.Token(t, map[string]any{"role": "owner", "sub": ids.New("usr")})
	effective.refused(t, effective.call(t, "POST", theAct, other, because("stolen"), "Idempotency-Key", "one"), 409, "idempotency_conflict")

	told := func(v *sendtest.Vor, n int) (out []string) {
		t.Helper()
		require.Eventually(t, func() bool { return len(v.Actions()) >= n }, 30*time.Second, 50*time.Millisecond)
		v.Lock()
		defer v.Unlock()
		for _, lines := range v.Records {
			for _, line := range lines {
				r, err := record.Read(line)
				require.NoError(t, err)
				action, _ := r.Get("action").Text()
				outcome, _ := r.Get("outcome").Text()
				reason, _ := r.Get("attrs").Get("reason").Text()
				out = append(out, strings.TrimSpace(action+" "+outcome+" "+reason))
			}
		}
		return out
	}
	require.Equal(t, []string{"policy.saved running", "policy.saved ok"}, told(keeps, 2))
	require.Equal(t, []string{"epoch.started ok first", "epoch.started running stolen", "epoch.started ok stolen",
		"epoch.started running stolen", "epoch.started error stolen"}, told(signs, 5))

	// A folder that is a file: the save is refused, and says why. Without Vör in the installation it is not.
	blind := serve(keeping, keeps.URL, filepath.Join(token, "vor"))
	got := blind.call(t, "PUT", place, owner, text(2, ""), "If-Match", `"1"`)
	require.Equal(t, map[string]any{"cause": "not_written"}, blind.refused(t, got, 503, "act_not_recorded"))
	require.Len(t, a.read(t, everyVersion), 1)
	entry("heimdall", "odin")
	require.Eventually(t, func() bool {
		return blind.call(t, "PUT", place, owner, text(2, ""), "If-Match", `"1"`).status == 200
	}, 20*time.Second, 500*time.Millisecond)
	require.Len(t, keeps.Actions(), 2)
}
