package effective

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

func TestAct_WhatIsAllowed(t *testing.T) {
	for _, a := range []Act{{"changed", 0, 0}, {"stolen", 0, 0}, {"lost", 0, 0}, {"restored", 0, 0}, {"restored", 1 << 52, 1<<32 - 1}} {
		require.NoError(t, a.check(), a)
	}
	for _, one := range []struct {
		Act
		field string
	}{
		{Act{"", 0, 0}, "reason"}, {Act{"first", 0, 0}, "reason"}, {Act{"Restored", 1, 1}, "reason"},
		{Act{"changed", 1, 0}, "versions_above"}, {Act{"stolen", 1, 0}, "versions_above"}, {Act{"lost", 1, 0}, "versions_above"},
		{Act{"changed", 0, 1}, "epoch_above"}, {Act{"stolen", 0, 1}, "epoch_above"}, {Act{"lost", 0, 1}, "epoch_above"},
		{Act{"restored", -1, 0}, "versions_above"}, {Act{"restored", 1<<52 + 1, 0}, "versions_above"},
		{Act{"restored", 0, -1}, "epoch_above"}, {Act{"restored", 0, 1 << 32}, "epoch_above"},
	} {
		var refused *errs.Error
		require.ErrorAs(t, one.check(), &refused, one)
		require.Equal(t, 400, refused.Status)
		require.Equal(t, one.field, refused.Details["field"], one)
	}
}

func TestRequestOf(t *testing.T) {
	for _, good := range []string{"a", strings.Repeat("a", 128)} {
		key, err := requestOf(http.Header{"Idempotency-Key": {good}})
		require.NoError(t, err)
		require.Equal(t, good, key)
	}
	for _, bad := range [][]string{nil, {""}, {"a", "a"}, {"a b"}, {"é"}, {strings.Repeat("a", 129)}} {
		_, err := requestOf(http.Header{"Idempotency-Key": bad})
		require.True(t, errs.Is(err, "invalid_request"), bad)
	}
}

func TestRefusal(t *testing.T) {
	for is, code := range map[error]string{keeper.ErrOldKey: "old_key_closed", keeper.ErrBehind: "policy_behind", keeper.ErrNoEpoch: "policy_not_ready",
		keeper.ErrRequest: "idempotency_conflict", keeper.ErrNoNumber: "epoch_too_high"} {
		require.True(t, errs.Is(refusal(fmt.Errorf("%w: more", is)), code), code)
	}
	// Whoever cannot open the old key has to be told the way out.
	require.Contains(t, errs.New("old_key_closed").Message, "reason lost")
	other := errors.New("another")
	require.Equal(t, other, refusal(other))
}

func TestBegin_BeforeTheKeyIsOpen(t *testing.T) {
	_, err := new(Keys).Begin(t.Context(), "usr_one", "a", Act{Reason: "changed"})
	require.True(t, errs.Is(err, "policy_not_ready"))
	require.Nil(t, new(Keys).Reader())
	require.NoError(t, new(Keys).Pass(t.Context()))
}
