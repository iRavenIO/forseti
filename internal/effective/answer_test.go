package effective

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

func layerOf(scope, id string, version int64, more string) domain.Layer {
	b := fmt.Appendf(nil, "schema: 1\nkind: Policy\nid: %s\nversion: %d\n%s", id, version, more)
	sum := sha512.Sum384(b)
	return domain.Layer{Scope: scope, ID: id, Version: version, SHA384: hex.EncodeToString(sum[:]), Bytes: b}
}

type body struct {
	Groups []string
	Layers []struct {
		Source, ID string
		When       json.RawMessage
	}
	Merged json.RawMessage
	Blocks json.RawMessage
}

func bodyOf(t *testing.T, groups []string, layers ...domain.Layer) (out body) {
	t.Helper()
	b, err := new(Answers).body(groups, layers)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &out))
	return out
}

const always = `{"all":[{"fact":"place","is":"cluster"}]}`

func TestBody_ABlockComesAfterItsBaseAndIsNotMerged(t *testing.T) {
	base := layerOf("installation", "acme", 3, "allow: { run.vm.cpus: { max: 8 } }\n")
	block := layerOf("installation", "acme-night", 3, "allow: { run.vm.cpus: { max: 2 } }\n")
	block.When = []byte(always)
	group := layerOf("grp_a", "red", 1, "force: { run: { vm: { cpus: 4 } } }\n")
	got := bodyOf(t, []string{"grp_a", "grp_b"}, base, group)
	require.JSONEq(t, `[]`, string(got.Blocks))
	require.JSONEq(t, `{"force":{"run":{"vm":{"cpus":4}}},"defaults":{},"limits":[{"key":"run.vm.cpus","max":8}]}`, string(got.Merged))

	// The forced 4 and the 2 of the block cannot hold together, although the bases can.
	_, err := new(Answers).body([]string{"grp_a"}, []domain.Layer{base, block, group})
	require.True(t, errs.Is(err, "policy_conflict"), err)

	alone := bodyOf(t, []string{}, base)
	with := bodyOf(t, []string{}, base, block)
	require.Equal(t, string(alone.Merged), string(with.Merged))
	require.Len(t, with.Layers, 2)
	require.Equal(t, "acme-night", with.Layers[1].ID)
	require.JSONEq(t, always, string(with.Layers[1].When))
	require.JSONEq(t, `[{"id":"acme-night","source":"forseti:installation","when":`+always+`}]`, string(with.Blocks))
}

func TestBody_EachFormOfALimit(t *testing.T) {
	got := bodyOf(t, []string{}, layerOf("installation", "acme", 1,
		"allow: { run.vm.cpus: { min: 2, max: 8 }, run.network.mode: [allowlist], access.kinds: [] }\n"))
	var merged struct{ Limits []json.RawMessage }
	require.NoError(t, json.Unmarshal(got.Merged, &merged))
	var all []string
	for _, l := range merged.Limits {
		all = append(all, string(l))
	}
	require.ElementsMatch(t, []string{`{"key":"run.vm.cpus","min":2,"max":8}`, `{"key":"run.network.mode","values":["allowlist"]}`,
		`{"key":"access.kinds","patterns":[]}`}, all)
}

func TestBody_WhatDoesNotFitIsAnError(t *testing.T) {
	good := layerOf("installation", "acme", 3, "")
	for name, change := range map[string]func(*domain.Layer){
		"no bytes":        func(l *domain.Layer) { l.Bytes = nil },
		"another id":      func(l *domain.Layer) { l.ID = "other" },
		"another version": func(l *domain.Layer) { l.Version = 4 },
		"another digest":  func(l *domain.Layer) { l.SHA384 = layerOf("installation", "acme", 4, "").SHA384 },
		"no policy":       func(l *domain.Layer) { *l = layerOf("installation", "acme", 3, "unknown: 1\n") },
	} {
		a := new(Answers)
		// A document that was read before is judged again.
		_, err := a.body([]string{}, []domain.Layer{good})
		require.NoError(t, err)
		wrong := good
		change(&wrong)
		_, err = a.body([]string{}, []domain.Layer{wrong})
		require.Error(t, err, name)
	}
}

func TestConflict_NamesTheKeyAndBothDocuments(t *testing.T) {
	_, err := new(Answers).body([]string{"grp_a"}, []domain.Layer{
		layerOf("installation", "acme", 3, "force: { run: { network: { mode: allowlist } } }\n"),
		layerOf("grp_a", "red", 7, "force: { run: { network: { mode: agent-mcp } } }\n")})
	var refused *errs.Error
	require.ErrorAs(t, err, &refused)
	require.Equal(t, "policy_conflict", refused.Code)
	b, err := json.Marshal(refused.Details)
	require.NoError(t, err)
	require.JSONEq(t, `{"key":"run.network.mode","more":0,"documents":[{"scope":"installation","id":"acme","version":3},{"scope":"grp_a","id":"red","version":7}]}`, string(b))
}

func TestParsed_DoesNotGrowWithoutEnd(t *testing.T) {
	var p parsed
	for i := range 2 * mostParsed {
		_, err := p.read(layerOf("installation", "acme", int64(i+1), ""))
		require.NoError(t, err)
		require.LessOrEqual(t, len(p.all), mostParsed)
	}
}

func TestGroupsOf(t *testing.T) {
	for _, one := range []struct {
		c    credential.Caller
		want []string
	}{
		{credential.Caller{Kind: "user", User: "u", Groups: []string{"grp_b", "grp_a", "grp_b"}}, []string{"grp_a", "grp_b"}},
		{credential.Caller{Kind: "user", User: "u"}, []string{}},
		{credential.Caller{Kind: "user", User: "u", App: true, Groups: []string{}}, []string{}},
		{credential.Caller{Kind: "key", User: "u"}, []string{}},
		{credential.Caller{Kind: "user", User: "u", App: true}, nil},
		{credential.Caller{Kind: "key"}, nil},
		{credential.Caller{Kind: "user"}, nil},
		{credential.Caller{Kind: "internal", User: "u"}, nil},
		{credential.Caller{}, nil},
	} {
		got, err := groupsOf(one.c)
		require.Equal(t, one.want, got, one.c)
		require.Equal(t, one.want == nil, errs.Is(err, "forbidden"), one.c)
	}
}

func TestUnsigned(t *testing.T) {
	for is, code := range map[error]string{keeper.ErrBehind: "policy_behind", keeper.ErrHead: "policy_behind", keeper.ErrNoEpoch: "policy_behind",
		keeper.ErrKeyClosed: "policy_not_ready"} {
		require.True(t, errs.Is(unsigned(fmt.Errorf("%w: more", is)), code), code)
	}
	other := errors.New("another")
	require.Equal(t, other, unsigned(other))
}
