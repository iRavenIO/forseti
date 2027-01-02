//go:build integration

package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/effective"
	"github.com/iRavenIO/forseti/internal/ledger/ledgertest"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/sealer"
	"github.com/iRavenIO/odin/pkg/signed"
)

const (
	jwks   = "/forseti/.well-known/jwks.json"
	epochs = "/forseti/.well-known/epochs"
)

var headKey = cache.Key("forseti", "live", "run")

// published reads both routes without a credential and gives the id of the one key.
func (s *setup) published(t *testing.T, r *running) (kid, all string) {
	t.Helper()
	status, keys := call(t, http.MethodGet, "http://"+r.public+jwks, "", "")
	require.Equal(t, 200, status, string(keys))
	require.NotContains(t, string(keys), `"d"`)
	var set struct{ Keys []signed.JWK }
	require.NoError(t, json.Unmarshal(keys, &set))
	require.Len(t, set.Keys, 1)
	public, err := set.Keys[0].Key()
	require.NoError(t, err)
	kid, err = signed.Thumbprint(public)
	require.NoError(t, err)
	require.Equal(t, kid, set.Keys[0].Kid)

	status, statements := call(t, http.MethodGet, "http://"+r.public+epochs, "", "")
	require.Equal(t, 200, status, string(statements))
	var list struct{ Statements []json.RawMessage }
	require.NoError(t, json.Unmarshal(statements, &list))
	require.Len(t, list.Statements, 1)
	var statement struct{ Payload string }
	require.NoError(t, json.Unmarshal(list.Statements[0], &statement))
	payload, err := base64.RawURLEncoding.DecodeString(statement.Payload)
	require.NoError(t, err)
	var says struct{ Iss, Tid, Kid string }
	require.NoError(t, json.Unmarshal(payload, &says))
	require.Equal(t, kid, says.Kid)
	require.Equal(t, strings.TrimRight(s.stack.Var("ODIN_BASE_URL"), "/")+"/forseti", says.Iss)
	require.Equal(t, s.stack.Tenant, says.Tid)
	return kid, string(keys) + string(statements)
}

// sealer is the key service with the rights of one service.
func (s *setup) sealer(t *testing.T, service string) *sealer.Sealer {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(s.stack.KeyServiceTokenFile()))
	token := s.stack.Var("DEV_FORSETI_" + strings.ToUpper(service) + "_TOKEN_FILE")
	keys, err := sealer.OpenWithTokenFile(s.stack.Var("ODIN_KEYSERVICE_URL"), filepath.Join(repository, token), s.stack.Name())
	require.NoError(t, err)
	return keys
}

// head reads the published head of the runs.
func (s *setup) head(t *testing.T) (h signed.Head, record string) {
	t.Helper()
	record, found, err := s.stack.Cache().Get(t.Context(), headKey)
	require.NoError(t, err)
	require.True(t, found)
	h, err = signed.ReadHead([]byte(record))
	require.NoError(t, err)
	return h, record
}

func TestKeys_TwoCopiesMakeOneAndARestartMakesNone(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	// A slash at the end of the base address does not come into what is signed.
	env := append(s.as(answering), "ODIN_BASE_URL="+strings.TrimRight(s.stack.Var("ODIN_BASE_URL"), "/")+"/")
	one, two := start(t, s.program, answering, env), start(t, s.program, answering, env)
	one.ready(t)
	two.ready(t)
	kid, all := s.published(t, one)
	_, other := s.published(t, two)
	require.Equal(t, all, other)
	require.Equal(t, []string{kid + " live"}, s.read(t, "SELECT kid || ' ' || state FROM forseti_signing_key"))
	id := s.read(t, "SELECT id FROM forseti_signing_key")[0]
	require.True(t, ids.Valid(id, "fsk"), id)
	require.Equal(t, []string{"first"}, s.read(t, "SELECT reason FROM forseti_epoch"))
	one.stop(t)
	two.stop(t)

	again := start(t, s.program, answering, s.as(answering))
	again.ready(t)
	_, other = s.published(t, again)
	require.Equal(t, all, other)
	require.Len(t, s.read(t, "SELECT kid FROM forseti_signing_key"), 1)
	again.stop(t)
	require.NotContains(t, again.log.String(), "signed.key_not_opened")
}

func TestKeys_TheHeadIsThereAfterTheStart(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	// Before the first key there is no epoch, so the service of the documents has no head to write. It is ready all the same.
	r := start(t, s.program, keeping, s.as(keeping))
	r.ready(t)
	r.stop(t)
	_, found, err := s.stack.Cache().Get(t.Context(), headKey)
	require.NoError(t, err)
	require.False(t, found)
	require.Empty(t, s.read(t, "SELECT kid FROM forseti_signing_key"))

	r = start(t, s.program, answering, s.as(answering))
	r.ready(t)
	kid, _ := s.published(t, r)
	r.stop(t)
	h, record := s.head(t)
	require.Equal(t, signed.Head{Epoch: 1, Seq: 0, Kid: kid}, h)
	require.Contains(t, record, `"installation":null`)

	// Either service writes it, and both write the same.
	for _, service := range Services {
		require.NoError(t, s.stack.Cache().Del(t.Context(), headKey))
		r := start(t, s.program, service, s.as(service))
		r.ready(t)
		r.stop(t)
		_, again := s.head(t)
		require.Equal(t, record, again, service)
	}
}

func TestKeys_OnlyOneServiceCanOpenThem(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	r := start(t, s.program, answering, s.as(answering))
	r.ready(t)
	_, all := s.published(t, r)
	r.stop(t)

	var id, sealed string
	require.NoError(t, s.db.QueryOne(t.Context(), rq.Strong, rq.Stmt{SQL: "SELECT id, sealed_private FROM forseti_signing_key"}, &id, &sealed))
	try := func(service string) error {
		_, err := s.sealer(t, service).Open(t.Context(), effective.SealKey, sealed, "forseti_signing_key/"+id+"/sealed_private")
		return err
	}
	require.NoError(t, try(answering))
	require.ErrorIs(t, try(keeping), sealer.ErrRefused)

	// With the token of the documents the key service refuses to open the key. The copy starts and still tells of it.
	r = start(t, s.program, answering, s.as(keeping))
	r.ready(t)
	_, still := s.published(t, r)
	require.Equal(t, all, still)
	status, _ := call(t, http.MethodGet, "http://"+r.internal+"/healthz", "", "")
	require.Equal(t, 200, status)
	r.stop(t)
	require.Contains(t, r.log.String(), "signed.key_not_opened")
}

func TestKeys_AFailedFirstOpenIsTriedAgain(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	p := &program{service: answering, told: &ledgertest.Book{}, db: s.db, cache: s.stack.Cache(), sealer: s.sealer(t, keeping), clock: clock.System{},
		boot: boot{baseURL: s.stack.Var("ODIN_BASE_URL"), tenant: s.stack.Tenant}}
	p.connect()
	// This token may not seal with the key, so none can be made.
	require.False(t, p.openHeads(t.Context()))
	require.Empty(t, s.read(t, "SELECT id FROM forseti_signing_key"))
	p.sealer = s.sealer(t, answering)
	require.True(t, p.openHeads(t.Context()))
	require.Len(t, s.read(t, "SELECT id FROM forseti_signing_key"), 1)
}
