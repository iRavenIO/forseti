//go:build integration && proof

package app

import (
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/rq"
)

// Only Odin says that there is no policy service. Whoever blocks an address does not.
func TestProof_OffIsReadAndNeverGuessed(t *testing.T) {
	s := play(t)
	s.save(t, theDocument, 0, text(1, max2))
	var asked atomic.Int64
	front, put := frontOf(t, func(parts []string) string {
		if parts[1] == "forseti" {
			asked.Add(1)
			return answering
		}
		return "odin"
	})
	run := s.documents.odin(t, s.documents.issuer)
	// Odin publishes the state of the installation when it starts, and no service answers before the setup is finished.
	_, err := s.documents.db.Exec(t.Context(), rq.Stmt{SQL: "INSERT INTO odin_install (tenant_id, id, state, setup_code_hash, version, created_at, updated_at) " +
		"VALUES (?, 1, 'installed', NULL, '0.0.0', 1, 1)", Args: []any{s.documents.stack.Tenant}})
	require.NoError(t, err)
	own := write(t, named("mine", "1", "allow: { run.maxMinutes: { max: 30 } }\n"))
	at := func(more ...string) *client {
		t.Helper()
		id, token := s.person(t)
		return s.placeOf(t, id, token, front, nil, append(more, "-own", own)...)
	}

	odin, ended := run(`{"odin.forseti.enabled": true}`)
	put("odin", "http://"+odin.public)
	put(answering, s.effective.base)
	cluster, device := at(), at("-device")
	// Odin is ready when its route answers. Until then the state is unknown, as it has to be.
	s.documents.until(t, "odin answers", func() bool {
		got, err := (&api{base: front}).ask("GET", "/odin/v1/products", "", "")
		return err == nil && got.status == 200
	})
	for _, c := range []*client{cluster, device} {
		c.do(t, "state", "policy service: on")
		c.do(t, "fetch", "opened: ")
		c.do(t, "ask run.vm.cpus 4", "refused: ", "acme version 1")
	}
	holds("odin says on")

	put(answering, "")
	empty := at()
	for _, c := range []*client{cluster, device, empty} {
		c.do(t, "state", "policy service: on")
		c.do(t, "fetch", "refused: ")
	}
	cluster.do(t, "ask run.vm.cpus 2", "allowed: ")
	device.do(t, "ask run.vm.cpus 4", "refused: ", "acme version 1")
	empty.do(t, "ask run.vm.cpus 2", "refused: signed_nothing_held")
	holds("odin says on, and forseti does not answer")

	require.NoError(t, odin.cmd.Process.Signal(syscall.SIGTERM))
	<-ended
	for _, c := range []*client{cluster, device, empty} {
		c.do(t, "state", "policy service: unknown", "refused: ")
		c.do(t, "ask run.vm.cpus 2", "refused: nobody knows")
	}
	holds("odin does not answer")

	odin, _ = run(`{"odin.forseti.enabled": false}`)
	put("odin", "http://"+odin.public)
	asked.Store(0)
	s.documents.until(t, "odin says off", func() bool {
		got, err := (&api{base: front}).ask("GET", "/odin/v1/products", "", "")
		return err == nil && got.status == 200
	})
	fresh := at("-device")
	for _, c := range []*client{fresh, empty} {
		require.NotContains(t, c.do(t, "state", "policy service: off"), "no longer")
		c.do(t, "ask run.vm.cpus 4", "allowed: ")
		c.do(t, "ask run.maxMinutes 60", "refused: ", "mine version 1 of person")
	}
	require.Zero(t, asked.Load(), "no route of Forseti is needed")
	holds("odin says off")
	device.do(t, "state", "this server no longer has a policy service", "policy service: off")
	require.NotContains(t, device.do(t, "state", "policy service: off"), "no longer")
	holds("odin says off to a device that had a policy, which tells the person once")
}
