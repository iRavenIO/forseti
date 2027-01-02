package app

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/rq"
)

func TestReadBoot(t *testing.T) {
	env := map[string]string{"ODIN_NAME": "north", "ODIN_BASE_URL": "https://odin.test", "ODIN_TENANT_ID": "tnt_one",
		"ODIN_FORSETI_DB_URL": "http://db", "ODIN_CACHE_URL": "redis://cache", "ODIN_QUEUE_URL": "nats://queue",
		"ODIN_KEYSERVICE_URL": "http://keys", "ODIN_KEYSERVICE_ROLE": "forseti"}
	get := func(name string) string { return env[name] }
	b, err := readBoot(get)
	require.NoError(t, err)
	require.Equal(t, "http://db", b.dbURL)
	require.Equal(t, ":8080", b.httpAddr)
	for name, was := range env {
		delete(env, name)
		_, err := readBoot(get)
		require.ErrorContains(t, err, name)
		env[name] = was
	}
	env["ODIN_TENANT_ID"] = "a/b"
	_, err = readBoot(get)
	require.ErrorContains(t, err, "ODIN_TENANT_ID")
}

func TestOpenHeads_AFailureIsNotReadyAndIsTriedAgain(t *testing.T) {
	for _, service := range Services {
		db, err := rq.Open("http://127.0.0.1:1")
		require.NoError(t, err)
		p := &program{service: service, db: db}
		require.False(t, p.openHeads(t.Context()))
		require.False(t, p.openHeads(t.Context()))
	}
}
