package head

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

// The migration is the SQL that the keeper gives, so a change of the keeper's tables is seen here.
func TestMigration_IsThatOfTheKeeper(t *testing.T) {
	want, err := keeper.Tables(Prefix)
	require.NoError(t, err)
	got, err := os.ReadFile("../../migrations/0002_signing_key.sql")
	require.NoError(t, err)
	require.Equal(t, want, string(got))
}
