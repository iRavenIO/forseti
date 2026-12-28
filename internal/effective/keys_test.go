package effective

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

func TestIssuer(t *testing.T) {
	for _, base := range []string{"https://odin.test", "https://odin.test/"} {
		require.Equal(t, "https://odin.test/forseti", issuer(base))
	}
}

func TestKeys_BeforeTheyAreOpen(t *testing.T) {
	for _, handler := range []func(*keeper.Keeper) httpx.HandlerFunc{(*keeper.Keeper).Keys, (*keeper.Keeper).Epochs} {
		w := httptest.NewRecorder()
		httpx.Handle(new(Keys).with(handler)).ServeHTTP(w, httptest.NewRequest("GET", "/forseti/.well-known/jwks.json", nil))
		require.Equal(t, 503, w.Code)
		require.Contains(t, w.Body.String(), `"policy_not_ready"`)
		require.Empty(t, w.Header().Get("Cache-Control"))
	}
}
