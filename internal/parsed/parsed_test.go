package parsed

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/domain"
)

func TestDocuments_DoNotGrowWithoutEnd(t *testing.T) {
	var p Documents
	for i := range 2 * mostParsed {
		b := fmt.Appendf(nil, "schema: 1\nkind: Policy\nid: acme\nversion: %d\n", i+1)
		sum := sha512.Sum384(b)
		_, err := p.Read(domain.Layer{Scope: "installation", ID: "acme", Version: int64(i + 1), SHA384: hex.EncodeToString(sum[:]), Bytes: b})
		require.NoError(t, err)
		require.LessOrEqual(t, len(p.all), mostParsed)
	}
}
