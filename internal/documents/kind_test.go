package documents

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/text/unicode/norm"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/errs"
)

const head = "schema: 1\nkind: Policy\nid: acme\nversion: "

func vectors(t *testing.T, name string, to any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, to))
}

// faults are what a refused document is told, and require that it was refused.
func faults(t *testing.T, err error) []domain.Fault {
	t.Helper()
	var e *errs.Error
	require.True(t, errors.As(err, &e), "%v", err)
	require.Equal(t, "policy_invalid", e.Code)
	require.Equal(t, 422, e.Status)
	return e.Details["faults"].([]domain.Fault)
}

func TestRead_TheVectorsOfTheLibrary(t *testing.T) {
	var file struct {
		Cases []struct {
			Name   string  `json:"name"`
			Text   string  `json:"text"`
			Base64 *string `json:"base64"`
			FillTo int     `json:"fill_to"`
			Answer struct {
				Valid    bool     `json:"valid"`
				SHA384   string   `json:"sha384"`
				Keys     []string `json:"keys"`
				Step     string   `json:"step"`
				Warnings []string `json:"warnings"`
				Policy   struct {
					ID      string `json:"id"`
					Version int64  `json:"version"`
				} `json:"policy"`
			} `json:"answer"`
		} `json:"cases"`
	}
	vectors(t, "documents.json", &file)
	ran := 0
	for _, c := range file.Cases {
		if c.FillTo != 0 {
			continue // The limit of the library is far above the one of Forseti, which the routes keep.
		}
		ran++
		t.Run(c.Name, func(t *testing.T) {
			b := []byte(c.Text)
			if c.Base64 != nil {
				var err error
				b, err = base64.StdEncoding.DecodeString(*c.Base64)
				require.NoError(t, err)
			}
			v, err := read(b)
			keys := map[string]bool{}
			if !c.Answer.Valid {
				for _, f := range faults(t, err) {
					keys[norm.NFC.String(f.Key)] = true
					require.NotEmpty(t, f.Reason)
				}
				for _, key := range c.Answer.Keys {
					require.Contains(t, keys, norm.NFC.String(key))
				}
				var e *errs.Error
				require.True(t, errors.As(err, &e))
				require.Equal(t, c.Answer.Step, e.Details["step"])
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.Answer.SHA384, v.SHA384)
			require.Equal(t, c.Answer.Policy.ID, v.ID)
			require.Equal(t, c.Answer.Policy.Version, v.Version)
			require.Equal(t, b, v.Bytes)
			for _, w := range v.Warnings {
				keys[norm.NFC.String(w.Key)] = true
			}
			for _, key := range c.Answer.Warnings {
				require.Contains(t, keys, norm.NFC.String(key))
			}
		})
	}
	require.Equal(t, 137, ran)
}

func TestRead_AnUnknownKeyIsNamedWithItsLine(t *testing.T) {
	_, err := read([]byte(head + "1\nforce:\n  run:\n    no_such_key: 1\n"))
	require.Equal(t, 7, faults(t, err)[0].Line)
	require.Equal(t, "force.run.no_such_key", faults(t, err)[0].Key)
}

// Above 2^53 two versions can be read as one number, and a number too large for the program has no order.
func TestRead_AVersionThatIsNotExactIsRefused(t *testing.T) {
	v, err := read([]byte(head + "9007199254740991\n"))
	require.NoError(t, err)
	require.EqualValues(t, mostVersion, v.Version)
	for _, version := range []string{"9007199254740992", "9007199254740993", "9223372036854775808", "18446744073709551616", "1e300"} {
		_, err := read([]byte(head + version + "\n"))
		found := faults(t, err)
		require.Equal(t, "version", found[0].Key, version)
		require.Equal(t, 4, found[0].Line, version)
	}
}

// A document can have a fault for each of many lines, each with a long key.
func TestRead_WhatIsToldOfTheFaultsIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(head + "1\nforce:\n  run:\n")
	for i := range 200 {
		fmt.Fprintf(&b, "    k%d%s: 1\n", i, strings.Repeat("k", 900))
	}
	_, err := read([]byte(b.String()))
	found := faults(t, err)
	require.NotEmpty(t, found)
	var e *errs.Error
	require.True(t, errors.As(err, &e))
	told, jsonErr := json.Marshal(e.Details)
	require.NoError(t, jsonErr)
	require.Less(t, len(told), 2*mostTold)
	require.Equal(t, 200-len(found), e.Details["more"])
	require.Less(t, len(found[0].Key), 310)
}

func TestRead_WarningsThatAreLeftOutAreCounted(t *testing.T) {
	v, err := read([]byte(head + "1\nallow:\n  run.vm.cpus: [" + strings.Repeat("x,", 599) + "x]\n  run.vm.memory: [last]\n"))
	require.NoError(t, err)
	last := len(v.Warnings) - 1
	require.Equal(t, fmt.Sprintf("%d more warnings are left out", 601-last), v.Warnings[last].Reason)
	require.Empty(t, v.Warnings[last].Key)
	b, err := json.Marshal(v.Warnings)
	require.NoError(t, err)
	require.Less(t, len(b), 2*mostTold)
}

func TestKeyTable_IsThatOfTheVectors(t *testing.T) {
	var want struct {
		Keys []map[string]any `json:"keys"`
	}
	vectors(t, "keys.json", &want)
	b, err := json.Marshal(keyTable())
	require.NoError(t, err)
	var got []map[string]any
	require.NoError(t, json.Unmarshal(b, &got))
	require.ElementsMatch(t, want.Keys, got)
}

func TestNamed(t *testing.T) {
	header := func(pairs ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(pairs); i += 2 {
			h.Add(pairs[i], pairs[i+1])
		}
		return h
	}
	for _, c := range []struct {
		h    http.Header
		want int64
	}{{header("If-None-Match", "*"), 0}, {header("If-Match", `"7"`), 7}, {header("If-Match", `W/"7"`), 7}} {
		got, err := named(c.h)
		require.NoError(t, err)
		require.Equal(t, c.want, got)
	}
	for _, h := range []http.Header{header(), header("If-Match", "*"), header("If-Match", "7"), header("If-Match", `"0"`), header("If-Match", `"-1"`),
		header("If-Match", `"07"`), header("If-Match", `"+7"`), header("If-Match", `"7", "8"`), header("If-Match", `"7"`, "If-Match", `"8"`),
		header("If-Match", `"99999999999999999999"`), header("If-None-Match", `"7"`), header("If-Match", `"7"`, "If-None-Match", "*")} {
		_, err := named(h)
		require.True(t, errs.Is(err, "version_required"), "%v", h)
	}
}
