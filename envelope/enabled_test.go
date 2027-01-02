package envelope

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/signed"
)

func TestEnabled_OnlyOdinSaysOff(t *testing.T) {
	var status int
	var body string
	var asked []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /odin/v1/products", func(w http.ResponseWriter, r *http.Request) {
		require.Empty(t, r.Header.Get("Authorization"))
		if status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("GET /elsewhere", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"forseti":{"enabled":false}}`)) })
	// Forseti itself is away, which says nothing.
	mux.HandleFunc("/forseti/", func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	})
	web := httptest.NewServer(mux)
	defer web.Close()

	for name, c := range map[string]struct {
		status int
		body   string
		want   State
	}{
		"true":              {200, `{"forseti":{"enabled":true},"brokkr":{"enabled":false}}`, StateOn},
		"false":             {200, `{"forseti":{"enabled":false}}`, StateOff},
		"not JSON":          {200, `<html>sign in to this network</html>`, StateUnknown},
		"empty":             {200, ``, StateUnknown},
		"no forseti":        {200, `{"brokkr":{"enabled":false}}`, StateUnknown},
		"null":              {200, `{"forseti":null}`, StateUnknown},
		"no value":          {200, `{"forseti":{}}`, StateUnknown},
		"a null value":      {200, `{"forseti":{"enabled":null}}`, StateUnknown},
		"a text":            {200, `{"forseti":{"enabled":"false"}}`, StateUnknown},
		"said twice":        {200, `{"forseti":{"enabled":true},"forseti":{"enabled":false}}`, StateUnknown},
		"more than one":     {200, `{"forseti":{"enabled":false}}{}`, StateUnknown},
		"too long":          {200, `{"forseti":{"enabled":false}}` + strings.Repeat(" ", productsMost), StateUnknown},
		"500":               {500, `{"forseti":{"enabled":false}}`, StateUnknown},
		"404":               {404, `{"forseti":{"enabled":false}}`, StateUnknown},
		"sent to elsewhere": {302, ``, StateUnknown},
	} {
		status, body = c.status, c.body
		got, err := Enabled(t.Context(), Service{Base: web.URL + "/"})
		require.Equal(t, c.want, got, name)
		require.Equal(t, c.want == StateUnknown, err != nil, name)
	}
	require.Empty(t, asked)

	web.Close()
	got, err := Enabled(t.Context(), Service{Base: web.URL})
	require.Equal(t, StateUnknown, got)
	require.Error(t, err)
	for _, base := range []string{"", "odin.test", "http://odin.test", "https://a:b@odin.test", "https://odin.test?x"} {
		got, err := Enabled(t.Context(), Service{Base: base})
		require.Equal(t, StateUnknown, got, base)
		require.Error(t, err, base)
	}
	require.Equal(t, []string{"unknown", "on", "off"}, []string{State(0).String(), StateOn.String(), StateOff.String()})
}

type brokenMarks struct{ signed.Marks }

func (brokenMarks) Load(context.Context, signed.Place) (*signed.Mark, error) {
	return nil, errors.New("broken")
}

func TestEnabled_ADeviceThatHadAPolicyTellsThePerson(t *testing.T) {
	enabled := "false"
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"forseti":{"enabled":` + enabled + `}}`))
	}))
	defer web.Close()
	marks, err := signed.NewFileMarks(t.TempDir())
	require.NoError(t, err)
	told := 0
	var fails error
	held := HeldBefore{Marks: marks, Person: "usr_a", Kind: "run", Gone: func(context.Context) error { told++; return fails }}
	ask := func(h HeldBefore) State {
		t.Helper()
		got, err := Enabled(t.Context(), Service{Base: web.URL, Held: &h})
		require.Equal(t, got == StateUnknown, err != nil)
		return got
	}
	require.Equal(t, StateOff, ask(held))
	require.Zero(t, told, "the device never had a policy")

	place := signed.Place{Issuer: web.URL + "/forseti", Name: "run", Person: "usr_a"}
	done, err := marks.Save(t.Context(), signed.Mark{Place: place, V: 1, Tenant: "tnt_a", Revision: 1, Epoch: 1})
	require.NoError(t, err)
	require.True(t, done)
	require.Equal(t, StateOff, ask(held))
	require.Equal(t, 1, told)
	fails = errors.New("no screen")
	require.Equal(t, StateUnknown, ask(held))
	enabled = "true"
	require.Equal(t, StateOn, ask(held))
	require.Equal(t, 2, told)

	enabled, fails = "false", nil
	other := held
	other.Marks = brokenMarks{}
	require.Equal(t, StateUnknown, ask(other))
	other = held
	other.Gone = nil
	require.Equal(t, StateUnknown, ask(other))
	_, err = marks.Forget(t.Context(), place.Issuer)
	require.NoError(t, err)
	require.Equal(t, StateOff, ask(held))
	require.Equal(t, 2, told)
}
