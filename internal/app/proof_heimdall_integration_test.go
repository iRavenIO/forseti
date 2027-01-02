//go:build integration && proof

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/install"
	"github.com/iRavenIO/odin/pkg/testkit"
)

// installation is the program heimdall and the service effective behind one address, as a proxy puts them there.
type installation struct {
	base     string
	api      *api
	password string
}

// said is the answer of a route of Heimdall.
type said struct {
	t    *testing.T
	body map[string]any
	// to is where the browser is sent.
	to url.Values
}

func (s said) text(field string) string {
	s.t.Helper()
	out, ok := s.body[field].(string)
	require.True(s.t, ok, field)
	return out
}

// browser keeps the cookies of one person. Heimdall gives them for https, and this address is http.
type browser struct {
	in      *installation
	from    string
	cookies map[string]string
}

func (in *installation) browser() *browser { return &browser{in, address(), map[string]string{}} }

func (b *browser) send(t *testing.T, r *http.Request, status int) said {
	t.Helper()
	r.Header.Set("Origin", b.in.base)
	r.Header.Set("X-Forwarded-For", b.from)
	for name, value := range b.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	res, err := http.DefaultTransport.RoundTrip(r)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	for _, c := range res.Cookies() {
		b.cookies[c.Name] = c.Value
	}
	raw, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	// The answer can hold a token, so a failure says the status and the code alone.
	out := said{t: t}
	_ = json.Unmarshal(raw, &out.body)
	require.Equal(t, status, res.StatusCode, "%s %s: %v", r.Method, r.URL.Path, out.body["error"])
	if to, err := res.Location(); err == nil {
		out.to = to.Query()
	}
	return out
}

func (b *browser) post(t *testing.T, path, token string, status int, body map[string]any) said {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	r, err := http.NewRequestWithContext(t.Context(), "POST", b.in.base+"/heimdall/v1/"+path, bytes.NewReader(raw))
	require.NoError(t, err)
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return b.send(t, r, status)
}

// signIn gives the token of the platform's own page.
func (in *installation) signIn(t *testing.T, email string) string {
	t.Helper()
	b := in.browser()
	start := b.post(t, "signin/start", "", 200, map[string]any{"client_id": "cli_draupnir"})
	of := map[string]any{"transaction": start.text("transaction"), "transaction_secret": start.text("transaction_secret")}
	with := map[string]any{"email": email, "password": in.password}
	for k, v := range of {
		with[k] = v
	}
	require.Equal(t, "ready", b.post(t, "signin/password", "", 200, with).text("state"))
	return b.post(t, "signin/finish", "", 200, of).text("access_token")
}

// through signs a person in to another application, with the page of consent, and gives the token of the application.
func (in *installation) through(t *testing.T, client, email, scopes string) string {
	t.Helper()
	const callback, verifier, challenge = "https://app.test/cb", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	b := in.browser()
	r, err := http.NewRequestWithContext(t.Context(), "GET", in.base+"/heimdall/authorize?"+url.Values{"client_id": {client},
		"redirect_uri": {callback}, "response_type": {"code"}, "scope": {scopes}, "state": {"s"}, "code_challenge_method": {"S256"},
		"code_challenge": {challenge}}.Encode(), nil)
	require.NoError(t, err)
	transaction := b.send(t, r, 302).to.Get("txn")
	require.NotEmpty(t, transaction)
	b.post(t, "signin/password", "", 200, map[string]any{"transaction": transaction, "email": email, "password": in.password})
	require.Equal(t, "ready", b.post(t, "signin/consent", "", 200, map[string]any{"transaction": transaction, "allow": true}).text("state"))
	back, err := url.Parse(b.post(t, "signin/finish", "", 200, map[string]any{"transaction": transaction}).text("redirect_to"))
	require.NoError(t, err)
	r, err = http.NewRequestWithContext(t.Context(), "POST", in.base+"/heimdall/token", strings.NewReader(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {client}, "redirect_uri": {callback}, "code": {back.Query().Get("code")},
		"code_verifier": {verifier}}.Encode()))
	require.NoError(t, err)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return in.browser().send(t, r, 200).text("access_token")
}

// frontOf is a proxy. serviceOf names the service for the parts of a path, and put gives a service its address, or takes it away.
func frontOf(t *testing.T, serviceOf func(parts []string) string) (base string, put func(service, address string)) {
	t.Helper()
	var behind sync.Map
	front := httptest.NewServer(&httputil.ReverseProxy{ErrorLog: log.New(io.Discard, "", 0), Rewrite: func(r *httputil.ProxyRequest) {
		if to, found := behind.Load(serviceOf(strings.SplitN(r.In.URL.Path, "/", 5))); found {
			r.SetURL(to.(*url.URL))
		}
		r.Out.Host = r.In.Host
		r.Out.Header["X-Forwarded-For"] = r.In.Header["X-Forwarded-For"]
	}})
	t.Cleanup(front.Close)
	return front.URL, func(service, address string) {
		t.Helper()
		if address == "" {
			behind.Delete(service)
			return
		}
		u, err := url.Parse(address)
		require.NoError(t, err)
		behind.Store(service, u)
	}
}

// installed starts Heimdall and makes its first owner.
func installed(t *testing.T, a *api) (in *installation, owner string) {
	t.Helper()
	front, put := frontOf(t, func(parts []string) string {
		switch {
		case parts[1] == "forseti":
			return answering
		case len(parts) > 3 && parts[3] == "keys":
			return "keys"
		case len(parts) > 3 && slices.Contains([]string{"clients", "groups", "users"}, parts[3]):
			return "members"
		}
		return "auth"
	})
	in = &installation{base: front, password: ids.New("pass")}

	entry, code := cache.Key("odin", "install"), ids.New("code")
	keepEntry(t, a.cache, entry)
	setEntry(t, a.cache, entry, install.Published{State: install.State{Form: install.Form, State: install.Fresh, Tenant: a.stack.Tenant},
		SetupCodeHash: install.HashSetupCode(code)})
	run := a.runHeimdall(t, in.base)
	for _, service := range []string{"auth", "members", "keys"} {
		put(service, run(service).base)
	}
	here := *a
	here.issuer = &testkit.Issuer{Base: in.base}
	in.api = here.serveEffective(t)
	put(answering, in.api.base)

	email := "owner@proof.test"
	made := in.browser().post(t, "install/first-owner", "", 201, map[string]any{"setup_code": code, "email": email, "password": in.password, "display_name": "Owner"})
	a.forget(t, made.text("user"))
	// Odin says so after the first owner.
	setEntry(t, a.cache, entry, install.Published{State: install.State{Form: install.Form, State: install.Installed, Version: "0.0.0", Tenant: a.stack.Tenant}})
	return in, in.signIn(t, email)
}

// forget removes the records of a user at the end.
func (a *api) forget(t *testing.T, user string) {
	t.Cleanup(func() {
		for _, key := range []string{testkit.UserEntry(user), cache.Key("heimdall", "mail", user)} {
			require.NoError(t, a.cache.Del(context.Background(), key))
		}
	})
}

// Everything that signs in here is made by the program heimdall: the users, the groups, the application and the keys.
func TestProof_WithARunningHeimdall(t *testing.T) {
	a := serveDocuments(t)
	a.env = append(a.env, behindProxy)
	in, owner := installed(t, a)
	desk := in.browser()
	group := func(name string) string {
		t.Helper()
		return desk.post(t, "groups", owner, 201, map[string]any{"name": name}).text("id")
	}
	person := func(name string, groups ...string) (id, email string) {
		t.Helper()
		email = name + "@proof.test"
		id = desk.post(t, "users", owner, 201, map[string]any{"email": email, "display_name": name, "email_verified": true,
			"password": in.password, "groups": append([]string{}, groups...)}).text("id")
		a.forget(t, id)
		return id, email
	}
	application := func(scopes ...string) string {
		t.Helper()
		return desk.post(t, "clients", owner, 201, map[string]any{"name": "App", "kind": "public", "redirect_uris": []string{"https://app.test/cb"},
			"scopes": scopes}).text("id")
	}
	key := func(path, token string, scopes ...string) string {
		t.Helper()
		secret := desk.post(t, path, token, 201, map[string]any{"name": "k", "scopes": scopes}).text("secret")
		t.Cleanup(func() { require.NoError(t, a.cache.Del(context.Background(), testkit.KeyEntry(secret))) })
		return secret
	}
	one, two := group("one"), group("two")
	ann, annAt := person("ann", one, two)
	bob, bobAt := person("bob")

	s := &stage{a, in.api, a.token(t, "admin"), ""}
	s.save(t, theDocument, 0, text(1, "allow: { run.vm.cpus: { max: 8 } }\n"))
	s.save(t, placeOfGroup(one), 0, named("one", "1", max2))
	s.save(t, placeOfGroup(two), 0, named("two", "1", "allow: { run.maxMinutes: { max: 30 } }\n"))

	both := []string{one, two}
	at := func(user, token string, groups []string, more ...string) *client {
		t.Helper()
		return s.placeAt(t, in.base, user, token, in.api.base, groups, more...)
	}
	annToken := in.signIn(t, annAt)
	c := at(ann, annToken, both)
	c.do(t, "fetch", "3 layers")
	c.do(t, "ask run.vm.cpus 4", "refused: ", "one version 1")
	c.do(t, "ask run.maxMinutes 60", "refused: ", "two version 1")
	holds("heimdall: a user in two groups")

	c = at(bob, in.signIn(t, bobAt), nil)
	c.do(t, "fetch", "1 layers")
	c.do(t, "ask run.vm.cpus 4", "allowed: ")
	holds("heimdall: a user in no group")

	with, without := application("openid", "forseti.effective"), application("openid")
	at(ann, in.through(t, with, annAt, "openid forseti.effective"), both).do(t, "fetch", "3 layers")
	at(bob, in.through(t, with, bobAt, "openid forseti.effective"), nil).do(t, "fetch", "1 layers")
	holds("heimdall: another application with the scope")
	at(ann, in.through(t, without, annAt, "openid"), both).do(t, "fetch", "refused: 403 forbidden")
	holds("heimdall: another application without the scope")

	at(ann, key("me/keys", annToken, "forseti.effective"), both).do(t, "fetch", "3 layers")
	holds("heimdall: a key of a user")
	acting := key("keys", owner, "forseti.effective", "act_for_user")
	at(ann, acting, both, "-names", ann).do(t, "fetch", "3 layers")
	at(bob, acting, nil, "-names", bob).do(t, "fetch", "1 layers")
	at(ann, acting, both).do(t, "fetch", "refused: 403 forbidden")
	holds("heimdall: a key that names a user")
}
