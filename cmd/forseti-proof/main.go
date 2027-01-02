// Command forseti-proof is a small place, as a service on a cluster or an app on a device is one. It asks Forseti for the
// answer of one person, checks it, merges it with the documents that the place and the person hold, and says whether a value
// is allowed. It is a tool of the proof (make proof) and no part of Forseti.
//
// It reads one command from each line of its input, and ends each reply with a line that holds only a dot:
//
//	state          ask Odin whether there is a policy service
//	fetch          ask Forseti for a new answer
//	wait           ask with envelope.Follow until there is another answer
//	take FILE      open an answer as if Forseti had sent it
//	ask KEY VALUE  say whether the person may set a key to a value
//	now TIME       what the clock shows from now on, as RFC 3339
//	labels [A,B]   the labels of the repository; without a word nobody knows them
//
// The token stands in the environment: FORSETI_PROOF_TOKEN.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/instance"
	"github.com/iRavenIO/odin/pkg/signed"
)

// place is what a place keeps between two questions.
type place struct {
	base, at, from, tenant, person, kind string
	groups                               []string
	onDevice                             bool
	dir, token, names                    string
	now                                  func() time.Time
	labels                               []string
	record                               cache.Client
	client                               *http.Client
	keys                                 *signed.KeySets
	marks                                signed.Marks
	// site is the document of the place itself, and own that of the person.
	site, own *policy.Policy
	tag       string
	// state is what Odin said last. A place that did not ask takes it that there is a policy service.
	state envelope.State
	out   io.Writer
}

func main() {
	p := &place{state: envelope.StateOn, now: time.Now, out: os.Stdout, token: os.Getenv("FORSETI_PROOF_TOKEN")}
	if err := p.start(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		if err := p.do(context.Background(), lines.Text()); err != nil {
			p.say("refused: %v", err)
		}
		p.say(".")
	}
}

func (p *place) say(format string, args ...any) { _, _ = fmt.Fprintf(p.out, format+"\n", args...) }

func (p *place) start(args []string) error {
	f := flag.NewFlagSet("forseti-proof", flag.ContinueOnError)
	f.StringVar(&p.base, "base", "", "the address of Odin, which the answer names")
	f.StringVar(&p.at, "at", "", "where Forseti answers, when that is another address")
	f.StringVar(&p.from, "from", "", "the network address of the place, as a proxy says it")
	f.StringVar(&p.tenant, "tenant", "", "the id of the installation")
	f.StringVar(&p.person, "person", "", "the id of the person")
	f.StringVar(&p.kind, "kind", "run", "the kind of policy")
	f.StringVar(&p.dir, "dir", "", "where the place keeps its answer")
	f.StringVar(&p.names, "names", "", "the user that the key acts for")
	f.BoolVar(&p.onDevice, "device", false, "is a program on a device")
	groups := f.String("groups", "", "the groups of the person, with commas")
	site := f.String("site", "", "the file with the document of the place")
	own := f.String("own", "", "the file with the document of the person")
	err := f.Parse(args)
	if err != nil {
		return err
	}
	if *groups != "" {
		p.groups = strings.Split(*groups, ",")
	}
	if p.site, err = document(*site); err != nil {
		return err
	}
	if p.own, err = document(*own); err != nil {
		return err
	}
	p.client = &http.Client{}
	if p.at != "" {
		u, err := url.Parse(p.at)
		if err != nil {
			return err
		}
		p.client.Transport = elsewhere{u.Host, p.from}
	}
	p.keys = signed.NewKeySets(p.client, func() time.Time { return p.now() })
	if p.onDevice {
		p.marks, err = signed.NewFileMarks(p.dir)
		return err
	}
	name, err := instance.Parse(os.Getenv("ODIN_NAME"))
	if err != nil {
		return err
	}
	p.record, err = cache.Open(os.Getenv("ODIN_CACHE_URL"), name)
	return err
}

// document reads a file, and gives nil when none is named.
func document(name string) (*policy.Policy, error) {
	if name == "" {
		return nil, nil
	}
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return policy.Read(b)
}

// elsewhere sends each request to the one address where the services of the proof listen, as the proxy in front of them does.
type elsewhere struct{ host, from string }

func (e elsewhere) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Host = e.host
	r.Header.Set("X-Forwarded-For", e.from)
	return http.DefaultTransport.RoundTrip(r)
}

func (p *place) do(ctx context.Context, line string) error {
	command, rest, _ := strings.Cut(line, " ")
	switch command {
	case "state":
		return p.askState(ctx)
	case "fetch":
		return p.fetch(ctx)
	case "wait":
		return p.wait(ctx)
	case "take":
		b, err := os.ReadFile(rest)
		if err != nil {
			return err
		}
		return p.take(ctx, b)
	case "ask":
		key, value, _ := strings.Cut(rest, " ")
		return p.ask(ctx, key, value)
	case "now":
		now, err := time.Parse(time.RFC3339, rest)
		p.now = func() time.Time { return now }
		return err
	case "labels":
		p.labels = nil
		if rest != "" {
			p.labels = strings.Split(rest, ",")
		}
		return nil
	}
	return errors.New("there is no such command")
}

// askState asks Odin. A device that had a policy tells the person once that the server has none any more.
func (p *place) askState(ctx context.Context) error {
	told := filepath.Join(p.dir, "gone")
	s := envelope.Service{Base: p.base, HTTP: p.client}
	if p.onDevice {
		s.Held = &envelope.HeldBefore{Marks: p.marks, Person: p.person, Kind: p.kind, Gone: func(context.Context) error {
			if _, err := os.Stat(told); err == nil {
				return nil
			}
			p.say("this server no longer has a policy service")
			return os.WriteFile(told, []byte(p.now().UTC().Format(time.RFC3339)+"\n"), 0o600)
		}}
	}
	var err error
	p.state, err = envelope.Enabled(ctx, s)
	p.say("policy service: %s", p.state)
	if p.state == envelope.StateOn {
		if err := os.Remove(told); !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return err
}

func (p *place) expect(ctx context.Context) envelope.Expect {
	x := envelope.Expect{Base: p.base, Tenant: p.tenant, Person: p.person, Kind: p.kind, Now: p.now(), Keys: p.keys.Key,
		Own: envelope.OwnDocuments(), Read: read}
	if p.site != nil {
		x.Own = envelope.OwnDocuments(envelope.Document{ID: p.site.ID(), SHA384: p.site.SHA384()})
	}
	if p.onDevice {
		x.OnDevice = &envelope.Device{Marks: p.marks, Epochs: signed.ReadEpochs(p.client),
			ClockJumped: func(clock, document time.Time) { p.say("the clock %s is before the answer of %s", clock, document) }}
		return x
	}
	// A record that is absent or cannot be read stays empty, and the package refuses then.
	record, _, err := p.record.Get(ctx, cache.Key("forseti", "live", p.kind))
	if err != nil {
		record = ""
	}
	x.OnCluster = &envelope.Cluster{Record: []byte(record), Groups: envelope.InGroups(p.groups...)}
	return x
}

func read(b []byte) (string, int64, error) {
	p, err := policy.Read(b)
	if err != nil {
		return "", 0, err
	}
	return p.ID(), p.Version(), nil
}

func (p *place) request(ctx context.Context, h http.Header) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(p.base, "/")+"/forseti/v1/effective/"+p.kind, nil)
	if err != nil {
		return nil, err
	}
	r.Header = h
	r.Header.Set("Authorization", "Bearer "+p.token)
	if p.names != "" {
		r.Header.Set("odin-user", p.names)
	}
	return p.client.Do(r)
}

func (p *place) fetch(ctx context.Context) error {
	r, err := p.request(ctx, http.Header{})
	if err != nil {
		return errors.New("no answer came")
	}
	defer func() { _ = r.Body.Close() }()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return errors.New("no answer came")
	}
	if r.StatusCode != http.StatusOK {
		var refusal struct {
			Error struct {
				Code    string
				Details json.RawMessage
			}
		}
		if err := json.Unmarshal(b, &refusal); err != nil {
			return fmt.Errorf("the service answered %d", r.StatusCode)
		}
		return fmt.Errorf("%d %s %s", r.StatusCode, refusal.Error.Code, refusal.Error.Details)
	}
	if err := p.take(ctx, b); err != nil {
		return err
	}
	p.tag = r.Header.Get("ETag")
	return nil
}

func (p *place) wait(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	asked := 0
	var taken error
	p.say("waits")
	err := envelope.Follow(ctx, envelope.Client{
		Tag: p.tag,
		Do: func(ctx context.Context, h http.Header) (*http.Response, error) {
			asked++
			return p.request(ctx, h)
		},
		Take: func(ctx context.Context, document []byte) error {
			taken = p.take(ctx, document)
			cancel()
			return taken
		},
		Renew: func(context.Context) error { return errors.New("the proof has no other credential") },
	})
	if !errors.Is(err, context.Canceled) {
		return err
	}
	p.say("requests: %d", asked)
	return taken
}

// take checks an answer, and keeps it when it is good.
func (p *place) take(ctx context.Context, document []byte) error {
	opened, err := envelope.Open(ctx, document, p.expect(ctx))
	if err != nil {
		return err
	}
	p.say("opened: epoch %d, seq %d, %d layers", opened.Epoch, opened.Seq, len(opened.Layers))
	if p.onDevice {
		return nil
	}
	name := p.held()
	if err := os.WriteFile(name+".new", document, 0o600); err != nil {
		return err
	}
	return os.Rename(name+".new", name)
}

func (p *place) held() string { return filepath.Join(p.dir, "answer.json") }

// answer gives what the place holds, checked for this moment.
func (p *place) answer(ctx context.Context) (envelope.Opened, error) {
	switch p.state {
	case envelope.StateOff:
		// The documents of the place and of the person hold alone.
		return envelope.Opened{}, nil
	case envelope.StateUnknown:
		return envelope.Opened{}, errors.New("nobody knows whether there is a policy service")
	}
	if p.onDevice {
		return envelope.Held(ctx, p.expect(ctx))
	}
	document, err := os.ReadFile(p.held())
	if errors.Is(err, os.ErrNotExist) {
		return envelope.Opened{}, signed.NothingHeld
	}
	if err != nil {
		return envelope.Opened{}, err
	}
	return envelope.Open(ctx, document, p.expect(ctx))
}

// ask decides about one value, with what the place holds and knows now. It needs Forseti for nothing.
func (p *place) ask(ctx context.Context, name, text string) error {
	opened, err := p.answer(ctx)
	if err != nil {
		return err
	}
	if !opened.ExpiredSince.IsZero() {
		p.say("expired since %s", opened.ExpiredSince.UTC().Format(time.RFC3339))
	}
	at := envelope.AtCluster
	if p.onDevice {
		at = envelope.AtDevice
	}
	facts := []envelope.Fact{envelope.Clock(p.now())}
	if p.labels != nil {
		facts = append(facts, envelope.Known(envelope.FromForge, "repo.labels", p.labels))
	}
	var layers []policy.Layer
	for _, l := range envelope.Applying(opened.Layers, at, facts) {
		doc, err := policy.Read(l.Bytes)
		if err != nil {
			return err
		}
		p.say("layer: %s %s version %d %s %s", l.Source, l.ID, l.Version, l.SHA384, l.Why)
		layers = append(layers, policy.Layer{Source: l.Source, Policy: doc})
	}
	// The layers of the answer come first and as not sent. Only what the person brings is sent.
	if p.site != nil {
		layers = append(layers, policy.Layer{Source: "place", Policy: p.site})
	}
	if p.own != nil {
		layers = append(layers, policy.Layer{Source: "person", Policy: p.own, Sent: true})
	}
	merged, err := policy.MergeLayers(layers...)
	var conflict *policy.ConflictError
	if errors.As(err, &conflict) {
		first := conflict.Conflicts[0]
		return fmt.Errorf("%w: %s between %s and %s", envelope.Conflict, first.Path, first.Between[0].Policy.ID(), first.Between[1].Policy.ID())
	}
	if err != nil {
		return err
	}
	value, err := policy.ReadSettings([]byte("value: " + text + "\n"))
	if err != nil {
		return err
	}
	key := policy.KeyPath(strings.Split(name, ".")...)
	if err := merged.MaySet(key, value.Get("value")); err != nil {
		for _, l := range layers {
			if l.Policy.MaySet(key, value.Get("value")) != nil {
				p.say("rule: %s in %s version %d of %s", name, l.Policy.ID(), l.Policy.Version(), l.Source)
			}
		}
		return err
	}
	p.say("allowed: %s %s", name, text)
	return nil
}
