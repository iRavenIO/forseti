package envelope

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/iRavenIO/odin/pkg/signed"
)

// State says whether an installation has Forseti. Its zero value is StateUnknown, and only StateOff means that there is no policy.
type State int

// The states. The package's documentation says what a place does in each.
const (
	StateUnknown State = iota
	StateOn
	StateOff
)

func (s State) String() string {
	switch s {
	case StateOn:
		return "on"
	case StateOff:
		return "off"
	}
	return "unknown"
}

const (
	productsWait = 5 * time.Second
	productsMost = 64 << 10
)

// Service is the policy service that Enabled is asked about.
type Service struct {
	// Base is the address of Odin.
	Base string
	// HTTP asks Odin, or a client of the package's own when it is nil. No redirect is followed.
	HTTP *http.Client
	// Held is for a device. A place that keeps no marks leaves it nil.
	Held *HeldBefore
}

// HeldBefore is how a device knows that the installation had Forseti before.
type HeldBefore struct {
	Marks        signed.Marks
	Person, Kind string
	// Gone is called when Odin says that Forseti is off and the device holds a mark of it. Odin's answer is not signed, so the
	// place tells the person that this server no longer has a policy service, and records it. Gone is called each time: the
	// place tells it once, and again only after Enabled gave StateOn in between. While Gone fails, the state is StateUnknown.
	Gone func(ctx context.Context) error
}

// Enabled asks Odin whether the installation has Forseti. It gives StateOff only when Odin says so. Everything that goes wrong is
// StateUnknown, with an error that says why: whoever can block the address of Odin or of Forseti must not remove the policy.
func Enabled(ctx context.Context, i Service) (State, error) {
	on, err := products(ctx, i)
	switch {
	case err != nil:
		return StateUnknown, fmt.Errorf("envelope: nobody knows whether there is a policy service: %w", err)
	case on:
		return StateOn, nil
	case i.Held == nil:
		return StateOff, nil
	}
	h := i.Held
	if h.Marks == nil || h.Person == "" || h.Kind == "" || h.Gone == nil {
		return StateUnknown, errors.New("envelope: the marks, the person, the kind and the way to tell the person are needed")
	}
	mark, err := h.Marks.Load(ctx, signed.Place{Issuer: strings.TrimSuffix(i.Base, "/") + "/forseti", Name: h.Kind, Person: h.Person})
	if err != nil {
		return StateUnknown, fmt.Errorf("%w: %w", signed.MarkUnavailable, err)
	}
	if mark != nil && !mark.Forgotten {
		if err := h.Gone(ctx); err != nil {
			return StateUnknown, fmt.Errorf("envelope: the person was not told that the policy service is gone: %w", err)
		}
	}
	return StateOff, nil
}

// products reads the public answer of Odin.
func products(ctx context.Context, i Service) (bool, error) {
	u, err := url.Parse(i.Base)
	if err != nil || u.Host == "" || u.User != nil || strings.ContainsAny(i.Base, "?#") {
		return false, errors.New("the base is not an address")
	}
	// The answer is not signed, so only TLS says who gave it.
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())) {
		return false, errors.New("the base is not https")
	}
	c := http.Client{}
	if i.HTTP != nil {
		c = *i.HTTP
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c.Timeout <= 0 || c.Timeout > productsWait {
		c.Timeout = productsWait
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(i.Base, "/")+"/odin/v1/products", nil)
	if err != nil {
		return false, err
	}
	res, err := c.Do(r)
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return false, fmt.Errorf("odin answered %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, productsMost+1))
	if err != nil {
		return false, err
	}
	var said struct {
		Forseti *struct {
			Enabled *bool `json:"enabled"`
		} `json:"forseti"`
	}
	if len(b) > productsMost || json.Unmarshal(b, &said) != nil || said.Forseti == nil || said.Forseti.Enabled == nil {
		return false, errors.New("the answer of odin does not say it")
	}
	return *said.Forseti.Enabled, nil
}
