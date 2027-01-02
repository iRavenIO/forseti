package envelope

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

const (
	// quick is the time in which an answer came at once.
	quick = time.Second
	// mostQuick is how many such answers in a row say that nothing on the way lets a request wait.
	mostQuick = 3
	// withoutWait is how often Follow asks then.
	withoutWait = time.Minute
	// apart is the longest random time before a client asks again after a cut, so that not all come back in one moment.
	apart = 10 * time.Second
)

// Client is what Follow needs of a place.
type Client struct {
	// Do sends GET to the route of the answer with these headers and the credential that holds now. It gives the request at
	// least ten seconds more than Wait.
	Do func(ctx context.Context, h http.Header) (*http.Response, error)
	// Take gets each new answer, to open and keep it. After an error the answer counts as not received.
	Take func(ctx context.Context, document []byte) error
	// Renew gets a new credential, because the groups of the person changed.
	Renew func(ctx context.Context) error
	// Tag is the ETag of the answer that the place holds, and empty without one.
	Tag string
	// Wait is how long the server may hold a request. It is 25 seconds when it is 0.
	Wait time.Duration

	// Now, Sleep and Random are for tests, and nil otherwise. Random gives a number from 0 up to 1.
	Now    func() time.Time
	Sleep  func(ctx context.Context, d time.Duration) error
	Random func() float64
}

// Follow keeps the answer of a place current, and gives a tightened rule to it in seconds. It asks again and again, and the
// server holds each request until something changed. It gives no reason to doubt the answer that the place holds: when nothing
// is reached that one stays, by the rules of Held. Follow ends with ctx only, and gives its error.
func Follow(ctx context.Context, c Client) error {
	if c.Do == nil || c.Take == nil || c.Renew == nil {
		return errors.New("envelope: Follow needs Do, Take and Renew")
	}
	if c.Wait <= 0 {
		c.Wait = 25 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Sleep == nil {
		c.Sleep = sleep
	}
	if c.Random == nil {
		c.Random = rand.Float64
	}
	wait, atOnce, renewed := max(c.Wait.Truncate(time.Second), time.Second), 0, false
	for ctx.Err() == nil {
		began := c.Now()
		status, held, err := c.ask(ctx, wait)
		took := c.Now().Sub(began)
		if held || took >= quick {
			atOnce = 0
		} else {
			atOnce++
		}
		if atOnce >= mostQuick {
			wait = 0
		}
		again := err != nil || status == http.StatusNotModified && took < wait
		if err == nil && status == http.StatusPreconditionFailed {
			// When the new credential is refused in the same way, there is a pause before the next one.
			again = c.Renew(ctx) != nil || renewed
			renewed = true
		} else {
			renewed = false
		}
		switch {
		case wait == 0:
			err = c.Sleep(ctx, withoutWait)
		case again:
			err = c.Sleep(ctx, time.Duration(c.Random()*float64(apart)))
		default:
			err = nil
		}
		if err != nil && ctx.Err() == nil {
			return err
		}
	}
	return ctx.Err()
}

// ask makes one request. held says that the server let it wait. Every status but the three that Follow knows is an error.
func (c *Client) ask(ctx context.Context, wait time.Duration) (status int, held bool, err error) {
	h := http.Header{}
	if c.Tag != "" {
		h.Set("If-None-Match", c.Tag)
	}
	if wait > 0 {
		h.Set("Prefer", "wait="+strconv.Itoa(int(wait/time.Second)))
	}
	r, err := c.Do(ctx, h)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = r.Body.Close() }()
	held = r.Header.Get("Preference-Applied") != ""
	switch r.StatusCode {
	case http.StatusNotModified, http.StatusPreconditionFailed:
	case http.StatusOK:
		document, err := io.ReadAll(r.Body)
		if err == nil {
			err = c.Take(ctx, document)
		}
		if err != nil {
			return 0, held, err
		}
		c.Tag = r.Header.Get("ETag")
	default:
		return 0, held, fmt.Errorf("envelope: the server answered %d", r.StatusCode)
	}
	return r.StatusCode, held, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
