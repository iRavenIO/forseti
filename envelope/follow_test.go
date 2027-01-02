package envelope_test

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/envelope"
)

// server is what a client meets. Each step says how the next request goes. After the last one the test ends.
type server struct {
	now    time.Time
	cancel context.CancelFunc
	steps  []reply
	asked  []string // Prefer and If-None-Match of each request
	slept  []time.Duration
	taken  []string
	renews int
}

type reply struct {
	takes   time.Duration
	status  int // 0 cuts the request
	applied bool
	tag     string
}

func (s *server) client(random func() float64) envelope.Client {
	return envelope.Client{
		Do: func(_ context.Context, h http.Header) (*http.Response, error) {
			s.asked = append(s.asked, h.Get("Prefer")+" "+h.Get("If-None-Match"))
			now := s.steps[0]
			if s.steps = s.steps[1:]; len(s.steps) == 0 {
				s.cancel()
			}
			s.now = s.now.Add(now.takes)
			if now.status == 0 {
				return nil, errors.New("cut")
			}
			r := &http.Response{StatusCode: now.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("answer " + now.tag))}
			if now.applied {
				r.Header.Set("Preference-Applied", "wait")
			}
			r.Header.Set("ETag", now.tag)
			return r, nil
		},
		Take:  func(_ context.Context, b []byte) error { s.taken = append(s.taken, string(b)); return nil },
		Renew: func(context.Context) error { s.renews++; return nil },
		Now:   func() time.Time { return s.now },
		Sleep: func(_ context.Context, d time.Duration) error {
			s.slept, s.now = append(s.slept, d), s.now.Add(d)
			return nil
		},
		Random: random,
	}
}

func follow(t *testing.T, random func() float64, steps ...reply) *server {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	s := &server{now: time.Unix(1_800_000_000, 0), cancel: cancel, steps: steps}
	require.ErrorIs(t, envelope.Follow(ctx, s.client(random)), context.Canceled)
	return s
}

func half() float64 { return 0.5 }

func TestFollow_AsksAgainAfterAChangeAndAfterTheWait(t *testing.T) {
	s := follow(t, half, reply{0, 200, false, `"a"`}, reply{25 * time.Second, 304, true, `"a"`}, reply{3 * time.Second, 200, true, `"b"`},
		reply{2 * time.Second, 412, true, ""}, reply{25 * time.Second, 304, true, ""})
	require.Equal(t, []string{"wait=25 ", `wait=25 "a"`, `wait=25 "a"`, `wait=25 "b"`, `wait=25 "b"`}, s.asked)
	require.Equal(t, []string{`answer "a"`, `answer "b"`}, s.taken)
	require.Equal(t, 1, s.renews)
	require.Empty(t, s.slept)
}

func TestFollow_WaitsARandomTime(t *testing.T) {
	for name, one := range map[string]reply{
		"after a cut":                     {20 * time.Second, 0, false, ""},
		"after an error":                  {20 * time.Second, 503, false, ""},
		"after a shutdown ended the wait": {4 * time.Second, 304, true, ""},
	} {
		s := follow(t, half, one, reply{25 * time.Second, 304, true, ""})
		require.Equal(t, []time.Duration{5 * time.Second}, s.slept, name)
	}
	// A new credential is got each time, and the second refusal in a row brings a pause.
	s := follow(t, half, reply{2 * time.Second, 412, true, ""}, reply{2 * time.Second, 412, true, ""}, reply{2 * time.Second, 412, true, ""})
	require.Equal(t, 3, s.renews)
	require.Len(t, s.slept, 2)
}

func TestFollow_AsksEachMinuteWhereNoRequestCanWait(t *testing.T) {
	for name, one := range map[string]reply{"cut": {0, 0, false, ""}, "at once": {0, 304, false, ""}} {
		s := follow(t, half, one, one, one, one, one)
		require.Equal(t, []string{"wait=25 ", "wait=25 ", "wait=25 ", " ", " "}, s.asked, name)
		require.Equal(t, []time.Duration{5 * time.Second, 5 * time.Second, time.Minute, time.Minute, time.Minute}, s.slept, name)
	}
	// One that waited in between begins the count anew.
	quick, long := reply{0, 304, false, ""}, reply{25 * time.Second, 304, true, ""}
	s := follow(t, half, quick, quick, long, quick, quick)
	require.NotContains(t, s.asked, " ")
}

func TestFollow_AfterARestartNotAllComeBackAtOnce(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	times := map[time.Duration]bool{}
	for range 100 {
		s := follow(t, r.Float64, reply{7 * time.Second, 304, true, ""}, reply{25 * time.Second, 304, true, ""})
		require.Len(t, s.slept, 1)
		require.Less(t, s.slept[0], 10*time.Second)
		times[s.slept[0]] = true
	}
	require.Greater(t, len(times), 90)
}
