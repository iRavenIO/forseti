package effective

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
)

// callers opens the route to a signed-in user, and to another application and to a key only with the scope. The rule takes
// no key that names no user.
var callers = authz.Rule{AllowUser: true, UserScope: "forseti.effective"}

// perMinute is how often one user may ask, whatever credentials the calls have.
const perMinute = 60

// groupsOf gives the groups of the caller, sorted. The token of another application says it when the user is in none; when it
// says nothing, nobody knows, and that is a refusal. In a token of the platform's own, and in the records that a key is read
// from, Heimdall leaves the groups out when there are none.
func groupsOf(c credential.Caller) ([]string, error) {
	if c.User == "" || c.Kind != credential.Key && c.Kind != credential.User || c.App && c.Groups == nil {
		return nil, errs.New("forbidden")
	}
	groups := slices.Clone(c.Groups)
	slices.Sort(groups)
	return append([]string{}, slices.Compact(groups)...), nil
}

// count refuses a user who asks too often. A key that acts for many has a count for each of them.
func (a *Answers) count(ctx context.Context, user string) error {
	now := a.Clock.Now().Unix()
	n, err := a.Cache.Incr(ctx, cache.Key("forseti", "rate", "effective", user, strconv.FormatInt(now/60, 10)), 2*time.Minute)
	if err == nil && n > perMinute {
		err = errs.New("rate_limited", map[string]any{"retry_after": int(60 - now%60)})
	}
	return err
}
