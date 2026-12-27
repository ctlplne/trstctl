// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	recordPollInterval = 2 * time.Second
	// A resolver that was asked too early repeats its "no", so it is first
	// asked when a hosted DNS service has had the time to publish.
	resolverFirstAsk   = time.Minute
	resolverAskAgain   = 30 * time.Second
	maxRecordRepublish = 3
)

// RecordWait waits until a TXT value can be seen where a certificate authority
// will look for it.
type RecordWait struct {
	// DNS asks the name servers of the zone. Nil asks only Views.
	DNS *AuthoritativeDNS
	// Views are the resolvers asked when no name server can be asked directly.
	Views []Resolver
	Name  string
	Value string
	// Budget is how long the wait may take.
	Budget time.Duration
	// Interval spaces the questions; zero uses two seconds.
	Interval time.Duration
	// Republish writes the value again after it disappeared, which happens
	// when somebody else writes the same record set anew.
	Republish func(context.Context) error
}

// RecordSeen is how a wait ended.
type RecordSeen struct {
	Seen bool
	// Where says what was asked, for a person.
	Where string
}

func (w RecordWait) interval() time.Duration {
	if w.Interval > 0 {
		return w.Interval
	}
	return recordPollInterval
}

// Wait returns when the value is seen, or when the budget is used up. Only a
// canceled context or a failed Republish is an error.
func (w RecordWait) Wait(ctx context.Context) (RecordSeen, error) {
	deadline := time.Now().Add(w.Budget)
	if w.DNS == nil {
		return w.askViews(ctx, deadline, 0, w.interval(), "the validation resolver")
	}
	look, endLook := w.lookContext(ctx, deadline)
	zone, err := w.DNS.locate(look, w.Name)
	endLook()
	if ctx.Err() != nil {
		return RecordSeen{}, ctx.Err()
	}
	if err == nil {
		seen, reached, err := w.askNameServers(ctx, deadline, zone)
		if err != nil || reached {
			return seen, err
		}
	}
	where := "the system resolver"
	if w.DNS.Resolver != "" {
		where = "the resolver " + w.DNS.Resolver
	}
	if zone.apex != "" {
		where += " (" + zone.describe() + " did not answer a direct question)"
	}
	if w.DNS.authoritative(ctx, zone.apex) {
		return w.askViews(ctx, deadline, 0, w.interval(), where)
	}
	return w.askViews(ctx, deadline, resolverFirstAsk, resolverAskAgain, where)
}

// askViews polls the resolver views, first after the given delay. A "no" is
// never final before the deadline.
func (w RecordWait) askViews(ctx context.Context, deadline time.Time, first, every time.Duration, where string) (RecordSeen, error) {
	result := RecordSeen{Where: where}
	if len(w.Views) == 0 {
		result.Seen = true
		return result, nil
	}
	pause := min(first, time.Until(deadline))
	for {
		if err := pauseFor(ctx, pause); err != nil {
			return result, err
		}
		if (&PropagationChecker{Resolvers: w.Views}).allVisible(ctx, w.Name, w.Value) {
			result.Seen = true
			return result, nil
		}
		left := time.Until(deadline)
		if left <= 0 {
			return result, ctx.Err()
		}
		pause = min(every, left)
	}
}

// lookContext ends one look at the name servers when the budget ends, however
// many servers and addresses the zone has. A look that starts late still has
// time for two questions.
func (w RecordWait) lookContext(ctx context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	if least := time.Now().Add(2 * w.DNS.timeout()); least.After(deadline) {
		deadline = least
	}
	return context.WithDeadline(ctx, deadline)
}

// askNameServers polls the servers of the zone. reached is false when none of
// them could be asked at all. A server that never answers does not hold the
// wait up; one that answered without the value has to show it.
func (w RecordWait) askNameServers(ctx context.Context, deadline time.Time, zone recordZone) (RecordSeen, bool, error) {
	heard, shows := map[string]bool{}, map[string]bool{}
	hops, republished := 0, 0
	own := zone.apex
	for {
		look, endLook := w.lookContext(ctx, deadline)
		answers := w.DNS.askAll(look, zone)
		next, moved := movedTo(look, w.DNS, zone, answers)
		endLook()
		if ctx.Err() != nil {
			return RecordSeen{}, true, ctx.Err()
		}
		if moved && hops < maxDelegationHops {
			zone, hops = next, hops+1
			clear(heard)
			clear(shows)
			continue
		}
		gone := false
		for i, answer := range answers {
			if !answer.heard {
				continue
			}
			server := zone.servers[i].name
			has := slices.Contains(answer.values, w.Value)
			gone = gone || shows[server] && !has
			heard[server], shows[server] = true, has
		}
		if len(heard) == 0 {
			return RecordSeen{}, false, nil
		}
		result := RecordSeen{Where: zone.describe()}
		if !dns.IsSubDomain(own, zone.apex) {
			// An alias led out of the order's zone. Who serves that zone is not for
			// whoever asked for the order to learn.
			result.Where = "the name servers of the zone that " + strings.TrimSuffix(w.Name, ".") + " is an alias for"
		}
		if !slices.ContainsFunc(zone.servers, func(s nameServer) bool { return heard[s.name] && !shows[s.name] }) {
			result.Seen = true
			return result, true, nil
		}
		if gone && w.Republish != nil && republished < maxRecordRepublish {
			republished++
			if err := w.Republish(ctx); err != nil {
				return result, true, err
			}
		}
		left := time.Until(deadline)
		if left <= 0 {
			return result, true, nil
		}
		if err := pauseFor(ctx, min(w.interval(), left)); err != nil {
			return result, true, err
		}
	}
}

// movedTo follows an alias or a delegation that a name server pointed at.
func movedTo(ctx context.Context, lookup *AuthoritativeDNS, zone recordZone, answers []serverAnswer) (recordZone, bool) {
	for _, answer := range answers {
		if answer.cut != nil {
			return *answer.cut, true
		}
		if answer.cname != "" && !strings.EqualFold(answer.cname, zone.name) {
			next, err := lookup.locate(ctx, answer.cname)
			if err == nil {
				return next, true
			}
		}
	}
	return zone, false
}

func pauseFor(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
