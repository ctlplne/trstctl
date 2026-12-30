// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	acme "trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
)

// A certificate authority is asked to look for a validation record only once
// trstctl sees it where the authority will look.

const (
	// dns01BlindWait is how long orders wait for a DNS provider whose records
	// this installation cannot see, after a CA accepted one anyway.
	dns01BlindWait = 15 * time.Second
	// Orders at external CAs that may run at once for one authority and for one
	// organization, and how many of them work at any moment: each working one
	// holds a database session, of which there are few.
	externalCAOrdersPerAuthority = 8
	externalCAOrdersPerTenant    = 16
	externalCAWorkingDeliveries  = 4
	// dns01StopRemovalWait is how long a failed or stopped wait waits for the
	// removal of its record.
	dns01StopRemovalWait = 5 * time.Second
	// dns01AfterWait is the part of a delivery kept for asking the CA.
	dns01AfterWait = time.Minute
	// dns01RecordMargin is how much longer than its propagation budget a
	// record is kept at least.
	dns01RecordMargin = 10 * time.Minute
	// externalCAValidationDeliveryTimeout is how long one delivery to an
	// authority that validates by DNS may take: the longest propagation budget,
	// the longest vendor validation budget, and the calls around them.
	externalCAValidationDeliveryTimeout = 2*time.Hour + 15*time.Minute
)

// dns01KeptFor is how long a record of this provider may stand before trstctl
// removes it on its own.
func dns01KeptFor(config []byte) time.Duration {
	return max(dns01RecordKept, dns01PropagationBudget(store.ACMEDNS01ProviderConfig{Config: config})+dns01RecordMargin)
}

// validationLook is what one delivery could not see.
type validationLook struct {
	mu       sync.Mutex
	sentence string
	unseen   map[string]string // validated name → DNS provider entry
	gaveUp   func(context.Context, string) error
}

type validationLookKey struct{}

// watchValidation returns a context under which the propagation wait reports.
// gaveUp receives the sentence for a person as soon as a wait runs out.
func watchValidation(ctx context.Context, gaveUp func(context.Context, string) error) (context.Context, *validationLook) {
	look := &validationLook{unseen: map[string]string{}, gaveUp: gaveUp}
	return context.WithValue(ctx, validationLookKey{}, look), look
}

func (l *validationLook) said() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sentence
}

func validatedName(identifier string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(identifier), "*."), "."))
}

// blindEntry names a DNS provider entry as it is configured now.
func blindEntry(tenantID string, cfg store.ACMEDNS01ProviderConfig) string {
	return tenantID + "\x00" + cfg.ID + "\x00" + crypto.SHA256Hex([]byte(cfg.Zone+"\x00"+string(cfg.Config)))
}

// accepted remembers, after a CA accepted a record that was not seen here,
// that this installation cannot see that provider's records.
func (a *servedACMEDNS01Automation) accepted(ctx context.Context, identifier string) {
	look, _ := ctx.Value(validationLookKey{}).(*validationLook)
	if look == nil {
		return
	}
	look.mu.Lock()
	defer look.mu.Unlock()
	if entry, ok := look.unseen[validatedName(identifier)]; ok {
		a.blind.Store(entry, struct{}{})
	}
}

// publication is one published record that the CA has not been asked about.
type publication struct {
	tenantID, identifier, recordName, value string
	cfg                                     store.ACMEDNS01ProviderConfig
	standing                                bool // meant to stay, as dns-persist-01's is
}

// lookForRecord waits until p shows where the CA will look. republish writes
// the value again when somebody else's write removed it.
func (a *servedACMEDNS01Automation) lookForRecord(ctx context.Context, p publication, budget time.Duration, republish func(context.Context) error) (acme.RecordSeen, time.Duration, error) {
	if deadline, ok := ctx.Deadline(); ok {
		left := max(0, time.Until(deadline))
		budget = min(budget, left-min(left/4, dns01AfterWait))
	}
	started := time.Now()
	seen, err := acme.RecordWait{DNS: a.zonesFor(p.cfg), Views: a.txtResolvers, Name: p.recordName, Value: p.value,
		Budget: budget, Interval: a.propagationInterval, Republish: republish}.Wait(ctx)
	return seen, time.Since(started), err
}

// zonesFor looks up zones for one DNS provider entry: private name servers are
// asked only in the private networks that the entry is allowed to reach.
func (a *servedACMEDNS01Automation) zonesFor(cfg store.ACMEDNS01ProviderConfig) *acme.AuthoritativeDNS {
	if a.zones == nil || !cfg.AllowPrivateEndpoint {
		return a.zones
	}
	allowed, err := netsec.PrivateEgressWithinCeiling(cfg.PrivateEgressCIDRs, a.privateEgressCeiling)
	if err != nil {
		return a.zones // the operator narrowed the ceiling since
	}
	zones := *a.zones
	zones.AllowPrivate = append(slices.Clone(zones.AllowPrivate), allowed...)
	return &zones
}

// awaitRecord holds the order until the record can be seen, within the DNS
// provider's propagation budget. With the operator's own validation resolver a
// record never seen is an error, and the CA is not asked. Without one the CA's
// view decides: the CA is asked all the same and the order says what was not
// seen.
func (a *servedACMEDNS01Automation) awaitRecord(ctx context.Context, p publication, republish func(context.Context) error) error {
	budget := dns01PropagationBudget(p.cfg)
	entry := blindEntry(p.tenantID, p.cfg)
	if _, blind := a.blind.Load(entry); blind && !a.resolverNamed {
		budget = min(budget, dns01BlindWait)
	}
	seen, waited, err := a.lookForRecord(ctx, p, budget, republish)
	if err != nil {
		return fmt.Errorf("server: wait for the validation record %s: %w", p.recordName, err)
	}
	if seen.Seen {
		a.blind.Delete(entry)
		return nil
	}
	found := fmt.Sprintf("trstctl published %s, waited %d seconds and did not see it at %s.",
		p.recordName, int(waited.Round(time.Second)/time.Second), seen.Where)
	const fix = " If that shows an internal view of the zone, set protocols.acme_validation.resolver to a resolver that sees public names."
	if a.resolverNamed {
		// The removal is queued with the publish. Only after this error
		// returns does presentAndAwait ask for immediate cleanup.
		cleanup := ""
		if !p.standing {
			cleanup = " TXT removal was queued. Check DNS to confirm."
		}
		sentence := found + " The CA was not asked." + cleanup +
			" Raise propagation_timeout_seconds or check protocols.acme_validation.resolver."
		return ca.Answered(errors.New("server: "+sentence), sentence)
	}
	look, _ := ctx.Value(validationLookKey{}).(*validationLook)
	if look == nil {
		return nil
	}
	sentence := found + " The CA was asked all the same." + fix
	look.mu.Lock()
	look.sentence = sentence
	look.unseen[validatedName(p.identifier)] = entry
	look.mu.Unlock()
	if look.gaveUp != nil {
		return look.gaveUp(ctx, sentence)
	}
	return nil
}

// presentAndAwait publishes a challenge record and returns once the CA can be
// asked, with the retraction of everything that was published.
func (a *servedACMEDNS01Automation) presentAndAwait(ctx context.Context, p publication, domain string) (func(context.Context) error, error) {
	var retractions []func(context.Context) error
	present := func(ctx context.Context) error {
		retract, err := a.presentRecord(ctx, p.tenantID, p.cfg, domain, p.recordName, p.value)
		if err == nil {
			retractions = append(retractions, retract)
		}
		return err
	}
	remove := func(ctx context.Context) (err error) {
		for _, one := range retractions {
			err = errors.Join(err, one(ctx))
		}
		return err
	}
	// A removal is queued and due either way, so a stop waits only briefly.
	removeAtStop := func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dns01StopRemovalWait)
		defer cancel()
		return remove(ctx)
	}
	retract := func(ctx context.Context) error {
		ran := false
		err := orchestrator.WhileWaiting(ctx, func(context.Context) error {
			ran = true
			return remove(ctx)
		})
		if !ran {
			return removeAtStop(ctx)
		}
		return err
	}
	err := orchestrator.WhileNothingIsAsked(ctx, func(ctx context.Context) error {
		if err := present(ctx); err != nil {
			return err
		}
		err := a.awaitRecord(ctx, p, present)
		if err != nil {
			err = errors.Join(err, removeAtStop(ctx))
		}
		return err
	})
	if err == nil {
		// The tenant may have been sealed while the order waited. The CA is
		// then not asked; the order goes on later.
		if unavailable := tenantCryptoAvailable(ctx, a.crypto, a.kek, p.tenantID); unavailable != nil {
			err = errors.Join(orchestrator.ErrDeliveryStopped, unavailable, removeAtStop(ctx))
		}
	}
	if err != nil {
		return nil, err
	}
	return retract, nil
}
