// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const (
	// keyCompromiseNoticeWindow is how long after a revocation a sweep still tells
	// the people: a control plane that was off for a weekend catches up.
	keyCompromiseNoticeWindow = 72 * time.Hour
	keyCompromiseNoticeLimit  = 500
)

// runKeyCompromiseNoticesAt mails the person who answers for a certificate, and
// the deputy, once when the certificate is revoked for key compromise. The team
// hears of it as of any revocation.
func (s *Server) runKeyCompromiseNoticesAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.outbox == nil || s.notifications == nil {
		return 0, nil
	}
	resolver := s.notifications.ContactResolver(s.store)
	if !resolver.Mails() {
		return 0, nil
	}
	since := now.Add(-keyCompromiseNoticeWindow)
	tenants, err := s.store.TenantsWithKeyCompromise(ctx, since)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "key compromise notices")
		if err == nil && ready {
			var n int
			n, err = s.queueKeyCompromiseNotices(ctx, tenant, since, resolver)
			queued += n
			if err != nil {
				err = s.lifecycleTenantError("key compromise notices", tenant, err)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return queued, errors.Join(errs...)
}

func (s *Server) queueKeyCompromiseNotices(ctx context.Context, tenant string, since time.Time, resolver *notify.ExpiryOwners) (int, error) {
	certs, err := sweepPage(s, "key-compromises", tenant, keyCompromiseNoticeLimit,
		func(after *store.KeyCompromisePosition) ([]store.KeyCompromisedCertificate, error) {
			return s.store.UntoldKeyCompromises(ctx, tenant, since, after, keyCompromiseNoticeLimit)
		}, func(c store.KeyCompromisedCertificate) store.KeyCompromisePosition {
			return store.KeyCompromisePosition{RevokedAt: c.RevokedAt, CertificateID: c.ID}
		})
	if err != nil {
		return 0, err
	}
	queued := 0
	var failures store.RowFailures
	for _, cert := range certs {
		n, err := s.queueKeyCompromiseNotice(ctx, tenant, cert, resolver)
		if err != nil {
			if stop := failures.Keep(ctx, "certificate "+cert.ID, err); stop != nil {
				return queued, stop
			}
			continue
		}
		queued += n
	}
	return queued, failures.Err()
}

// queueKeyCompromiseNotice queues the messages about one certificate together,
// so that a certificate is told of completely or not yet. A certificate whose
// owner nobody can reach is told of once to those who watch.
func (s *Server) queueKeyCompromiseNotice(ctx context.Context, tenant string, cert store.KeyCompromisedCertificate, resolver *notify.ExpiryOwners) (int, error) {
	owner, err := s.store.GetOwner(ctx, tenant, cert.OwnerID)
	if err != nil && !store.IsNotFound(err) {
		return 0, err
	}
	queued := 0
	err = s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		queued = 0
		people, err := resolver.NamedPeopleTx(ctx, tx, tenant, owner)
		if err != nil {
			return err
		}
		// The person responsible and the deputy: the first two names of the
		// owner record that can be reached.
		for _, person := range people {
			if !person.Eligible() || queued == 2 {
				continue
			}
			key := store.KeyCompromiseNoticePrefix + cert.ID + ":" + person.PersonRef
			payload, err := json.Marshal(keyCompromiseNotice(tenant, key, cert, owner, person))
			if err != nil {
				return err
			}
			inserted, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenant, Destination: notify.DestinationOwnership,
				IdempotencyKey: key, EffectLane: notify.DestinationOwnership + ":" + key, Payload: payload})
			if err != nil {
				return err
			}
			if inserted {
				queued++
			}
		}
		if queued > 0 {
			return nil
		}
		reached := slices.ContainsFunc(people, func(person notify.NamedPerson) bool { return person.Eligible() })
		if reached {
			return nil // told before
		}
		key := store.KeyCompromiseNoticePrefix + cert.ID + ":watchers"
		payload, err := json.Marshal(unreachedKeyCompromiseNotice(tenant, key, cert, owner))
		if err != nil {
			return err
		}
		inserted, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenant, Destination: notify.DestinationOwnership,
			IdempotencyKey: key, EffectLane: notify.DestinationOwnership + ":" + key, Payload: payload})
		if inserted {
			queued++
		}
		return err
	})
	return queued, err
}

// unreachedKeyCompromiseNotice goes to the notification channels: it names no
// owner for routing, because the owner's record reaches nobody.
func unreachedKeyCompromiseNotice(tenant, key string, cert store.KeyCompromisedCertificate, owner store.Owner) notify.Alert {
	name := owner.Name
	if name == "" {
		name = "an owner record that was deleted"
	}
	return notify.Alert{
		Kind: notify.KindKeyCompromised, TenantID: tenant, OperationID: key, CertificateID: cert.ID,
		Subject: cert.Subject, Serial: cert.Serial, Severity: notify.AlertSeverityCritical,
		Detail: fmt.Sprintf("Nobody could be told personally that the private key of %s (serial %s) was compromised: %s names nobody "+
			"with an address. The certificate was revoked at %s. Find who runs the service, and add them to the owner record. "+
			"Open /certificates?certificate=%s.", cert.Subject, cert.Serial, name, notify.TimeText(cert.RevokedAt), cert.ID),
	}
}

func keyCompromiseNotice(tenant, key string, cert store.KeyCompromisedCertificate, owner store.Owner, person notify.NamedPerson) notify.Alert {
	name := cert.Subject
	if cert.Location != "" {
		name += " at " + strings.TrimSpace(cert.Location)
	}
	role := "responsible"
	if person.Role == notify.RoleBackup {
		role = "the deputy"
	}
	replacement := "No replacement is recorded yet. Authorize a new certificate with a new key for each service that used it."
	if cert.ReplacementSerial != "" {
		replacement = "The certificate with serial " + cert.ReplacementSerial + " replaces it."
	}
	return notify.Alert{
		Kind: notify.KindKeyCompromised, TenantID: tenant, OperationID: key, CertificateID: cert.ID,
		OwnerID: owner.ID, OwnerName: owner.Name, Subject: cert.Subject, Serial: cert.Serial,
		Severity: notify.AlertSeverityCritical,
		Detail: fmt.Sprintf("You are %s for %s. Its certificate %s (serial %s) was revoked at %s because its private key was compromised. %s "+
			"What you have to do: check that every server presents a certificate with another key, remove the old key and every copy of it, "+
			"and find out how it got out. Open /certificates?certificate=%s.",
			role, owner.Name, name, cert.Serial, notify.TimeText(cert.RevokedAt), replacement, cert.ID),
		Recipient: &notify.AlertRecipient{Kind: person.Role, Subject: person.PersonRef, DisplayName: person.DisplayName, Email: person.Email},
	}
}
