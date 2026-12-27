// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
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

// startIncidentTracking marks the history of each organization that has no mark yet: from there
// on a revocation for compromise opens an incident. Older ones never do, also in a rebuild.
func (s *Server) startIncidentTracking(ctx context.Context) error {
	if s.store == nil || s.orch == nil {
		return nil
	}
	tenants, err := s.store.TenantsWithoutIncidentTracking(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant.ID, "incident tracking")
		if err == nil && ready {
			err = s.orch.StartIncidentTracking(ctx, tenant.ID, tenant.RegisteredAt)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("organization %s: %w", tenant.ID, err))
		}
	}
	return errors.Join(errs...)
}

// runKeyCompromiseNoticesAt tells the team's channels of each declaration of
// compromise, and mails the person who answers for the certificates, and the
// deputy. One act is one message, however many certificates it revoked.
func (s *Server) runKeyCompromiseNoticesAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.outbox == nil || s.notifications == nil {
		return 0, nil
	}
	resolver := s.notifications.ContactResolver(s.store)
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
			n, err = s.queueCompromiseTeamNotices(ctx, tenant, since, now)
			queued += n
			if err == nil && resolver.Mails() {
				n, err = s.queueKeyCompromiseNotices(ctx, tenant, since, now, resolver)
				queued += n
			}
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

// compromiseActTold is how long after its first revocation an act with several certificates is
// told, so that the message counts more than the first of them.
const compromiseActTold = time.Minute

func (s *Server) queueKeyCompromiseNotices(ctx context.Context, tenant string, since, now time.Time, resolver *notify.ExpiryOwners) (int, error) {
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
	told := map[string]bool{}
	for _, cert := range certs {
		if cert.OfAct > 1 {
			act := cert.OwnerID + ":" + strconv.FormatInt(cert.ActAt.Unix(), 10)
			if told[act] || now.Sub(cert.ActAt) < compromiseActTold {
				continue
			}
			told[act] = true
		}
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

// queueCompromiseTeamNotices queues one message to the team's channels for each act.
func (s *Server) queueCompromiseTeamNotices(ctx context.Context, tenant string, since, now time.Time) (int, error) {
	acts, err := s.store.CompromiseActs(ctx, tenant, since)
	if err != nil {
		return 0, err
	}
	queued := 0
	for _, act := range acts {
		if act.Certificates > 1 && now.Sub(act.At) < compromiseActTold {
			continue
		}
		key := "compromise-act:" + act.Reason + ":" + strconv.FormatInt(act.At.Unix(), 10) + ":" + act.AuthorityID + act.Kind
		payload, err := json.Marshal(compromiseTeamNotice(tenant, key, act))
		if err != nil {
			return queued, err
		}
		if err := s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenant, key)
			if err != nil || done {
				return err
			}
			inserted, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenant,
				Destination: notify.DestinationRevocation, IdempotencyKey: key, Payload: payload})
			if inserted {
				queued++
			}
			return err
		}); err != nil {
			return queued, err
		}
	}
	return queued, nil
}

func compromiseTeamNotice(tenant, key string, act store.CompromiseAct) notify.Alert {
	alert := notify.Alert{Kind: notify.KindCompromiseDeclared, TenantID: tenant, OperationID: key, Severity: notify.AlertSeverityCritical}
	if act.Kind != "" {
		return otherCompromiseNotice(alert, act)
	}
	if act.AuthorityID != "" {
		alert.Subject = act.Example
		alert.Detail = fmt.Sprintf("The CA %s was revoked at %s for compromise (%s). Replace every certificate it issued and take its root or anchor off the hosts that trust it: run trstctl-cli graph trust-stores %s, or open /ca-hierarchy.",
			act.Example, notify.TimeText(act.At), act.Reason, act.AuthorityID)
		return alert
	}
	alert.Subject = act.Example
	what := "The certificate " + act.Example + " was"
	if act.Certificates > 1 {
		alert.Subject = fmt.Sprintf("%d certificates", act.Certificates)
		what = fmt.Sprintf("%d certificates, among them %s, were", act.Certificates, act.Example)
	}
	alert.Detail = fmt.Sprintf("%s revoked at %s for compromise (%s). Check that every server presents a certificate with another key, and find out how the old one got out. Open /certificates?status=revoked.",
		what, notify.TimeText(act.At), act.Reason)
	return alert
}

// otherCompromiseNotice says what was given up that is not a certificate of the inventory.
func otherCompromiseNotice(alert notify.Alert, act store.CompromiseAct) notify.Alert {
	noun, do := "agent certificate", "Offboard the agent or enroll it again with a new key, and renew what its host held."
	switch act.Kind {
	case "ssh":
		noun, do = "SSH certificate", "Check that every host has the current revocation list, and issue a certificate for a new key."
	case "signing_key":
		noun, do = "code-signing key", "Sign again with another key, and find out what the old one signed."
	}
	alert.Subject = act.Example
	what := "The " + noun + " " + act.Example + " was"
	if act.Certificates > 1 {
		alert.Subject = fmt.Sprintf("%d %ss", act.Certificates, noun)
		what = fmt.Sprintf("%d %ss, among them %s, were", act.Certificates, noun, act.Example)
	}
	alert.Detail = fmt.Sprintf("%s given up at %s as compromised (%s). %s Open /incidents.", what, notify.TimeText(act.At), act.Reason, do)
	return alert
}

// queueKeyCompromiseNotice queues the messages about one certificate, or about an owner's
// certificates of one act, together, so that they are told of completely or not yet. Where
// nobody can be reached, those who watch are told once.
func (s *Server) queueKeyCompromiseNotice(ctx context.Context, tenant string, cert store.KeyCompromisedCertificate, resolver *notify.ExpiryOwners) (int, error) {
	prefix := store.KeyCompromiseNoticePrefix + cert.ID + ":"
	if cert.OfAct > 1 {
		prefix = store.KeyCompromiseNoticePrefix + "act:" + cert.OwnerID + ":" + strconv.FormatInt(cert.ActAt.Unix(), 10) + ":"
	}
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
			key := prefix + person.PersonRef
			alert := keyCompromiseNotice(tenant, key, cert, owner, person)
			if cert.OfAct > 1 {
				alert.Detail = fmt.Sprintf("%d certificates of %s were revoked in the same act. The first: %s", cert.OfAct, owner.Name, alert.Detail)
			}
			payload, err := json.Marshal(alert)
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
		key := prefix + "watchers"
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
