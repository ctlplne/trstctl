// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
)

// NamedAddressPolicy checks an individual mailbox without sending or
// reserving a delivery. The channel still enforces its policy at send time.
type NamedAddressPolicy interface {
	RecipientChannel
	AcceptsNamedAddress(string) bool
}

// ExpiryOwners selects a person separately from ordinary tenant routing.
// Only an operator-enabled channel can decide an address is eligible.
type ExpiryOwners struct {
	store   *store.Store
	cadence time.Duration
	window  time.Duration
	accepts func(string) bool
}

func (d *Dispatcher) EnableExpiryOwners(s *store.Store, cadence, window time.Duration) {
	if cadence <= 0 {
		cadence = store.DefaultOwnershipAttestationCadence
	}
	for _, ch := range d.channels {
		if email, ok := ch.(NamedAddressPolicy); ok && ch.Name() == "email" && email.AddressesRecipients() {
			d.expiryOwners = &ExpiryOwners{store: s, cadence: cadence, window: window, accepts: email.AcceptsNamedAddress}
			return
		}
	}
}

func (d *Dispatcher) ExpiryOwners() *ExpiryOwners { return d.expiryOwners }

// ExpiryRequest binds an individual reply to one slice of the attested
// escalation chain. No individual address or account name is in the outbox.
type ExpiryRequest struct {
	ResponderRef string    `json:"responder_ref"`
	Position     int       `json:"position"`
	Assignment   string    `json:"assignment"`
	DueAt        time.Time `json:"due_at"`
}

type ExpiryTarget struct {
	Recipient AlertRecipient
	Request   ExpiryRequest
}

func (e *ExpiryOwners) Notice(ctx context.Context, group Alert, now time.Time) (*Alert, error) {
	if group.OwnerID == "" {
		return nil, nil
	}
	var next *ExpiryTarget
	err := e.store.WithTenant(ctx, group.TenantID, func(tx pgx.Tx) error {
		_, first, _, err := e.TargetsTx(ctx, tx, group, now)
		next = first
		return err
	})
	if err != nil || next == nil {
		return nil, err
	}
	next.Recipient.Email = ""
	a := Alert{Kind: KindCertificateExpiry, TenantID: group.TenantID, CertificateID: group.CertificateID,
		OwnerID: group.OwnerID, Subject: group.Subject, Serial: group.Serial, NotAfter: group.NotAfter,
		Severity: group.Severity, ThresholdDays: group.ThresholdDays, Recipient: &next.Recipient, Response: &next.Request}
	a.Detail = ExpiryInstructions(next.Request.Position, false, next.Request.DueAt)
	return &a, nil
}

// Keep time for a backup before expiry, even for short-lived credentials.
func (e *ExpiryOwners) deadline(now, notAfter time.Time) time.Time {
	window := e.window
	if window <= 0 {
		window = 24 * time.Hour
	}
	return now.Add(min(window, notAfter.Sub(now)/2)).UTC().Truncate(time.Microsecond)
}

func ExpiryInstructions(position int, forwarded bool, due time.Time) string {
	text := "You own this certificate."
	if position > 0 {
		text = "The primary owner is unavailable. You are the designated backup."
	}
	if forwarded {
		text = "You are the next responder for this certificate."
	}
	return text + " Check renewal and verify each endpoint. Accept responsibility in Alerts and delivery by " + due.UTC().Format(time.RFC3339) + "."
}

// TargetsTx returns the exact current addressee and first eligible successor.
// A change to the assignment invalidates the whole chain. A member leaving
// invalidates only that person's authority. A repeated alias must not send
// the same user back to themselves.
func (e *ExpiryOwners) TargetsTx(ctx context.Context, tx pgx.Tx, a Alert, now time.Time) (current, next *ExpiryTarget, valid bool, err error) {
	if e == nil || a.OwnerID == "" || a.CertificateID == "" {
		return nil, nil, false, nil
	}
	cert, owner, err := e.store.ExpirySubjectTx(ctx, tx, a.TenantID, a.CertificateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	if cert.Status != "active" || cert.NotAfter == nil || !cert.NotAfter.After(now) || !cert.NotAfter.Equal(a.NotAfter) || cert.Subject != a.Subject || cert.Serial != a.Serial || owner.ID != a.OwnerID || !owner.OwnershipCurrent(now, e.cadence) {
		return nil, nil, false, nil
	}
	chain, err := store.OwnerEscalationChain(owner.EscalationChain)
	if err != nil {
		return nil, nil, false, nil
	}
	pos := -1
	if a.Response != nil {
		if a.Response.Assignment != owner.OwnershipModelDigest || a.Response.Position < 0 || a.Response.Position > len(chain) {
			return nil, nil, false, nil
		}
		pos = a.Response.Position
	}
	primary := ""
	if owner.Kind == store.OwnerUser {
		primary = strings.TrimSpace(owner.Email)
	}
	contacts, err := e.store.ExpiryContactsTx(ctx, tx, a.TenantID, primary, chain)
	if err != nil {
		return nil, nil, false, err
	}
	seen := map[string]bool{}
	for _, c := range contacts {
		if seen[c.Subject] || !e.accepts(c.Email) {
			continue
		}
		seen[c.Subject] = true
		if c.Position < pos {
			continue
		}
		kind := "certificate_owner"
		if c.Position > 0 {
			kind = "certificate_backup"
		}
		binding := privacyref.SubjectRef(a.TenantID, fmt.Sprintf("expiry-contact/v1\x00%s\x00%s\x00%d\x00%s\x00%s\x00%d", a.CertificateID, a.OwnerID, c.Position, c.Subject, c.Email, c.Sequence))
		ref := privacyref.SubjectRef(a.TenantID, c.Subject)
		target := &ExpiryTarget{Recipient: AlertRecipient{Kind: kind, Subject: binding, Email: c.Email}, Request: ExpiryRequest{ResponderRef: ref, Position: c.Position, Assignment: owner.OwnershipModelDigest, DueAt: e.deadline(now, a.NotAfter)}}
		if c.Position == pos {
			if a.Recipient != nil && a.Recipient.Kind == kind && a.Recipient.Subject == binding && a.Response.ResponderRef == ref {
				current = target
			}
			continue
		}
		if a.Response != nil && a.Response.ResponderRef == ref {
			continue
		}
		return current, target, true, nil
	}
	return current, nil, true, nil
}

type expiryContactChanged struct{}

func (expiryContactChanged) Error() string {
	return "notify: check current certificate ownership and named recipient permissions"
}
func (expiryContactChanged) SafeDeliveryClass() string { return "notification_expiry_contact_changed" }

// Re-resolve on every attempt. A retry must never redirect an old message.
func (e *ExpiryOwners) resolve(ctx context.Context, a *Alert, now time.Time) error {
	if e == nil || a.Kind != KindCertificateExpiry || a.Recipient == nil || a.Recipient.Email != "" {
		return expiryContactChanged{}
	}
	return e.store.WithTenant(ctx, a.TenantID, func(tx pgx.Tx) error {
		current, next, _, err := e.TargetsTx(ctx, tx, *a, now)
		if err != nil {
			return err
		}
		if a.Response == nil {
			current = next
		} // pre-timer personal mail
		if current == nil || a.Recipient.Kind != current.Recipient.Kind || a.Recipient.Subject != current.Recipient.Subject {
			return expiryContactChanged{}
		}
		if a.Response != nil && !now.Before(a.Response.DueAt) {
			return expiryContactChanged{}
		}
		a.Recipient = &current.Recipient
		return nil
	})
}
