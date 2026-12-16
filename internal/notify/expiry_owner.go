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
	accepts func(string) bool
}

func (d *Dispatcher) EnableExpiryOwners(s *store.Store, cadence time.Duration) {
	if cadence <= 0 {
		cadence = store.DefaultOwnershipAttestationCadence
	}
	for _, ch := range d.channels {
		if email, ok := ch.(NamedAddressPolicy); ok && ch.Name() == "email" && email.AddressesRecipients() {
			d.expiryOwners = &ExpiryOwners{store: s, cadence: cadence, accepts: email.AcceptsNamedAddress}
			return
		}
	}
}

func (d *Dispatcher) ExpiryOwners() *ExpiryOwners { return d.expiryOwners }

// Notice returns a separately deliverable notice or nil to warn the team
// when nobody qualifies. Never copy directory addresses or the approver list
// into the personal outbox entry.
func (e *ExpiryOwners) Notice(ctx context.Context, group Alert, now time.Time) (*Alert, error) {
	recipient, err := e.selectContact(ctx, group, now)
	if err != nil || recipient == nil {
		return nil, err
	}
	recipient.Email = ""
	detail := "You own this certificate. Check renewal and verify the certificate served by each endpoint."
	if recipient.Kind == "certificate_backup" {
		detail = "The primary owner is unavailable. You are the designated backup. Check renewal and verify each endpoint."
	}
	return &Alert{Kind: KindCertificateExpiry, TenantID: group.TenantID, CertificateID: group.CertificateID,
		OwnerID: group.OwnerID, Subject: group.Subject, Serial: group.Serial, NotAfter: group.NotAfter,
		Severity: group.Severity, ThresholdDays: group.ThresholdDays, Recipient: recipient, Detail: detail}, nil
}

func (e *ExpiryOwners) selectContact(ctx context.Context, a Alert, now time.Time) (*AlertRecipient, error) {
	if a.OwnerID == "" {
		return nil, nil
	}
	owner, err := e.store.GetOwner(ctx, a.TenantID, a.OwnerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !owner.OwnershipCurrent(now, e.cadence) {
		return nil, nil
	}
	chain, err := store.OwnerEscalationChain(owner.EscalationChain)
	if err != nil {
		return nil, nil
	}
	primary := ""
	if owner.Kind == store.OwnerUser {
		primary = strings.TrimSpace(owner.Email)
	}
	contacts, err := e.store.ExpiryContacts(ctx, a.TenantID, primary, chain)
	if err != nil {
		return nil, err
	}
	for _, c := range contacts {
		if !e.accepts(c.Email) {
			continue
		}
		kind := "certificate_owner"
		if c.Position > 0 {
			kind = "certificate_backup"
		}
		binding := privacyref.SubjectRef(a.TenantID, fmt.Sprintf("expiry-contact/v1\x00%s\x00%s\x00%d\x00%s\x00%s\x00%d", a.CertificateID, a.OwnerID, c.Position, c.Subject, c.Email, c.Sequence))
		return &AlertRecipient{Kind: kind, Subject: binding, Email: c.Email}, nil
	}
	return nil, nil
}

type expiryContactChanged struct{}

func (expiryContactChanged) Error() string {
	return "notify: check current certificate ownership and named recipient permissions"
}
func (expiryContactChanged) SafeDeliveryClass() string { return "notification_expiry_contact_changed" }

// resolve checks the current certificate, assignment and directory again on
// every attempt. A retry can never redirect an old delivery to a new person.
func (e *ExpiryOwners) resolve(ctx context.Context, a *Alert, now time.Time) error {
	if e == nil || a.Kind != KindCertificateExpiry || a.Recipient == nil || a.Recipient.Email != "" || a.CertificateID == "" || a.OwnerID == "" {
		return expiryContactChanged{}
	}
	cert, err := e.store.GetCertificate(ctx, a.TenantID, a.CertificateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return expiryContactChanged{}
	}
	if err != nil {
		return err
	}
	if cert.Status != "active" || cert.NotAfter == nil || !cert.NotAfter.After(now) || !cert.NotAfter.Equal(a.NotAfter) || cert.Subject != a.Subject || cert.Serial != a.Serial {
		return expiryContactChanged{}
	}
	id := ""
	if cert.OwnerID != nil {
		id = *cert.OwnerID
	}
	if id == "" {
		id, err = e.store.CertificateOwnerIDViaClaim(ctx, a.TenantID, cert.Fingerprint)
		if err != nil {
			return err
		}
	}
	if id != a.OwnerID {
		return expiryContactChanged{}
	}
	current, err := e.selectContact(ctx, *a, now)
	if err != nil {
		return err
	}
	if current == nil || current.Kind != a.Recipient.Kind || current.Subject != a.Recipient.Subject {
		return expiryContactChanged{}
	}
	a.Recipient = current
	return nil
}
