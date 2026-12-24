// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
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
	roles   *authz.Registry
	store   *store.Store
	cadence time.Duration
	window  time.Duration
	accepts func(string) bool
}

func (d *Dispatcher) EnableExpiryOwners(s *store.Store, cadence, window time.Duration) {
	d.EnableExpiryOwnersWithRoles(s, cadence, window, authz.NewRegistry())
}

func (d *Dispatcher) EnableExpiryOwnersWithRoles(s *store.Store, cadence, window time.Duration, roles *authz.Registry) {
	if cadence <= 0 {
		cadence = store.DefaultOwnershipAttestationCadence
	}
	for _, ch := range d.channels {
		if email, ok := ch.(NamedAddressPolicy); ok && ch.Name() == "email" && email.AddressesRecipients() {
			d.expiryOwners = &ExpiryOwners{roles: roles, store: s, cadence: cadence, window: window, accepts: email.AcceptsNamedAddress}
			return
		}
	}
}

func (d *Dispatcher) ExpiryOwners() *ExpiryOwners { return d.expiryOwners }

// ExpiryRequest binds an individual reply to one slice of the attested
// escalation chain. No individual address or account name is in the outbox.
type ExpiryRequest struct {
	ResponderRef string                  `json:"responder_ref"`
	Position     int                     `json:"position"`
	Assignment   string                  `json:"assignment"`
	Ownership    *store.ExpiryAssignment `json:"ownership,omitempty"`
	DueAt        time.Time               `json:"due_at"`
	// LimitedByExpiry is set when the deadline is shorter than the answer time
	// of the settings, because the certificate ends first.
	LimitedByExpiry bool `json:"limited_by_expiry,omitempty"`
}

// ShortDeadlineNote says why a deadline is short, or nothing when it is the
// usual answer time. Every message and page that shows a deadline carries it.
func (r ExpiryRequest) ShortDeadlineNote(notAfter time.Time) string {
	if !r.LimitedByExpiry {
		return ""
	}
	return " The time to answer is short because the certificate ends at " + notAfter.UTC().Format(time.RFC3339) + "."
}

// AssignmentRef keeps the shared event sequence out of threshold labels
// and follow-up keys. The value is stable across retries and restarts.
func (r ExpiryRequest) AssignmentRef(tenant string) string {
	if r.Ownership == nil || r.Ownership.Sequence <= 0 {
		return ""
	}
	return privacyref.SubjectRef(tenant, fmt.Sprintf("expiry-assignment/v1\x00%d", r.Ownership.Sequence))
}

type ExpiryTarget struct {
	// Used only to recheck a manual handoff before the decision is written.
	MemberSequence int64 `json:"-"`
	Recipient      AlertRecipient
	Request        ExpiryRequest
}

func (e *ExpiryOwners) Notice(ctx context.Context, group Alert, now time.Time) (*Alert, error) {
	if group.OwnerID == "" {
		// Resolve an optional interim contact without changing the team
		// warning or assigning a permanent owner to the live certificate.
		var personal *Alert
		err := e.store.WithTenant(ctx, group.TenantID, func(tx pgx.Tx) error {
			var err error
			personal, err = e.FirstContactTx(ctx, tx, group, now)
			return err
		})
		return personal, err
	}
	var next *ExpiryTarget
	err := e.store.WithTenant(ctx, group.TenantID, func(tx pgx.Tx) error {
		plan, err := e.planTx(ctx, tx, group, now, false, false)
		next = plan.Next
		return err
	})
	if err != nil || next == nil {
		return nil, err
	}
	return firstExpiryNotice(group, next), nil
}

// FirstContactTx starts an assignment's personal chain on an opted-in
// warning. Resolve the current owner in the same transaction that enqueues
// their request. The old team message may name no owner or a
// different one. Never use its directory data to address this new request.
func (e *ExpiryOwners) FirstContactTx(ctx context.Context, tx pgx.Tx, group Alert, now time.Time) (*Alert, error) {
	cert, owner, binding, err := e.store.ExpirySubjectTx(ctx, tx, group.TenantID, group.CertificateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	group.OwnerID = owner.ID
	_, next, _, err := e.selectTargets(ctx, tx, group, now, cert, owner, binding)
	if err != nil || next == nil || !next.Request.DueAt.After(now) {
		return nil, err
	}
	return firstExpiryNotice(group, next), nil
}

func firstExpiryNotice(group Alert, next *ExpiryTarget) *Alert {
	next.Recipient.Email = ""
	a := Alert{Kind: KindCertificateExpiry, TenantID: group.TenantID, CertificateID: group.CertificateID,
		OwnerID: group.OwnerID, Subject: group.Subject, Serial: group.Serial, NotAfter: group.NotAfter,
		Severity: group.Severity, ThresholdDays: group.ThresholdDays, Recipient: &next.Recipient, Response: &next.Request}
	a.Detail = ExpiryInstructions(next.Request.Position, false, next.Request.DueAt)
	if b := next.Request.Ownership; b != nil && b.Interim {
		a.Detail = InterimExpiryInstructions(next.Request.Position, next.Request.DueAt)
	}
	a.Detail += next.Request.ShortDeadlineNote(group.NotAfter)
	a.Detail = InstructionsFor(group.Detail, a.Detail)
	return &a
}

func (e *ExpiryOwners) responseWindow() time.Duration {
	if e.window <= 0 {
		return 24 * time.Hour
	}
	return e.window
}

// deadline shares what is left of the certificate equally among the person who is asked now,
// the backups who can still be asked, and the team, who hears about it when nobody answered.
// So the last backup of a short-lived certificate gets as much time as the first person.
func (e *ExpiryOwners) deadline(now, notAfter time.Time, backups int) (due time.Time, limited bool) {
	share := notAfter.Sub(now) / time.Duration(backups+2)
	return now.Add(min(e.responseWindow(), share)).UTC().Truncate(time.Microsecond), share < e.responseWindow()
}

// ReplacementNotInstalled is why somebody hears about a certificate that the inventory already
// replaced.
const ReplacementNotInstalled = "Its replacement was issued, but a server did not take it and still uses this certificate. Open the last delivery to that server to see why."

// InstructionsFor puts the reason of a request in front of its instructions, when the notice
// that it follows named one.
func InstructionsFor(prior, instructions string) string {
	if strings.HasPrefix(prior, ReplacementNotInstalled) {
		return ReplacementNotInstalled + " " + instructions
	}
	return instructions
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

// ExpiryPlan separates a new chain from the next member of an existing
// one. A transfer never gives the old delivery a new current addressee.
type ExpiryPlan struct {
	Current, Next    *ExpiryTarget
	Valid            bool
	ReplacementOwner string
}

// PlanTx resolves the certificate and owner once under the assignment lock.
// The inbox can detect a transfer before this transaction. Check again
// here in case the transfer committed while the timer waited for the lock.
func (e *ExpiryOwners) PlanTx(ctx context.Context, tx pgx.Tx, a Alert, now time.Time, row store.NotificationOutboxRecord) (ExpiryPlan, error) {
	return e.planTx(ctx, tx, a, now, row.ExpiryTransferred, row.RecoveryResponse())
}

func (e *ExpiryOwners) planTx(ctx context.Context, tx pgx.Tx, a Alert, now time.Time, transferred, recovery bool) (ExpiryPlan, error) {
	var plan ExpiryPlan
	if e == nil || a.OwnerID == "" || a.CertificateID == "" {
		return plan, nil
	}
	cert, owner, binding, err := e.store.ExpirySubjectTx(ctx, tx, a.TenantID, a.CertificateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return plan, nil
	}
	if err != nil {
		return plan, err
	}
	if a.Response != nil {
		prior := a.Response.Ownership
		if transferred || (prior != nil && (binding.Sequence > prior.Sequence || prior.Interim != binding.Interim)) {
			// Start with the current owner, never with an old recipient or
			// their backup list. Dispatch and human decisions require Current.
			a.OwnerID, a.Recipient, a.Response = owner.ID, nil, nil
			plan.ReplacementOwner = owner.ID
		}
	}
	if recovery && cert.Status == "superseded" {
		// A reopened incident concerns current service recovery. Its
		// original certificate can already have passed its expiry date.
		plan.Current, plan.Next, plan.Valid, err = e.matchContactsTx(ctx, tx, a, now, cert, owner, binding)
		if plan.Next != nil && !a.NotAfter.After(now) {
			plan.Next.Request.DueAt, plan.Next.Request.LimitedByExpiry = now.Add(e.responseWindow()).UTC().Truncate(time.Microsecond), false
		}
		return plan, err
	}
	plan.Current, plan.Next, plan.Valid, err = e.selectTargets(ctx, tx, a, now, cert, owner, binding)
	return plan, err
}

// eligibleContactsTx uses the same account, domain and deduplication rules
// for preview and delivery. The preview never claims a delivery slot.
func (e *ExpiryOwners) eligibleContactsTx(ctx context.Context, tx pgx.Tx, tenant string, owner store.Owner, chain []string) ([]store.ExpiryContact, error) {
	if tenant == "" || owner.TenantID != tenant {
		return nil, errors.New("notify: expiry owner scope mismatch")
	}
	primary := ""
	if owner.Kind == store.OwnerUser {
		primary = strings.TrimSpace(owner.Email)
	}
	contacts, err := e.store.ExpiryContactsTx(ctx, tx, tenant, primary, chain)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(contacts))
	selected := make([]store.ExpiryContact, 0, len(contacts))
	for _, c := range contacts {
		if seen[c.Subject] || (e.accepts != nil && !e.accepts(c.Email)) {
			continue
		}
		seen[c.Subject] = true
		selected = append(selected, c)
	}
	return selected, nil
}

// ExpiryReadiness describes who could be addressed right now, without
// exposing member IDs or addresses. The actual send rechecks the assignment
// and certificate, which can change after this read.
type ExpiryReadiness struct {
	Status          string `json:"status"`
	PrimaryEligible bool   `json:"primary_eligible"`
	BackupEligible  bool   `json:"backup_eligible"`
}

// ExpiryContactRoles is read from the same membership snapshot as the
// email check. Keep it out of the response, including when serialized by mistake.
type ExpiryContactRoles struct {
	Primary    []string `json:"-"`
	NextBackup []string `json:"-"`
}

func (e *ExpiryOwners) Readiness(ctx context.Context, tenant string, owner store.Owner, now time.Time) (ExpiryReadiness, ExpiryContactRoles) {
	if e == nil {
		return ExpiryReadiness{Status: "disabled"}, ExpiryContactRoles{}
	}
	if tenant == "" || owner.TenantID != tenant {
		return ExpiryReadiness{Status: "unavailable"}, ExpiryContactRoles{}
	}
	if !owner.OwnershipCurrent(now, e.cadence) {
		return ExpiryReadiness{Status: "review_required"}, ExpiryContactRoles{}
	}
	chain, err := store.OwnerEscalationChain(owner.EscalationChain)
	if err != nil {
		return ExpiryReadiness{Status: "unavailable"}, ExpiryContactRoles{}
	}
	var roles ExpiryContactRoles
	result := ExpiryReadiness{Status: "checked"}
	err = e.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		contacts, err := e.eligibleContactsTx(ctx, tx, tenant, owner, chain)
		if err != nil {
			return err
		}
		for _, c := range contacts {
			if c.Position == 0 {
				result.PrimaryEligible = true
				roles.Primary = c.Roles
			} else if !result.BackupEligible {
				roles.NextBackup = c.Roles
				result.BackupEligible = true
			}
		}
		return nil
	})
	if err != nil {
		return ExpiryReadiness{Status: "unavailable"}, ExpiryContactRoles{}
	}
	return result, roles
}

func (e *ExpiryOwners) selectTargets(ctx context.Context, tx pgx.Tx, a Alert, now time.Time, cert store.Certificate, owner store.Owner, binding store.ExpiryAssignment) (current, next *ExpiryTarget, valid bool, err error) {
	if cert.NotAfter == nil || !cert.NotAfter.After(now) {
		return nil, nil, false, nil
	}
	// A replacement that no server took leaves the old certificate in service: it is no longer
	// the active one in the inventory, and its end still needs a person.
	if ends, err := e.store.CertificateEndsInServiceTx(ctx, tx, cert); err != nil || !ends {
		return nil, nil, false, err
	}
	return e.matchContactsTx(ctx, tx, a, now, cert, owner, binding)
}

// RecoveryResponderTx checks the exact original contact and attestation.
// A successful renewal can supersede the original leaf. This path never
// authorizes sending, accepting or forwarding a warning for an old leaf.
func (e *ExpiryOwners) RecoveryResponderTx(ctx context.Context, tx pgx.Tx, a Alert, now time.Time) (bool, error) {
	current, err := e.recoveryContactTx(ctx, tx, a, now)
	return current != nil, err
}

func (e *ExpiryOwners) recoveryContactTx(ctx context.Context, tx pgx.Tx, a Alert, now time.Time) (*ExpiryTarget, error) {
	if e == nil || a.Response == nil || a.Recipient == nil || a.OwnerID == "" || a.CertificateID == "" {
		return nil, nil
	}
	cert, owner, binding, err := e.store.ExpirySubjectTx(ctx, tx, a.TenantID, a.CertificateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	current, _, valid, err := e.matchContactsTx(ctx, tx, a, now, cert, owner, binding)
	if !valid {
		return nil, err
	}
	return current, err
}

func (e *ExpiryOwners) matchContactsTx(ctx context.Context, tx pgx.Tx, a Alert, now time.Time, cert store.Certificate, owner store.Owner, binding store.ExpiryAssignment) (current, next *ExpiryTarget, valid bool, err error) {
	if cert.NotAfter == nil || !cert.NotAfter.Equal(a.NotAfter) || cert.Subject != a.Subject || cert.Serial != a.Serial || owner.ID != a.OwnerID || !owner.OwnershipCurrent(now, e.cadence) {
		return nil, nil, false, nil
	}
	chain, err := store.OwnerEscalationChain(owner.EscalationChain)
	if err != nil {
		return nil, nil, false, nil
	}
	pos := -1
	if a.Response != nil {
		if prior := a.Response.Ownership; prior != nil && (prior.Interim != binding.Interim || (!binding.Interim && prior.IdentityID != binding.IdentityID) || binding.Sequence > prior.Sequence) {
			return nil, nil, false, nil
		}
		if a.Response.Assignment != owner.OwnershipModelDigest || a.Response.Position < 0 || a.Response.Position > len(chain) {
			return nil, nil, false, nil
		}
		pos = a.Response.Position
	}
	contacts, err := e.eligibleContactsTx(ctx, tx, a.TenantID, owner, chain)
	if err != nil {
		return nil, nil, false, err
	}
	for i, c := range contacts {
		if binding.Interim {
			permitted, err := e.interimContactTx(ctx, tx, a.TenantID, c)
			if err != nil {
				return nil, nil, false, err
			}
			if !permitted {
				continue
			}
		}
		if c.Position < pos {
			continue
		}
		kind := "certificate_owner"
		if c.Position > 0 {
			kind = "certificate_backup"
		}
		contact := privacyref.SubjectRef(a.TenantID, fmt.Sprintf("expiry-contact/v1\x00%s\x00%s\x00%d\x00%s\x00%s\x00%d", a.CertificateID, a.OwnerID, c.Position, c.Subject, c.Email, c.Sequence))
		ref := privacyref.SubjectRef(a.TenantID, c.Subject)
		due, limited := e.deadline(now, a.NotAfter, len(contacts)-i-1)
		target := &ExpiryTarget{MemberSequence: c.Sequence, Recipient: AlertRecipient{Kind: kind, Subject: contact, Email: c.Email}, Request: ExpiryRequest{ResponderRef: ref, Position: c.Position, Assignment: owner.OwnershipModelDigest, Ownership: &binding, DueAt: due, LimitedByExpiry: limited}}
		if c.Position == pos {
			if a.Recipient != nil && a.Recipient.Kind == kind && a.Recipient.Subject == contact && a.Response.ResponderRef == ref {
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
func (e *ExpiryOwners) resolve(ctx context.Context, a *Alert, message DeliveryMessage, now time.Time) error {
	if e == nil || a.Kind != KindCertificateExpiry || a.Recipient == nil || a.Recipient.Email != "" {
		return expiryContactChanged{}
	}
	return e.store.WithTenant(ctx, a.TenantID, func(tx pgx.Tx) error {
		recovery := strings.HasPrefix(message.IdempotencyKey, store.ExpiryRecoveryRequestPrefix)
		if recovery {
			if a.Response == nil {
				return expiryContactChanged{}
			}
			valid, err := e.store.RecoveryDeliveryTx(ctx, tx, a.TenantID, message.IdempotencyKey, a.CertificateID, a.Response.ResponderRef, message.Payload)
			if err != nil {
				return err
			}
			if !valid {
				return expiryContactChanged{}
			}
		}
		plan, err := e.planTx(ctx, tx, *a, now, false, recovery)
		if err != nil {
			return err
		}
		current := plan.Current
		if a.Response == nil {
			current = plan.Next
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

// ExpiryReopeningPrefix marks a follow-up to an accepted warning. It
// carries no new acceptance request and cannot restart the response timer.
const ExpiryReopeningPrefix = "expiry-reopened-owner:"

// ExpiryTeamReopeningPrefix identifies the matching team reminder.
const ExpiryTeamReopeningPrefix = "expiry-reopened:"

type inactiveReopening struct{}

func (inactiveReopening) Error() string             { return store.ErrExpiryReopeningInactive.Error() }
func (inactiveReopening) SafeDeliveryClass() string { return store.ExpiryReopeningInactive }

// CheckTeamReopening runs before ticket observers or the delivery channels.
// The team still needs the current warning if the original responder changed.
func CheckTeamReopening(ctx context.Context, s *store.Store, tenant, key string, payload []byte) error {
	if s == nil {
		return errors.New("notify: cannot verify expiry decision without the store")
	}
	var a Alert
	if json.Unmarshal(payload, &a) != nil || tenant == "" || a.TenantID != tenant || a.CertificateID == "" ||
		a.Kind != KindCertificateExpiry || a.Response != nil || a.Recipient != nil {
		return errors.New("notify: invalid team reopening")
	}
	version, ok := strings.CutPrefix(key, ExpiryTeamReopeningPrefix+a.CertificateID+":")
	if !ok || version == "" {
		return errors.New("notify: invalid team reopening key")
	}
	return s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		_, err := reopeningNotice(ctx, s, tx, &a, version, false)
		return err
	})
}

// Bind both reminders to the exact reopening. Only a successful lookup
// showing no current match can stop retries. Store errors remain retryable.
func reopeningNotice(ctx context.Context, s *store.Store, tx pgx.Tx, a *Alert, version string, personal bool) (Alert, error) {
	row, err := s.ReopenedExpiryNoticeTx(ctx, tx, a.TenantID, a.CertificateID, version)
	if errors.Is(err, pgx.ErrNoRows) {
		return Alert{}, inactiveReopening{}
	}
	if err != nil {
		return Alert{}, err
	}
	var original Alert
	if (personal && row.ExpiryTransferred) || json.Unmarshal(row.Payload, &original) != nil || original.TenantID != a.TenantID ||
		original.CertificateID != a.CertificateID || original.Kind != a.Kind || original.OwnerID != a.OwnerID ||
		original.Serial != a.Serial || original.Subject != a.Subject || !original.NotAfter.Equal(a.NotAfter) ||
		original.Response == nil || original.Response.ResponderRef != row.ResponderRef {
		return Alert{}, expiryContactChanged{}
	}
	return original, nil
}

func (e *ExpiryOwners) resolveReopening(ctx context.Context, a *Alert, version string, now time.Time) error {
	if e == nil || version == "" || a.Kind != KindCertificateExpiry || a.Response != nil || a.Recipient == nil || a.Recipient.Email != "" || a.CertificateID == "" {
		return expiryContactChanged{}
	}
	return e.store.WithTenant(ctx, a.TenantID, func(tx pgx.Tx) error {
		original, err := reopeningNotice(ctx, e.store, tx, a, version, true)
		if err != nil {
			return err
		}
		target, err := e.recoveryContactTx(ctx, tx, original, now)
		if err != nil {
			return err
		}
		if target == nil || target.Recipient.Kind != a.Recipient.Kind || target.Recipient.Subject != a.Recipient.Subject {
			return expiryContactChanged{}
		}
		a.Recipient = &target.Recipient
		return nil
	})
}
