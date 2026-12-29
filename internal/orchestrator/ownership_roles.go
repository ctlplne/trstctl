// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A request that nobody answered is repeated once, this long after it was made.
const OwnerRoleReminderAfter = 3 * 24 * time.Hour

// ownerRoleReminderPage is how many owner records one read of the reminder sweep takes.
const ownerRoleReminderPage = 200

// ErrNotNamedPerson is returned when somebody answers for a role the owner record does not give
// them. Nobody else can answer for a person, an administrator included.
var ErrNotNamedPerson = errors.New("orchestrator: only the person the owner record names can answer for the role")

// OwnerRoleAnswerResult says what an answer did and whom a decline reaches.
type OwnerRoleAnswerResult struct {
	Event projections.OwnershipRoleAnswered
	// AssignedBy is who asked, by name, for a decline to be passed on to.
	AssignedBy string
	// Told reports whether a message about a decline was queued for the person who asked.
	Told bool
}

// AskOptions says how far a request for acceptance reaches.
type AskOptions struct {
	// Everybody asks again a person who was asked and did not answer.
	Everybody bool
	// Named is set when an administrator named this owner record: it is asked even though it
	// answers for nothing yet.
	Named bool
	// RemindersOnly asks only the people who were not yet reminded.
	RemindersOnly bool
}

// AskOwnerRoles asks each person an owner record names, once, to accept the role it gives them.
// It asks nobody for an owner record that answers for nothing, unless everybody is set, and it
// never asks again a person who answered. With everybody set, a person who was asked and did not
// answer is asked again. Mail goes out only when the resolver reports a channel for it.
func (o *Orchestrator) AskOwnerRoles(ctx context.Context, tenantID, ownerID, askedBy string, resolver *notify.ExpiryOwners, opts AskOptions) (int, error) {
	if resolver == nil || o.log == nil {
		return 0, nil
	}
	asked := 0
	err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		n, err := o.askOwnerRolesTx(ctx, tx, tenantID, ownerID, askedBy, resolver, opts)
		asked = n
		return err
	})
	return asked, err
}

// RemindOwnerRoles repeats, once, each request that was not answered for OwnerRoleReminderAfter.
func (o *Orchestrator) RemindOwnerRoles(ctx context.Context, tenantID string, now time.Time, resolver *notify.ExpiryOwners) (int, error) {
	if resolver == nil || o.log == nil {
		return 0, nil
	}
	total := 0
	for after := uuid.Nil.String(); ; {
		var owners []string
		if err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			var err error
			owners, err = o.store.OwnersWithUnansweredRolesTx(ctx, tx, tenantID, now.Add(-OwnerRoleReminderAfter), after, ownerRoleReminderPage)
			return err
		}); err != nil {
			return total, err
		}
		for _, ownerID := range owners {
			err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
				n, err := o.askOwnerRolesTx(ctx, tx, tenantID, ownerID, "", resolver, AskOptions{Everybody: true, RemindersOnly: true})
				total += n
				return err
			})
			if err != nil {
				return total, err
			}
		}
		if len(owners) < ownerRoleReminderPage {
			return total, nil
		}
		after = owners[len(owners)-1]
	}
}

func (o *Orchestrator) askOwnerRolesTx(ctx context.Context, tx pgx.Tx, tenantID, ownerID, askedBy string, resolver *notify.ExpiryOwners, opts AskOptions) (int, error) {
	owner, err := o.store.GetOwnerTx(ctx, tx, tenantID, ownerID)
	if err != nil {
		return 0, err
	}
	responsibility, err := o.store.OwnerResponsibilityTx(ctx, tx, tenantID, ownerID)
	if err != nil || (responsibility.Total() == 0 && !opts.Named) {
		return 0, err
	}
	people, err := resolver.NamedPeopleTx(ctx, tx, tenantID, owner)
	if err != nil {
		return 0, err
	}
	answers, err := o.store.ListOwnerRoleAnswersTx(ctx, tx, tenantID, ownerID)
	if err != nil {
		return 0, err
	}
	known := make(map[string]store.OwnerRoleAnswer, len(answers))
	for _, a := range answers {
		known[a.Role+"/"+a.PersonRef] = a
	}
	askerRef, askerLabel := "", ""
	if askedBy != "" {
		askerRef = privacyref.SubjectRef(tenantID, askedBy)
		if askerLabel, _, err = o.store.MemberLabelTx(ctx, tx, tenantID, askedBy); err != nil {
			return 0, err
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	asked := 0
	for _, person := range people {
		if !person.Eligible() {
			continue
		}
		prior, has := known[person.Role+"/"+person.PersonRef]
		if has && (prior.State != "asked" || !opts.Everybody || (opts.RemindersOnly && prior.RemindedAt != nil)) {
			continue
		}
		if !has && opts.RemindersOnly {
			continue // a reminder repeats a request; it never makes the first one
		}
		event, err := o.appendRoleEvent(ctx, tx, tenantID, projections.EventOwnershipRoleAsked, projections.OwnershipRoleAsked{
			OwnerID: ownerID, Role: person.Role, PersonRef: person.PersonRef, AskedByRef: askerRef, AskedAt: now, Reminder: has,
		}, now)
		if err != nil {
			return asked, err
		}
		asked++
		if !resolver.Mails() {
			continue
		}
		if askerLabel == "" && prior.AskedByRef != "" {
			askerLabel, _, _, err = o.store.MemberByRefTx(ctx, tx, tenantID, prior.AskedByRef)
			if err != nil {
				return asked, err
			}
		}
		entry, err := ownerRoleRequestEntry(tenantID, event.ID, owner, person, people, askerLabel, responsibility)
		if err != nil {
			return asked, err
		}
		if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry); err != nil {
			return asked, err
		}
	}
	return asked, nil
}

func (o *Orchestrator) appendRoleEvent(ctx context.Context, tx pgx.Tx, tenantID, eventType string, payload any, at time.Time) (events.Event, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return events.Event{}, err
	}
	event, err := o.log.Append(ctx, events.Event{ID: uuid.NewString(), Type: eventType, TenantID: tenantID, Time: at, Data: data})
	if err != nil {
		return events.Event{}, err
	}
	return event, o.proj.ApplyTx(ctx, tx, event)
}

// AnswerOwnerRole records the answer of the person an owner record names. The person is the
// caller, found by their account; the same rule that picks the people for the personal
// warnings of a certificate that ends decides whether they are named.
func (o *Orchestrator) AnswerOwnerRole(ctx context.Context, tenantID, ownerID, subject, role, answer, reason string, resolver *notify.ExpiryOwners) (OwnerRoleAnswerResult, error) {
	reason = strings.TrimSpace(reason)
	if resolver == nil || o.log == nil {
		return OwnerRoleAnswerResult{}, errors.New("orchestrator: answers to ownership requests are not available")
	}
	if answer != projections.RoleAnswerAccepted && answer != projections.RoleAnswerDeclined {
		return OwnerRoleAnswerResult{}, errors.New("orchestrator: the answer is accepted or declined")
	}
	if answer == projections.RoleAnswerDeclined && reason == "" {
		return OwnerRoleAnswerResult{}, errors.New("orchestrator: say why you decline")
	}
	if len(reason) > projections.MaxRoleAnswerReasonLength {
		return OwnerRoleAnswerResult{}, errors.New("orchestrator: the reason is too long")
	}
	var result OwnerRoleAnswerResult
	err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		owner, err := o.store.GetOwnerTx(ctx, tx, tenantID, ownerID)
		if err != nil {
			return err
		}
		people, err := resolver.NamedPeopleTx(ctx, tx, tenantID, owner)
		if err != nil {
			return err
		}
		ref := privacyref.SubjectRef(tenantID, subject)
		var person *notify.NamedPerson
		for i := range people {
			if people[i].Eligible() && people[i].PersonRef == ref && (role == "" || people[i].Role == role) {
				person = &people[i]
				break
			}
		}
		if person == nil {
			return ErrNotNamedPerson
		}
		answers, err := o.store.ListOwnerRoleAnswersTx(ctx, tx, tenantID, ownerID)
		if err != nil {
			return err
		}
		var prior store.OwnerRoleAnswer
		for _, a := range answers {
			if a.Role == person.Role && a.PersonRef == person.PersonRef {
				prior = a
			}
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		pl := projections.OwnershipRoleAnswered{OwnerID: ownerID, Role: person.Role, PersonRef: person.PersonRef,
			Answer: answer, Reason: reason, AnsweredAt: now}
		if _, err := o.appendRoleEvent(ctx, tx, tenantID, projections.EventOwnershipRoleAnswered, pl, now); err != nil {
			return err
		}
		result.Event = pl
		if prior.AskedByRef == "" {
			return nil
		}
		label, email, found, err := o.store.MemberByRefTx(ctx, tx, tenantID, prior.AskedByRef)
		if err != nil || !found {
			return err
		}
		result.AssignedBy = label
		if answer != projections.RoleAnswerDeclined || !resolver.Mails() || strings.TrimSpace(email) == "" {
			return nil
		}
		entry, err := ownerRoleDeclinedEntry(tenantID, owner, *person, label, email, reason, now)
		if err != nil {
			return err
		}
		inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
		result.Told = inserted
		return err
	})
	return result, err
}

func personLabel(p notify.NamedPerson) string {
	if strings.TrimSpace(p.DisplayName) != "" {
		return p.DisplayName
	}
	return p.Email
}

// roleSentence is what the person is asked, in the words of the mail and of the console.
func roleSentence(owner store.Owner, person notify.NamedPerson, people []notify.NamedPerson, asker string, r store.OwnerResponsibility) string {
	who := asker
	if who == "" {
		who = "An administrator"
	}
	what := "an owner record, " + owner.Name
	if len(r.Names) > 0 {
		what = r.Names[0]
		if more := r.Total() - 1; more > 0 {
			what += fmt.Sprintf(" and %d more", more)
		}
	}
	text := fmt.Sprintf("%s named you responsible for %s.", who, what)
	if person.Role == notify.RoleOwner {
		for _, other := range people {
			if other.Role == notify.RoleBackup && other.Eligible() {
				text += " Your deputy is " + personLabel(other) + "."
				break
			}
		}
	} else {
		for _, other := range people {
			if other.Role == notify.RoleOwner && other.Eligible() {
				text += " You are the deputy of " + personLabel(other) + "."
				break
			}
		}
	}
	return text + " Open Alerts in the console, or run the command line, to accept, or say why not."
}

func ownerRoleRequestEntry(tenantID, eventID string, owner store.Owner, person notify.NamedPerson, people []notify.NamedPerson, asker string, r store.OwnerResponsibility) (Entry, error) {
	alert, err := json.Marshal(notify.Alert{
		Kind: notify.KindOwnershipRoleRequest, TenantID: tenantID, OperationID: "ownership-role-" + eventID,
		OwnerID: owner.ID, OwnerName: owner.Name, Subject: owner.Name,
		Detail:    roleSentence(owner, person, people, asker, r),
		Severity:  notify.AlertSeverityInformational,
		Recipient: &notify.AlertRecipient{Kind: person.Role, Subject: person.PersonRef, DisplayName: person.DisplayName, Email: person.Email},
	})
	if err != nil {
		return Entry{}, err
	}
	return Entry{TenantID: tenantID, Destination: notify.DestinationOwnership,
		IdempotencyKey: "ownership-role:" + eventID, EffectLane: notify.DestinationOwnership + ":role:" + eventID, Payload: alert}, nil
}

func ownerRoleDeclinedEntry(tenantID string, owner store.Owner, person notify.NamedPerson, asker, email, reason string, at time.Time) (Entry, error) {
	key := fmt.Sprintf("%s:%s:%d", owner.ID, person.PersonRef, at.UnixMicro())
	alert, err := json.Marshal(notify.Alert{
		Kind: notify.KindOwnershipRoleRequest, TenantID: tenantID, OperationID: "ownership-role-declined-" + key,
		OwnerID: owner.ID, OwnerName: owner.Name, Subject: owner.Name,
		Detail: fmt.Sprintf("%s declined to be %s of %s. Nothing changed: the owner record still names them. Open the owner in the console to read the reason and to choose somebody else.",
			personLabel(person), map[string]string{notify.RoleOwner: "responsible", notify.RoleBackup: "the deputy"}[person.Role], owner.Name),
		Severity:  notify.AlertSeverityWarning,
		Recipient: &notify.AlertRecipient{Kind: "assigner", Subject: key, DisplayName: asker, Email: email},
	})
	if err != nil {
		return Entry{}, err
	}
	return Entry{TenantID: tenantID, Destination: notify.DestinationOwnership,
		IdempotencyKey: "ownership-role-declined:" + key, EffectLane: notify.DestinationOwnership + ":role-declined:" + key, Payload: alert}, nil
}
