// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
)

// Why a name of an owner record cannot be asked, in closed words. The console and the
// assistant turn each into a sentence and the action that repairs it.
const (
	ProblemNoAddress     = "no_address"
	ProblemNoAccount     = "no_account"
	ProblemSharedAddress = "shared_address"
	ProblemOffboarded    = "offboarded"
	ProblemAddressBarred = "address_not_allowed"
)

// Roles of a person in an owner record.
const (
	RoleOwner  = "owner"
	RoleBackup = "backup"
)

// NewContactResolver finds the people an owner record names by the rules of the personal
// warnings, without the warnings themselves. A nil accepts takes every address, which is the
// rule of an installation with no channel for personal mail.
func NewContactResolver(s *store.Store, accepts func(string) bool) *ExpiryOwners {
	return &ExpiryOwners{store: s, accepts: accepts}
}

// ContactResolver finds the people an owner record names by the rules of the channel for
// personal mail, or of no channel when the installation has none.
func (d *Dispatcher) ContactResolver(s *store.Store) *ExpiryOwners {
	for _, ch := range d.channels {
		if email, ok := ch.(NamedAddressPolicy); ok && ch.Name() == "email" && email.AddressesRecipients() {
			return NewContactResolver(s, email.AcceptsNamedAddress)
		}
	}
	return NewContactResolver(s, nil)
}

// NamedPerson is one name of an owner record and what comes of it: a person who can be asked
// and can answer, or the reason there is none. PersonRef is empty when no account is known.
type NamedPerson struct {
	Position    int
	Role        string
	Name        string
	Subject     string
	PersonRef   string
	DisplayName string
	Email       string
	Roles       []string
	Problem     string
}

// Eligible reports whether the person can be asked and can answer for the role.
func (p NamedPerson) Eligible() bool { return p.Problem == "" }

// NamedPeopleTx lists every name of the owner record, in the order of the warnings. Who is
// eligible is decided by eligibleContactsTx alone; the rest is the reason each other name is
// not, found from the member records.
func (e *ExpiryOwners) NamedPeopleTx(ctx context.Context, tx pgx.Tx, tenant string, owner store.Owner) ([]NamedPerson, error) {
	chain, err := store.OwnerEscalationChain(owner.EscalationChain)
	if err != nil {
		return nil, err
	}
	contacts, err := e.eligibleContactsTx(ctx, tx, tenant, owner, chain)
	if err != nil {
		return nil, err
	}
	eligible := make(map[int]store.ExpiryContact, len(contacts))
	listed := make(map[string]bool, len(contacts))
	for _, c := range contacts {
		eligible[c.Position] = c
		listed[c.Subject] = true
	}
	primary := ""
	if owner.Kind == store.OwnerUser {
		primary = strings.TrimSpace(owner.Email)
	}
	names := append([]string{primary}, chain...)
	members, err := e.store.NamedMembersTx(ctx, tx, tenant, names)
	if err != nil {
		return nil, err
	}
	var out []NamedPerson
	for position, name := range names {
		if position == 0 && owner.Kind != store.OwnerUser {
			continue
		}
		person := NamedPerson{Position: position, Role: RoleBackup, Name: name}
		if position == 0 {
			person.Role = RoleOwner
		}
		if c, ok := eligible[position]; ok {
			person.Subject, person.Email, person.Roles = c.Subject, c.Email, c.Roles
			person.PersonRef = privacyref.SubjectRef(tenant, c.Subject)
			if known := members[position]; len(known) == 1 {
				person.DisplayName = known[0].DisplayName
			}
		} else {
			if known := members[position]; len(known) == 1 && listed[known[0].Subject] {
				// The same person is named twice; the first name stands for them.
				continue
			}
			e.explainTx(&person, tenant, members[position])
		}
		out = append(out, person)
	}
	return out, nil
}

// explainTx names why a name that eligibleContactsTx left out is left out.
func (e *ExpiryOwners) explainTx(person *NamedPerson, tenant string, known []store.NamedMember) {
	switch {
	case person.Name == "":
		person.Problem = ProblemNoAddress
	case len(known) == 0:
		person.Problem = ProblemNoAccount
	case len(known) > 1:
		person.Problem = ProblemSharedAddress
	default:
		m := known[0]
		person.Subject, person.DisplayName = m.Subject, m.DisplayName
		person.PersonRef = privacyref.SubjectRef(tenant, m.Subject)
		switch {
		case m.Status != "active" || m.OffboardPending:
			person.Problem = ProblemOffboarded
		case strings.TrimSpace(m.Email) == "":
			person.Problem = ProblemNoAddress
		case m.MailboxUsers > 1:
			person.Problem = ProblemSharedAddress
		case e.accepts != nil && !e.accepts(m.Email):
			person.Problem = ProblemAddressBarred
		default:
			person.Problem = ProblemNoAccount
		}
	}
}

// Mails reports whether a request can go out as personal mail: the installation has a channel
// that addresses people. Without one, only the console asks.
func (e *ExpiryOwners) Mails() bool { return e != nil && e.accepts != nil }
