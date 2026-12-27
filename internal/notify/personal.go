// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
)

// toldLimit is the person responsible and the deputy.
const toldLimit = 2

// ToldPersonallyTx is the one rule for who hears about an owner's credential directly: the
// address of the owner record, whether it is a person, a team, a service or a vendor, and then
// the people the record names who can be reached. It needs no account to be told; answering a
// warning still does. It returns nobody when the installation has no channel for personal mail.
func (e *ExpiryOwners) ToldPersonallyTx(ctx context.Context, tx pgx.Tx, tenant string, owner store.Owner) ([]NamedPerson, error) {
	if !e.Mails() || owner.ID == "" {
		return nil, nil
	}
	var told []NamedPerson
	seen := map[string]bool{}
	add := func(person NamedPerson) {
		address := strings.ToLower(person.Email)
		if len(told) < toldLimit && address != "" && !seen[address] && e.accepts(person.Email) {
			seen[address] = true
			told = append(told, person)
		}
	}
	add(NamedPerson{Role: RoleOwner, DisplayName: owner.Name, Email: strings.TrimSpace(owner.Email),
		PersonRef: privacyref.SubjectRef(tenant, "owner-record:"+owner.ID)})
	people, err := e.NamedPeopleTx(ctx, tx, tenant, owner)
	if err != nil {
		return nil, err
	}
	for _, person := range people {
		if person.Eligible() {
			add(person)
		}
	}
	return told, nil
}

// SetOwnerDirectory lets every notice about an owner's credential reach the owner's own
// address beside the team's list.
func (d *Dispatcher) SetOwnerDirectory(s *store.Store) { d.directory = s }

// ownerAddresses are the addresses that a notice about an owner's credential also goes to.
// A request addressed to one person has its recipient already.
func (d *Dispatcher) ownerAddresses(ctx context.Context, a Alert) ([]string, error) {
	if d.directory == nil || a.OwnerID == "" || a.Recipient != nil || a.Kind == KindNotificationChannelTest {
		return nil, nil
	}
	resolver := d.ContactResolver(d.directory)
	if !resolver.Mails() {
		return nil, nil
	}
	owner, err := d.directory.GetOwner(ctx, a.TenantID, a.OwnerID)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("notify: read the owner to tell: %w", err)
	}
	// A warning about expiry asks the owner's people by name, when the operator switched
	// that on; only an address that cannot be asked so is copied.
	if a.Kind == KindCertificateExpiry && (d.expiryOwners == nil || owner.Kind == store.OwnerUser) {
		return nil, nil
	}
	var out []string
	err = d.directory.WithTenant(ctx, a.TenantID, func(tx pgx.Tx) error {
		told, err := resolver.ToldPersonallyTx(ctx, tx, a.TenantID, owner)
		for _, person := range told {
			if !slices.Contains(out, person.Email) {
				out = append(out, person.Email)
			}
		}
		return err
	})
	return out, err
}
