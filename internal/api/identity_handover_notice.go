// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/oneline"
	"trstctl.com/trstctl/internal/store"
)

// namedSitesInNotice is how many handed-over sites one message lists by name.
const namedSitesInNotice = 20

// handedOverSite is one site in the message to its owner.
type handedOverSite struct {
	identity store.Identity
	line     string
	// sequence is that of its hand-over, so that a site which is taken back and
	// handed over again is told of again.
	sequence uint64
}

// tellOwnersOfHandOver tells the person responsible for each site and the deputy,
// once for each hand-over, which sites went and to whom. An owner record that
// names nobody who can be reached is told of on the notification channels.
func (a *API) tellOwnersOfHandOver(ctx context.Context, tenantID, to, by string, sites []handedOverSite) error {
	byOwner := map[string][]handedOverSite{}
	var owners []string
	for _, site := range sites {
		if _, seen := byOwner[site.identity.OwnerID]; !seen {
			owners = append(owners, site.identity.OwnerID)
		}
		byOwner[site.identity.OwnerID] = append(byOwner[site.identity.OwnerID], site)
	}
	var alerts []notify.Alert
	for _, ownerID := range owners {
		owner, err := a.store.GetOwner(ctx, tenantID, ownerID)
		if store.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		people, err := a.peopleOfOwner(ctx, tenantID, owner)
		if err != nil {
			return err
		}
		alerts = append(alerts, handOverNotices(tenantID, to, by, owner, byOwner[ownerID], people)...)
	}
	return a.orch.QueuePersonalNotices(ctx, tenantID, alerts)
}

// peopleOfOwner is the person responsible and the deputy: the first two names of
// the owner record that can be reached.
func (a *API) peopleOfOwner(ctx context.Context, tenantID string, owner store.Owner) ([]notify.NamedPerson, error) {
	resolver := a.contacts()
	if !resolver.Mails() {
		return nil, nil
	}
	var out []notify.NamedPerson
	err := a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		people, err := resolver.NamedPeopleTx(ctx, tx, tenantID, owner)
		for _, person := range people {
			if person.Eligible() && len(out) < 2 {
				out = append(out, person)
			}
		}
		return err
	})
	return out, err
}

func handOverNotices(tenantID, to, by string, owner store.Owner, sites []handedOverSite, people []notify.NamedPerson) []notify.Alert {
	lines := make([]string, 0, len(sites))
	keys := make([]string, 0, len(sites))
	for _, site := range sites {
		keys = append(keys, fmt.Sprintf("%s@%d", site.identity.ID, site.sequence))
		if len(lines) < namedSitesInNotice {
			lines = append(lines, site.line)
		}
	}
	slices.Sort(keys)
	list := strings.Join(lines, "; ")
	if more := len(sites) - len(lines); more > 0 {
		list += fmt.Sprintf("; and %d more", more)
	}
	detail := fmt.Sprintf("%s handed over %d %s of %s to %s: %s. trstctl no longer renews them or warns about them. "+
		"Make sure that %s renews them before they end. If this is wrong, take them back while their certificates are valid, under Identities.",
		oneline.Text(by, reviewedText), len(sites), plural(len(sites), "site"), oneline.Text(owner.Name, reviewedText), to, list, to)
	alert := notify.Alert{Kind: notify.KindSitesHandedOver, TenantID: tenantID, OwnerID: owner.ID, OwnerName: owner.Name,
		Subject: owner.Name, Severity: notify.AlertSeverityWarning, Detail: detail}
	key := func(person string) string {
		return "sites-handed-over:" + crypto.SHA256Hex([]byte(owner.ID+"\x00"+person+"\x00"+strings.Join(keys, "\x00")))
	}
	if len(people) == 0 {
		alert.OperationID = key("")
		return []notify.Alert{alert}
	}
	out := make([]notify.Alert, 0, len(people))
	for _, person := range people {
		one := alert
		one.OperationID = key(person.PersonRef)
		one.Recipient = &notify.AlertRecipient{Kind: person.Role, Subject: person.PersonRef, DisplayName: person.DisplayName, Email: person.Email}
		out = append(out, one)
	}
	return out
}
