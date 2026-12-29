// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// scimWritebackQueue queues the writeback of a member change for the tenants
// whose SCIM token writes back, when the member is directory-owned (it carries
// a SCIM identity) and the change did not itself come from the directory.
func scimWritebackQueue(st *store.Store, tenants map[string]bool) orchestrator.MemberChangeHook {
	return func(ctx context.Context, tx pgx.Tx, outbox *orchestrator.Outbox, event events.Event, subject, change string) error {
		if !tenants[event.TenantID] {
			return nil
		}
		if event.Actor != nil {
			for _, role := range event.Actor.Roles {
				if role == orchestrator.SCIMProvisionerActorRole {
					return nil
				}
			}
		}
		owned, err := st.TenantMemberDirectoryOwnedTx(ctx, tx, event.TenantID, subject)
		if err != nil || !owned {
			return err
		}
		payload, err := json.Marshal(orchestrator.SCIMWritebackIntent{Subject: subject, Change: change, SourceEventID: event.ID})
		if err != nil {
			return err
		}
		_, err = outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: event.TenantID, Destination: orchestrator.DestinationSCIMWriteback,
			IdempotencyKey: "scim-writeback:" + event.ID, Payload: payload,
			EffectLane: "scim-writeback:" + subject, RequiredAgentRole: "control_plane",
		})
		return err
	}
}

// normalizeWritebackDN lowercases a DN and drops the spaces around its
// separators, the comparison form the suffix check uses.
func normalizeWritebackDN(dn string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(dn)), ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.Join(parts, ",")
}

// ldapWritebackApplies reports whether subject is a directory DN under the
// tenant's writeback base.
func ldapWritebackApplies(baseDNByTenant map[string]string, tenantID, subject string) bool {
	base := normalizeWritebackDN(baseDNByTenant[tenantID])
	if base == "" {
		return false
	}
	dn := normalizeWritebackDN(subject)
	return strings.Contains(dn, "=") && (dn == base || strings.HasSuffix(dn, ","+base))
}

// ldapWritebackQueue queues the writeback of a member change when the member is
// a directory DN under its tenant's writeback base.
func ldapWritebackQueue(baseDNByTenant map[string]string) orchestrator.MemberChangeHook {
	return func(ctx context.Context, tx pgx.Tx, outbox *orchestrator.Outbox, event events.Event, subject, change string) error {
		if !ldapWritebackApplies(baseDNByTenant, event.TenantID, subject) {
			return nil
		}
		payload, err := json.Marshal(orchestrator.LDAPWritebackIntent{Subject: subject, Change: change, SourceEventID: event.ID})
		if err != nil {
			return err
		}
		_, err = outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: event.TenantID, Destination: orchestrator.DestinationLDAPWriteback,
			IdempotencyKey: "ldap-writeback:" + event.ID, Payload: payload,
			EffectLane: "ldap-writeback:" + subject, RequiredAgentRole: "control_plane",
		})
		return err
	}
}
