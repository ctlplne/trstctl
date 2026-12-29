// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A ticket about a failing renewal is over as soon as the renewal is not failing any more,
// also when a late notice opened it after the recovery, and when the identity is gone.
func TestATicketAboutAFailingRenewalEndsWithTheFailure(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	at := time.Now().UTC().Truncate(time.Microsecond)
	states := []string{"renewing", "renewal_failed", "deployed", "retired", "revoked"}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO owners (id, tenant_id, kind, name) VALUES (md5('ticket-owner')::uuid, $1, 'workload', 'ticket-owner')`, tenantA); err != nil {
			return err
		}
		for i, state := range append(states, "gone") {
			if state != "gone" {
				if _, err := tx.Exec(ctx, `INSERT INTO identities (id, tenant_id, kind, name, owner_id, status, attributes)
					VALUES (md5($2::text)::uuid, $1, 'x509_certificate', $2::text || '.example.test', md5('ticket-owner')::uuid, $2::text, '{}'::jsonb)`, tenantA, state); err != nil {
					return err
				}
			}
			var id string
			if err := tx.QueryRow(ctx, `SELECT md5($1::text)::uuid::text`, state).Scan(&id); err != nil {
				return err
			}
			if err := s.ApplyITSMTicketStepTx(ctx, tx, tenantA, store.ITSMTicketStep{Step: store.ITSMStepOpening,
				ITSMTicket: store.ITSMTicket{ID: state, System: "jira", ChannelID: "jira", CaseKey: "renewal:" + id}}, at, uint64(i+1)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	over, err := s.EndedITSMCases(ctx, tenantA, 100)
	if err != nil {
		t.Fatal(err)
	}
	var ended []string
	for _, ticket := range over {
		ended = append(ended, ticket.ID)
	}
	slices.Sort(ended)
	if want := []string{"deployed", "gone", "retired", "revoked"}; !slices.Equal(ended, want) {
		t.Errorf("ended cases = %v, want %v", ended, want)
	}
}
