// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"trstctl.com/trstctl/internal/projections"
)

// DestinationLDAPWriteback is the outbox destination of an LDAP directory
// writeback (A83): a role change or offboarding an operator made in trstctl to
// a member the directory authenticated (a subject that is a DN under the
// tenant's writeback base), applied to the directory's role groups by the
// licensed worker. Control-plane work; no agent claims it.
const DestinationLDAPWriteback = "ldap.writeback"

// LDAPWritebackIntent names the member whose current state the worker writes
// back; it carries no member data, the worker reads the projected row.
type LDAPWritebackIntent struct {
	Subject       string `json:"subject"`
	Change        string `json:"change"`
	SourceEventID string `json:"source_event_id"`
}

// RecordLDAPWriteback appends the outcome of one writeback as audit evidence.
func (o *Orchestrator) RecordLDAPWriteback(ctx context.Context, tenantID string, recorded projections.LDAPWritebackRecorded) error {
	payload, err := json.Marshal(recorded)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventLDAPWritebackRecorded, tenantID, payload)
	return err
}
