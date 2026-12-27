// SPDX-License-Identifier: BUSL-1.1

package projections

import "trstctl.com/trstctl/internal/store"

// EventSecretCopyRemovalRequested asks for one copy that a sync wrote at a target to be
// deleted there. It is settled by the events of a scoped sync's delete.
const EventSecretCopyRemovalRequested = "secret.copy.removal_requested" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)

// SecretCopyRemovalRequested is the payload of secret.copy.removal_requested.
type SecretCopyRemovalRequested struct {
	TenantEpoch string `json:"tenant_epoch"`
	ID          string `json:"id"`
	Target      string `json:"target"`
	RemoteKey   string `json:"remote_key"`
	SecretName  string `json:"secret_name"`
	RequestedBy string `json:"requested_by"`
	// Seen is what the reviewed preview read at the target: store.RemovalSawNothing, or
	// store.RemovalSawPrefix and keyed evidence of the value. The queued delete leaves
	// anything else in place.
	Seen string `json:"seen,omitempty"`
	// Approval is the exact single-use approval where two people decide.
	Approval *store.OperationApprovalUse `json:"approval,omitempty"`
}
