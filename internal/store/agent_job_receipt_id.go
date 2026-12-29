// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/tenantview"
)

// The receipt ID of a verified agent job result (C0543, M0067) has two shapes:
//
//	agent-job:<job>:<attempt>:verified        legacy: <job> is the number the agent signed
//	agent-job:v2:<ref>:<attempt>:verified     <ref> is the tenant's keyed reference
//
// certificate.reprotection_cutover carries the ID in a tenant-readable event.
// The legacy shape names the job by the number in the agent's signed statement;
// an event written before the agents were given per-tenant numbers carries the
// raw outbox row there. A new cutover event (schema
// CertificateReprotectionCutoverRefSchemaVersion) names the row by the keyed
// reference, so a reader tells the shapes apart by magnitude and by the event's
// schema version, and a raw row is never a valid value in the new shape.
//
// Segments are matched whole, never by text prefix of a counter.

// CertificateReprotectionCutoverRefSchemaVersion is the schema version of a
// certificate.reprotection_cutover event whose receipt ID names the job by the
// tenant's reference. Earlier versions carry the legacy shape.
const CertificateReprotectionCutoverRefSchemaVersion = 2

const (
	agentJobReceiptPrefix  = "agent-job:"
	agentJobReceiptV2Tag   = "v2"
	agentJobReceiptOutcome = "verified"
)

// AgentJobVerifiedReceiptID is the receipt ID a new cutover uses for the
// outbox row jobRow: the tenant's reference stands in for the row. ok is false
// when the row cannot be referenced; the caller must refuse rather than fall
// back to the legacy shape.
func AgentJobVerifiedReceiptID(tenantID string, jobRow int64, attempt int) (string, bool) {
	if attempt <= 0 {
		return "", false
	}
	ref := tenantview.EncodeRef(tenantID, tenantview.OutboxID, jobRow)
	if !tenantview.IsRef(ref) {
		return "", false
	}
	return agentJobReceiptPrefix + agentJobReceiptV2Tag + ":" + strconv.FormatInt(ref, 10) + ":" +
		strconv.Itoa(attempt) + ":" + agentJobReceiptOutcome, true
}

// AgentJobLegacyVerifiedReceiptID is the legacy shape for the number the agent
// signed. It exists to read and to honor work that began before the change.
func AgentJobLegacyVerifiedReceiptID(signedJob int64, attempt int) string {
	return agentJobReceiptPrefix + strconv.FormatInt(signedJob, 10) + ":" + strconv.Itoa(attempt) + ":" + agentJobReceiptOutcome
}

type agentJobReceipt struct {
	number  int64 // legacy: the signed job number; v2: the reference
	attempt int
	v2      bool
}

// parseAgentJobReceiptID splits a receipt ID by whole segment. Numbers must be
// canonical decimals: no sign, no leading zero, no spaces.
func parseAgentJobReceiptID(id string) (agentJobReceipt, bool) {
	parts := strings.Split(id, ":")
	var out agentJobReceipt
	switch {
	case len(parts) == 4 && parts[0] == "agent-job" && parts[3] == agentJobReceiptOutcome:
		out.number = canonicalPositive(parts[1])
		out.attempt = canonicalAttempt(parts[2])
	case len(parts) == 5 && parts[0] == "agent-job" && parts[1] == agentJobReceiptV2Tag && parts[4] == agentJobReceiptOutcome:
		out.v2 = true
		out.number = canonicalPositive(parts[2])
		out.attempt = canonicalAttempt(parts[3])
	default:
		return agentJobReceipt{}, false
	}
	if out.number <= 0 || out.attempt <= 0 {
		return agentJobReceipt{}, false
	}
	if out.v2 {
		if !tenantview.IsRef(out.number) {
			return agentJobReceipt{}, false
		}
	} else if out.number >= tenantview.RefBase {
		return agentJobReceipt{}, false
	}
	return out, true
}

// Attempts are native ints. Parse at that width so a larger wire value
// cannot wrap into an earlier attempt on a 32-bit reader.
func canonicalAttempt(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || int64(n) > 1<<53 || strconv.Itoa(n) != s {
		return 0
	}
	return n
}

func canonicalPositive(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > 1<<53 || strconv.FormatInt(n, 10) != s {
		return 0
	}
	return n
}

// AgentJobReceiptShape reports the shape of a verified-receipt ID without a
// tenant: legacy, v2, or neither.
func AgentJobReceiptShape(id string) (legacy, v2 bool) {
	r, ok := parseAgentJobReceiptID(id)
	if !ok {
		return false, false
	}
	return !r.v2, r.v2
}

// AgentJobReceiptSignedJob resolves a receipt ID to the job number the agent's
// signed statement must carry and the attempt. A legacy ID names that number
// directly; a v2 ID names the outbox row by reference, and the number is the
// tenant's scrambling of that row (the one the agent was given). ok is false
// for a malformed ID and for a reference this deployment did not make for the
// tenant.
func AgentJobReceiptSignedJob(tenantID, id string) (signedJob int64, attempt int, ok bool) {
	r, parsed := parseAgentJobReceiptID(id)
	if !parsed {
		return 0, 0, false
	}
	if !r.v2 {
		return r.number, r.attempt, true
	}
	row, found := tenantview.DecodeRef(tenantID, tenantview.OutboxID, r.number)
	if !found || row <= 0 {
		return 0, 0, false
	}
	signed := tenantview.MaskID(tenantID, tenantview.OutboxID, row)
	if signed <= 0 {
		return 0, 0, false
	}
	return signed, r.attempt, true
}
