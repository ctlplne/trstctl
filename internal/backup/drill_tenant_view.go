// SPDX-License-Identifier: BUSL-1.1

package backup

// TenantView returns the attestation a tenant of a shared deployment may read
// (C0491). A drill restores the whole deployment, so its row counts, event
// totals, key and secret counts and sealed-tenant count describe every tenant
// together; copied into each tenant's history they let one tenant watch the
// others' size and growth. The view keeps what a tenant needs to trust
// recovery: the outcome, the attempt times, the measured RPO and RTO, the
// health checks, the restored artifact names and the stated limits.
func (a DrillAttestation) TenantView() DrillAttestation {
	out := a
	out.EventsRestored = 0
	out.PostgresRecordsRestored = 0
	out.PostgresTablesRestored = nil
	out.ReportsRestored = 0
	out.ReportsMissingAtBackup = 0
	out.EventsVerified = 0
	out.KeysVerified = 0
	out.SecretsVerified = 0
	out.SealedTenantsNotOpened = 0
	out.ArtifactsRestored = append([]string(nil), a.ArtifactsRestored...)
	out.Limitations = append(append([]string(nil), a.Limitations...),
		"Deployment-wide counts are withheld from this record because the deployment hosts more than one tenant; the operator's server log carries them.")
	if a.Outcome == DrillRestored {
		out.Detail = "The complete backup set restored into an isolated ephemeral target. PostgreSQL, the event " +
			"log, the signer, and the recovered server all passed health checks, and the restored state read " +
			"back consistently with the backup. The state it holds is " + humaniseAge(a.RPOSeconds) + " old."
	}
	return out
}
