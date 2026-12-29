// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// agentCSRRefsSetting is the transaction-local setting that carries, to SQL
// that joins an agent CSR key to its outbox job, a JSON object of
// {"<raw job ID>": "<reference text>"}. The reference is a keyed permutation
// only the application can compute, so the database is handed the pairs the
// statement can need. Raw job IDs stay in the database; they never leave it.
const agentCSRRefsSetting = "trstctl.agentcsr_refs"

// agentCSRRefsSQL is the SQL expression for the reference text of the job whose
// raw ID text is jobIDText, or NULL when the setting does not name the job. The
// subselect is uncorrelated, so the setting is parsed once per statement.
func agentCSRRefsSQL(jobIDText string) string {
	return `((SELECT COALESCE(NULLIF(current_setting('` + agentCSRRefsSetting + `', true), ''), '{}')::jsonb) ->> ` + jobIDText + `)`
}

// agentCSRKeyJoinSQL is the condition "key (a column or expression) is an
// agent CSR key of the job whose raw ID text is jobIDText": the legacy shape by
// whole job segment, and the reference shape through the setting. It matches
// whole segments, so job 12 never selects job 123's keys.
func agentCSRKeyJoinSQL(key, jobIDText string) string {
	return `(split_part(` + key + `, ':', 1) = 'agentcsr' AND (split_part(` + key + `, ':', 2) = ` + jobIDText + `
	   OR (split_part(` + key + `, ':', 2) = 'v2' AND split_part(` + key + `, ':', 3) = ` + agentCSRRefsSQL(jobIDText) + `)))`
}

func setAgentCSRRefsTx(ctx context.Context, tx pgx.Tx, refs map[string]string) error {
	setting, err := agentCSRRefsRead(refs)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, setting.sql, setting.args...)
	return err
}

// agentCSRRefsRead is the statement that hands refs to the statements after it.
func agentCSRRefsRead(refs map[string]string) (TenantRead, error) {
	if refs == nil {
		refs = map[string]string{}
	}
	body, err := json.Marshal(refs)
	return TenantRead{sql: `SELECT set_config('` + agentCSRRefsSetting + `', $1, true)`, args: []any{string(body)}}, err
}

// agentCSRRefsForIdentityTx hands the transaction the references of the host
// and network renewal jobs of identityID, the jobs identityRevocationBinding
// joins to a certificate's key.
func agentCSRRefsForIdentityTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string) error {
	rows, err := tx.Query(ctx,
		`SELECT id FROM outbox
		  WHERE tenant_id = $1 AND destination = 'endpoint.renew' AND required_agent_role IN ('host', 'host_led', 'network')
		    AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = $2::text`, tenantID, identityID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	refs := make(map[string]string, len(ids))
	for _, id := range ids {
		if ref := AgentCSRRefText(tenantID, id); ref != "" {
			refs[strconv.FormatInt(id, 10)] = ref
		}
	}
	return setAgentCSRRefsTx(ctx, tx, refs)
}

// agentCSRRefsForKeysTx hands the transaction the references of the jobs the
// given certificates' keys name, for a statement that starts from certificates.
func agentCSRRefsForKeysTx(ctx context.Context, tx pgx.Tx, tenantID string, keys []string) error {
	refs := map[string]string{}
	for _, key := range keys {
		if id, ok := AgentCSRJobID(tenantID, key); ok {
			if ref := AgentCSRRefText(tenantID, id); ref != "" {
				refs[strconv.FormatInt(id, 10)] = ref
			}
		}
	}
	return setAgentCSRRefsTx(ctx, tx, refs)
}

// agentCSRRefsForFingerprintTx is agentCSRRefsForKeysTx for one certificate.
func agentCSRRefsForFingerprintTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string) error {
	rows, err := tx.Query(ctx,
		`SELECT COALESCE(issuance_idempotency_key, '') FROM certificates
		  WHERE tenant_id = $1 AND fingerprint = $2 AND issuance_idempotency_key LIKE 'agentcsr:v2:%'`, tenantID, fingerprint)
	if err != nil {
		return err
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	return agentCSRRefsForKeysTx(ctx, tx, tenantID, keys)
}

// agentCSRTargetJobRefsTx lists the host renewal jobs of a target with the
// reference text of each, as parallel arrays.
func agentCSRTargetJobRefsTx(ctx context.Context, tx pgx.Tx, tenantID, targetID string) ([]int64, []string, error) {
	rows, err := tx.Query(ctx,
		`SELECT id FROM outbox
		  WHERE tenant_id = $1 AND destination = 'endpoint.renew'
		    AND convert_from(payload, 'UTF8')::jsonb ->> 'target_id' = $2`, tenantID, targetID)
	if err != nil {
		return nil, nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, nil, err
	}
	outIDs, refs := make([]int64, 0, len(ids)), make([]string, 0, len(ids))
	for _, id := range ids {
		if ref := AgentCSRRefText(tenantID, id); ref != "" {
			outIDs, refs = append(outIDs, id), append(refs, ref)
		}
	}
	return outIDs, refs, nil
}

// agentCSRJobKeyArgs are the two job-segment values a statement compares one
// job's outbox or certificate keys to: the raw ID text and the reference text
// (nil when the job cannot be referenced, so no key ever matches it).
func agentCSRJobKeyArgs(tenantID string, jobID int64) (string, *string) {
	legacy, ref := agentCSRJobSegments(tenantID, jobID)
	if ref == "" {
		return legacy, nil
	}
	return legacy, &ref
}

// agentCSRJobsKeyArgs is agentCSRJobKeyArgs for several jobs.
func agentCSRJobsKeyArgs(tenantID string, jobIDs []int64) (legacy, refs []string) {
	legacy, refs = make([]string, 0, len(jobIDs)), make([]string, 0, len(jobIDs))
	for _, id := range jobIDs {
		l, r := agentCSRJobSegments(tenantID, id)
		legacy = append(legacy, l)
		if r != "" {
			refs = append(refs, r)
		}
	}
	return legacy, refs
}

// agentCSRRefArg is the reference text of job as a statement argument: nil
// (SQL NULL, which equals nothing) when the job cannot be referenced.
func agentCSRRefArg(tenantID string, jobID int64) *string {
	_, ref := agentCSRJobKeyArgs(tenantID, jobID)
	return ref
}
