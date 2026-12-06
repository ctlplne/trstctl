// SPDX-License-Identifier: LicenseRef-trstctl-EE

package billing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/usage"
)

var ErrIssuanceHistoryUnknown = errors.New("billing: issuance history is not verified")

// RefreshIssuedCounters materializes hourly totals from committed mint facts.
// It does not depend on a serving process surviving long enough to flush a hint.
// Each customer commits separately, and repeated or concurrent refreshes replace
// totals rather than incrementing them again. Recovery proves counts, not uptime:
// this path must never widen observation coverage.
func (p *PGStore) RefreshIssuedCounters(ctx context.Context) error {
	if p == nil || p.store == nil {
		return errors.New("billing: durable issuance store is unavailable")
	}
	// One serial sweep cannot outlive the next minute tick or accumulate workers.
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tenants, err := p.store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var failures []error
	order := rotateStart(len(tenants), p.issuedCursor.Load())
	processed := uint64(0)
	defer func() { p.issuedCursor.Add(processed) }()
	for _, idx := range order {
		tenant := tenants[idx]
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		processed++
		// The recount reads only this customer's rows, outside any shared
		// lock, so it gets longer than the locked write does.
		began := time.Now()
		tenantCtx, stop := context.WithTimeout(ctx, issuedTenantWait)
		err := p.refreshIssuedTenant(tenantCtx, tenant.TenantID)
		stop()
		if took := time.Since(began); took > issuedLockWait {
			slog.Warn("metering issuance recount was slow", slog.String("tenant_id", tenant.TenantID), slog.Duration("took", took))
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("billing: refresh issuance for %s: %w", tenant.TenantID, err))
		}
	}
	return errors.Join(failures...)
}

// rotateStart returns the indexes 0..n-1 starting at cursor mod n, so each
// sweep begins where the previous budget-limited one stopped.
func rotateStart(n int, cursor uint64) []int {
	if n <= 0 {
		return nil
	}
	start := int(cursor % uint64(n)) // #nosec G115 -- the remainder is below n, which is an int (CWE-190)
	out := make([]int, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, (start+i)%n)
	}
	return out
}

// issuedMark is what one replica last saw of a customer's mint facts and
// issuance meter. While it is unchanged the hourly totals are not recounted.
type issuedMark struct {
	firstSequence, lastSequence int64
	meterRows, meterTotal       int64
}

// issuedLockWait bounds the short write under the deployment-wide projection
// lock; the recount itself runs before it, outside that lock (C0208).
const issuedLockWait = 5 * time.Second

// issuedTenantWait bounds one customer's whole refresh, so one long history
// cannot use up a sweep.
const issuedTenantWait = 20 * time.Second

const issuedMarkSQL = `SELECT
	coalesce((SELECT min(event_sequence) FROM certificate_metadata_receipts WHERE tenant_id=$1),0),
	coalesce((SELECT max(event_sequence) FROM certificate_metadata_receipts WHERE tenant_id=$1),0),
	(SELECT count(*) FROM provider_usage_meters WHERE tenant_id=$1 AND meter=$2),
	coalesce((SELECT sum(value) FROM provider_usage_meters WHERE tenant_id=$1 AND meter=$2),0)::bigint`

func scanIssuedMark(ctx context.Context, tx pgx.Tx, tenantID string) (issuedMark, error) {
	var m issuedMark
	err := tx.QueryRow(ctx, issuedMarkSQL, tenantID, usage.MeterCertificatesIssued).Scan(&m.firstSequence, &m.lastSequence, &m.meterRows, &m.meterTotal)
	return m, err
}

// refreshIssuedTenant recounts one customer's hourly mint totals. The check
// that the issuance history is known and the recount read the customer's own
// rows and take no shared lock; only the write of the changed hours runs under
// the projection lock, and only when the mint facts are still the ones that
// were counted. A customer with a long history therefore costs the others a
// short write, not its recount (C0208).
func (p *PGStore) refreshIssuedTenant(ctx context.Context, tenantID string) error {
	var (
		unknown bool
		mark    issuedMark
		hours   []time.Time
		counts  []int64
		counted bool
	)
	if err := p.tx(ctx, tenantID, func(tx pgx.Tx) error {
		hours, counts, counted = []time.Time{}, []int64{}, false
		if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM tenants WHERE tenant_id=$1 AND responder_issuance_history_known IS TRUE)
			OR EXISTS (
			SELECT 1 FROM certificate_metadata_receipts
			WHERE tenant_id=$1 AND (issuance_status IS NULL OR issuance_status='unverifiable')
		) OR EXISTS (SELECT 1 FROM ca_issued_certs c WHERE c.tenant_id=$1
			AND (c.issuance_event_id IS NULL OR
				(c.issuance_event_type NOT IN ('edge.delegation.issued', 'tsa.certificate.registered') AND NOT EXISTS (
					SELECT 1 FROM certificate_metadata_receipts r
					WHERE r.tenant_id=$1 AND r.event_id=c.issuance_event_id))))`, tenantID).Scan(&unknown); err != nil {
			return err
		}
		if unknown {
			return nil
		}
		var err error
		if mark, err = scanIssuedMark(ctx, tx, tenantID); err != nil {
			return err
		}
		if seen, ok := p.issuedSeen.Load(tenantID); ok && seen.(issuedMark) == mark {
			return nil
		}
		// One statement, so the hours and the mark beside them are one view.
		rows, err := tx.Query(ctx, `WITH mints AS (
				SELECT DISTINCT ON (issuance_fingerprint) issuance_time AS minted_at
				FROM certificate_metadata_receipts
				WHERE tenant_id=$1 AND issuance_status='mint'
				ORDER BY issuance_fingerprint,event_sequence
			), span AS (
				SELECT coalesce(min(event_sequence),0) AS first_sequence, coalesce(max(event_sequence),0) AS last_sequence
				FROM certificate_metadata_receipts WHERE tenant_id=$1
			)
			SELECT date_trunc('hour',minted_at,'UTC'), count(*), span.first_sequence, span.last_sequence
			FROM mints, span GROUP BY 1, span.first_sequence, span.last_sequence ORDER BY 1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		counted = true
		for rows.Next() {
			var hour time.Time
			var count, first, last int64
			if err := rows.Scan(&hour, &count, &first, &last); err != nil {
				return err
			}
			if first != mark.firstSequence || last != mark.lastSequence {
				// A mint landed between the two reads: count again next sweep.
				counted = false
			}
			hours, counts = append(hours, hour), append(counts, count)
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	if unknown {
		p.issuedSeen.Delete(tenantID)
		return ErrIssuanceHistoryUnknown
	}
	if !counted {
		return nil
	}
	lockCtx, stop := context.WithTimeout(ctx, issuedLockWait)
	defer stop()
	// Keep the established privacy -> projection -> tenant-lifecycle order.
	// The projection lock prevents a snapshot/rebuild from taking table locks
	// ahead of our lifecycle lock. Other replicas use the same lock, and the
	// write is refused unless the mint facts are the counted ones, so a stale
	// recount cannot overwrite a newer one. Live minting remains independent.
	return p.store.WithPrivacyReadModelReplacementBarrier(lockCtx, func(ctx context.Context) error {
		return p.store.WithProjectionLock(ctx, func(ctx context.Context) error {
			return p.tx(ctx, tenantID, func(tx pgx.Tx) error {
				if _, err := p.store.LockLiveTenantRegistrationSnapshotTx(ctx, tx, tenantID); err != nil {
					if errors.Is(err, corestore.ErrApplicationSecretTenantEpochMismatch) {
						// The customer disappeared after registry enumeration. No
						// data was carried from that enumeration into this transaction.
						return nil
					}
					return err
				}
				now, err := scanIssuedMark(ctx, tx, tenantID)
				if err != nil {
					return err
				}
				if now.firstSequence != mark.firstSequence || now.lastSequence != mark.lastSequence {
					return nil
				}
				if _, err := tx.Exec(ctx, `DELETE FROM provider_usage_meters
					WHERE tenant_id=$1 AND meter=$2 AND NOT (period_start = ANY($3::timestamptz[]))`,
					tenantID, usage.MeterCertificatesIssued, hours); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO provider_usage_meters
					(tenant_id,meter,period_start,kind,value)
					SELECT $1,$2,h,'counter',c FROM unnest($3::timestamptz[],$4::bigint[]) AS t(h,c)
					ON CONFLICT (tenant_id,meter,period_start)
					DO UPDATE SET value=EXCLUDED.value,kind='counter',updated_at=now()
					WHERE provider_usage_meters.value IS DISTINCT FROM EXCLUDED.value
					   OR provider_usage_meters.kind IS DISTINCT FROM 'counter'`,
					tenantID, usage.MeterCertificatesIssued, hours, counts); err != nil {
					return err
				}
				after, err := scanIssuedMark(ctx, tx, tenantID)
				if err != nil {
					return err
				}
				// Remembered when the transaction commits; a rollback leaves a
				// mark that no longer matches, which only costs a recount.
				p.issuedSeen.Store(tenantID, after)
				return nil
			})
		})
	})
}
