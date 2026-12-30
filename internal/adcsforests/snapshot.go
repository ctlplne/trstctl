// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"context"
	"encoding/json"
	"errors"
	"math"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/store"
)

func init() {
	// A person can be erased even while the forest's next page is outstanding.
	store.RegisterPersonColumns([]string{"adcs_forest_read_pages.requester"}, []string{"adcs_forest_read_pages.common_name"})
}

// A stop or new request can make staged rows obsolete. Compare against
// the newly projected read, so a late event cannot clear a newer request
// and a schedule change never clears an ongoing one-time read.
func discardStalePages(ctx context.Context, tx pgx.Tx, tenantID, forestID string, seq int64) error {
	if _, err := tx.Exec(ctx, `DELETE FROM adcs_forest_read_pages p USING adcs_forests f
        WHERE p.tenant_id=$1 AND p.forest_id=$2 AND f.tenant_id=$1 AND f.forest_id=$2
          AND f.event_sequence=$3 AND p.read_id IS DISTINCT FROM f.read_id`, tenantID, forestID, seq); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE adcs_forests SET read_trusts=NULL, read_trusts_at=NULL, read_trust_error=''
        WHERE tenant_id=$1 AND forest_id=$2 AND event_sequence=$3 AND (read_id IS NULL OR read_page=0)`, tenantID, forestID, seq)
	return err
}

// applyPage stages certificates until an entire read succeeds. A failure,
// rejected row or stop must not remove a previously observed dependency.
func (p *Projection) applyPage(ctx context.Context, tx pgx.Tx, ev eventspec.Event, seq int64) error {
	page, err := decode[ReadPage](ev)
	if err != nil {
		return err
	}
	r := page.Report
	var rejected int
	err = tx.QueryRow(ctx, `SELECT rows_rejected FROM adcs_forests
        WHERE tenant_id=$1 AND forest_id=$2 AND removed_at IS NULL AND event_sequence<$3
          AND read_id=$4 AND read_page=$5 FOR UPDATE`, ev.TenantID, page.ForestID, seq, r.ReadID, r.Page).Scan(&rejected)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	exec := func(query string, args ...any) error {
		_, err := tx.Exec(ctx, query, append([]any{ev.TenantID, page.ForestID}, args...)...)
		return err
	}
	at := ev.Time.UTC()
	if r.Page == 0 {
		rejected = 0
		trusts, err := json.Marshal(nonNil(r.Trusts))
		if err != nil {
			return err
		}
		if err := exec(`UPDATE adcs_forests SET read_trusts=CASE WHEN $3 THEN $4::jsonb END,
                read_trusts_at=CASE WHEN $3 THEN $5::timestamptz END, read_trust_error=$6
            WHERE tenant_id=$1 AND forest_id=$2`, r.TrustsRead, trusts, at, r.TrustError); err != nil {
			return err
		}
	}
	// The public counter is a PostgreSQL integer. Saturate it even if a
	// relay supplies a larger count, so the event remains replayable.
	rejected += min(r.Rejected, math.MaxInt32-rejected)
	if rejected == 0 && r.Error == "" && len(r.Certificates) > 0 {
		certs, err := json.Marshal(r.Certificates)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO adcs_forest_read_pages
                (tenant_id,forest_id,read_id,ca_config,request_id,serial,template,requester,common_name,not_after)
            SELECT $1,$2,$3,c.ca_config,c.request_id,c.serial,coalesce(c.template,''),coalesce(c.requester,''),coalesce(c.common_name,''),c.not_after
            FROM jsonb_to_recordset($4::jsonb) AS c(ca_config text,request_id bigint,serial text,template text,requester text,common_name text,not_after timestamptz)
            ON CONFLICT DO NOTHING`, ev.TenantID, page.ForestID, r.ReadID, certs)
		if err != nil {
			return err
		}
		// A repeated request ID across pages is not a complete snapshot.
		rejected = len(r.Certificates) - int(tag.RowsAffected())
	}
	if !r.Done && r.Error == "" {
		return exec(`UPDATE adcs_forests SET read_requested_at=$3,rows_rejected=$4,event_sequence=$5,read_page=read_page+1
            WHERE tenant_id=$1 AND forest_id=$2`, at, rejected, seq)
	}
	if rejected > 0 || r.Error != "" {
		reason := r.Error
		if reason == "" {
			reason = "the relay returned unreadable or duplicate certificate rows. Check the CA database and read again"
		}
		if err := exec(`UPDATE adcs_forests SET read_id=NULL,read_page=0,failed_since=coalesce(failed_since,$3),
                last_error=$4,rows_rejected=$5,event_sequence=$6 WHERE tenant_id=$1 AND forest_id=$2`, at, reason, rejected, seq); err != nil {
			return err
		}
		return discardStalePages(ctx, tx, ev.TenantID, page.ForestID, seq)
	}

	// Publish both sets in this transaction. A directory failure leaves
	// its old trust list in place with a separate error and observation time.
	if err := exec(`DELETE FROM adcs_forest_certs WHERE tenant_id=$1 AND forest_id=$2`); err != nil {
		return err
	}
	if err := exec(`INSERT INTO adcs_forest_certs (tenant_id,forest_id,read_id,ca_config,request_id,serial,template,requester,common_name,not_after)
        SELECT tenant_id,forest_id,read_id,ca_config,request_id,serial,template,requester,common_name,not_after
        FROM adcs_forest_read_pages WHERE tenant_id=$1 AND forest_id=$2 AND read_id=$3`, r.ReadID); err != nil {
		return err
	}
	if err := exec(`DELETE FROM adcs_forest_trusts t USING adcs_forests f
        WHERE t.tenant_id=$1 AND t.forest_id=$2 AND f.tenant_id=$1 AND f.forest_id=$2 AND f.read_trusts IS NOT NULL`); err != nil {
		return err
	}
	if err := exec(`INSERT INTO adcs_forest_trusts (tenant_id,forest_id,partner,direction,kind)
        SELECT f.tenant_id,f.forest_id,t.partner,t.direction,t.kind
        FROM adcs_forests f CROSS JOIN LATERAL jsonb_to_recordset(f.read_trusts) AS t(partner text,direction text,kind text)
        WHERE f.tenant_id=$1 AND f.forest_id=$2 ON CONFLICT DO NOTHING`); err != nil {
		return err
	}
	if err := exec(`UPDATE adcs_forests SET read_id=NULL,read_page=0,ok_at=$3,failed_since=NULL,last_error='',
            rows_rejected=0,trust_error=read_trust_error,trusts_at=coalesce(read_trusts_at,trusts_at),event_sequence=$4
        WHERE tenant_id=$1 AND forest_id=$2`, at, seq); err != nil {
		return err
	}
	return discardStalePages(ctx, tx, ev.TenantID, page.ForestID, seq)
}
