// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// servedThoughReplacedSQL holds for a superseded certificate c that an endpoint was last proved
// to serve. The inventory names its replacement from the moment the CA signs it. A server that
// refuses the new certificate keeps the old one, and that one still ends, so its end needs a
// person like the end of any other (see expiryAlertSQL for the warning to the team).
const servedThoughReplacedSQL = `(c.status = 'superseded' AND EXISTS (SELECT 1 FROM connector_delivery_receipts served
	   JOIN identities i ON i.tenant_id = served.tenant_id AND i.id = served.identity_id
	  WHERE served.tenant_id = c.tenant_id AND served.fingerprint = c.fingerprint AND ` + servedEndpointSQL + `
	    AND c.fingerprint = ` + lastServedFingerprintSQL + `))`

// endsInServiceSQL holds for a certificate c whose end somebody still has to prevent.
const endsInServiceSQL = `(c.status = 'active' OR ` + servedThoughReplacedSQL + `)`

// CertificateEndsInServiceTx reports whether somebody still has to prevent the certificate's
// end: it is the current one, or an endpoint still serves it although it was replaced.
func (s *Store) CertificateEndsInServiceTx(ctx context.Context, tx pgx.Tx, c Certificate) (bool, error) {
	if c.Status != "superseded" {
		return c.Status == "active", nil
	}
	var ends bool
	err := tx.QueryRow(ctx, `SELECT `+endsInServiceSQL+` FROM certificates c WHERE c.tenant_id = $1 AND c.id = $2`, c.TenantID, c.ID).Scan(&ends)
	return ends, err
}

// NextExpiryAnswerDue returns when the next personal request about an ending certificate runs
// out, if that happens within the given time. The scheduler then passes it on at once: with a
// short-lived certificate its regular check would take much of the deputy's time.
func (s *Store) NextExpiryAnswerDue(ctx context.Context, now time.Time, within time.Duration) (time.Time, bool, error) {
	var due *time.Time
	err := s.SystemPool().QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: the leader's scheduler asks for one point in time, when the next unanswered personal request of any tenant runs out; no tenant, person or certificate leaves the query (AN-1 exemption).
		`SELECT min(expiry_due_at) FROM outbox WHERE expiry_due_at IS NOT NULL AND expiry_due_at > $1 AND expiry_due_at <= $2`,
		now, now.Add(within)).Scan(&due)
	if err != nil || due == nil {
		return time.Time{}, false, err
	}
	return *due, true, nil
}
