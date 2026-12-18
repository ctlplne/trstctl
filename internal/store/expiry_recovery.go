// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ExpiryRecoveryFactsTx follows the original certificate's retained binding.
// The transaction must cover the complete review. A hostname, matching owner
// or shared issuer cannot establish which service replaced this certificate.
func (s *Store) ExpiryRecoveryFactsTx(ctx context.Context, tx pgx.Tx, tenant, original string) (ApplicationIdentityFacts, bool, error) {
	var empty, f ApplicationIdentityFacts
	bindings, err := s.CertificateIdentityBindingsTx(ctx, tx, tenant, []string{original})
	if err != nil || len(bindings[original]) != 1 {
		return empty, false, err
	}
	f.ID = bindings[original][0]
	err = tx.QueryRow(ctx, `SELECT i.status,coalesce(i.attributes->>'deployment_target_id',''),coalesce(d.enabled,false)
  FROM identities i
  LEFT JOIN deployment_targets d ON d.tenant_id=i.tenant_id AND d.id::text=i.attributes->>'deployment_target_id'
  WHERE i.tenant_id=$1 AND i.id=$2 AND i.kind IN ('x509_certificate','x509')
  AND NOT EXISTS(SELECT 1 FROM identity_terminal_commands t WHERE t.tenant_id=i.tenant_id AND t.identity_id=i.id AND t.status='pending')
  AND NOT EXISTS(SELECT 1 FROM identities sibling WHERE sibling.tenant_id=i.tenant_id AND sibling.id<>i.id
   AND coalesce(nullif(sibling.attributes->>'endpoint_pool_identity_id',''),sibling.id::text)
      =coalesce(nullif(i.attributes->>'endpoint_pool_identity_id',''),i.id::text))`, tenant, f.ID).Scan(&f.Status, &f.Bound, &f.Enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, false, nil
	}
	if err != nil {
		return empty, false, err
	}
	if err = readApplicationIdentityTx(ctx, tx, tenant, &f); err != nil {
		return empty, false, err
	}
	if f.Previous.ID != original || f.Current.ID == "" || len(f.Members) == 0 {
		return empty, false, nil
	}
	current, err := s.CertificateIdentityBindingsTx(ctx, tx, tenant, []string{f.Current.ID})
	if err != nil || len(current[f.Current.ID]) != 1 || current[f.Current.ID][0] != f.ID {
		return empty, false, err
	}
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM certificate_revocation_authority_fences
  WHERE tenant_id=$1 AND fingerprint=$2 AND status='pending')`, tenant, f.Current.Fingerprint).Scan(&pending); err != nil || pending {
		return empty, false, err
	}
	evidence, err := identityInventoryEvidenceTx(ctx, tx, tenant, []string{f.ID})
	if err != nil {
		return empty, false, err
	}
	f.Delivery = evidence[f.ID]
	ids := make([]string, 0, len(f.Members))
	for _, member := range f.Members {
		ids = append(ids, member.TargetID)
	}
	f.Readings, err = applicationEndpointVerificationsTx(ctx, tx, tenant, f.ID, ids)
	if err != nil {
		return empty, false, err
	}
	return f, true, nil
}

// ExpiryRecoverySnapshot reads the accepted notice and every credential,
// review and relay row at the same point in time. Complete this read before
// admission so a single-connection request pool cannot deadlock. The writer
// locks the notice, checks access and compares the live proof again.
func (s *Store) ExpiryRecoverySnapshot(ctx context.Context, tenant string, id int64, actor string) (ApplicationIdentityFacts, bool, error) {
	var f ApplicationIdentityFacts
	var ok bool
	err := s.withTenantTxOptions(ctx, tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var original string
		err := tx.QueryRow(ctx, `SELECT d.certificate_id::text FROM notification_responses d JOIN outbox o
   ON o.tenant_id=d.tenant_id AND o.idempotency_key=d.notice_key
   WHERE d.tenant_id=$1 AND o.id=$2 AND d.state='accepted' AND d.actor_ref=o.expiry_responder_ref
    AND o.destination='notification.expiry_owner' AND ($3='' OR d.actor_ref=$3)`, tenant, id, actor).Scan(&original)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		f, ok, err = s.ExpiryRecoveryFactsTx(ctx, tx, tenant, original)
		return err
	})
	return f, ok, err
}
