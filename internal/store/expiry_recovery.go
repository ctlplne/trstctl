// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ExpiryAncestor holds only the public facts needed for a later renewal.
// Never follow a mutable identity attribute or infer a link from a name.
type ExpiryAncestor struct {
	TenantID, ID, Fingerprint, ReplacesID string
	CreatedAt                             time.Time
	NotAfter                              *time.Time
}

// The original and the immediate predecessor are included in the binding
// page alongside the current leaf. Never accept a truncated or cyclic walk.
const maxExpiryAncestors = 1000 - 2

func expiryAncestorsTx(ctx context.Context, tx pgx.Tx, tenant, original, start string) ([]ExpiryAncestor, error) {
	rows, err := tx.Query(ctx, `WITH RECURSIVE chain AS (
		SELECT tenant_id, id, fingerprint, replaces_id, created_at, not_after, 1 AS depth
		FROM certificates WHERE tenant_id=$1 AND id=$2
		UNION ALL
		SELECT c.tenant_id, c.id, c.fingerprint, c.replaces_id, c.created_at, c.not_after, parent.depth+1
		FROM certificates c JOIN chain parent ON c.tenant_id=parent.tenant_id AND c.id=parent.replaces_id
		WHERE c.tenant_id=$1 AND parent.id<>$3 AND parent.depth<$4
	)
	SELECT tenant_id::text,id::text,fingerprint,coalesce(replaces_id::text,''),created_at,not_after
	FROM chain WHERE tenant_id=$1 ORDER BY depth`, tenant, start, original, maxExpiryAncestors)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ExpiryAncestor, error) {
		var a ExpiryAncestor
		err := r.Scan(&a.TenantID, &a.ID, &a.Fingerprint, &a.ReplacesID, &a.CreatedAt, &a.NotAfter)
		return a, err
	})
}

// ExpiryRecoveryApplicationsTx follows every retained binding, in canonical
// identity order. Missing evidence on any one service closes no part of a
// shared incident. Never truncate a review to the limits of a page.
func (s *Store) ExpiryRecoveryApplicationsTx(ctx context.Context, tx pgx.Tx, tenant, original string) ([]ApplicationIdentityFacts, error) {
	bindings, err := s.CertificateIdentityBindingsTx(ctx, tx, tenant, []string{original})
	ids := bindings[original]
	if err != nil || len(ids) == 0 || len(ids) > MaxApplicationIdentities {
		return nil, err
	}
	facts := make([]ApplicationIdentityFacts, 0, len(ids))
	listeners := make(map[[2]string]bool)
	for _, id := range ids {
		f, ok, err := s.expiryIdentityTx(ctx, tx, tenant, original, id, ids)
		if err != nil || !ok {
			return nil, err
		}
		for _, m := range f.Members {
			key := [2]string{backendAddressKey(m.Address), strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m.ServerName), "."))}
			if key[0] == "" || listeners[key] || len(listeners) >= MaxApplicationListeners {
				return nil, nil
			}
			listeners[key] = true
		}
		facts = append(facts, f)
	}
	return facts, nil
}

func (s *Store) expiryIdentityTx(ctx context.Context, tx pgx.Tx, tenant, original, identity string, scope []string) (ApplicationIdentityFacts, bool, error) {
	var empty, f ApplicationIdentityFacts
	f.ID = identity
	err := tx.QueryRow(ctx, `SELECT i.name,i.status,coalesce(i.attributes->>'deployment_target_id',''),coalesce(d.enabled,false)
  FROM identities i
  LEFT JOIN deployment_targets d ON d.tenant_id=i.tenant_id AND d.id::text=i.attributes->>'deployment_target_id'
  WHERE i.tenant_id=$1 AND i.id=$2 AND i.kind IN ('x509_certificate','x509')
  AND NOT EXISTS(SELECT 1 FROM identity_terminal_commands t WHERE t.tenant_id=i.tenant_id AND t.identity_id=i.id AND t.status='pending')
  AND NOT EXISTS(SELECT 1 FROM identities sibling WHERE sibling.tenant_id=i.tenant_id AND sibling.id<>i.id
   AND coalesce(nullif(sibling.attributes->>'endpoint_pool_identity_id',''),sibling.id::text)
      =coalesce(nullif(i.attributes->>'endpoint_pool_identity_id',''),i.id::text))`, tenant, f.ID).Scan(&f.Name, &f.Status, &f.Bound, &f.Enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, false, nil
	}
	if err != nil {
		return empty, false, err
	}
	// The issued edge can mean only that a signing request was accepted.
	// Match the application's inventory status before trusting a relay
	// reading. A different target's successful receipt cannot fulfill it.
	if f.Status == "issued" {
		states := make(map[string]IdentityIssuanceState, 1)
		if err := issuanceStatesTx(ctx, tx, tenant, []string{identity}, states); err != nil {
			return empty, false, err
		}
		if states[identity].Status != "issued" {
			return empty, false, nil
		}
	}
	if err = readApplicationIdentityTx(ctx, tx, tenant, &f); err != nil {
		return empty, false, err
	}
	if f.Previous.ID == "" || f.Current.ID == "" || len(f.Members) == 0 {
		return empty, false, nil
	}
	links := []string{f.Current.ID, f.Previous.ID}
	if f.Previous.ID != original {
		if f.Previous.ReplacesID == nil {
			return empty, false, nil
		}
		f.ExpiryAncestors, err = expiryAncestorsTx(ctx, tx, tenant, original, *f.Previous.ReplacesID)
		if err != nil || len(f.ExpiryAncestors) == 0 || f.ExpiryAncestors[len(f.ExpiryAncestors)-1].ID != original {
			return empty, false, err
		}
		for _, a := range f.ExpiryAncestors {
			links = append(links, a.ID)
		}
	}
	identities, err := s.CertificateIdentityBindingsTx(ctx, tx, tenant, links)
	if err != nil {
		return empty, false, err
	}
	for _, id := range links {
		// A renewal may split a shared certificate. Every link must
		// still include this identity and nobody outside the original set.
		if !slices.Contains(identities[id], f.ID) {
			return empty, false, nil
		}
		for _, linked := range identities[id] {
			if _, found := slices.BinarySearch(scope, linked); !found {
				return empty, false, nil
			}
		}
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

// ExpiryRecoverySnapshot is the single-identity read. A shared certificate
// must never be represented by just one of its applications.
func (s *Store) ExpiryRecoverySnapshot(ctx context.Context, tenant string, id int64, actor string) (ApplicationIdentityFacts, bool, error) {
	facts, err := s.ExpiryRecoveryApplications(ctx, tenant, id, actor)
	if err != nil || len(facts) != 1 {
		return ApplicationIdentityFacts{}, false, err
	}
	return facts[0], true, nil
}

// ExpiryRecoveryApplications reads the accepted notice and every credential,
// review and relay row at the same point in time. Complete this read before
// admission so a single-connection request pool cannot deadlock. The writer
// locks the notice, checks access and compares the live proof again.
func (s *Store) ExpiryRecoveryApplications(ctx context.Context, tenant string, id int64, actor string) ([]ApplicationIdentityFacts, error) {
	var facts []ApplicationIdentityFacts
	err := s.withTenantTxOptions(ctx, tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var original string
		err := tx.QueryRow(ctx, `SELECT d.certificate_id::text FROM notification_responses d JOIN outbox o
   ON o.tenant_id=d.tenant_id AND o.idempotency_key=d.notice_key
   WHERE d.tenant_id=$1 AND o.id=$2 AND d.state='accepted' AND d.actor_ref=o.expiry_responder_ref
    AND o.destination='notification.expiry_owner' AND ($3='' OR (d.actor_ref=$3 AND NOT `+expiryTransferredSQL+`))`, tenant, id, actor).Scan(&original)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		facts, err = s.ExpiryRecoveryApplicationsTx(ctx, tx, tenant, original)
		return err
	})
	return facts, err
}

// ExpiryPool is the group of servers that keep one certificate each for the name of an
// expiring certificate: the identity bound to it and the identities that share its
// destination group.
type ExpiryPool struct {
	OriginalFingerprint string
	Members             []HostPoolMember
}

// ExpiryRecoveryPoolTx reads the pool of the expiring certificate in the caller's snapshot.
// It is empty when the certificate belongs to no group of servers.
func (s *Store) ExpiryRecoveryPoolTx(ctx context.Context, tx pgx.Tx, tenant, original string) (ExpiryPool, error) {
	var pool ExpiryPool
	bindings, err := s.CertificateIdentityBindingsTx(ctx, tx, tenant, []string{original})
	ids := bindings[original]
	if err != nil || len(ids) != 1 {
		return pool, err
	}
	members, err := s.HostPoolSnapshotTx(ctx, tx, tenant, ids[0])
	if err != nil || len(members) < 2 || len(members) > MaxApplicationBackends {
		return pool, err
	}
	pool.Members = members
	err = tx.QueryRow(ctx, `SELECT fingerprint FROM certificates WHERE tenant_id=$1 AND id=$2`, tenant, original).Scan(&pool.OriginalFingerprint)
	return pool, err
}

// ExpiryRecoveryPool is ExpiryRecoveryPoolTx for the accepted warning id, in one read-only snapshot.
func (s *Store) ExpiryRecoveryPool(ctx context.Context, tenant string, id int64, actor string) (ExpiryPool, error) {
	var pool ExpiryPool
	err := s.withTenantTxOptions(ctx, tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var original string
		err := tx.QueryRow(ctx, `SELECT d.certificate_id::text FROM notification_responses d JOIN outbox o
   ON o.tenant_id=d.tenant_id AND o.idempotency_key=d.notice_key
   WHERE d.tenant_id=$1 AND o.id=$2 AND d.state='accepted' AND d.actor_ref=o.expiry_responder_ref
    AND o.destination='notification.expiry_owner' AND ($3='' OR (d.actor_ref=$3 AND NOT `+expiryTransferredSQL+`))`, tenant, id, actor).Scan(&original)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		pool, err = s.ExpiryRecoveryPoolTx(ctx, tx, tenant, original)
		return err
	})
	return pool, err
}
