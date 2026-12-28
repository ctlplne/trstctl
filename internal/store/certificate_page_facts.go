// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// CertificateFacts are what the inventory says about certificates beyond their own records.
type CertificateFacts struct {
	Identities        map[string][]string                          // by certificate: the identities it was issued or delivered for
	RevocationPending map[string]bool                              // by fingerprint
	RevocationRefused map[string]RevocationRefusal                 // by fingerprint
	OwnerAcceptance   map[string]string                            // by owner record
	NeedsAction       map[string]bool                              // by certificate, the active ones
	CameBack          map[string]bool                              // by certificate: taken back and nobody's
	ClientRenewal     map[string]string                            // by certificate: how its own client enrolled
	ReplacedBy        map[string]string                            // by certificate
	LastSeen          map[string]CertificateLastSeen               // by fingerprint in lower case, of those no scan finds any more
	Provenance        map[string][]KubernetesCertificateProvenance // by fingerprint
}

// CertificateFacts reads them for a page of certificates at time now, all in one round trip.
func (s *Store) CertificateFacts(ctx context.Context, tenantID string, certs []Certificate, now time.Time) (CertificateFacts, error) {
	facts := CertificateFacts{
		Identities: map[string][]string{}, RevocationPending: map[string]bool{}, OwnerAcceptance: map[string]string{},
		RevocationRefused: map[string]RevocationRefusal{},
		CameBack:          map[string]bool{},
		NeedsAction:       map[string]bool{}, ReplacedBy: map[string]string{}, LastSeen: map[string]CertificateLastSeen{},
		Provenance: map[string][]KubernetesCertificateProvenance{},
	}
	if len(certs) == 0 {
		return facts, nil
	}
	if len(certs) > maxCertificatePage {
		return facts, fmt.Errorf("store: certificate page exceeds %d records", maxCertificatePage)
	}
	var ids, active, fingerprints, reportable, gone, owners, keys []string
	for _, c := range certs {
		ids = append(ids, c.ID)
		fingerprints = append(fingerprints, c.Fingerprint)
		keys = append(keys, c.IssuanceIdempotencyKey)
		// A cluster's report names a certificate that trstctl signed for it, by the event of
		// that signing, and one of an outside authority, which has no issuance key.
		if c.IssuanceEventID != "" || c.IssuanceIdempotencyKey == "" {
			reportable = append(reportable, c.Fingerprint)
		}
		switch c.Status {
		case "active":
			active = append(active, c.ID)
		case CertificateNotFound:
			gone = append(gone, c.Fingerprint)
		}
		if c.OwnerID != nil {
			owners = append(owners, *c.OwnerID)
		}
	}
	steps, err := certificateBindingsReads(tenantID, ids, keys, facts.Identities)
	if err != nil {
		return facts, err
	}
	steps = append(steps, pendingRevocationsRead(tenantID, fingerprints, facts.RevocationPending), successorsRead(tenantID, ids, facts.ReplacedBy),
		revocationRefusalsRead(tenantID, fingerprints, facts.RevocationRefused))
	if len(active) > 0 {
		steps = append(steps, needsActionRead(tenantID, active, now, facts.NeedsAction, facts.CameBack))
	}
	if len(reportable) > 0 {
		steps = append(steps, kubernetesProvenanceRead(tenantID, reportable, facts.Provenance))
	}
	if len(gone) > 0 {
		steps = append(steps, lastSeenRead(tenantID, gone, facts.LastSeen))
	}
	if len(owners) > 0 {
		steps = append(steps, ownerAcceptanceRead(tenantID, owners, facts.OwnerAcceptance))
	}
	if err := s.tenantReads(ctx, tenantID, steps...); err != nil {
		return facts, err
	}
	facts.ClientRenewal, _ = knownClientRenewal(certs)
	for _, c := range certs {
		if c.IssuanceIdempotencyKey == "" && len(facts.Provenance[c.Fingerprint]) > 0 {
			facts.ClientRenewal[c.ID] = KubernetesClient
		}
	}
	return facts, nil
}

// maxCertificatePage is how many certificates one read of facts takes.
const maxCertificatePage = 1000

// eachRow makes a read of two texts per row.
func eachRow(visit func(string, string)) func(pgx.Rows) error {
	return func(rows pgx.Rows) error {
		var a, b string
		_, err := pgx.ForEachRow(rows, []any{&a, &b}, func() error {
			visit(a, b)
			return nil
		})
		return err
	}
}

// certificateBindingsReads are the reads of CertificateIdentityBindings when the issuance
// keys of the certificates are known. A host's key names its job by a keyed reference that
// only the application can compute; the first read hands those to the second.
func certificateBindingsReads(tenantID string, certificateIDs, keys []string, out map[string][]string) ([]readStep, error) {
	var steps []readStep
	refs := map[string]string{}
	for _, key := range keys {
		if id, ok := AgentCSRJobID(tenantID, key); ok && strings.HasPrefix(key, "agentcsr:v2:") {
			if ref := AgentCSRRefText(tenantID, id); ref != "" {
				refs[strconv.FormatInt(id, 10)] = ref
			}
		}
	}
	if len(refs) > 0 {
		setting, err := agentCSRRefsRead(refs)
		if err != nil {
			return nil, err
		}
		steps = append(steps, readStep{TenantRead: setting})
	}
	return append(steps, readStep{
		TenantRead{sql: certificateBindingsSQL(`id=ANY($2::uuid[])`, pointBindingIdentitySQL), args: []any{tenantID, certificateIDs}},
		eachRow(func(certificate, identity string) { out[certificate] = append(out[certificate], identity) }),
	}), nil
}

// pendingRevocationsRead keeps the fingerprints with a revocation under way.
func pendingRevocationsRead(tenantID string, fingerprints []string, out map[string]bool) readStep {
	return readStep{TenantRead{sql: `SELECT fingerprint FROM certificate_revocation_authority_fences
		WHERE tenant_id=$1 AND status='pending' AND fingerprint=ANY($2::text[])`, args: []any{tenantID, fingerprints}},
		func(rows pgx.Rows) error {
			pending, err := pgx.CollectRows(rows, pgx.RowTo[string])
			for _, fingerprint := range pending {
				out[fingerprint] = true
			}
			return err
		}}
}

// needsActionRead asks, for the active certificates among ids, which ones a person has to
// look at at time now. It is the one rule of the list filter, the health tiles and the alerts
// (certificateNeedsActionSQL), so a page shows no other answer than they do.
func needsActionRead(tenantID string, ids []string, now time.Time, out, cameBack map[string]bool) readStep {
	return readStep{TenantRead{sql: `
		WITH ` + needsActionWithSQL(3, certificateScope{ids: 2}) + `
		SELECT c.id::text, ` + certificateNeedsActionSQL(3) + `, c.taken_back_at IS NOT NULL AND c.owner_id IS NULL
		  FROM certificates c ` + certificateRenewalJoinSQL + `
		 WHERE c.tenant_id = $1 AND c.status = 'active' AND c.id = ANY($2::uuid[]) AND ` + lastingSQL("c"),
		args: []any{tenantID, ids, now.UTC()}},
		func(rows pgx.Rows) error {
			var id string
			var needs, back bool
			_, err := pgx.ForEachRow(rows, []any{&id, &needs, &back}, func() error {
				out[id], cameBack[id] = needs, back
				return nil
			})
			return err
		}}
}

// successorsRead maps each of ids to the id of the certificate that replaced it, for those
// that one replaced: by a renewal that says so, or at the address where a scan read it.
func successorsRead(tenantID string, ids []string, out map[string]string) readStep {
	return readStep{TenantRead{sql: `
		SELECT DISTINCT ON (predecessor) predecessor::text, successor::text FROM (
		  SELECT replaces_id AS predecessor, id AS successor, created_at, false AS by_scan FROM certificates
		   WHERE tenant_id = $1 AND replaces_id = ANY($2::uuid[])
		     -- A run that was taken back put the old certificate into service again.
		     AND fingerprint NOT IN (SELECT run.state -> 'new' ->> 'fingerprint' FROM ordered_rollout_runs run
		           WHERE run.tenant_id = $1 AND run.step = 'undone' AND run.state -> 'new' ->> 'fingerprint' IS NOT NULL)
		  UNION ALL
		  SELECT old.id, n.id, n.created_at, true FROM certificates old
		    JOIN certificates n ON n.tenant_id = $1 AND n.fingerprint = old.replaced_by_fingerprint
		   WHERE old.tenant_id = $1 AND old.id = ANY($2::uuid[]) AND old.replaced_by_fingerprint <> '') known
		 ORDER BY predecessor, by_scan, created_at DESC`, args: []any{tenantID, ids}},
		eachRow(func(predecessor, successor string) { out[predecessor] = successor })}
}
