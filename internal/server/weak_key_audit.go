// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/weakkey"
	"trstctl.com/trstctl/internal/discovery/netscan"
	"trstctl.com/trstctl/internal/keyposture"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const (
	weakKeyAuditInterval          = 6 * time.Hour
	weakKeyAuditFirstDelay        = 15 * time.Minute
	weakKeyAuditTenantTimeout     = 15 * time.Minute
	weakKeyAuditPageSize          = 500
	weakKeyAuditReportedPerTenant = 5000
	weakKeyAuditReportedPerSource = 1000
	// weakKeyAuditRisk is a factorable key's risk: anyone holding the two
	// public keys can compute both private keys.
	weakKeyAuditRisk = 95
)

// RunWeakKeyAudit runs batch GCD over each tenant's RSA public keys every six
// hours (eMudhra, Part 4): two keys that share a prime can both be factored by
// anyone holding the two public keys, which are public. It runs on the leader
// only, one tenant at a time, never in a request path, and each run is bounded
// to weakkey.MaxSharedFactorModuli distinct keys and the aggregate modulus
// budget. The first sweep waits so a
// restart does not add the work to startup.
func (s *Server) RunWeakKeyAudit(ctx context.Context) {
	timer := time.NewTimer(weakKeyAuditFirstDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := s.RunWeakKeyAuditOnce(ctx); err != nil && ctx.Err() == nil && s.logger != nil {
			s.logger.Error("weak-key audit sweep failed", slog.String("error", err.Error()))
		}
		timer.Reset(weakKeyAuditInterval)
	}
}

// RunWeakKeyAuditOnce audits every tenant once, each within its own bound.
func (s *Server) RunWeakKeyAuditOnce(ctx context.Context) error {
	if s == nil || s.store == nil || s.orch == nil {
		return errors.New("server: weak-key audit is not assembled")
	}
	tenants, err := s.store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, tenant := range tenants {
		tenantCtx, cancel := context.WithTimeout(ctx, weakKeyAuditTenantTimeout)
		_, err := s.AuditTenantSharedFactors(tenantCtx, tenant.TenantID)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("tenant %s: %w", tenant.TenantID, err))
		}
	}
	return errors.Join(errs...)
}

// weakKeyAuditRef is one place a key appears in the inventory.
type weakKeyAuditRef struct {
	ref, fingerprint, subject string
}

// weakKeyAuditKey is one distinct RSA public key and every place it appears.
type weakKeyAuditKey struct {
	spki []byte
	refs []weakKeyAuditRef
}

// AuditTenantSharedFactors collects the tenant's distinct RSA public keys —
// its CA authorities, the inventory certificates whose bytes trstctl holds,
// and the keys discovery readers reported (agents, cloud and CT) — runs batch
// GCD over them and records, as one audit run, a weak-key finding at every
// place a key that shares a prime appears. A tenant with fewer than two RSA
// keys records nothing.
func (s *Server) AuditTenantSharedFactors(ctx context.Context, tenantID string) (weakkey.SharedFactorReport, error) {
	rep, leftOut, findings, err := weakKeyAuditFindings(ctx, s.store, tenantID)
	if err != nil || (rep.Distinct < 2 && leftOut == 0) {
		return rep, err
	}
	if _, err := s.orch.RecordWeakKeyAudit(ctx, tenantID, rep, leftOut, findings); err != nil {
		return rep, err
	}
	if s.logger != nil {
		s.logger.Info("weak-key audit ran", slog.String("tenant", tenantID), slog.Int("distinct_rsa_keys", rep.Distinct),
			slog.Int("shared_factor_keys", len(rep.Shared)), slog.Int("left_out", leftOut))
	}
	return rep, nil
}

// executeWeakKeyAuditRun runs the tenant's weak-key audit as a queued
// discovery run on its source: an operator's "run the audit now" (AUD-O1),
// within the audit's own bound and timeout, recording its findings on that
// run. A tenant with fewer than two RSA keys completes with nothing to check.
func (d *issuanceDispatcher) executeWeakKeyAuditRun(ctx context.Context, tenantID string, _ store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	auditCtx, cancel := context.WithTimeout(ctx, weakKeyAuditTenantTimeout)
	defer cancel()
	rep, leftOut, findings, err := weakKeyAuditFindings(auditCtx, d.store, tenantID)
	if err != nil {
		return netscan.Report{}, "", "", err
	}
	sourceID := orchestrator.WeakKeyAuditSourceID(tenantID)
	recorded := 0
	for _, f := range findings {
		f.RunID, f.SourceID = run.ID, sourceID
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, f); err != nil {
			return netscan.Report{}, "", "", err
		}
		recorded++
	}
	status, msg := orchestrator.WeakKeyAuditOutcome(leftOut)
	return netscan.Report{Targets: rep.Distinct, Discovered: recorded, WeakKeysOmitted: leftOut}, status, msg, nil
}

// weakKeyAuditFindings collects the tenant's distinct RSA keys, runs batch
// GCD over them and returns a weak-key finding for every place a key that
// shares a prime appears, with how many key records the bounds left out.
func weakKeyAuditFindings(ctx context.Context, st *store.Store, tenantID string) (weakkey.SharedFactorReport, int, []store.DiscoveryFinding, error) {
	keys, leftOut, err := collectTenantRSAKeys(ctx, st, tenantID)
	if err != nil {
		return weakkey.SharedFactorReport{}, 0, nil, err
	}
	if len(keys) < 2 {
		return weakkey.SharedFactorReport{Keys: len(keys), RSA: len(keys), Distinct: len(keys)}, leftOut, nil, nil
	}
	ders := make([][]byte, len(keys))
	for i, k := range keys {
		ders[i] = k.spki
	}
	rep, err := weakkey.SharedFactors(ctx, ders)
	if err != nil {
		return rep, leftOut, nil, err
	}
	var findings []store.DiscoveryFinding
	for _, shared := range rep.Shared {
		reason := weakkey.SharedFactorFinding(len(shared.Partners)).Reason
		for _, place := range keys[shared.Index].refs {
			meta := map[string]any{
				"subject": place.subject, "audit": "batch_gcd",
				"weak_key_check": weakkey.CheckRSASharedFactor, "shared_factor_partners": len(shared.Partners),
				"spki_sha256": crypto.SHA256Hex(keys[shared.Index].spki),
			}
			keyposture.Verdict{WeakReasons: []string{reason}}.AddTo(meta)
			raw, err := json.Marshal(meta)
			if err != nil {
				return rep, leftOut, nil, err
			}
			findings = append(findings, store.DiscoveryFinding{
				Kind: orchestrator.WeakKeyFindingKind, Ref: place.ref, Provenance: "weak-key-audit:batch-gcd",
				Fingerprint: place.fingerprint, RiskScore: weakKeyAuditRisk, Metadata: raw,
			})
		}
	}
	return rep, leftOut, findings, nil
}

// collectTenantRSAKeys gathers distinct RSA public keys in a fixed order — CA
// authorities, then inventory certificates, then reported keys — up to the
// batch-GCD bounds, and counts the key records it had to leave out.
func collectTenantRSAKeys(ctx context.Context, st *store.Store, tenantID string) ([]weakKeyAuditKey, int, error) {
	var keys []weakKeyAuditKey
	bySPKI := map[string]int{}
	leftOut := 0
	totalBits, reported := 0, 0
	reportedBySource := map[string]int{}
	add := func(spki []byte, place weakKeyAuditRef, sourceID string, isReported bool) {
		h := crypto.SHA256Hex(spki)
		if i, ok := bySPKI[h]; ok {
			keys[i].refs = append(keys[i].refs, place)
			return
		}
		bits, ok := weakkey.RSAModulusBitLength(spki)
		if !ok || bits > weakkey.MaxSharedFactorKeyBits ||
			len(keys) >= weakkey.MaxSharedFactorModuli ||
			totalBits > weakkey.MaxSharedFactorModulusBits-bits ||
			(isReported && (reported >= weakKeyAuditReportedPerTenant ||
				reportedBySource[sourceID] >= weakKeyAuditReportedPerSource)) {
			leftOut++
			return
		}
		totalBits += bits
		if isReported {
			reported++
			reportedBySource[sourceID]++
		}
		bySPKI[h] = len(keys)
		keys = append(keys, weakKeyAuditKey{spki: spki, refs: []weakKeyAuditRef{place}})
	}
	cas, err := st.ListCAAuthorities(ctx, tenantID)
	if err != nil {
		return nil, 0, err
	}
	for _, ca := range cas {
		der := firstCertificateDER([]byte(ca.CertificatePEM))
		if spki, ok := weakkey.RSASubjectPublicKeyInfo(der); ok {
			add(spki, weakKeyAuditRef{ref: "ca:" + ca.ID, fingerprint: crypto.SHA256Hex(der), subject: ca.CommonName}, "", false)
		}
	}
	for after := store.ZeroUUID; ; {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		page, err := st.ListCertificatesPage(ctx, tenantID, after, nil, weakKeyAuditPageSize, nil)
		if err != nil {
			return nil, 0, err
		}
		for _, cert := range page {
			raw := cert.CertificatePEM
			if len(raw) == 0 {
				raw = cert.CertificateDER
			}
			if spki, ok := weakkey.RSASubjectPublicKeyInfo(firstCertificateDER(raw)); ok {
				add(spki, weakKeyAuditRef{ref: "certificate:" + cert.ID, fingerprint: cert.Fingerprint, subject: cert.Subject}, "", false)
			}
		}
		if len(page) < weakKeyAuditPageSize {
			break
		}
		after = page[len(page)-1].ID
	}
	for after := store.ZeroUUID; ; {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		page, err := st.ListDiscoveryFindingsPage(ctx, tenantID, "", after, weakKeyAuditPageSize)
		if err != nil {
			return nil, 0, err
		}
		for _, f := range page {
			if f.Kind == orchestrator.WeakKeyFindingKind || len(f.Metadata) == 0 {
				continue
			}
			meta := map[string]any{}
			if json.Unmarshal(f.Metadata, &meta) != nil {
				continue
			}
			value, _ := meta[keyposture.MetaRSASPKI].(string)
			spkiHash, _ := meta["spki_sha256"].(string)
			subject, _ := meta["subject"].(string)
			if spki, ok := keyposture.ReportedRSAKey(value, spkiHash); ok {
				add(spki, weakKeyAuditRef{ref: "finding:" + f.ID, fingerprint: f.Fingerprint, subject: subject}, f.SourceID, true)
			}
		}
		if len(page) < weakKeyAuditPageSize {
			break
		}
		after = page[len(page)-1].ID
	}
	return keys, leftOut, nil
}

// firstCertificateDER returns the first CERTIFICATE block of a PEM bundle, or
// the input itself when it holds no PEM.
func firstCertificateDER(raw []byte) []byte {
	rest := bytes.TrimSpace(raw)
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return raw
		}
		if block.Type == "CERTIFICATE" {
			return block.Bytes
		}
		rest = remaining
	}
}
