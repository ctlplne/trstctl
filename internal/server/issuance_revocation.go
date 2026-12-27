// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type certificateRevocationOrigin struct{ ExternalID, CAID string }

type identityRevocationMember struct {
	certificate store.Certificate
	origin      certificateRevocationOrigin
}

type identityRevocationPage struct {
	members      []identityRevocationMember
	memberErrors []error
	more         bool
}

const identityRevocationScanLimit = 10_000

// A lifecycle state accepts the requested action; certificate.revoked is emitted
// only after its own authority accepts it. External serials never enter the
// platform CA's ledger or CRL. Each worker pass handles at most 100 certificates.
func (d *issuanceDispatcher) handleRevoke(ctx context.Context, m orchestrator.Message) error {
	var rogue store.RogueCertificateRevocationCommand
	if json.Unmarshal(m.Payload, &rogue) == nil && rogue.RogueEventID != "" {
		return d.handleRogueCertificateRevocation(ctx, m, rogue)
	}
	var exact store.ExternalCertificateRevocation
	if err := json.Unmarshal(m.Payload, &exact); err != nil {
		return err
	}
	if exact.CertificateID != "" || exact.EventID != "" || exact.ExternalCAID != "" {
		return d.handleExternalCertificateRevocation(ctx, m, exact)
	}
	var trigger transitionTrigger
	if err := json.Unmarshal(m.Payload, &trigger); err != nil {
		return fmt.Errorf("server: decode revocation intent: %w", err)
	}
	if trigger.IdentityID == "" || trigger.To != string(orchestrator.StateRevoked) {
		return errors.New("server: revocation intent has no exact identity")
	}
	reason, err := publicationRevocationReason(trigger.Reason)
	if err != nil {
		return err
	}
	askedExternal := false // whether this pass asked another authority to revoke
	_, err = d.idem.Do(ctx, m.TenantID, "revoke:"+m.IdempotencyKey, func(ctx context.Context) ([]byte, error) {
		page, err := d.identityRevocationPage(ctx, m.TenantID, trigger.IdentityID, 100)
		if err != nil {
			return nil, err
		}
		if len(page.members) == 0 {
			found, err := d.store.IdentityHasRevocationEvidence(ctx, m.TenantID, trigger.IdentityID)
			if err != nil {
				return nil, err
			}
			if !found {
				return nil, errors.New("server: no exact certificate issuance or delivery evidence for this identity; revocation is not confirmed")
			}
		}
		memberErrors := page.memberErrors
		for _, member := range page.members {
			cert, origin := member.certificate, member.origin
			if origin.ExternalID != "" {
				askedExternal = true
				if err := d.revokeExternalCertificate(ctx, m.TenantID, origin.ExternalID, cert, reason,
					externalRevocationID(m.TenantID, m.IdempotencyKey, cert.Fingerprint)); err != nil {
					// A refused predecessor must not prevent the live successor
					// from reaching its own issuer. Keep the failure retryable;
					// only confirmed members receive revocation events.
					memberErrors = append(memberErrors, err)
					continue
				}
			}
			if err := d.orch.RevokeCertificateForCA(ctx, m.TenantID, cert.Fingerprint, cert.Serial, origin.CAID, reason, crypto.CRLReasonCode(crypto.RevocationReason(reason)), time.Now().UTC()); err != nil {
				memberErrors = append(memberErrors, err)
			}
		}
		if err := errors.Join(memberErrors...); err != nil {
			return nil, err
		}
		if page.more {
			return nil, orchestrator.DeferDelivery(errors.New("server: confirmed one revocation page; further exact certificates remain"))
		}
		return []byte(fmt.Sprintf("revoked:%d", len(page.members))), nil
	})
	// Keep publication outside the cached mutation result. If publication fails,
	// the unchanged outbox retry must retry it even after inventory is revoked.
	// Publish confirmed local members even if another member failed upstream.
	// The platform publisher reads only its own ledger; external serials are absent.
	// An external-only customer has no platform CRL surface. Consult the durable
	// issuance ledger, not the identity's mutable current CA selection: a mixed
	// customer still owes publication even when this command revoked external
	// leaves or its mutation result was already cached.
	localSurface, surfaceErr := d.store.HasIssuedCerts(ctx, m.TenantID, IssuingCAID())
	if surfaceErr != nil {
		return errors.Join(err, surfaceErr)
	}
	if localSurface {
		err = errors.Join(err, d.publishTenantCRL(ctx, m.TenantID))
	}
	if err != nil && !askedExternal {
		// This pass used only the signer, the database and the event log: nothing outside
		// can still be at work, and an outage of these is waited for.
		return orchestrator.NoRequestSent(orchestrator.WaitForOwnSystems(err))
	}
	if err != nil {
		return err
	}
	if reason == "keyCompromise" && trigger.IdempotencyKey != "" {
		if m.IdempotencyKey != "transition:"+trigger.IdempotencyKey {
			return errors.New("server: key-compromise CA command key differs from retained request")
		}
		return d.orch.RecordKeyCompromiseCAEffectCompleted(ctx, m.TenantID,
			trigger.IdentityID, trigger.IdempotencyKey, m.ID, m.Attempts)
	}
	return nil
}

// identityRevocationPage scans past predecessors whose CA can no longer sign,
// then returns at most one page of actionable certificates. The keyset is local
// to this pass: confirmed revocation events remove actionable rows on retry.
// A bounded scan failure consumes retry budget instead of deferring forever.
func (d *issuanceDispatcher) identityRevocationPage(ctx context.Context, tenantID, identityID string, limit int) (identityRevocationPage, error) {
	return d.identityRevocationPageWithin(ctx, tenantID, identityID, limit, identityRevocationScanLimit)
}

func (d *issuanceDispatcher) identityRevocationPageWithin(ctx context.Context, tenantID, identityID string, limit, scanLimit int) (identityRevocationPage, error) {
	var page identityRevocationPage
	if limit < 1 || limit > 100 || scanLimit < 1 {
		return page, errors.New("server: invalid identity revocation page size")
	}
	var after *store.Certificate
	scanned := 0
	for {
		batchLimit := min(limit+1, scanLimit-scanned)
		if batchLimit == 0 {
			return page, errors.New("server: identity revocation scan limit reached")
		}
		batch, err := d.store.IdentityRevocationCertificatesPage(ctx, tenantID, identityID, after, batchLimit)
		if err != nil {
			return page, err
		}
		if len(batch) == 0 {
			return page, nil
		}
		scanned += len(batch)
		origins, unresolved, err := d.certificateRevocationOriginsWithUnresolved(ctx, tenantID, batch)
		if err != nil {
			return page, err
		}
		for _, cert := range batch {
			if issue, ok := unresolved[cert.Fingerprint]; ok {
				page.memberErrors = append(page.memberErrors, issue)
				continue
			}
			origin := origins[cert.Fingerprint]
			if origin.ExternalID == "" && cert.Status == "superseded" {
				// A retired managed authority cannot publish a new CRL for this
				// predecessor. Keep scanning for the identity's live successor.
				destroyed, err := caKeyDestroyed(ctx, d.caKeyRetirementState, tenantID, origin.CAID)
				if err != nil {
					page.memberErrors = append(page.memberErrors, err)
					continue
				}
				revoked, err := d.caKeyRevoked(ctx, tenantID, origin.CAID)
				if err != nil {
					page.memberErrors = append(page.memberErrors, err)
					continue
				}
				if destroyed || revoked {
					continue
				}
			}
			page.members = append(page.members, identityRevocationMember{certificate: cert, origin: origin})
			if len(page.members) > limit {
				page.members = page.members[:limit]
				page.more = true
				return page, nil
			}
		}
		if len(page.members) > 0 {
			page.more = len(batch) == batchLimit
			return page, nil
		}
		if len(batch) < batchLimit {
			return page, nil
		}
		after = &batch[len(batch)-1]
	}
}

func publicationRevocationReason(reason string) (string, error) {
	if reason == "" || reason == string(crypto.RevocationReasonRemoveFromCRL) {
		return string(crypto.RevocationReasonUnspecified), nil
	}
	if !crypto.IsRevocationActionReason(reason) {
		return "", errors.New("server: invalid certificate revocation reason")
	}
	return reason, nil
}

// Resolve origin from retained issuance facts, not mutable inventory source or
// the identity's current selection. Host recording overwrites source=external-ca
// with source=issued; the upstream's original event still proves who signed it.
// One tenant/type-indexed source cut resolves the entire bounded page. Strict
// callers refuse missing provenance; identity revocation reports that member
// separately and still processes certificates with verified issuers.
func (d *issuanceDispatcher) certificateRevocationOrigins(ctx context.Context, tenantID string, certs []store.Certificate) (map[string]certificateRevocationOrigin, error) {
	origins, unresolved, err := d.certificateRevocationOriginsWithUnresolved(ctx, tenantID, certs)
	if err != nil {
		return nil, err
	}
	if len(unresolved) > 0 {
		var issues []error
		for _, cert := range certs {
			if issue, ok := unresolved[cert.Fingerprint]; ok {
				issues = append(issues, issue)
			}
		}
		return nil, errors.Join(issues...)
	}
	return origins, nil
}

func (d *issuanceDispatcher) certificateRevocationOriginsWithUnresolved(ctx context.Context, tenantID string, certs []store.Certificate) (map[string]certificateRevocationOrigin, map[string]error, error) {
	origins := make(map[string]certificateRevocationOrigin, len(certs))
	unresolved := make(map[string]error)
	if len(certs) == 0 {
		return origins, unresolved, nil
	}
	if d.log == nil {
		return nil, nil, errors.New("server: retained issuance evidence is unavailable for revocation")
	}
	selected := make(map[string]store.Certificate, len(certs))
	for _, cert := range certs {
		info, err := certinfo.Inspect(cert.CertificateDER)
		if err != nil || info.IsCA || info.SHA256Fingerprint != cert.Fingerprint || info.SerialNumber != cert.Serial {
			return nil, nil, errors.New("server: revocation inventory differs from its public certificate")
		}
		selected[cert.Fingerprint] = cert
	}
	record := func(cert store.Certificate, origin certificateRevocationOrigin, factDER []byte, factSerial string) error {
		if !bytes.Equal(factDER, cert.CertificateDER) || factSerial != cert.Serial {
			return errors.New("server: retained issuance certificate differs from revocation selection")
		}
		if prior, ok := origins[cert.Fingerprint]; ok && prior != origin {
			return errors.New("server: certificate has conflicting retained issuing authorities")
		}
		origins[cert.Fingerprint] = origin
		return nil
	}
	// A leaf minted by a private CA hierarchy authority (host-executed first
	// issuance, renewal or re-protection selects it through the identity's
	// issuing_authority attributes) carries that authority's id as its CA.
	// It is revoked through that authority's own issued-certificate ledger
	// and CRL, never through the platform issuing CA.
	hierarchyOrigin := func(ctx context.Context, cert store.Certificate, caID string) (certificateRevocationOrigin, bool, error) {
		if caID == "" || d.store == nil {
			return certificateRevocationOrigin{}, false, nil
		}
		authority, err := d.store.GetCAAuthority(ctx, tenantID, caID)
		if store.IsNotFound(err) {
			return certificateRevocationOrigin{}, false, nil
		}
		if err != nil {
			return certificateRevocationOrigin{}, false, err
		}
		if authority.SignerHandle == "" || authority.CertificatePEM == "" {
			return certificateRevocationOrigin{}, false, nil
		}
		issuerDER, err := firstCertDER(authority.CertificatePEM)
		if err != nil || crypto.VerifyLeafSignedByCA(cert.CertificateDER, issuerDER) != nil {
			return certificateRevocationOrigin{}, false, errors.New("server: certificate was not signed by its retained private CA authority")
		}
		return certificateRevocationOrigin{CAID: authority.ID}, true, nil
	}
	apply := func(event events.Event) error {
		if event.Type == projections.EventCAEndEntityIssued {
			var fact projections.CAIssuedCertificate
			if err := json.Unmarshal(event.Data, &fact); err != nil {
				return err
			}
			cert, ok := selected[fact.Fingerprint]
			if !ok || len(fact.CertificateDER) == 0 {
				return nil
			}
			origin, found, err := hierarchyOrigin(ctx, cert, fact.CAID)
			if err != nil {
				return err
			}
			if !found {
				return nil
			}
			return record(cert, origin, fact.CertificateDER, fact.Serial)
		}
		var fact projections.CertificateRecorded
		if err := json.Unmarshal(event.Data, &fact); err != nil {
			return err
		}
		cert, ok := selected[fact.Fingerprint]
		if !ok {
			return nil
		}
		if err := projections.ValidateSchemaVersion(event); err != nil {
			return err
		}
		var origin certificateRevocationOrigin
		if externalID := projections.AuthenticatedExternalIssuer(event, fact); externalID != "" {
			// A signed WASM module is an external *selector* for a managed CA,
			// not a second issuing key. The retained mint event and this
			// external response must carry the same exact leaf.
			if retained, ok := origins[cert.Fingerprint]; ok && retained.CAID != "" {
				// The first managed-CA mint event is stronger than the current
				// plugin config. Keep it even if the operator later removes or
				// repoints that module; old leaves still revoke on their own CA.
				origin = retained
			} else if d.externalCAs != nil {
				if entry, ok := d.externalCAs.byID[externalID]; ok && entry.boundTo(tenantID) {
					if plugin, ok := entry.revocationCA.(*wasmCA); ok {
						if plugin.binding.TenantID != tenantID {
							return errors.New("server: plugin CA revocation tenant differs from its binding")
						}
						resolved, found, err := hierarchyOrigin(ctx, cert, plugin.binding.AuthorityID)
						if err != nil {
							return err
						}
						if !found {
							return errors.New("server: plugin CA revocation has no exact managed authority")
						}
						origin = resolved
					} else {
						origin.ExternalID = externalID
					}
				} else {
					origin.ExternalID = externalID
				}
			} else {
				origin.ExternalID = externalID
			}
		} else if fact.Source == "issued" && fact.CAID == IssuingCAID() {
			issuer, err := certinfo.LeafDER(d.chainPEM)
			if err != nil || crypto.VerifyLeafSignedByCA(cert.CertificateDER, issuer) != nil {
				return errors.New("server: certificate was not signed by the served revocation authority")
			}
			origin.CAID = fact.CAID
		} else if fact.Source == "issued" {
			resolved, found, err := hierarchyOrigin(ctx, cert, fact.CAID)
			if err != nil {
				return err
			}
			if !found {
				return nil
			}
			origin = resolved
		} else {
			return nil
		}
		return record(cert, origin, fact.CertificateDER, fact.Serial)
	}
	fingerprints := make([]string, 0, len(selected))
	for fingerprint := range selected {
		fingerprints = append(fingerprints, fingerprint)
	}
	types := []string{projections.EventCertificateRecorded, projections.EventCAEndEntityIssued}
	complete, err := replayCertificateEvidence(ctx, d.store, d.log, tenantID, fingerprints, types, apply)
	if err != nil {
		return nil, nil, err
	}
	if !complete && len(origins) < len(selected) {
		clear(origins)
		if err := replayTenantTypes(ctx, d.log, tenantID, types, apply); err != nil {
			return nil, nil, err
		}
	}
	for _, cert := range certs {
		if _, ok := origins[cert.Fingerprint]; !ok {
			unresolved[cert.Fingerprint] = fmt.Errorf("server: certificate %s has no verified supported issuing authority; no CA was substituted", cert.ID)
		}
	}
	return origins, unresolved, nil
}

// errExternalRevocationUnsupported is an external authority that cannot revoke
// through its integration: retrying changes nothing (P3-L2 pauses on it).
var errExternalRevocationUnsupported = errors.New("server: recorded external authority does not support revocation through this integration")

func (d *issuanceDispatcher) revokeExternalCertificate(ctx context.Context, tenantID, authorityID string, cert store.Certificate, reason, revocationID string) error {
	if d.externalCAs == nil {
		return errors.New("server: recorded external revocation authority is unavailable; no CA was substituted")
	}
	entry, ok := d.externalCAs.byID[authorityID]
	if !ok || !entry.boundTo(tenantID) {
		return errors.New("server: recorded external revocation authority is unavailable for this tenant; no CA was substituted")
	}
	if entry.revocationCA == nil {
		return fmt.Errorf("%w; no CA was substituted", errExternalRevocationUnsupported)
	}
	if entry.adcsRevocation.Relay != "" {
		return d.revokeThroughADCSRelay(ctx, tenantID, entry.adcsRevocation, cert, reason, revocationID)
	}
	err := ca.RevokeThrough(ctx, entry.revocationCA, ca.RevokeRequest{TenantID: tenantID, Serial: cert.Serial, CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.CertificateDER}), ReasonCode: crypto.CRLReasonCode(crypto.RevocationReason(reason))})
	if errors.Is(err, ca.ErrRevocationUnsupported) {
		return fmt.Errorf("%w; use its issuing CA", errExternalRevocationUnsupported)
	}
	if answer := ca.AnswerText(err); answer != "" {
		if noteErr := d.noteRevocationRefused(ctx, tenantID, authorityID, cert, answer); noteErr != nil {
			return noteErr
		}
		return orchestrator.KeepTrying(fmt.Errorf("server: external certificate revocation refused: %s", answer))
	}
	if err != nil {
		return fmt.Errorf("server: external certificate revocation not confirmed: %s", externalCAUpstreamDetail(err))
	}
	return nil
}

// noteRevocationRefused keeps what a CA said when it refused to revoke, so that
// the certificate shows it, and warns once.
func (d *issuanceDispatcher) noteRevocationRefused(ctx context.Context, tenantID, authorityID string, cert store.Certificate, answer string) error {
	if d.orch == nil || d.store == nil || d.outbox == nil {
		return nil
	}
	if err := d.orch.RecordExternalCAOrderNoted(ctx, tenantID, projections.ExternalCAOrderNoted{
		AuthorityID: authorityID, OperationKey: store.ExternalCARevocationKey(cert.Fingerprint),
		Kind: store.ExternalCARevocationRefused, Detail: answer, Serial: cert.Serial}, nil); err != nil {
		return err
	}
	key := "revocation-refused:" + cert.Fingerprint
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindRevocationRefused, TenantID: tenantID, OperationID: key,
		CertificateID: cert.ID, CertificateFingerprint: cert.Fingerprint, Subject: notify.CertificateName(cert.Subject, cert.SANs), Serial: cert.Serial,
		Severity: notify.AlertSeverityWarning,
		Detail: "The CA refused to revoke the certificate with serial " + cert.Serial + ", which is therefore still trusted: " + answer +
			". trstctl keeps asking. Give the account that right at the CA, or revoke the certificate there."})
	if err != nil {
		return err
	}
	return d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		done, err := d.store.OutboxKeyQueuedTx(ctx, tx, tenantID, key)
		if err != nil || done {
			return err
		}
		_, err = d.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID,
			Destination: notify.DestinationRevocation, IdempotencyKey: key, Payload: payload})
		return err
	})
}

// caKeyRevoked reports whether a managed CA authority's key was
// administratively revoked (A128). An unknown or external authority is not.
func (d *issuanceDispatcher) caKeyRevoked(ctx context.Context, tenantID, caID string) (bool, error) {
	if caID == "" || d.store == nil {
		return false, nil
	}
	authority, err := d.store.GetCAAuthority(ctx, tenantID, caID)
	if store.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return authority.Status == "revoked", nil
}
