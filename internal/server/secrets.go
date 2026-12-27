// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secretscan"
	"trstctl.com/trstctl/internal/store"
)

// sealKeyWrapper is the envelope-encryption key wrapper the served secret store seals
// values under at rest (the credential KEK). It is an alias for seal.KeyWrapper so
// Deps can name the type without server.go itself importing the seal package.
type sealKeyWrapper = seal.KeyWrapper

type secretCommandMAC interface {
	KeyedDigest(domain, material []byte) ([]byte, error)
}

type secretScanner interface {
	Scan(ctx context.Context, path string) (secretscan.Report, error)
}

// cloneSecretScanner scans a clone trstctl made in its own temporary
// directory, which is the scan root for that one scan (P6).
type cloneSecretScanner interface {
	ScanClone(ctx context.Context, dir string) (secretscan.Report, error)
}

func secretScannerFromDeps(d Deps) secretScanner {
	if d.SecretScanner != nil {
		return d.SecretScanner
	}
	return secretscan.NewServedGitleaksRunner(d.SecretScanGitleaksBin, d.SecretScanRoots)
}

func secretScannerForTenant(scanner secretScanner, tenantID string) (secretScanner, error) {
	if served, ok := scanner.(*secretscan.GitleaksRunner); ok {
		return served.ForTenant(tenantID)
	}
	return scanner, nil
}

// This file wires the SERVED secrets/identity surface (GAP-006): it assembles the
// api.SecretsBackend from the control plane's already-provisioned dependencies — the
// credential KEK (envelope encryption at rest), the RLS-isolated store, the AN-2
// event log (as an auditor), and the issuing CA in the out-of-process signer (AN-4)
// for the dynamic PKI secret. Until now the five frameworks (authmethod F58,
// secretsync F60, secretsdk F64, pkisecret F67, secretshare F68) were library-only
// with zero importers on the served path; this is the composition that mounts them.

// secretRevocationSink is the store-backed pkisecret.RevocationSink (GAP-005): it
// records issued/revoked dynamic-secret serials as events projected into the SAME
// ca_issued_certs table the served OCSP responder / CRL endpoint read (AN-1).
// Public issuance also projects one exact certificate inventory row and the
// first CRL publication intent, so ordinary operators can revoke by ID.
// It is the seam pkisecret's WithRevocationSink expects.
type secretRevocationSink struct {
	store *store.Store
	log   *events.Log
}

const dynamicSecretIssueDestination = "dynsecret.issue"
const dynamicSecretRevokeDestination = "dynsecret.revoke"
const secretSyncDestinationPrefix = "secret.sync."

type dynamicSecretOutboxQueue struct {
	store    *store.Store
	outbox   *orchestrator.Outbox
	tenantID string
}

func (q dynamicSecretOutboxQueue) Enqueue(ctx context.Context, item dynsecret.RevokeItem) error {
	tenantEpoch, err := q.store.DynamicSecretTenantEpoch(ctx, q.tenantID)
	if err != nil {
		return fmt.Errorf("server: resolve dynamic-secret revoke tenant epoch: %w", err)
	}
	item.TenantEpoch = tenantEpoch
	payload, err := json.Marshal(item)
	if err != nil {
		return err
	}
	key := dynamicSecretRevokeKey(tenantEpoch, item.LeaseID)
	return q.store.WithTenant(ctx, q.tenantID, func(tx pgx.Tx) error {
		_, err := q.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: q.tenantID, Destination: dynamicSecretRevokeDestination,
			EffectLane: "dynsecret.provider:" + item.Provider, IdempotencyKey: key, Payload: payload,
		})
		return err
	})
}

func (q dynamicSecretOutboxQueue) Pending(ctx context.Context) ([]dynsecret.RevokeItem, error) {
	records, err := q.outbox.Pending(ctx, q.tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]dynsecret.RevokeItem, 0, len(records))
	for _, rec := range records {
		if rec.Destination != dynamicSecretRevokeDestination {
			continue
		}
		if rec.LeaseHeld {
			// The outbox dispatcher is performing this revocation right now under its
			// lease. Handing it to the in-request drainer as well would run the same
			// provider revoke twice, and only the leaseholder may complete the row (AN-6).
			continue
		}
		var item dynsecret.RevokeItem
		if err := json.Unmarshal(rec.Payload, &item); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

// completeSecretIntegrationOutbox marks one secret-integration outbox row delivered
// through the orchestrator (AN-6) instead of hand-rolling the UPDATE.
//
// The served production path drains both queues only through
// secretIntegrationOutboxDispatcher. The queue adapters remain usable by explicit
// compatibility callers of dynsecret.Engine.RunRevocations or
// secretsync.Engine.RunDeliveries, but request handlers must never invoke those
// drainers: an external provider or connector call belongs to the worker (AN-6).
// Only the dispatcher ever holds a lease, so a hand-rolled "status <> 'delivered'"
// completion here could flip a row a dispatch worker was still holding — the
// double-completion the lease predicate exists to prevent — and never record the
// destination's circuit success, leaving a healthy endpoint backed off.
// Outbox.CompleteByKey carries both.
//
// orchestrator.ErrOutboxLeaseHeld is deliberately NOT mapped to nil. The queues'
// Pending already skips rows a dispatch worker holds, so this can only fire when the
// dispatcher claimed the row after this drainer read it; reporting success there
// would retire an item whose effect the leaseholder is still performing.
func completeSecretIntegrationOutbox(ctx context.Context, ob *orchestrator.Outbox, tenantID, destination, idempotencyKey string) error {
	if ob == nil {
		return errors.New("server: secret integration outbox completion requires an outbox")
	}
	_, err := ob.CompleteByKey(ctx, tenantID, destination, idempotencyKey)
	return err
}

func (q dynamicSecretOutboxQueue) Done(ctx context.Context, leaseID string) error {
	tenantEpoch, err := q.store.DynamicSecretTenantEpoch(ctx, q.tenantID)
	if err != nil {
		return fmt.Errorf("server: resolve dynamic-secret revoke completion epoch: %w", err)
	}
	return completeSecretIntegrationOutbox(ctx, q.outbox, q.tenantID,
		dynamicSecretRevokeDestination, dynamicSecretRevokeKey(tenantEpoch, leaseID))
}

func dynamicSecretRevokeKey(tenantEpoch, leaseID string) string {
	return store.DynamicSecretRevokeOutboxIdempotencyKey(tenantEpoch, leaseID)
}

type secretSyncOutboxPayload struct {
	ID             string `json:"id"`
	Key            string `json:"key"`
	Target         string `json:"target"`
	RequestBinding string `json:"request_binding,omitempty"`
	Sealed         []byte `json:"sealed"`
}

func secretSyncDestination(target string) string {
	return secretSyncDestinationPrefix + target
}

func secretSyncAAD(tenantID, target, id, key string) []byte {
	return []byte(tenantID + "/secret-sync/" + target + "/" + id + "/" + key)
}

// RecordIssued notes that the CA issued a serial so OCSP can answer "good" rather
// than "unknown" and a later revoke has a row to flip (idempotent in the store).
func (s *secretRevocationSink) RecordIssued(ctx context.Context, tenantID, caID, serial string) error {
	return s.appendIssuedSerial(ctx, tenantID, caID, serial)
}

// RecordIssuedCertificate persists only public material, never a subject key.
func (s *secretRevocationSink) RecordIssuedCertificate(ctx context.Context, tenantID, caID, serial string, der, issuerDER []byte, origin custody.KeyOrigin) error {
	if origin != custody.OriginRequester && origin != custody.OriginControlPlane {
		return errors.New("server: PKI issuance requires an exact subject-key origin")
	}
	if len(der) == 0 {
		return errors.New("server: PKI issuance requires the public certificate")
	}
	if crypto.VerifyLeafSignedByCA(der, issuerDER) != nil {
		return errors.New("server: PKI issuance public leaf is not signed by its recorded CA")
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		return fmt.Errorf("server: inspect PKI issuance evidence: %w", err)
	}
	if info.SerialNumber != serial || info.IsCA {
		return errors.New("server: PKI issuance evidence does not match leaf serial")
	}
	issuedAt := time.Now().UTC()
	if s.log == nil {
		return errors.New("server: secret revocation sink requires an event log")
	}
	payload, err := json.Marshal(projections.CASecretCertificateInventoried{
		CAIssuedCertificate: projections.CAIssuedCertificate{
			CAID: caID, Serial: serial, IssuedAt: issuedAt, Source: "pkisecret",
			CertificateDER: der, Fingerprint: info.SHA256Fingerprint,
		},
		KeyOrigin:            string(origin),
		IssuerCertificateDER: issuerDER,
	})
	if err != nil {
		return err
	}
	return s.appendAndProject(ctx, events.Event{
		Type: projections.EventCAIssuedCertificate, TenantID: tenantID,
		SchemaVersion: projections.CASecretInventorySchemaVersion, Data: payload,
	})
}

func (s *secretRevocationSink) appendIssuedSerial(ctx context.Context, tenantID, caID, serial string) error {
	if s.log == nil {
		return errors.New("server: secret revocation sink requires an event log")
	}
	payload, err := json.Marshal(projections.CAIssuedCertificate{CAID: caID, Serial: serial, IssuedAt: time.Now().UTC(), Source: "pkisecret"})
	if err != nil {
		return err
	}
	return s.appendAndProject(ctx, events.Event{Type: projections.EventCAIssuedCertificate, TenantID: tenantID, Data: payload})
}

// Revoke records the serial revoked on the served revocation pipeline (reflected in
// OCSP immediately and the next CRL) by emitting a revocation event (AN-2).
// Idempotent on serial (the projection keeps the first revocation time).
func (s *secretRevocationSink) Revoke(ctx context.Context, tenantID, caID, serial string, reasonCode int) error {
	revokedAt := time.Now().UTC()
	if s.log == nil {
		return errors.New("server: secret revocation sink requires an event log")
	}
	payload, err := json.Marshal(projections.CACertificateRevoked{
		CAID: caID, Serial: serial, ReasonCode: reasonCode, RevokedAt: revokedAt, Source: "pkisecret",
	})
	if err != nil {
		return err
	}
	return s.appendAndProject(ctx, events.Event{
		Type: projections.EventCACertificateRevoked, TenantID: tenantID, Data: payload,
	})
}

func (s *secretRevocationSink) appendAndProject(ctx context.Context, ev events.Event) error {
	metadata, err := projections.CertificateMetadataEvent(ev)
	if err != nil {
		return err
	}
	if metadata {
		_, err := appendAndProjectOrderedCertificateMetadata(ctx, s.store, s.log, ev)
		return err
	}
	stored, err := s.log.Append(ctx, ev)
	if err != nil {
		return err
	}
	return projections.New(s.store).Apply(ctx, stored)
}

// apiSecretsServed reports whether the running binary mounts the served secrets/
// identity surface (GAP-006) — the wiring assertion (it delegates to the API's
// SecretsServed). A startup log and the acceptance test consult it.
func (s *Server) apiSecretsServed() bool { return s.api != nil && s.api.SecretsServed() }

// buildSecretsBackend assembles the api.SecretsBackend from the assembled server's
// dependencies. It is wired into the served API only when the secrets surface is
// enabled and a KEK is provided (envelope encryption at rest is mandatory for the
// secret store). The issuing CA + auth secret are optional and gate their
// sub-features (the dynamic PKI secret and machine login respectively); when absent,
// those routes fail closed rather than degrade. The KEK is the same credential KEK
// the rest of the platform uses for secrets at rest (R3.1).
func (s *Server) buildSecretsBackend(d Deps) api.SecretsBackend {
	be := api.SecretsBackend{
		KEK:                d.KEK,
		TenantCrypto:       d.TenantCrypto,
		Store:              d.Store,
		EventLog:           d.Log,
		Projector:          s.proj,
		Audit:              audit.NewAuditor(s.log),
		AuthSecret:         d.SecretsAuthSecret,
		AuthTokenTenantID:  d.SecretsAuthTokenTenantID,
		AuthTokenScopes:    append([]string(nil), d.SecretsAuthTokenScopes...),
		MachineAuthMethods: d.MachineAuthMethods,
		CAID:               IssuingCAID(),
		PKIRules:           servedPKIEngine{server: s},
		// N0103: only where a relying party finds revocation and policy; the
		// PKI-secret profile keeps its own names, usages and lifetime.
		RevocationPointers: func(tenantID string) crypto.LeafProfile {
			bound := tenantBoundPlatformRevocationProfile(s.leafProfile, tenantID)
			return crypto.LeafProfile{
				CRLDistributionPoints: bound.CRLDistributionPoints,
				OCSPServers:           bound.OCSPServers,
				IssuingCertificateURL: append([]string(nil), bound.IssuingCertificateURL...),
				CertificatePolicyOIDs: append([]string(nil), bound.CertificatePolicyOIDs...),
			}
		},
		DNSNames: platformNames(d.TenantDNSNamespaces, d.RecordedNames),
		// Resolve the issuing CA lazily (the control plane provisions it AFTER the API
		// is constructed): the dynamic PKI secret reaches s.caSigner/s.caCertDER once
		// they are set, and reports issuance unavailable (fail closed) until then or if
		// no signer is configured (AN-4).
		CA: func() ([]byte, crypto.DigestSigner) {
			if s.caSigner == nil || len(s.caCertDER) == 0 {
				return nil, nil
			}
			return s.caCertDER, s.caSigner
		},
		// Record dynamic-secret issuance/revocation on the served revocation pipeline so
		// a revoked dynamic-secret cert stops validating (GAP-005). The store ops are
		// harmless when no cert was issued, and the resolver above gates actual issuance.
		RevocationSink:             &secretRevocationSink{store: d.Store, log: s.log},
		DynamicProviders:           s.attachSSHCertificateProviders(attachWindowsLocalRotationProviders(d.DynamicSecretProviders, d)),
		DynamicLeaseWorkerInterval: d.DynamicLeaseWorkerInterval,
		DeletedRetention:           d.DeletedSecretRetention,
		SecretRotators:             d.SecretRotators,
		SecretSyncTargets:          d.SecretSyncTargets,
		SecretScanner:              secretScannerFromDeps(d),
	}
	if mac, ok := d.KEK.(secretCommandMAC); ok {
		be.CommandMAC = mac.KeyedDigest
	}
	if d.TenantDynamicSecretProviders != nil {
		be.DynamicProvidersForTenant = func(tenantID string) []dynsecret.Provider {
			return s.attachSSHCertificateProviders(attachWindowsLocalRotationProviders(d.TenantDynamicSecretProviders.ForTenant(tenantID), d))
		}
		be.DynamicLifecycleTenantIDs = d.TenantDynamicSecretProviders.TenantIDs
	}
	if d.TenantAWSHoneyAccounts != nil {
		be.AWSHoneyAccountsForTenant = func(tenantID string) []api.AWSHoneyAccount {
			return d.TenantAWSHoneyAccounts.PublicForTenant(tenantID)
		}
	}
	if d.TenantDynamicSecretProviders != nil || len(d.DynamicSecretProviders) > 0 {
		be.DynamicLifecycleForTenant = func(tenantID string) (dynsecret.Lifecycle, error) {
			providers := append([]dynsecret.Provider(nil), d.DynamicSecretProviders...)
			if d.TenantDynamicSecretProviders != nil {
				providers = d.TenantDynamicSecretProviders.ForTenant(tenantID)
			}
			providers = s.attachSSHCertificateProviders(providers)
			return newDurableDynamicSecretLifecycle(
				tenantID, providers, d.Store, d.Log, d.KEK, s.outbox,
				s.wakeOutbox, d.TenantCrypto,
			)
		}
	}
	if d.TenantSecretSyncTargets != nil {
		be.SecretSyncTargetsForTenant = d.TenantSecretSyncTargets.ForTenant
	}
	be.QueueSecretSync = func(ctx context.Context, tenantID, secretName string, secretVersion int, target, remoteKey, idempotencyKey, requestBinding string, value []byte) error {
		return queueSecretSyncEvent(ctx, d.Store, d.Log, d.KEK, tenantID, secretName, secretVersion, target, remoteKey, idempotencyKey, requestBinding, value, d.TenantCrypto)
	}
	be.WhoChangedSecret = whoChangedSecret(d.TenantSecretSyncTargets, d.TenantAWSHoneyAccounts)
	be.ReconcileSecretSync = func(ctx context.Context, tenantID, jobID string, operatorVerified bool, observed, actor string) (api.SecretSyncReconcileOutcome, error) {
		if s.secretIntegrations == nil {
			return api.SecretSyncReconcileOutcome{}, errors.New("server: secret-sync reconciliation is unavailable before the outbox receiver is assembled")
		}
		return s.secretIntegrations.ReconcileSecretSyncJob(ctx, tenantID, jobID, operatorVerified, observed, actor)
	}
	if s.outbox != nil {
		be.DynamicRevokeQueue = func(tenantID string) dynsecret.RevokeQueue {
			return dynamicSecretOutboxQueue{store: d.Store, outbox: s.outbox, tenantID: tenantID}
		}
	}
	return be
}

// RunDynamicLeaseWorker runs the served dynamic-secret leaseworker (F65). Runtime
// Run starts it as a background worker; served tests start it directly against the
// assembled server just like the SPIFFE worker.
func (s *Server) RunDynamicLeaseWorker(ctx context.Context) {
	if s.api == nil {
		<-ctx.Done()
		return
	}
	s.api.RunDynamicLeaseWorker(ctx)
}
