// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/bodylimit"
	"trstctl.com/trstctl/internal/store"
)

// This file is the *served* revocation surface (EXC-REVOKE-01): an RFC 6960 OCSP
// responder and an RFC 5280 CRL endpoint, plus the freshness scheduler that
// regenerates CRLs on a cadence keyed to nextUpdate. It completes the revocation
// story whose store/projection half (a revoked cert stops validating and is
// recorded in ca_issued_certs) landed in CORRECT-001 and whose leaf CDP/AIA
// pointers landed in PKIGOV-001.
//
// AN-4: the served issuing CA's private key lives in the out-of-process signer.
// OCSP responses and CRLs are signed through the crypto boundary
// (crypto.SignOCSPResponse / crypto.CreateCRL) by handing it the same
// DigestSigner (a *signing.RemoteSigner asserting PurposeCASign) the leaf path
// uses — so the CA key never materializes in the control plane; only the digest
// crosses the boundary.
//
// AN-1: every query is tenant-scoped. The issuing CA is shared infrastructure but
// its issued/revoked rows stay tenant-isolated under RLS, so the served endpoints
// are tenant-scoped by path (/ocsp/{tenant}, /crl/{tenant}.crl) and the scheduler
// regenerates per tenant. A relying party's CDP/AIA URL therefore points at its
// tenant's scoped responder.

const (
	// crlValidity is how long a generated CRL is valid (its nextUpdate window).
	crlValidity = 7 * 24 * time.Hour
	// crlRefreshLead regenerates a CRL this far before its nextUpdate so a relying
	// party never sees an expired CRL between scheduler ticks.
	crlRefreshLead = 24 * time.Hour
	// crlSchedulerInterval is how often the freshness scheduler sweeps for CRLs due
	// for regeneration. The validity window is days, so an hourly cadence keeps the
	// served CRL comfortably fresh without pressure (same cadence as the other
	// background workers).
	crlSchedulerInterval = time.Hour
	// ocspCacheTTL is how long a served OCSP response is cacheable (its nextUpdate).
	ocspCacheTTL = 10 * time.Minute
	// ocspResponderValidity is the lifetime of a delegated OCSP responder
	// certificate. The signer-held responder key can be stable, but the certificate
	// it presents rotates as event-sourced evidence.
	ocspResponderValidity = 30 * 24 * time.Hour
	// ocspResponderRotateBefore refreshes the active responder before expiry, so a
	// relying party never sees an OCSP response carrying a near-dead responder cert.
	ocspResponderRotateBefore = 24 * time.Hour
	// crlShardTargetRevocations keeps each partitioned CRL artifact small enough
	// for large estates. 10M revoked serials maps to 128 shards; 100M maps to the
	// max below, instead of forcing one giant CRL into every relying party.
	crlShardTargetRevocations = 100_000
	crlMinShardCount          = 4
	crlMaxShardCount          = 1024
)

// revocationService answers served OCSP queries and generates/serves CRLs for the
// served issuing CA's leaves, signing through the signer (AN-4).
type revocationService struct {
	store         revocationStore
	managedStatus statusReader
	// tenants, when set, names whose lists the scheduler keeps fresh.
	tenants         func(context.Context) ([]string, error)
	managedParentID string
	log             *events.Log
	proj            *projections.Projector
	caID            string
	caSigner        crypto.DigestSigner // the CA key in the signer (a *signing.RemoteSigner)
	caCertDER       []byte
	// issuerPaths serves the platform CA's certificates by exact fingerprint, when the
	// deployment publishes them: the current one and those that earlier leaves name.
	issuerPaths map[string][]byte
	ocspSigner  crypto.DigestSigner // delegated responder key in the signer
	ocspCache   *ocspResponseCache
	ocspMetrics *observ.OCSPMetrics
	now         func() time.Time
	// fullCRLURLs returns this tenant/authority's signed full-CRL scopes.
	// Where leaves have a tenant CDP, its URL is included. Without one, a
	// tenant-specific URN prevents this partial list looking issuer-wide.
	fullCRLURLs func(tenantID string) []string
	// rootFullList leaves the scope off the complete list of a root. A root certificate names
	// no distribution point, and OpenSSL 3 refuses a scoped list for it when it checks every
	// list of a chain. Parts and deltas keep their scope.
	rootFullList bool
	// wholeFullList says whether the complete list of the installation's own CA covers
	// everything it ever signed, which is so while one organization uses it. Such a list of a
	// root carries no scope either: LibreSSL, and with it the curl of macOS, checks the root
	// too and refuses a scoped list for it. A list that covers one of several organizations
	// keeps its scope.
	wholeFullList func() bool

	// catchUpMu/lastCatchUp debounce the projection catch-up on the OCSP serving
	// path. See catchUp.
	catchUpMu   sync.Mutex
	lastCatchUp time.Time // completion time, zero while a replay is running
	catchUpRun  *revocationReplay

	// generating serializes CRL generation per tenant for this CA inside the
	// process, so concurrent revocations cannot reuse a CRL number or publish
	// a list read before another's revocation committed (C0468).
	generating sync.Map // tenantID -> chan struct{} (capacity 1)
}

type revocationReplay struct {
	done chan struct{}
	err  error
}

// ocspCatchUpInterval is the shortest gap between projection catch-ups on the
// responder maintenance path. The tail worker keeps the read model current;
// this bounded freshness backstop avoids replaying the log on every request.
const ocspCatchUpInterval = 5 * time.Second

type revocationStore interface {
	LookupIssuedCert(ctx context.Context, tenantID, caID, serial string) (store.IssuedCert, bool, error)
	PendingCertificateRevocationForSerial(ctx context.Context, tenantID, caID, serial string) (bool, error)
	PendingCertificateRevocationForCA(ctx context.Context, tenantID, caID string) (bool, error)
	HasIssuedCerts(ctx context.Context, tenantID, caID string) (bool, error)
	ListRevokedCerts(ctx context.Context, tenantID, caID string) ([]store.IssuedCert, error)
	CountRevokedCerts(ctx context.Context, tenantID, caID string) (int64, error)
	NextCRLNumber(ctx context.Context, tenantID, caID string) (int64, error)
	InsertCRL(ctx context.Context, c store.CRL) error
	TenantsWithIssuedCerts(ctx context.Context, caID string) ([]string, error)
	CRLDueForRegeneration(ctx context.Context, tenantID, caID string, now time.Time, lead time.Duration) (bool, error)
	LatestCRL(ctx context.Context, tenantID, caID string) (store.CRL, bool, error)
	LatestCRLShard(ctx context.Context, tenantID, caID string, shardIndex int) (store.CRL, bool, error)
	LatestDeltaCRL(ctx context.Context, tenantID, caID string, baseNumber int64) (store.CRL, bool, error)
	ListLatestCRLArtifacts(ctx context.Context, tenantID, caID string) ([]store.CRL, error)
	ActiveOCSPResponder(ctx context.Context, tenantID, caID string) (store.OCSPResponder, bool, error)
	UpsertOCSPResponder(ctx context.Context, responder store.OCSPResponder) error
}

var (
	errNoCRLSurface          = errors.New("server: tenant has no issued certificates for this CA")
	errCRLNotPublished       = errors.New("server: CRL is not published yet")
	errCRLPublicationPending = errors.New("server: the signed CRL has not caught up with revocation")
)

// newRevocationService wires the served responder over the assembled store, event
// log, and the issuing CA (its cert DER plus the signer-backed DigestSigner). It
// returns nil when no CA is provisioned (issuance — and therefore revocation
// serving — is unavailable), so callers can treat a nil service as "not served".
func newRevocationService(st *store.Store, log *events.Log, proj *projections.Projector, caID string, caSigner crypto.DigestSigner, caCertDER []byte, ocspSigner crypto.DigestSigner) *revocationService {
	if caSigner == nil || len(caCertDER) == 0 || ocspSigner == nil {
		return nil
	}
	return &revocationService{store: st, log: log, proj: proj, caID: caID, caSigner: caSigner, caCertDER: caCertDER, ocspSigner: ocspSigner, ocspCache: newOCSPResponseCache(), now: time.Now}
}

// respondOCSP resolves the queried serial's revocation status from an existing
// tenant surface and delegated responder. All reads are tenant-scoped under RLS.
func (s *revocationService) respondOCSP(ctx context.Context, tenantID string, reqDER []byte) ([]byte, error) {
	serial, err := crypto.ValidateOCSPRequestForIssuer(reqDER, s.caCertDER)
	if err != nil {
		return nil, fmt.Errorf("server: parse OCSP request: %w", err)
	}
	nonce, noncePresent, err := crypto.ParseOCSPRequestNonce(reqDER)
	if err != nil {
		s.observeOCSPNonce("malformed")
		return nil, err
	}
	if noncePresent {
		s.observeOCSPNonce("echoed")
	}
	issued, err := s.statusSource().HasIssuedCerts(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	if !issued {
		return crypto.OCSPUnauthorizedResponse(), nil
	}
	return s.signedStatus(ctx, tenantID, serial, nonce, noncePresent, false)
}

// statusResponse is the signed OCSP response for one serial the tenant's
// responder would serve, for evidence a caller carries away (A146).
func (s *revocationService) statusResponse(ctx context.Context, tenantID, serial string) ([]byte, error) {
	return s.signedStatus(ctx, tenantID, serial, nil, false, true)
}

// issuedCertStanding is a platform-CA serial's standing in one tenant.
type issuedCertStanding int

const (
	issuedCertUnknown issuedCertStanding = iota
	issuedCertGood
	issuedCertRevoked
	issuedCertPending
)

// issuedCertReader is the two reads a serial's standing needs.
type issuedCertReader interface {
	PendingCertificateRevocationForSerial(ctx context.Context, tenantID, caID, serial string) (bool, error)
	LookupIssuedCert(ctx context.Context, tenantID, caID, serial string) (store.IssuedCert, bool, error)
}

// statusReader separates managed parent status from the leaf-only ledger.
// Publication, responder key locking and audit continue to use the same store.
type statusReader interface {
	issuedCertReader
	HasIssuedCerts(ctx context.Context, tenantID, caID string) (bool, error)
}

func (s *revocationService) statusSource() statusReader {
	if s.managedStatus != nil {
		return s.managedStatus
	}
	return s.store
}

// issuedCertStatus reads a serial's standing the one way both the OCSP responder
// and the EST mutual-TLS gate read it (CR-059, CR-058): a pending revocation
// decision first, then the CA's issued-certificate ledger under the tenant's RLS.
// A serial the ledger does not know is unknown.
func issuedCertStatus(ctx context.Context, st issuedCertReader, tenantID, caID, serial string) (issuedCertStanding, store.IssuedCert, error) {
	if pending, err := st.PendingCertificateRevocationForSerial(ctx, tenantID, caID, serial); err != nil {
		return issuedCertUnknown, store.IssuedCert{}, err
	} else if pending {
		return issuedCertPending, store.IssuedCert{}, nil
	}
	rec, found, err := st.LookupIssuedCert(ctx, tenantID, caID, serial)
	switch {
	case err != nil:
		return issuedCertUnknown, store.IssuedCert{}, err
	case !found:
		return issuedCertUnknown, rec, nil
	case rec.Revoked():
		return issuedCertRevoked, rec, nil
	}
	return issuedCertGood, rec, nil
}

func (s *revocationService) signedStatus(ctx context.Context, tenantID, serial string, nonce []byte, noncePresent, provision bool) ([]byte, error) {
	standing, rec, err := issuedCertStatus(ctx, s.store, tenantID, s.caID, serial)
	// Keep the original revocation fence and ledger authoritative. Only
	// an unknown serial can be a live intermediate outside that ledger.
	// Recheck the fence and the ledger alongside the child projection so a
	// concurrent revocation cannot be mistaken for a live child.
	if err == nil && standing == issuedCertUnknown && s.managedStatus != nil {
		standing, rec, err = issuedCertStatus(ctx, s.managedStatus, tenantID, s.caID, serial)
	}
	if err != nil {
		return nil, err
	}
	if standing == issuedCertPending {
		return nil, errors.New("server: issuer serial has a pending revocation decision")
	}
	if standing == issuedCertUnknown && !provision {
		// The shared CA is one issuer to relying parties, but this ledger is the path
		// tenant's: a serial it lacks may be another tenant's, revoked or good.
		// Never sign an authoritative "unknown" for it (C0558).
		return crypto.OCSPUnauthorizedResponse(), nil
	}
	status := crypto.OCSPUnknown
	var revokedAt time.Time
	reason := 0
	switch standing {
	case issuedCertRevoked:
		status = crypto.OCSPRevoked
		revokedAt = *rec.RevokedAt
		reason = rec.ReasonCode
	case issuedCertGood:
		status = crypto.OCSPGood
	}
	now := s.now()
	nextUpdate := now.Add(ocspCacheTTL)
	key := ocspResponseCacheKey{
		tenantID: tenantID, caID: s.caID, serial: serial, status: status, reason: reason,
		revokedAt: revokedAt,
	}
	if !noncePresent && status != crypto.OCSPUnknown {
		if der, ok := s.ocspCache.get(key, now); ok {
			s.observeOCSPCache("hit")
			s.observeOCSPResponse("cache_hit")
			return der, nil
		}
		s.observeOCSPCache("miss")
	}
	var responder store.OCSPResponder
	if provision {
		responder, err = s.activeOCSPResponder(ctx, tenantID)
	} else {
		var found bool
		responder, found, err = s.store.ActiveOCSPResponder(ctx, tenantID, s.caID)
		if err == nil && (!found || !responder.NotAfter.After(s.now().Add(ocspCacheTTL)) || !s.ocspResponderUsable(responder)) {
			return crypto.OCSPTryLaterResponse(), nil
		}
	}
	if err != nil {
		return nil, err
	}
	der, err := crypto.SignDelegatedOCSPResponseWithNonce(s.caCertDER, responder.CertDER, s.ocspSigner, status, serial, now, nextUpdate, revokedAt, reason, nonce)
	if err != nil {
		s.observeOCSPResponse("error")
		return nil, err
	}
	if !noncePresent && status != crypto.OCSPUnknown {
		s.ocspCache.put(key, der, nextUpdate, now)
	}
	s.observeOCSPResponse("signed")
	return der, nil
}

func (s *revocationService) observeOCSPResponse(result string) {
	if s.ocspMetrics != nil {
		s.ocspMetrics.ObserveResponse(s.caID, result)
	}
}

func (s *revocationService) observeOCSPCache(result string) {
	if s.ocspMetrics != nil {
		s.ocspMetrics.ObserveCache(s.caID, result)
	}
}

func (s *revocationService) observeOCSPNonce(result string) {
	if s.ocspMetrics != nil {
		s.ocspMetrics.ObserveNonce(s.caID, result)
	}
}

func (s *revocationService) activeOCSPResponder(ctx context.Context, tenantID string) (store.OCSPResponder, error) {
	var active store.OCSPResponder
	refresh := func(ctx context.Context) error {
		now := s.now().UTC()
		current, found, err := s.store.ActiveOCSPResponder(ctx, tenantID, s.caID)
		if err != nil {
			return err
		}
		if found && s.ocspResponderCurrent(current, now) {
			active = current
			return nil
		}
		// A rotation can be in the log and not yet in the table. Apply it
		// before deciding that a new responder is needed.
		if err := s.applyUnprojectedResponder(ctx, tenantID); err != nil {
			return err
		}
		current, found, err = s.store.ActiveOCSPResponder(ctx, tenantID, s.caID)
		if err != nil {
			return err
		}
		if found && s.ocspResponderCurrent(current, now) {
			active = current
			return nil
		}
		var previousSerial string
		if found {
			previousSerial = current.Serial
		}
		active, err = s.rotateOCSPResponder(ctx, tenantID, previousSerial, now)
		return err
	}
	if st, ok := s.store.(*store.Store); ok {
		if err := st.WithTenantResourceCreation(ctx, tenantID, "ocsp-responder:"+s.caID, refresh); err != nil {
			return store.OCSPResponder{}, err
		}
	} else if err := refresh(ctx); err != nil {
		return store.OCSPResponder{}, err
	}
	return active, nil
}

// applyUnprojectedResponder projects the tenant's responder rotations above the
// projection checkpoint. It is what a catch-up would do for this decision,
// without reading anybody's history: provisioning runs while a certificate or
// an OCSP client waits.
func (s *revocationService) applyUnprojectedResponder(ctx context.Context, tenantID string) error {
	st, ok := s.store.(*store.Store)
	if !ok || st == nil || s.log == nil || s.proj == nil {
		return nil
	}
	return s.proj.ApplyUnprojected(ctx, s.log, tenantID, projections.EventOCSPResponderRotated)
}

func (s *revocationService) ocspResponderCurrent(active store.OCSPResponder, now time.Time) bool {
	return active.NotAfter.After(now.Add(ocspResponderRotateBefore)) && s.ocspResponderUsable(active)
}

func (s *revocationService) ocspResponderUsable(active store.OCSPResponder) bool {
	if _, err := crypto.InspectOCSPResponderCertificate(s.caCertDER, active.CertDER); err != nil {
		return false
	}
	matches, err := crypto.OCSPResponderCertificateMatchesSigner(active.CertDER, s.ocspSigner)
	return err == nil && matches
}

func (s *revocationService) rotateOCSPResponder(ctx context.Context, tenantID, previousSerial string, now time.Time) (store.OCSPResponder, error) {
	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.Add(ocspResponderValidity)
	certDER, err := crypto.CreateOCSPResponderCertificate(s.caCertDER, s.caSigner, s.ocspSigner, "trstctl OCSP Responder "+s.caID, notBefore, notAfter)
	if err != nil {
		return store.OCSPResponder{}, err
	}
	info, err := crypto.InspectOCSPResponderCertificate(s.caCertDER, certDER)
	if err != nil {
		return store.OCSPResponder{}, err
	}
	responder := store.OCSPResponder{
		TenantID: tenantID, CAID: s.caID, Serial: info.Serial, CertDER: certDER,
		NotBefore: info.NotBefore, NotAfter: info.NotAfter, RotatedFromSerial: previousSerial,
		CreatedAt: now,
	}
	if err := s.publishOCSPResponder(ctx, responder); err != nil {
		return store.OCSPResponder{}, err
	}
	return responder, nil
}

// generateCRL produces, signs, persists, and returns the next CRL for the tenant,
// listing all of that tenant's revoked serials under the issuing CA. The signature
// is produced by the signer (AN-4); the publication emits a ca.crl.published event
// (AN-2). Tenant-scoped under RLS (AN-1).
// crlUntilKey carries the next update of a last revocation list into its generation.
type crlUntilKey struct{}

func (s *revocationService) generateCRL(ctx context.Context, tenantID string) ([]byte, error) {
	if err := s.catchUp(ctx); err != nil {
		return nil, err
	}
	return s.generateCRLFromCurrentProjection(ctx, tenantID)
}

// generateCRLFromCurrentProjection signs the read model the caller has already
// made current. Issuance and authorized revocation commit their certificate event
// and CA ledger synchronously before publication. Replaying retained history here
// would turn each certificate action into an increasingly expensive global scan
// and let unrelated projection work exhaust a revocation's delivery deadline.
// Recovery, manual, and scheduler entry points continue to use generateCRL,
// which performs the catch-up before entering this helper.
func (s *revocationService) generateCRLFromCurrentProjection(ctx context.Context, tenantID string) ([]byte, error) {
	slot, _ := s.generating.LoadOrStore(tenantID, make(chan struct{}, 1))
	gate := slot.(chan struct{})
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// C0468: replicas take turns per (tenant, CA) through a PostgreSQL advisory
	// lock, so two generations never allocate the same CRL number.
	locker, ok := s.store.(interface {
		WithCRLGenerationLock(ctx context.Context, tenantID, caID string, fn func(context.Context) error) error
	})
	if !ok {
		return s.generateCRLLocked(ctx, tenantID)
	}
	var der []byte
	err := locker.WithCRLGenerationLock(ctx, tenantID, s.caID, func(ctx context.Context) error {
		var gerr error
		der, gerr = s.generateCRLLocked(ctx, tenantID)
		return gerr
	})
	if err != nil {
		return nil, err
	}
	return der, nil
}

func (s *revocationService) generateCRLLocked(ctx context.Context, tenantID string) ([]byte, error) {
	if pending, err := s.store.PendingCertificateRevocationForCA(ctx, tenantID, s.caID); err != nil {
		return nil, err
	} else if pending {
		return nil, errors.New("server: issuer has a pending revocation decision")
	}
	ok, err := s.statusSource().HasIssuedCerts(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoCRLSurface
	}
	revoked, err := s.store.ListRevokedCerts(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	entries := make([]crypto.RevokedSerial, 0, len(revoked))
	for _, r := range revoked {
		var ra time.Time
		if r.RevokedAt != nil {
			ra = *r.RevokedAt
		}
		entries = append(entries, crypto.RevokedSerial{Serial: r.Serial, RevokedAt: ra, Reason: r.ReasonCode})
	}
	previous, previousFound, err := s.store.LatestCRL(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	number, err := s.store.NextCRLNumber(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	nextUpdate := now.Add(crlValidity)
	if until, ok := ctx.Value(crlUntilKey{}).(time.Time); ok && until.After(nextUpdate) {
		nextUpdate = until
	}
	var fullURLs []string
	if s.fullCRLURLs != nil {
		fullURLs = s.fullCRLURLs(tenantID)
	}
	completeScope, _ := s.completeListScope(tenantID)
	der, err := crypto.CreateCRLWithOptions(s.caCertDER, s.caSigner, entries, number, now, nextUpdate,
		crypto.CRLOptions{IssuingDistributionPointURLs: completeScope})
	if err != nil {
		return nil, err
	}
	shardCount := crlShardCount(len(entries))
	fullShardCount := 1
	if shardCount > 0 {
		fullShardCount = shardCount
	}
	full := store.CRL{
		TenantID: tenantID, CAID: s.caID, Number: number, DER: der,
		ThisUpdate: now, NextUpdate: nextUpdate, Kind: store.CRLKindFull,
		ShardCount: fullShardCount, RevokedCount: len(entries),
	}
	// A full CRL must never shrink. Revocation is monotonic — a serial, once
	// revoked, stays revoked until it expires — so a regenerated CRL that omits
	// a serial the previous one carried does not merely lose information, it
	// UN-REVOKES that certificate for every relying party that fetches it. That
	// can happen from a racing regeneration, a partial read, or a projection
	// that has not caught up. Refusing to publish keeps the last good CRL
	// served (stale but correct) instead of actively restoring trust in a
	// revoked certificate.
	if previousFound {
		if err := assertCRLDoesNotUnrevoke(previous.DER, der, s.caCertDER); err != nil {
			return nil, err
		}
	}
	if err := s.publishCRL(ctx, full); err != nil {
		return nil, err
	}
	if shardCount > 0 {
		for i := 0; i < shardCount; i++ {
			shardEntries := crlShardEntries(entries, i, shardCount)
			shardNumber, err := s.store.NextCRLNumber(ctx, tenantID, s.caID)
			if err != nil {
				return nil, err
			}
			// A shard is an optimization artifact, never the complete CDP named
			// in a leaf. A critical IDP gives it a distinct signed scope, so a
			// relying party cannot treat an empty shard as a newer full CRL.
			scope := "urn:trstctl:crl-shard:" + crypto.SHA256Hex([]byte(fmt.Sprintf("%s/%s/%d", tenantID, s.caID, i)))
			shardDER, err := crypto.CreateCRLWithOptions(s.caCertDER, s.caSigner, shardEntries, shardNumber, now, nextUpdate,
				crypto.CRLOptions{IssuingDistributionPointURL: scope})
			if err != nil {
				return nil, err
			}
			parent := full.Number
			if err := s.publishCRL(ctx, store.CRL{
				TenantID: tenantID, CAID: s.caID, Number: shardNumber, DER: shardDER,
				ThisUpdate: now, NextUpdate: nextUpdate, Kind: store.CRLKindShard,
				ShardIndex: i, ShardCount: shardCount, ParentNumber: &parent, RevokedCount: len(shardEntries),
			}); err != nil {
				return nil, err
			}
		}
	}
	if previousFound {
		deltaEntries := crlDeltaEntries(entries, previous, s.caCertDER)
		if len(deltaEntries) > 0 {
			deltaNumber, err := s.store.NextCRLNumber(ctx, tenantID, s.caID)
			if err != nil {
				return nil, err
			}
			deltaDER, err := crypto.CreateCRLWithOptions(s.caCertDER, s.caSigner, deltaEntries, deltaNumber, now, nextUpdate,
				crypto.CRLOptions{DeltaBaseNumber: previous.Number, IssuingDistributionPointURLs: fullURLs})
			if err != nil {
				return nil, err
			}
			base, parent := previous.Number, full.Number
			if err := s.publishCRL(ctx, store.CRL{
				TenantID: tenantID, CAID: s.caID, Number: deltaNumber, DER: deltaDER,
				ThisUpdate: now, NextUpdate: nextUpdate, Kind: store.CRLKindDelta,
				ShardCount: fullShardCount, DeltaBaseNumber: &base, ParentNumber: &parent, RevokedCount: len(deltaEntries),
			}); err != nil {
				return nil, err
			}
		}
	}
	return der, nil
}

func crlShardCount(revokedCount int) int {
	if revokedCount <= 0 {
		return 0
	}
	shards := crlMinShardCount
	for shards < crlMaxShardCount && revokedCount > shards*crlShardTargetRevocations {
		shards *= 2
	}
	if shards > crlMaxShardCount {
		return crlMaxShardCount
	}
	return shards
}

func crlShardEntries(entries []crypto.RevokedSerial, shardIndex, shardCount int) []crypto.RevokedSerial {
	if shardCount <= 0 {
		return nil
	}
	out := make([]crypto.RevokedSerial, 0, len(entries)/shardCount+1)
	for _, entry := range entries {
		if crlShardIndex(entry.Serial, shardCount) == shardIndex {
			out = append(out, entry)
		}
	}
	return out
}

func crlShardIndex(serial string, shardCount int) int {
	if shardCount <= 1 {
		return 0
	}
	sum := crypto.SHA256Hex([]byte(strings.ToLower(strings.TrimSpace(serial))))
	n, err := strconv.ParseUint(sum[:16], 16, 64)
	if err != nil {
		return 0
	}
	return int(n % uint64(shardCount)) // #nosec G115 -- value reduced modulo the shard count before conversion (CWE-190)
}

// crlDeltaEntries returns the entries the previous full CRL does not carry.
// It compares serials, not revoked_at against this_update: a revocation stamped
// before the previous CRL but committed after it still belongs in the delta
// (C0469). An unparseable previous CRL falls back to the timestamp.
func crlDeltaEntries(entries []crypto.RevokedSerial, previous store.CRL, issuerDER []byte) []crypto.RevokedSerial {
	out := make([]crypto.RevokedSerial, 0, len(entries))
	if parsed, err := crypto.ParseCRL(previous.DER, issuerDER); err == nil && len(previous.DER) > 0 {
		have := make(map[string]struct{}, len(parsed.RevokedSerials))
		for _, serial := range parsed.RevokedSerials {
			have[strings.ToLower(serial)] = struct{}{}
		}
		for _, entry := range entries {
			if _, ok := have[strings.ToLower(entry.Serial)]; !ok {
				out = append(out, entry)
			}
		}
		return out
	}
	for _, entry := range entries {
		if entry.RevokedAt.After(previous.ThisUpdate) {
			out = append(out, entry)
		}
	}
	return out
}

func (s *revocationService) ensureCRL(ctx context.Context, tenantID string) error {
	now := s.now()
	if st, ok := s.store.(*store.Store); ok {
		ctx = st.WithUpcomingReads(ctx, tenantID, store.ActiveOCSPResponderRead(tenantID, s.caID),
			store.CRLDueForRegenerationRead(tenantID, s.caID, now, crlRefreshLead), store.LatestCRLRead(tenantID, s.caID))
	}
	if err := s.ensureOCSPResponder(ctx, tenantID); err != nil {
		return err
	}
	return s.publishDueCRLAt(ctx, tenantID, now)
}

// ensureOCSPResponder makes sure that a usable delegated responder exists. Every issued
// certificate asks for it, so a current one costs a read: its public key, issuer and
// rotation window are checked against this tenant's row. A missing or unusable row goes
// through recovery, which first brings the whole read model up to date, and through the
// locked recheck before any responder is minted.
func (s *revocationService) ensureOCSPResponder(ctx context.Context, tenantID string) error {
	if s.ocspSigner == nil {
		return nil
	}
	current, found, err := s.store.ActiveOCSPResponder(ctx, tenantID, s.caID)
	if err != nil {
		return err
	}
	if found && s.ocspResponderCurrent(current, s.now()) {
		return nil
	}
	_, err = s.activeOCSPResponder(ctx, tenantID)
	return err
}

// publishDueCRL signs and publishes the tenant's list when the published one is missing,
// is about to expire, or lacks a revocation. Each publication signs the whole list, once
// more in shards, and the event log keeps all of it for good, so an issuance must not
// cost one, nor each of many revocations that a single list already carries.
func (s *revocationService) publishDueCRL(ctx context.Context, tenantID string) error {
	return s.publishDueCRLAt(ctx, tenantID, s.now())
}

func (s *revocationService) publishDueCRLAt(ctx context.Context, tenantID string, now time.Time) error {
	due, err := s.crlDue(ctx, tenantID, now)
	if err != nil || !due {
		return err
	}
	_, err = s.generateCRLFromCurrentProjection(ctx, tenantID)
	return err
}

func (s *revocationService) crlDue(ctx context.Context, tenantID string, now time.Time) (bool, error) {
	due, err := s.store.CRLDueForRegeneration(ctx, tenantID, s.caID, now, crlRefreshLead)
	if err != nil || due {
		return due, err
	}
	return s.scopeRefreshDue(ctx, tenantID)
}

// servedCRL returns the latest published CRL for the tenant (DER). It is a public
// read path, so it must never mutate tenant state: CRLs are produced by trusted
// issuance/revocation/scheduler paths, not by unauthenticated GETs.
func (s *revocationService) servedCRL(ctx context.Context, tenantID string) ([]byte, error) {
	if pending, err := s.store.PendingCertificateRevocationForCA(ctx, tenantID, s.caID); err != nil {
		return nil, err
	} else if pending {
		return nil, errors.New("server: issuer has a pending revocation decision")
	}
	ok, err := s.statusSource().HasIssuedCerts(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoCRLSurface
	}
	crl, found, err := s.store.LatestCRL(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	if found {
		if err := s.requireFreshFullCRL(ctx, tenantID, crl); err != nil {
			return nil, err
		}
		return crl.DER, nil
	}
	return nil, errCRLNotPublished
}

func (s *revocationService) servedCRLShard(ctx context.Context, tenantID string, shardIndex int) ([]byte, error) {
	if pending, err := s.store.PendingCertificateRevocationForCA(ctx, tenantID, s.caID); err != nil {
		return nil, err
	} else if pending {
		return nil, errors.New("server: issuer has a pending revocation decision")
	}
	ok, err := s.statusSource().HasIssuedCerts(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoCRLSurface
	}
	full, found, err := s.store.LatestCRL(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	if !found || full.ShardCount <= 1 || shardIndex < 0 || shardIndex >= full.ShardCount {
		return nil, errCRLNotPublished
	}
	if err := s.requireFreshFullCRL(ctx, tenantID, full); err != nil {
		return nil, err
	}
	shard, found, err := s.store.LatestCRLShard(ctx, tenantID, s.caID, shardIndex)
	if err != nil {
		return nil, err
	}
	if !found || shard.ParentNumber == nil || *shard.ParentNumber != full.Number {
		return nil, errCRLNotPublished
	}
	return shard.DER, nil
}

func (s *revocationService) servedDeltaCRL(ctx context.Context, tenantID string, baseNumber int64) ([]byte, error) {
	if pending, err := s.store.PendingCertificateRevocationForCA(ctx, tenantID, s.caID); err != nil {
		return nil, err
	} else if pending {
		return nil, errors.New("server: issuer has a pending revocation decision")
	}
	ok, err := s.statusSource().HasIssuedCerts(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoCRLSurface
	}
	full, found, err := s.store.LatestCRL(ctx, tenantID, s.caID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errCRLNotPublished
	}
	if err := s.requireFreshFullCRL(ctx, tenantID, full); err != nil {
		return nil, err
	}
	delta, found, err := s.store.LatestDeltaCRL(ctx, tenantID, s.caID, baseNumber)
	if err != nil {
		return nil, err
	}
	// A delta is only valid for the base it leads to the current full CRL
	// from, and only while it is unexpired (C0469).
	if !found || delta.ParentNumber == nil || *delta.ParentNumber != full.Number ||
		(!delta.NextUpdate.IsZero() && !delta.NextUpdate.After(s.now())) {
		return nil, errCRLNotPublished
	}
	return delta.DER, nil
}

// A projected revocation is not yet published merely because its outbox row
// exists. Until the latest full signed artifact covers every revoked issuer
// row, serving it would tell an offline client that the certificate is valid.
// Issuer revocation is monotonic, so an equal count plus the non-shrinking CRL
// publication check proves the full artifact includes the current set.
func (s *revocationService) requireFreshFullCRL(ctx context.Context, tenantID string, full store.CRL) error {
	if !full.NextUpdate.IsZero() && !full.NextUpdate.After(s.now()) {
		return errCRLNotPublished
	}
	revoked, err := s.store.CountRevokedCerts(ctx, tenantID, s.caID)
	if err != nil {
		return err
	}
	if int64(full.RevokedCount) != revoked {
		return errCRLPublicationPending
	}
	if !s.fullCRLScopeMatches(tenantID, full.DER) {
		return errCRLNotPublished
	}
	return nil
}

// completeListScope is the scope that the tenant's complete list carries, and whether this
// authority has a rule about it at all.
func (s *revocationService) completeListScope(tenantID string) ([]string, bool) {
	if s.fullCRLURLs == nil {
		return nil, false
	}
	urls := s.fullCRLURLs(tenantID)
	if len(urls) == 0 {
		return nil, false
	}
	if s.rootFullList || (s.wholeFullList != nil && s.wholeFullList()) {
		return nil, true
	}
	return urls, true
}

func (s *revocationService) fullCRLScopeMatches(tenantID string, der []byte) bool {
	want, ruled := s.completeListScope(tenantID)
	return !ruled || s.fullCRLCarries(der, want)
}

// fullCRLCarries says whether der is a complete list with the scope want.
func (s *revocationService) fullCRLCarries(der []byte, want []string) bool {
	info, err := crypto.ParseCRL(der, s.caCertDER)
	return err == nil && !info.HasDeltaCRLIndicator && slices.Equal(info.IssuingDistributionPointURLs, want)
}

func (s *revocationService) scopeRefreshDue(ctx context.Context, tenantID string) (bool, error) {
	want, ruled := s.completeListScope(tenantID)
	if !ruled {
		return false, nil
	}
	latest, found, err := s.store.LatestCRL(ctx, tenantID, s.caID)
	if err != nil {
		return false, err
	}
	return !found || !s.fullCRLCarries(latest.DER, want), nil
}

type crlManifestResponse struct {
	TenantID        string                     `json:"tenant_id"`
	CAID            string                     `json:"ca_id"`
	FullURL         string                     `json:"full_url"`
	FullNumber      int64                      `json:"full_number"`
	ShardCount      int                        `json:"shard_count"`
	Shards          []crlManifestShardResponse `json:"shards"`
	DeltaURL        string                     `json:"delta_url,omitempty"`
	DeltaBaseNumber int64                      `json:"delta_base_number,omitempty"`
	ThisUpdate      time.Time                  `json:"this_update"`
	NextUpdate      time.Time                  `json:"next_update"`
	RevokedCount    int                        `json:"revoked_count"`
}

type crlManifestShardResponse struct {
	Index        int    `json:"index"`
	URL          string `json:"url"`
	RevokedCount int    `json:"revoked_count"`
}

func (s *revocationService) servedCRLManifest(ctx context.Context, tenantID string) (crlManifestResponse, error) {
	if pending, err := s.store.PendingCertificateRevocationForCA(ctx, tenantID, s.caID); err != nil {
		return crlManifestResponse{}, err
	} else if pending {
		return crlManifestResponse{}, errors.New("server: issuer has a pending revocation decision")
	}
	ok, err := s.statusSource().HasIssuedCerts(ctx, tenantID, s.caID)
	if err != nil {
		return crlManifestResponse{}, err
	}
	if !ok {
		return crlManifestResponse{}, errNoCRLSurface
	}
	artifacts, err := s.store.ListLatestCRLArtifacts(ctx, tenantID, s.caID)
	if err != nil {
		return crlManifestResponse{}, err
	}
	var manifest crlManifestResponse
	var fullCRL store.CRL
	for _, artifact := range artifacts {
		switch artifact.Kind {
		case store.CRLKindFull:
			fullCRL = artifact
			manifest = crlManifestResponse{
				TenantID: tenantID, CAID: s.caID, FullURL: "/crl/" + tenantID, FullNumber: artifact.Number,
				ShardCount: artifact.ShardCount, ThisUpdate: artifact.ThisUpdate, NextUpdate: artifact.NextUpdate,
				RevokedCount: artifact.RevokedCount,
			}
		case store.CRLKindShard:
			manifest.Shards = append(manifest.Shards, crlManifestShardResponse{
				Index: artifact.ShardIndex, URL: fmt.Sprintf("/crl/%s/shards/%d", tenantID, artifact.ShardIndex),
				RevokedCount: artifact.RevokedCount,
			})
		case store.CRLKindDelta:
			if artifact.DeltaBaseNumber != nil {
				manifest.DeltaBaseNumber = *artifact.DeltaBaseNumber
				manifest.DeltaURL = fmt.Sprintf("/crl/%s/delta/%d", tenantID, *artifact.DeltaBaseNumber)
			}
		}
	}
	if manifest.FullNumber != 0 {
		if err := s.requireFreshFullCRL(ctx, tenantID, fullCRL); err != nil {
			return crlManifestResponse{}, err
		}
	}
	if manifest.FullNumber == 0 {
		return crlManifestResponse{}, errCRLNotPublished
	}
	return manifest, nil
}

func weakCRLETag(der []byte) string {
	sum := crypto.SHA256Hex(der)
	return "W/\"" + sum[:32] + "\""
}

func crlIfNoneMatch(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, candidate := range strings.Split(header, ",") {
		match := strings.TrimSpace(candidate)
		if match == etag || match == "*" {
			return true
		}
	}
	return false
}

// regenerateDue keeps each issued tenant's delegated responder current and
// regenerates CRLs that are missing or near expiry. It returns the number of
// CRLs regenerated.
func (s *revocationService) regenerateDue(ctx context.Context) (int, error) {
	list := s.tenants
	if list == nil {
		list = func(ctx context.Context) ([]string, error) { return s.store.TenantsWithIssuedCerts(ctx, s.caID) }
	}
	tenants, err := list(ctx)
	if err != nil {
		return 0, err
	}
	now := s.now()
	count := 0
	var failures []error
	for _, tenantID := range tenants {
		if err := ctx.Err(); err != nil {
			return count, errors.Join(append(failures, err)...)
		}
		if err := s.ensureOCSPResponder(ctx, tenantID); err != nil {
			failures = append(failures, fmt.Errorf("tenant %s responder: %w", tenantID, err))
			continue
		}
		due, err := s.store.CRLDueForRegeneration(ctx, tenantID, s.caID, now, crlRefreshLead)
		if err != nil {
			failures = append(failures, fmt.Errorf("tenant %s CRL schedule: %w", tenantID, err))
			continue
		}
		if !due {
			due, err = s.scopeRefreshDue(ctx, tenantID)
			if err != nil {
				failures = append(failures, fmt.Errorf("tenant %s CRL scope: %w", tenantID, err))
				continue
			}
		}
		if !due {
			continue
		}
		if _, err := s.generateCRL(ctx, tenantID); err != nil {
			failures = append(failures, fmt.Errorf("tenant %s CRL publication: %w", tenantID, err))
			continue
		}
		count++
	}
	return count, errors.Join(failures...)
}

// catchUp advances the projection at most once per ocspCatchUpInterval.
func (s *revocationService) catchUp(ctx context.Context) error {
	s.catchUpMu.Lock()
	run := s.catchUpRun
	if run != nil && (s.lastCatchUp.IsZero() || s.now().Sub(s.lastCatchUp) < ocspCatchUpInterval) {
		s.catchUpMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-run.done:
			return run.err
		}
	}
	run = &revocationReplay{done: make(chan struct{})}
	s.catchUpRun, s.lastCatchUp = run, time.Time{}
	s.catchUpMu.Unlock()

	run.err = s.catchUpNow(ctx)
	s.catchUpMu.Lock()
	s.lastCatchUp = s.now()
	close(run.done)
	s.catchUpMu.Unlock()
	return run.err
}

func (s *revocationService) catchUpNow(ctx context.Context) error {
	_, ok := s.store.(*store.Store)
	if !ok || s.log == nil {
		return nil
	}
	if s.proj == nil {
		return errors.New("server: revocation projection is unavailable")
	}
	if err := s.proj.ProjectCatchUp(ctx, s.log); err != nil {
		return fmt.Errorf("server: catch up revocation projections: %w", err)
	}
	return nil
}

func (s *revocationService) publishCRL(ctx context.Context, crl store.CRL) error {
	_, ok := s.store.(*store.Store)
	if !ok {
		return s.store.InsertCRL(ctx, crl)
	}
	if s.log == nil {
		return errors.New("server: revocation service requires an event log")
	}
	if s.proj == nil {
		return errors.New("server: revocation projection is unavailable")
	}
	payloads, err := projections.CRLPublishedPayloads(projections.CRLPublished{
		CAID: crl.CAID, Number: crl.Number, DER: crl.DER,
		ThisUpdate: crl.ThisUpdate, NextUpdate: crl.NextUpdate, RevokedCount: crl.RevokedCount,
		Kind: crl.Kind, ShardIndex: crl.ShardIndex, ShardCount: crl.ShardCount,
		DeltaBaseNumber: crl.DeltaBaseNumber, ParentNumber: crl.ParentNumber,
	})
	if err != nil {
		return err
	}
	// C0182: a list too large for one event goes out as ordered parts; the
	// projection serves it only once the last part lands.
	for _, payload := range payloads {
		ev, err := s.log.Append(ctx, events.Event{
			Type: projections.EventCRLPublished, TenantID: crl.TenantID,
			SchemaVersion: projections.CRLPublishedEventSchemaVersion, Data: payload,
		})
		if err != nil {
			return err
		}
		if err := s.proj.Apply(ctx, ev); err != nil {
			return err
		}
	}
	return nil
}

func (s *revocationService) publishOCSPResponder(ctx context.Context, responder store.OCSPResponder) error {
	_, ok := s.store.(*store.Store)
	if !ok {
		return s.store.UpsertOCSPResponder(ctx, responder)
	}
	if s.log == nil {
		return errors.New("server: OCSP responder rotation requires an event log")
	}
	if s.proj == nil {
		return errors.New("server: revocation projection is unavailable")
	}
	payload, err := json.Marshal(projections.OCSPResponderRotated{
		CAID: responder.CAID, Serial: responder.Serial, CertDER: responder.CertDER,
		NotBefore: responder.NotBefore, NotAfter: responder.NotAfter,
		RotatedFromSerial: responder.RotatedFromSerial,
	})
	if err != nil {
		return err
	}
	ev, err := s.log.Append(ctx, events.Event{
		Type: projections.EventOCSPResponderRotated, TenantID: responder.TenantID, Data: payload,
	})
	if err != nil {
		return err
	}
	return s.proj.Apply(ctx, ev)
}

// ---- served HTTP handlers ----

// ocspHandler serves RFC 6960 OCSP for a tenant at /ocsp/{tenant} (and the
// base64-in-path GET form /ocsp/{tenant}/{b64request}). It returns
// application/ocsp-response on success. The whole revocation surface runs on the
// API bulkhead pool already (it is mounted under the bulkheaded mux), so a flood
// sheds rather than starving the rest of the control plane (AN-7).
func (s *revocationService) ocspHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID := r.PathValue("tenant")
		if tenantID == "" {
			http.Error(w, "ocsp: missing tenant", http.StatusBadRequest)
			return
		}
		reqDER, err := readOCSPRequest(r)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, bodylimit.ErrTooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, "ocsp: "+err.Error(), status)
			return
		}
		respDER, err := s.respondOCSP(r.Context(), tenantID, reqDER)
		if err != nil {
			// A malformed request (unparseable serial) is the client's fault; any
			// other failure (signer/store) is ours. Either way do not leak detail.
			status := http.StatusBadGateway
			msg := "ocsp: cannot produce response"
			if errors.Is(err, crypto.ErrMalformedOCSPRequest) || errors.Is(err, crypto.ErrOCSPNonceMalformed) {
				status = http.StatusBadRequest
				msg = "ocsp: malformed request"
			}
			http.Error(w, msg, status)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(respDER)
	}
}

// crlHandler serves the latest CRL (DER) for a tenant at /crl/{tenant}.crl as
// application/pkix-crl, the conventional content type relying parties expect at a
// CRL distribution point.
func (s *revocationService) crlHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID := strings.TrimSuffix(r.PathValue("tenant"), ".crl")
		if tenantID == "" {
			http.Error(w, "crl: missing tenant", http.StatusBadRequest)
			return
		}
		der, err := s.servedCRL(r.Context(), tenantID)
		if err != nil {
			writeCRLReadError(w, err)
			return
		}
		writeCRLDER(w, r, der)
	}
}

func (s *revocationService) crlShardHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID := strings.TrimSuffix(r.PathValue("tenant"), ".crl")
		shardIndex, err := strconv.Atoi(r.PathValue("shard"))
		if tenantID == "" || err != nil {
			http.Error(w, "crl: malformed shard path", http.StatusBadRequest)
			return
		}
		der, err := s.servedCRLShard(r.Context(), tenantID, shardIndex)
		if err != nil {
			writeCRLReadError(w, err)
			return
		}
		writeCRLDER(w, r, der)
	}
}

func (s *revocationService) crlDeltaHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID := strings.TrimSuffix(r.PathValue("tenant"), ".crl")
		baseNumber, err := strconv.ParseInt(r.PathValue("base"), 10, 64)
		if tenantID == "" || err != nil || baseNumber <= 0 {
			http.Error(w, "crl: malformed delta path", http.StatusBadRequest)
			return
		}
		der, err := s.servedDeltaCRL(r.Context(), tenantID, baseNumber)
		if err != nil {
			writeCRLReadError(w, err)
			return
		}
		writeCRLDER(w, r, der)
	}
}

func (s *revocationService) crlManifestHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID := strings.TrimSuffix(r.PathValue("tenant"), ".crl")
		if tenantID == "" {
			http.Error(w, "crl: missing tenant", http.StatusBadRequest)
			return
		}
		manifest, err := s.servedCRLManifest(r.Context(), tenantID)
		if err != nil {
			writeCRLReadError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d, must-revalidate", int(crlSchedulerInterval/time.Second)))
		_ = json.NewEncoder(w).Encode(manifest)
	}
}

func writeCRLReadError(w http.ResponseWriter, err error) {
	if errors.Is(err, errCRLPublicationPending) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "5")
		http.Error(w, "crl: a signed update is pending. Retry shortly.", http.StatusServiceUnavailable)
		return
	}
	status := http.StatusBadGateway
	msg := "crl: cannot serve CRL"
	if errors.Is(err, errNoCRLSurface) || errors.Is(err, errCRLNotPublished) {
		status = http.StatusNotFound
		msg = "crl: not found"
	}
	http.Error(w, msg, status)
}

func writeCRLDER(w http.ResponseWriter, r *http.Request, der []byte) {
	etag := weakCRLETag(der)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d, must-revalidate", int(crlSchedulerInterval/time.Second)))
	if crlIfNoneMatch(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	_, _ = w.Write(der)
}

// maxOCSPRequest bounds an inbound OCSP request body so a hostile client cannot
// stream an unbounded body at the responder.
const maxOCSPRequest = 1 << 10 // 1 KiB covers ordinary CertID and bounded nonce requests.

// readOCSPRequest reads an OCSP request (DER) from either the POST body
// (Content-Type application/ocsp-request) or the base64-encoded final path
// segment of a GET (RFC 6960 §A.1).
func readOCSPRequest(r *http.Request) ([]byte, error) {
	switch r.Method {
	case http.MethodPost:
		b, err := bodylimit.ReadAll(r.Body, maxOCSPRequest)
		if err != nil {
			if errors.Is(err, bodylimit.ErrTooLarge) {
				return nil, err
			}
			return nil, errors.New("read request body")
		}
		if len(b) == 0 {
			return nil, errors.New("empty OCSP request body")
		}
		return b, nil
	case http.MethodGet:
		enc := r.PathValue("b64request")
		if enc == "" {
			return nil, errors.New("GET OCSP requires a base64-encoded request in the path")
		}
		// FUZZ-005: the GET form decodes the base64 request from the path directly,
		// bypassing the POST body cap. Reject an over-cap encoded value BEFORE base64
		// decode (the decoded DER is bounded by maxOCSPRequest, and base64 inflates by
		// 4/3) so a hostile GET cannot allocate an unbounded decode buffer. Surface
		// ErrTooLarge so the handler maps it to 413 exactly like the POST path.
		if len(enc) > base64.StdEncoding.EncodedLen(maxOCSPRequest) {
			return nil, bodylimit.ErrTooLarge
		}
		// The encoded request can contain '/' which a client may percent-decode; the
		// router gives us the already-unescaped segment, so decode it directly.
		der, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return nil, errors.New("invalid base64 OCSP request")
		}
		return der, nil
	default:
		return nil, fmt.Errorf("method %s not allowed", r.Method)
	}
}

// revocationMux builds the served revocation routes for mounting under the
// bulkheaded API surface. It is a no-op (nil handler) when revocation is not
// served (no CA provisioned).
func (s *revocationService) routes(mux *http.ServeMux) {
	if s == nil {
		return
	}
	mux.HandleFunc("POST /ocsp/{tenant}", s.ocspHandler())
	mux.HandleFunc("GET /ocsp/{tenant}/{b64request}", s.ocspHandler())
	mux.HandleFunc("GET /crl/{tenant}/manifest.json", s.crlManifestHandler())
	mux.HandleFunc("GET /crl/{tenant}/shards/{shard}", s.crlShardHandler())
	mux.HandleFunc("GET /crl/{tenant}/delta/{base}", s.crlDeltaHandler())
	mux.HandleFunc("GET /crl/{tenant}", s.crlHandler())
	for path, der := range s.issuerPaths {
		mux.HandleFunc("GET "+path, serveIssuerCertificate(der))
	}
}

func serveIssuerCertificate(der []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
		_, _ = w.Write(der)
	}
}

// runScheduler keeps tenant CRLs and delegated OCSP responders fresh until ctx
// is canceled. It sweeps on start and then on a fixed cadence; an error is
// logged and retried on the next sweep.
func (s *revocationService) runScheduler(ctx context.Context, logf func(msg string, n int, err error)) {
	if s == nil {
		return
	}
	sweep := func() {
		n, err := s.regenerateDue(ctx)
		if logf != nil {
			logf("crl scheduler sweep", n, err)
		}
	}
	sweep()
	t := time.NewTicker(crlSchedulerInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sweep()
		}
	}
}

// assertCRLDoesNotUnrevoke fails when nextDER omits a serial that previousDER
// carried. See the call site for why publishing such a CRL is worse than
// publishing nothing.
func assertCRLDoesNotUnrevoke(previousDER, nextDER, issuerDER []byte) error {
	if len(previousDER) == 0 || len(nextDER) == 0 {
		return nil
	}
	prev, err := crypto.ParseCRL(previousDER, issuerDER)
	if err != nil {
		// An unparseable predecessor is not evidence that the new CRL is wrong.
		return nil
	}
	next, err := crypto.ParseCRL(nextDER, issuerDER)
	if err != nil {
		return fmt.Errorf("server: refusing to publish an unparseable CRL: %w", err)
	}
	have := make(map[string]struct{}, len(next.RevokedSerials))
	for _, serial := range next.RevokedSerials {
		have[strings.ToLower(serial)] = struct{}{}
	}
	for _, serial := range prev.RevokedSerials {
		if _, ok := have[strings.ToLower(serial)]; !ok {
			return fmt.Errorf(
				"server: refusing to publish a CRL that drops already-revoked serial %s; publishing it would un-revoke that certificate",
				serial)
		}
	}
	return nil
}
