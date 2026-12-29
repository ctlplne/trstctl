// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/usage"
)

type certificateIngestRequest struct {
	PEM                string `json:"pem"`
	OwnerID            string `json:"owner_id"`
	DeploymentLocation string `json:"deployment_location"`
	Source             string `json:"source"`
}

type certificateResponse struct {
	ID string `json:"id"`
	// IdentityIDs are exact retained issuance/delivery bindings, never name matches.
	IdentityIDs []string `json:"identity_ids,omitempty"`

	// KubernetesProvenance is an authenticated agent observation of the exact
	// leaf in cert-manager status, not a claim that a Secret or listener serves it.
	KubernetesProvenance []store.KubernetesCertificateProvenance `json:"kubernetes_provenance,omitempty"`

	TenantID string  `json:"tenant_id"`
	OwnerID  *string `json:"owner_id,omitempty"`
	// OwnerAcceptance is whether the owner record's responsible person accepted.
	OwnerAcceptance string   `json:"owner_acceptance,omitempty"`
	Subject         string   `json:"subject"`
	SANs            []string `json:"sans"`
	Issuer          string   `json:"issuer"`
	Serial          string   `json:"serial"`
	Fingerprint     string   `json:"fingerprint"`
	KeyAlgorithm    string   `json:"key_algorithm"`
	// KeyBits is the public key size and SignatureAlgorithm the issuer's; both are omitted when unknown.
	KeyBits            int        `json:"key_bits,omitempty"`
	SignatureAlgorithm string     `json:"signature_algorithm,omitempty"`
	NotBefore          *time.Time `json:"not_before"`
	NotAfter           *time.Time `json:"not_after"`
	DeploymentLocation string     `json:"deployment_location"`
	Source             string     `json:"source"`
	// IssuingExternalCAID names the configured external CA that issued it.
	IssuingExternalCAID string `json:"issuing_external_ca_id,omitempty"`
	// ReplacedAtAddress and ReplacedAt say that a scan read another certificate where this one was
	// served, so it is not served there any more. ProposedOwnerID is the owner of the certificate
	// that this one replaced, for a person to accept.
	ReplacedAtAddress string     `json:"replaced_at_address,omitempty"`
	ReplacedAt        *time.Time `json:"replaced_at,omitempty"`
	ProposedOwnerID   *string    `json:"proposed_owner_id,omitempty"`
	// ReplacedNote is the sentence for a person: when, and where.
	ReplacedNote string `json:"replaced_note,omitempty"`
	// EnrollmentProtocol is the path that issued the certificate: api, acme, est, scep, cmp, agent. Empty means it was not recorded.
	EnrollmentProtocol      string    `json:"enrollment_protocol,omitempty"`
	ExpectedEphemeralExpiry bool      `json:"expected_ephemeral_expiry"`
	CreatedAt               time.Time `json:"created_at"`
	// Status describes the certificate at read time. Keep the durable
	// lifecycle state separate so time passing cannot erase a revocation.
	Status          string `json:"status"`
	LifecycleStatus string `json:"lifecycle_status"`
	// LastSeenAt and LastSeenPlace say when and where a scan last listed a certificate that is no longer found.
	LastSeenAt        *time.Time `json:"last_seen_at,omitempty"`
	LastSeenPlace     string     `json:"last_seen_place,omitempty"`
	RevocationPending bool       `json:"revocation_pending"`
	// RevocationRefusal is the issuing CA's refusal to revoke: the certificate
	// is still trusted.
	RevocationRefusal *revocationRefusalResponse `json:"revocation_refusal,omitempty"`
	RevokedAt         *time.Time                 `json:"revoked_at,omitempty"`
	RevocationReason  string                     `json:"revocation_reason,omitempty"`
	// Custody: where this certificate's private key was generated and what
	// holds it (epic B5). An auditor asks about the certificate in front of
	// them, not about the system in general, so this is recorded per
	// certificate from what the issuing code did.
	//
	// Every field may be empty, and empty means UNRECORDED rather than any
	// particular answer — a certificate discovered by a network scan has an
	// origin nobody observed. CustodySummary states that in words so a surface
	// cannot render the gap as reassurance by accident.
	KeyOrigin      string `json:"key_origin,omitempty"`
	KeyStorage     string `json:"key_storage,omitempty"`
	KeyExportable  string `json:"key_exportable,omitempty"`
	KeyGeneratedBy string `json:"key_generated_by,omitempty"`
	// KeyOriginDerivation and KeyOriginProofEventID are set only when the
	// origin was derived from the certificate's retained issuance event, for a
	// certificate issued before its path recorded custody (owner decision
	// 2026-10-24): the rule, and the event an auditor can read to check it.
	KeyOriginDerivation   string `json:"key_origin_derivation,omitempty"`
	KeyOriginProofEventID string `json:"key_origin_proof_event_id,omitempty"`
	CustodySummary        string `json:"custody_summary"`
	// AlreadyKnown, OwnerKept and OwnerChange answer only an import of a
	// certificate the inventory already holds: the import never replaces the
	// recorded owner, and says so with the command that does.
	AlreadyKnown bool   `json:"already_known,omitempty"`
	OwnerKept    string `json:"owner_kept,omitempty"`
	OwnerChange  string `json:"owner_change,omitempty"`
	// KeyObservations (A121) are private-key files host agents reported whose
	// public key matches this certificate: where a matching key was seen, not
	// a custody record. Detail reads only; absent when none was reported or
	// trstctl does not hold the certificate's bytes.
	KeyObservations []certificateKeyObservation `json:"key_observations,omitempty"`
	// Deployments are the destinations that trstctl put the certificate on (detail reads
	// by a caller with connectors:read).
	Deployments []certificateDeployment `json:"deployments,omitempty"`
	// Holders are the units of destinations that hold the certificate now, KeyCopies the
	// destinations that a copy of its private key was sent to, and RolloutRuns the runs
	// of ordered rollouts that it is part of (detail reads by a caller with connectors:read).
	Holders     []certificateHolder     `json:"holders,omitempty"`
	KeyCopies   []certificateKeyCopy    `json:"key_copies,omitempty"`
	RolloutRuns []certificateRolloutRun `json:"rollout_runs,omitempty"`
	// Places are every place that serves the certificate: discovery findings with
	// its fingerprint and endpoints where trstctl verified it (detail reads only).
	Places []certificatePlace `json:"places,omitempty"`
	// PlacesNotShown counts the places beyond the ones that Places lists.
	PlacesNotShown int `json:"places_not_shown,omitempty"`
	// RevocationObservations (A211) are the relay-verified CRL and OCSP answers
	// that name this certificate (detail reads only).
	RevocationObservations []RevocationEndpointHealth `json:"revocation_observations,omitempty"`
	// Transparency (A213) is what each CT log answered for this certificate
	// (detail reads only).
	Transparency []CertificateTransparencyEntry `json:"transparency,omitempty"`
	// ProfileName is the certificate profile that the enrollment protocol applied when trstctl
	// issued the certificate; empty when it is not known.
	ProfileName string `json:"profile_name,omitempty"`
	// IssuedByTrstctl says that trstctl issued the certificate, over EnrollmentProtocol or otherwise,
	// and not only found it.
	IssuedByTrstctl bool `json:"issued_by_trstctl"`
	// CASignedForOutsideKey says that this is a CA certificate that a served CA signed for a key
	// held outside trstctl. trstctl cannot renew it; it can revoke it, and that ends what is below it.
	CASignedForOutsideKey bool `json:"ca_signed_for_outside_key,omitempty"`
	// ClientRenewal names the client that renews the certificate itself (EST, SCEP, CMP, ACME or
	// Kubernetes); empty when trstctl or a person renews it.
	ClientRenewal string `json:"client_renewal,omitempty"`
	// NeedsAction is the server's answer to whether a person has to look at an active
	// certificate. It is the rule of the health tiles and the alerts; a client shows it and does not
	// compute another.
	NeedsAction *bool `json:"needs_action,omitempty"`
	// CameBack marks an active certificate that was taken back after a restore and that
	// nobody owns, so nobody renews it.
	CameBack bool `json:"came_back_unowned,omitempty"`
	// ReplacesID and ReplacedByID link a certificate to the one before it and the one after it,
	// when the client's renewal is known.
	ReplacesID   *string `json:"replaces_id,omitempty"`
	ReplacedByID string  `json:"replaced_by_id,omitempty"`
	// CertificateBytesHeld says whether trstctl holds the certificate itself,
	// not only what was recorded about it (A215).
	CertificateBytesHeld bool `json:"certificate_bytes_held"`
	// Only a detail read reports what was retained at issuance. Public
	// bytes require an explicit request by inventory ID, never a list query.
	PublicChainState string `json:"public_chain_state,omitempty"`
	CertificatePEM   string `json:"certificate_pem,omitempty"`
	// DERRecovery is how those bytes were recovered for a row that recorded
	// none (detail reads only).
	DERRecovery *CertificateDERRecoveryRecord `json:"der_recovery,omitempty"`
	// RenewalWaits is set while a renewal of this certificate waits for an agent that does not answer.
	RenewalWaits *renewalWait `json:"renewal_waits,omitempty"`
}

// certificateDeployment is one destination that trstctl put a certificate on.
type certificateDeployment struct {
	Connector string    `json:"connector"`
	Target    string    `json:"target"`
	Verified  bool      `json:"verified"`
	At        time.Time `json:"at"`
	Now       string    `json:"now"`
}

// certificatePlace is one place that serves a certificate.
type certificatePlace struct {
	Source  string    `json:"source"`
	Address string    `json:"address"`
	Server  string    `json:"server,omitempty"`
	SeenAt  time.Time `json:"seen_at"`
	Managed bool      `json:"managed"`
}

// certificateKeyObservation is one agent-reported key file (metadata only).
type certificateKeyObservation struct {
	Agent         string    `json:"agent"`
	Path          string    `json:"path"`
	FileMode      string    `json:"file_mode,omitempty"`
	Encrypted     bool      `json:"encrypted"`
	KeyFormat     string    `json:"key_format,omitempty"`
	FirstObserved time.Time `json:"first_observed"`
	LastObserved  time.Time `json:"last_observed"`
}

type certificateHealthDashboard struct {
	GeneratedAt     time.Time                         `json:"generated_at"`
	InventoryPath   string                            `json:"inventory_path"`
	ExpiringPath    string                            `json:"expiring_path"`
	Summary         certificateHealthSummary          `json:"summary"`
	ExpiryBuckets   []certificateExpiryBucketResponse `json:"expiry_buckets"`
	SourceBreakdown []certificateSourceHealthResponse `json:"source_breakdown"`
	Expiring        []certificateHealthItem           `json:"expiring"`
	KeyAlgorithms   []certificateCountResponse        `json:"key_algorithms"`
	RecordedByDay   []certificateDayResponse          `json:"recorded_by_day"`
	ExpiringByDay   []certificateDayResponse          `json:"expiring_by_day"`
	// ExpiringBy15Days are six windows of 15 days that begin at generated_at.
	ExpiringBy15Days []int `json:"expiring_by_15_days"`
	WithoutOwner     int   `json:"without_owner"`
	// WithoutOwnerByKind and WithoutOwnerScope say what without_owner counts, so
	// it is not compared with the ownership and inventory counts, which cover
	// more kinds of record.
	WithoutOwnerByKind map[string]int             `json:"without_owner_by_kind"`
	WithoutOwnerScope  string                     `json:"without_owner_scope"`
	Renewal            certificateRenewalResponse `json:"renewal"`
	// RevokedInService are the newest of the RevokedInServiceTotal revoked identities whose
	// certificate a site still serves. Nothing replaces those certificates by itself.
	RevokedInService      []revokedInServiceResponse `json:"revoked_in_service"`
	RevokedInServiceTotal int                        `json:"revoked_in_service_total"`
}

type revokedInServiceResponse struct {
	IdentityID string    `json:"identity_id"`
	Name       string    `json:"name"`
	Target     string    `json:"target"`
	Serial     string    `json:"serial"`
	RevokedAt  time.Time `json:"revoked_at"`
}

// revokedInServiceListed is how many revoked certificates in service the health view names.
const revokedInServiceListed = 5

type certificateCountResponse struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type certificateDayResponse struct {
	Day   string `json:"day"`
	Count int    `json:"count"`
}

type certificateRenewalResponse struct {
	Automatic         int `json:"automatic"`
	ClientRenewed     int `json:"client_renewed"`
	Manual            int `json:"manual"`
	ManualExpiring47d int `json:"manual_expiring_47d"`
	NeedsAction       int `json:"needs_action"`
}

type certificateHealthSummary struct {
	Total             int `json:"total"`
	Active            int `json:"active"`
	ExpectedEphemeral int `json:"expected_ephemeral"`
	Revoked           int `json:"revoked"`
	Superseded        int `json:"superseded"`
	NotFound          int `json:"not_found"`
	TrustAnchor       int `json:"trust_anchor"`
	Expired           int `json:"expired"`
	Expiring7d        int `json:"expiring_7d"`
	Expiring30d       int `json:"expiring_30d"`
	// Expiring7dRenewing and Expiring30dRenewing are the part of the count that renews by itself and is not late.
	Expiring7dRenewing  int    `json:"expiring_7d_renewing"`
	Expiring30dRenewing int    `json:"expiring_30d_renewing"`
	Expiring90d         int    `json:"expiring_90d"`
	Expiring180d        int    `json:"expiring_180d"`
	Expiring1y          int    `json:"expiring_1y"`
	Expiring2y          int    `json:"expiring_2y"`
	Expiring3y          int    `json:"expiring_3y"`
	ExternalSourceCount int    `json:"external_source_count"`
	ImportedCount       int    `json:"imported_count"`
	DiscoveredCount     int    `json:"discovered_count"`
	UnknownExpiryCount  int    `json:"unknown_expiry_count"`
	Health              string `json:"health"`
}

type certificateExpiryBucketResponse struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type certificateSourceHealthResponse struct {
	Source      string `json:"source"`
	Count       int    `json:"count"`
	External    bool   `json:"external"`
	Expired     int    `json:"expired"`
	Expiring30d int    `json:"expiring_30d"`
}

type certificateHealthItem struct {
	ID                 string     `json:"id"`
	Subject            string     `json:"subject"`
	Fingerprint        string     `json:"fingerprint"`
	DeploymentLocation string     `json:"deployment_location"`
	Source             string     `json:"source"`
	Status             string     `json:"status"`
	LifecycleStatus    string     `json:"lifecycle_status"`
	NotAfter           *time.Time `json:"not_after"`
	DaysRemaining      int        `json:"days_remaining"`
	ExternallyIssued   bool       `json:"externally_issued"`
}

// A certificate can expire without any change to its lifecycle record.
// Compare exact instants before calculating rounded days remaining.
func inventoryStatus(c store.Certificate, at time.Time) string {
	if c.Status != "active" {
		return c.Status
	}
	if c.NotAfter != nil && c.NotAfter.Before(at) {
		return "expired"
	}
	if c.NotBefore != nil && c.NotBefore.After(at) {
		return "not_yet_valid"
	}
	return c.Status
}

func toCertificateResponse(c store.Certificate) certificateResponse {
	return toCertificateResponseAt(c, time.Now())
}

func toCertificateResponseAt(c store.Certificate, at time.Time) certificateResponse {
	c.NotBefore = c.ImportStart()
	sans := c.SANs
	if sans == nil {
		sans = []string{}
	}
	return certificateResponse{
		ID: c.ID, TenantID: c.TenantID, OwnerID: c.OwnerID, Subject: c.Subject, SANs: sans,
		Issuer: c.Issuer, Serial: store.DisplaySerial(c.Serial), Fingerprint: c.Fingerprint, KeyAlgorithm: c.KeyAlgorithm,
		KeyBits: c.KeyBits, SignatureAlgorithm: c.SignatureAlgorithm,
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, DeploymentLocation: c.DeploymentLocation,
		ReplacedAtAddress: c.ReplacedAtAddress, ReplacedAt: c.ReplacedAt, ProposedOwnerID: c.ProposedOwnerID, ReplacedNote: replacedNote(c),
		IssuingExternalCAID: c.IssuingExternalCAID,
		Source:              c.Source, EnrollmentProtocol: c.EnrollmentProtocol, CreatedAt: c.CreatedAt, CertificateBytesHeld: len(c.CertificateDER) > 0,
		ProfileName: c.IssuanceProfile, IssuedByTrstctl: c.IssuedByTrstctl(), ReplacesID: c.ReplacesID,
		CASignedForOutsideKey:   c.Source == store.CertificateSourceCASigned,
		ExpectedEphemeralExpiry: store.CertificateExpectedEphemeralExpiry(c),
		Status:                  inventoryStatus(c, at), LifecycleStatus: c.Status, RevokedAt: c.RevokedAt, RevocationReason: certificateRevocationReason(c.RevocationReason),
		KeyOrigin: c.KeyOrigin, KeyStorage: c.KeyStorage,
		KeyExportable: c.KeyExportable, KeyGeneratedBy: c.KeyGeneratedBy,
		KeyOriginDerivation: c.KeyOriginDerivation, KeyOriginProofEventID: c.KeyOriginProofEventID,
		// The summary is computed rather than stored, so a surface cannot render
		// custody by concatenating fields and accidentally imply something the
		// record does not say. The vocabulary owns the sentence.
		CustodySummary: custody.Record{
			Origin:      custody.KeyOrigin(c.KeyOrigin),
			Storage:     custody.StorageClass(c.KeyStorage),
			Exportable:  custody.Exportability(c.KeyExportable),
			GeneratedBy: c.KeyGeneratedBy,
			Derivation:  custody.DerivationRule(c.KeyOriginDerivation),
		}.Summary(),
	}
}

// Historical ACME revocations stored a diagnostic sentence instead of the
// RFC 5280 reason name. Preserve their immutable events, but return the same
// canonical reason vocabulary as new revocations to operators and SDK clients.
func certificateRevocationReason(stored string) string {
	const legacyPrefix = "acme revokeCert reason code "
	codeText, legacy := strings.CutPrefix(stored, legacyPrefix)
	if !legacy {
		return stored
	}
	code, err := strconv.Atoi(codeText)
	if err != nil {
		return stored
	}
	reason, ok := crypto.RevocationReasonFromCRLCode(code)
	if !ok {
		return stored
	}
	return string(reason)
}

func toCertificateHealthDashboard(s store.CertificateHealthSnapshot) certificateHealthDashboard {
	summary := certificateHealthSummary{
		Total:               s.Summary.Total,
		Active:              s.Summary.Active,
		ExpectedEphemeral:   s.Summary.ExpectedEphemeral,
		Revoked:             s.Summary.Revoked,
		Superseded:          s.Summary.Superseded,
		NotFound:            s.Summary.NotFound,
		TrustAnchor:         s.Summary.TrustAnchor,
		Expired:             s.Summary.Expired,
		Expiring7d:          s.Summary.Expiring7d,
		Expiring30d:         s.Summary.Expiring30d,
		Expiring7dRenewing:  s.Summary.Expiring7dRenewing,
		Expiring30dRenewing: s.Summary.Expiring30dRenewing,
		Expiring90d:         s.Summary.Expiring90d,
		Expiring180d:        s.Summary.Expiring180d,
		Expiring1y:          s.Summary.Expiring1y,
		Expiring2y:          s.Summary.Expiring2y,
		Expiring3y:          s.Summary.Expiring3y,
		ExternalSourceCount: s.Summary.ExternalSourceCount,
		ImportedCount:       s.Summary.ImportedCount,
		DiscoveredCount:     s.Summary.DiscoveredCount,
		UnknownExpiryCount:  s.Summary.UnknownExpiryCount,
		Health:              certificateHealthState(s.Summary),
	}
	out := certificateHealthDashboard{
		GeneratedAt:   s.GeneratedAt,
		InventoryPath: "/api/v1/certificates",
		ExpiringPath:  "/api/v1/certificates?expiring_before=" + s.GeneratedAt.Add(30*24*time.Hour).UTC().Format(time.RFC3339Nano) + "&expiring_from=" + s.GeneratedAt.UTC().Format(time.RFC3339Nano),
		Summary:       summary,

		// Lists stay lists when there is nothing in them.
		ExpiryBuckets:   []certificateExpiryBucketResponse{},
		SourceBreakdown: []certificateSourceHealthResponse{},
		Expiring:        []certificateHealthItem{},
	}
	for _, b := range s.ExpiryBuckets {
		out.ExpiryBuckets = append(out.ExpiryBuckets, certificateExpiryBucketResponse{Name: b.Name, Count: b.Count})
	}
	for _, src := range s.SourceBreakdown {
		out.SourceBreakdown = append(out.SourceBreakdown, certificateSourceHealthResponse{
			Source: src.Source, Count: src.Count, External: src.External, Expired: src.Expired, Expiring30d: src.Expiring30d,
		})
	}
	for _, c := range s.Expiring {
		c.NotBefore = c.ImportStart()
		item := certificateHealthItem{
			ID: c.ID, Subject: c.Subject, Fingerprint: c.Fingerprint, DeploymentLocation: c.DeploymentLocation,
			Source: c.Source, Status: inventoryStatus(c, s.GeneratedAt), LifecycleStatus: c.Status, NotAfter: c.NotAfter, ExternallyIssued: certificateExternallyIssued(c.Source),
		}
		if c.NotAfter != nil {
			item.DaysRemaining = int(c.NotAfter.Sub(s.GeneratedAt).Hours() / 24)
			// Truncation would report zero for the first day after expiry.
			if item.DaysRemaining == 0 && c.NotAfter.Before(s.GeneratedAt) {
				item.DaysRemaining = -1
			}
		}
		out.Expiring = append(out.Expiring, item)
	}
	return out
}

func certificateHealthState(s store.CertificateHealthSummary) string {
	switch {
	case s.Expired > 0 || s.Expiring7d > 0:
		return "critical"
	case s.Expiring30d > 0 || s.UnknownExpiryCount > 0:
		return "warning"
	default:
		return "ok"
	}
}

// certificateWithoutOwnerScope says what the certificate views count as
// without an owner.
const certificateWithoutOwnerScope = "Counts active certificates only. The inventory of non-human identities and the ownership attribution " +
	"also count API tokens, agents, identities, discovery findings and other records, so their totals are larger. " +
	"Each answer lists its count per kind in without_owner_by_kind."

func certificateExternallyIssued(source string) bool {
	return strings.TrimSpace(strings.ToLower(source)) != "issued"
}

func sansOf(info certinfo.Info) []string {
	sans := []string{}
	sans = append(sans, info.DNSNames...)
	sans = append(sans, info.IPAddresses...)
	sans = append(sans, info.EmailAddresses...)
	sans = append(sans, info.URIs...)
	return sans
}

//trstctl:mutation
func (a *API) ingestCertificate(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req certificateIngestRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.PEM == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "pem is required")
		}
		info, err := certinfo.Inspect([]byte(req.PEM))
		if err != nil {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "could not parse certificate: "+err.Error())
		}
		// B13-2: keep the signed certificate the operator gave, not only its
		// metadata. Revocation health reads the CRL and OCSP URLs and the issuer
		// from the stored bytes, so an imported certificate without them was
		// never probed. The import stays an observation (ObservationOnly) and
		// carries the leaf's DER only: for a fingerprint trstctl issued, that is
		// byte-identical to what it holds, and the retained public chain (PEM)
		// is never replaced by an import.
		leafDER, err := certinfo.LeafDER([]byte(req.PEM))
		if err != nil {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "could not parse certificate: "+err.Error())
		}
		var ownerID *string
		if req.OwnerID != "" {
			if _, err := a.store.GetOwner(ctx, tenantID, req.OwnerID); err != nil {
				if store.IsNotFound(err) {
					return 0, nil, errStatus(http.StatusUnprocessableEntity, "owner_id does not reference an existing owner")
				}
				return 0, nil, err
			}
			ownerID = &req.OwnerID
		}
		source := req.Source
		if source == "" {
			source = "import"
		}
		if err := validateIngestSource(source); err != nil {
			return 0, nil, err
		}
		// C0317: an import is an observation. For a fingerprint trstctl issued,
		// the request's owner, location and source label never replace what the
		// issuance recorded.
		deploymentLocation := req.DeploymentLocation
		isNew := true
		var known *store.Certificate
		if existing, err := a.store.CertificatesByFingerprints(ctx, tenantID, []string{info.SHA256Fingerprint}); err != nil {
			return 0, nil, err
		} else if prior, ok := existing[info.SHA256Fingerprint]; ok {
			isNew = false
			known = &prior
			ownerID, deploymentLocation, source = preserveIssuedProvenance(prior, ownerID, deploymentLocation, source)
		}
		notBefore, notAfter := info.NotBefore, info.NotAfter
		// Per-feature telemetry (COVER-009): time the served inventory ingest and record
		// a non-sensitive feature/action/outcome signal (no subject/serial/tenant labels).
		start := time.Now()
		record := func(ctx context.Context) (store.Certificate, error) {
			return a.orch.RecordCertificate(ctx, tenantID, store.Certificate{
				OwnerID: ownerID, Subject: info.Subject, SANs: sansOf(info),
				Issuer: info.Issuer, Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
				KeyAlgorithm: info.KeyAlgorithm, NotBefore: &notBefore, NotAfter: &notAfter,
				DeploymentLocation: deploymentLocation, Source: source, ObservationOnly: true, Imported: true,
				CertificateDER: leafDER,
			})
		}
		// C0206: a new, unexpired import counts against the tenant's current
		// certificates, checked and recorded inside the creation fence.
		var c store.Certificate
		if isNew && notAfter.After(time.Now()) {
			err = usage.WithCreationFence(ctx, tenantID, usage.MeterCertificatesCurrent, func(work context.Context) error {
				if err := usage.AllowCreate(work, tenantID, usage.MeterCertificatesCurrent); err != nil {
					if errors.Is(err, usage.ErrQuotaExhausted) {
						return errStatusFrom(http.StatusTooManyRequests, err)
					}
					return err
				}
				var rerr error
				c, rerr = record(work)
				return rerr
			})
		} else {
			c, err = record(ctx)
		}
		a.observeFeature("inventory", "ingest", start, err)
		if err != nil {
			return 0, nil, err
		}
		out := toCertificateResponse(c)
		if known != nil {
			markAlreadyKnown(&out, *known, req.OwnerID)
		}
		return http.StatusCreated, out, nil
	})
}

// markAlreadyKnown tells an importer that the certificate was in the inventory
// already. An import is an observation, so the recorded owner stays; the answer
// names it and the command that changes it.
func markAlreadyKnown(out *certificateResponse, prior store.Certificate, requestedOwner string) {
	out.AlreadyKnown = true
	out.OwnerID = prior.OwnerID
	if prior.OwnerID != nil {
		out.OwnerKept = *prior.OwnerID
	}
	if requestedOwner == "" || (prior.OwnerID != nil && *prior.OwnerID == requestedOwner) {
		return
	}
	out.OwnerChange = "This certificate was already in the inventory, so the import kept its recorded owner. " +
		"To change the owner, run trstctl-cli owners assign -f assignment.json."
	example, err := json.Marshal(ownershipAssignmentRequest{
		OwnerID: requestedOwner, InventoryIDs: []string{"certificate/" + prior.ID}, Reason: "Why the owner is changing",
	})
	if err == nil {
		out.OwnerChange += " Save the following as assignment.json and replace the example reason before running the command.\n" + string(example)
	}
}

func (a *API) getCertificate(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	options, supplied := r.URL.Query()["include_public_chain"]
	if supplied && (len(options) != 1 || (options[0] != "true" && options[0] != "false")) {
		a.writeError(w, errStatus(http.StatusBadRequest, "include_public_chain must be a single true or false value"))
		return
	}
	c, err := a.store.GetCertificate(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeCertificateDetail(w, r, tenantID, c, supplied && options[0] == "true")
}

func (a *API) getCertificateByFingerprint(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	fingerprint := r.URL.Query().Get("sha256")
	if len(fingerprint) != 64 {
		a.writeError(w, errStatus(http.StatusBadRequest, "sha256 must be 64 hexadecimal digits"))
		return
	}
	if _, err := hex.DecodeString(fingerprint); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "sha256 must be 64 hexadecimal digits"))
		return
	}
	c, err := a.store.GetCertificateByFingerprint(r.Context(), tenantID, strings.ToLower(fingerprint))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeCertificateDetail(w, r, tenantID, c, false)
}

type revocationRefusalResponse struct {
	AuthorityID string    `json:"authority_id"`
	Answer      string    `json:"answer"`
	RefusedAt   time.Time `json:"refused_at"`
}

// Renewal projections retain a completed mint receipt even when the initial
// issuance event column is empty. Resolve only the deterministic successor
// event, in the reader's tenant. Keep this evidence local to the read.
func (a *API) resolveRenewalReceipt(ctx context.Context, tenantID string, c *store.Certificate) error {
	if c.TenantID != tenantID || c.IssuanceEventID != "" || c.ReplacesID == nil || *c.ReplacesID == "" ||
		!strings.HasPrefix(c.IssuanceIdempotencyKey, "renew:") || c.IssuanceIdempotencyKey == "renew:" {
		return nil
	}
	eventID := projections.LifecycleCertificateEventID(tenantID, c.Fingerprint, c.IssuanceIdempotencyKey)
	found, err := a.store.CertificateMintReceipt(ctx, tenantID, eventID, c.Fingerprint)
	if err != nil {
		return err
	}
	if found {
		c.IssuanceEventID = eventID
	}
	return nil
}

// Older issuance records can have the exact leaf DER without the issuer
// chain. Offer that leaf explicitly. Never reconstruct missing issuers
// from today's CA configuration or replace an inconsistent stored PEM.
func certificateDownload(c store.Certificate) (string, []byte, error) {
	// A certificate that trstctl ordered at an external CA keeps the request
	// that asked for it, which no import or discovery sets.
	ordered := strings.HasPrefix(c.Source, "external-ca:") && c.IssuanceRequestBinding != ""
	if !c.IssuedByTrstctl() && !ordered || len(c.CertificateDER) == 0 {
		return "unavailable", nil, errors.New("no signed public certificate was retained for this issuance")
	}
	if c.IssuanceEventID == "" {
		// An enrollment keeps the request that asked for the certificate instead of a lifecycle
		// event. The download reads only the leaf, which the retained bytes check below proves.
		c.IssuanceEventID = c.IssuanceIdempotencyKey
	}
	if len(c.CertificatePEM) == 0 {
		c.CertificatePEM = crypto.EncodeCertificatePEM(c.CertificateDER)
	}
	chain, _, err := c.RetainedPublicCertificate()
	if err != nil {
		return "inconsistent", nil, err
	}
	if bytes.Count(chain, []byte("-----BEGIN CERTIFICATE-----")) == 1 {
		return "leaf_only", chain, nil
	}
	return "chain", chain, nil
}

// addCertificateFacts adds to the responses for certs what their own records do not say: the
// identities they serve, who answers for them, whether a revocation is under way, who renews
// each, whether a person has to act, and which certificate replaced it. It reads the same
// rules as the health tiles and the alerts, for the whole page at once.
func (a *API) addCertificateFacts(ctx context.Context, tenantID string, certs []store.Certificate, items []certificateResponse, at time.Time) error {
	facts, err := a.store.CertificateFacts(ctx, tenantID, certs, at)
	if err != nil {
		return err
	}
	for i, c := range certs {
		item := &items[i]
		item.RevocationPending = facts.RevocationPending[c.Fingerprint]
		if refused, ok := facts.RevocationRefused[c.Fingerprint]; ok && c.Status != "revoked" {
			// trstctl keeps asking until the CA confirms.
			item.RevocationPending = true
			item.RevocationRefusal = &revocationRefusalResponse{AuthorityID: refused.AuthorityID, Answer: refused.Answer, RefusedAt: refused.RefusedAt}
		}
		item.IdentityIDs = facts.Identities[c.ID]
		if c.OwnerID != nil {
			item.OwnerAcceptance = facts.OwnerAcceptance[*c.OwnerID]
		}
		if c.IssuanceEventID != "" {
			item.KubernetesProvenance = facts.Provenance[c.Fingerprint]
		}
		if seen, ok := facts.LastSeen[strings.ToLower(c.Fingerprint)]; ok && c.Status == store.CertificateNotFound {
			at := seen.At
			item.LastSeenAt, item.LastSeenPlace = &at, seen.Place
		}
		item.ClientRenewal = facts.ClientRenewal[c.ID]
		item.ReplacedByID = facts.ReplacedBy[c.ID]
		if c.Status == "active" {
			needsAction := facts.NeedsAction[c.ID]
			item.NeedsAction = &needsAction
			item.CameBack = facts.CameBack[c.ID]
		}
	}
	if err := a.addKeyCopies(ctx, tenantID, certs, items); err != nil {
		return err
	}
	return a.addRenewalWaits(ctx, tenantID, certs, items, at)
}

func (a *API) writeCertificateDetail(w http.ResponseWriter, r *http.Request, tenantID string, c store.Certificate, includePublicChain bool) {
	if err := a.resolveRenewalReceipt(r.Context(), tenantID, &c); err != nil {
		a.writeError(w, err)
		return
	}
	state, chain, downloadErr := certificateDownload(c)
	if includePublicChain && downloadErr != nil {
		a.writeError(w, errStatusFrom(http.StatusConflict, downloadErr))
		return
	}
	response := toCertificateResponse(c)
	recordMCPPublicSerial(r, c)
	response.PublicChainState = state
	if includePublicChain {
		response.CertificatePEM = string(chain)
		w.Header().Set("Cache-Control", "no-store")
	}
	one := []certificateResponse{response}
	if err := a.addCertificateFacts(r.Context(), tenantID, []store.Certificate{c}, one, time.Now()); err != nil {
		a.writeError(w, err)
		return
	}
	response = one[0]
	observations, err := a.certificateKeyObservations(r.Context(), tenantID, c)
	if err != nil {
		a.writeError(w, err)
		return
	}
	response.KeyObservations = observations
	if applicationSectionAllowed(r.Context(), tenantID, authz.ConnectorsRead) {
		deployments, err := a.store.ListCertificateDeployments(r.Context(), tenantID, c.Fingerprint)
		if err != nil {
			a.writeError(w, err)
			return
		}
		for _, d := range deployments {
			response.Deployments = append(response.Deployments, certificateDeployment(d))
		}
		if err := a.addCertificateHolders(r.Context(), tenantID, c, &response); err != nil {
			a.writeError(w, err)
			return
		}
	}
	if applicationSectionAllowed(r.Context(), tenantID, authz.DiscoveryRead) {
		places, notShown, err := a.store.ListCertificatePlaces(r.Context(), tenantID, c.Fingerprint)
		if err != nil {
			a.writeError(w, err)
			return
		}
		// A verified place is named for the deployment target that checked it.
		namesTargets := applicationSectionAllowed(r.Context(), tenantID, authz.ConnectorsRead)
		for _, p := range places {
			if p.Source == "verified" && !namesTargets {
				p.Server = ""
			}
			response.Places = append(response.Places, certificatePlace(p))
		}
		response.PlacesNotShown = notShown
		firewalls, err := a.inspectionPlaces(r.Context(), tenantID, c.Fingerprint)
		if err != nil {
			a.writeError(w, err)
			return
		}
		response.Places = append(response.Places, firewalls...)
	}
	if response.RevocationObservations, err = a.certificateRevocationObservations(r.Context(), tenantID, c.ID); err != nil {
		a.writeError(w, err)
		return
	}
	if response.Transparency, err = a.certificateTransparency(r.Context(), tenantID, c.Fingerprint); err != nil {
		a.writeError(w, err)
		return
	}
	if response.DERRecovery, err = a.certificateDERRecovery(r.Context(), tenantID, c.Fingerprint); err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, response)
}

func (a *API) listCertificates(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	query, err := searchText(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var expiringBefore *time.Time
	if s := r.URL.Query().Get("expiring_before"); s != "" {
		ts, perr := time.Parse(time.RFC3339, s)
		if perr != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "expiring_before must be RFC3339"))
			return
		}
		expiringBefore = &ts
	}
	var expiringFrom *time.Time
	if s := r.URL.Query().Get("expiring_from"); s != "" {
		ts, err := time.Parse(time.RFC3339, s)
		if err != nil || expiringBefore == nil || !ts.Before(*expiringBefore) {
			a.writeError(w, errStatus(http.StatusBadRequest, "expiring_from must be RFC3339 and earlier than expiring_before"))
			return
		}
		expiringFrom = &ts
	}

	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	params := r.URL.Query()
	order := store.CertificateOrder(params.Get("order"))
	if len(params["order"]) > 1 || !order.Valid() {
		a.writeError(w, errStatus(http.StatusBadRequest, "supply one order: subject_asc, subject_desc, expires_asc or expires_desc"))
		return
	}
	status := params.Get("status")
	if len(params["status"]) > 1 || (status != "active" && status != "superseded" && status != "revoked" && status != store.CertificateNotFound && status != store.CertificateTrustAnchor && status != "") {
		a.writeError(w, errStatus(http.StatusBadRequest, "status must be active, superseded, revoked, not_found or trust_anchor"))
		return
	}
	var needsActionAt *time.Time
	switch params.Get("needs_action") {
	case "", "false":
	case "true":
		now := time.Now().UTC()
		needsActionAt = &now
		if order == "" {
			order = "expires_asc"
		}
	default:
		a.writeError(w, errStatus(http.StatusBadRequest, "needs_action must be true or false"))
		return
	}
	heldBy := params.Get("held_by")
	if heldBy != "" {
		if _, err := googleuuid.Parse(heldBy); err != nil || len(params["held_by"]) > 1 {
			a.writeError(w, errStatus(http.StatusBadRequest, "held_by must be the UUID of one deployment destination"))
			return
		}
		if !applicationSectionAllowed(r.Context(), tenantID, authz.ConnectorsRead) {
			a.writeError(w, errStatus(http.StatusForbidden, "held_by needs connectors:read"))
			return
		}
	}
	// Preserve legacy ID and expiry cursors. Explicit ordering uses a distinct
	// cursor bound to the requested inventory, so a stale page cannot jump
	// over matches in a new order, search, date window or tenant.
	prefix := ""
	if order != "" {
		prefix = certificateOrderPrefix(tenantID, order, query, status+heldBy, expiringFrom, expiringBefore, needsActionAt != nil)
	}
	afterID := store.ZeroUUID
	var afterNotAfter *time.Time
	if len(params["cursor"]) > 1 {
		a.writeError(w, errStatus(http.StatusBadRequest, "supply only one cursor"))
		return
	}
	if c := params.Get("cursor"); c != "" {
		afterNotAfter, afterID, err = certificatePageStart(c, prefix, expiringBefore != nil)
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor for this certificate list"))
			return
		}
	}

	certs, err := a.store.SearchCertificateListPage(r.Context(), tenantID, afterID, afterNotAfter, limit, expiringFrom, expiringBefore, query, order, needsActionAt, status, heldBy)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]certificateResponse, 0, len(certs))
	asOf := time.Now()
	for _, c := range certs {
		recordMCPPublicSerial(r, c)
		items = append(items, toCertificateResponseAt(c, asOf))
	}
	if err := a.addCertificateFacts(r.Context(), tenantID, certs, items, asOf); err != nil {
		a.writeError(w, err)
		return
	}
	next := ""
	if len(certs) == limit {
		last := certs[len(certs)-1]
		if prefix != "" {
			next = encodeCursor(prefix + last.ID)
		} else {
			next = encodeCertCursor(last, expiringBefore != nil)
		}
	}
	// The first page says how many certificates match in all; later pages
	// leave it out so a long walk does not count again.
	var total *int
	if params.Get("cursor") == "" {
		count := len(certs) // all of them, when they leave room on the page
		if len(certs) == limit {
			if count, err = a.store.CountMatchingCertificates(r.Context(), tenantID, expiringFrom, expiringBefore, query, needsActionAt, status, heldBy); err != nil {
				a.writeError(w, err)
				return
			}
		}
		total = &count
	}
	a.writeJSON(w, http.StatusOK, certificateListResponse{Items: items, NextCursor: next, Total: total})
}

// certificateListResponse is a page of the inventory. Total is set on the first
// page only.
type certificateListResponse struct {
	Items      any    `json:"items"`
	NextCursor string `json:"next_cursor"`
	Total      *int   `json:"total,omitempty"`
}

func (a *API) getCertificateHealth(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	snapshot, err := a.store.CertificateHealth(r.Context(), tenantID, time.Now(), 25)
	if err != nil {
		a.writeError(w, err)
		return
	}
	estate, err := a.store.CertificateEstate(r.Context(), tenantID, snapshot.GeneratedAt)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out := toCertificateHealthDashboard(snapshot)
	out.KeyAlgorithms = make([]certificateCountResponse, 0, len(estate.KeyAlgorithms))
	for _, row := range estate.KeyAlgorithms {
		out.KeyAlgorithms = append(out.KeyAlgorithms, certificateCountResponse(row))
	}
	days := func(rows []store.NamedCount) []certificateDayResponse {
		days := make([]certificateDayResponse, 0, len(rows))
		for _, row := range rows {
			days = append(days, certificateDayResponse{Day: row.Name, Count: row.Count})
		}
		return days
	}
	out.RecordedByDay, out.ExpiringByDay = days(estate.RecordedByDay), days(estate.ExpiringByDay)
	out.Renewal = certificateRenewalResponse(estate.Renewal)
	out.ExpiringBy15Days, out.WithoutOwner = estate.ExpiringBy15Days, estate.WithoutOwner
	out.WithoutOwnerByKind = map[string]int{"certificate": estate.WithoutOwner}
	out.WithoutOwnerScope = certificateWithoutOwnerScope
	revoked, total, err := a.store.NewestRevokedInService(r.Context(), tenantID, snapshot.GeneratedAt, revokedInServiceListed)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out.RevokedInService, out.RevokedInServiceTotal = make([]revokedInServiceResponse, 0, len(revoked)), total
	for _, row := range revoked {
		out.RevokedInService = append(out.RevokedInService, revokedInServiceResponse{
			IdentityID: row.IdentityID, Name: row.Name, Target: row.Target, Serial: store.DisplaySerial(row.Serial), RevokedAt: row.RevokedAt,
		})
	}
	a.writeJSON(w, http.StatusOK, out)
}

// The prefix distinguishes queries. It is not an authorization token. The
// store still scopes both the anchor and the page to the caller's tenant.
func certificateOrderPrefix(tenantID string, order store.CertificateOrder, q, status string, from, before *time.Time, needsAction bool) string {
	stamp := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format(time.RFC3339Nano)
	}
	scope := strings.Join([]string{tenantID, string(order), stamp(from), stamp(before), q, status}, "\x00")
	if needsAction {
		scope += "\x00needs-action"
	}
	return "cert:" + crypto.SHA256Base64URL([]byte(scope)) + ":"
}

func certificatePageStart(cursor, prefix string, expiry bool) (*time.Time, string, error) {
	bad := errors.New("invalid certificate cursor")
	if len(cursor) > 128 {
		return nil, "", bad
	}
	var id string
	var stamp *time.Time
	if prefix == "" {
		var err error
		stamp, id, err = decodeCertCursor(cursor, expiry)
		if err != nil {
			return nil, "", bad
		}
	} else {
		data, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		var ok bool
		id, ok = strings.CutPrefix(string(data), prefix)
		if err != nil || !ok {
			return nil, "", bad
		}
	}
	parsed, err := googleuuid.Parse(id)
	if err != nil || parsed == googleuuid.Nil || parsed.String() != id {
		return nil, "", bad
	}
	return stamp, id, nil
}

// certCursorSep separates not_after from id in the composite expiry cursor. A
// canonical UUID and an RFC3339Nano timestamp never contain it.
const certCursorSep = "|"

// encodeCertCursor encodes the keyset cursor for the certificate inventory page.
// For the plain (id-ordered) page it is the row id alone (unchanged wire shape);
// for the expiry-ordered page (SPINE-006) it is "not_after|id" so the next page can
// keyset on (not_after, id) and ride the composite expiry index.
func encodeCertCursor(c store.Certificate, expiring bool) string {
	if !expiring {
		return encodeCursor(c.ID)
	}
	na := ""
	if c.NotAfter != nil {
		na = c.NotAfter.UTC().Format(time.RFC3339Nano)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(na + certCursorSep + c.ID))
}

// decodeCertCursor decodes the keyset cursor produced by encodeCertCursor. The
// shape depends on whether the request is the expiry-ordered page (a composite
// not_after+id cursor) or the plain page (an id-only cursor); a cursor minted for
// one mode is rejected in the other so a client cannot mix them and skip rows.
func decodeCertCursor(c string, expiring bool) (*time.Time, string, error) {
	if !expiring {
		id, err := decodeCursor(c)
		return nil, id, err
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return nil, "", err
	}
	naStr, id, found := strings.Cut(string(b), certCursorSep)
	if !found || len(id) != 36 {
		return nil, "", errors.New("cursor is not a valid expiry cursor")
	}
	ts, err := time.Parse(time.RFC3339Nano, naStr)
	if err != nil {
		return nil, "", errors.New("cursor not_after is not a valid timestamp")
	}
	return &ts, id, nil
}

// certificateKeyObservations joins the certificate's public key with the
// private-key files host agents reported (A121). Only a certificate whose bytes
// trstctl holds has a key to compare; the agent's own metadata is passed through
// as reported, never upgraded into custody.
func (a *API) certificateKeyObservations(ctx context.Context, tenantID string, c store.Certificate) ([]certificateKeyObservation, error) {
	if len(c.CertificateDER) == 0 {
		return nil, nil
	}
	info, err := certinfo.Inspect(c.CertificateDER)
	if err != nil || info.SPKISHA256 == "" {
		return nil, nil
	}
	rows, err := a.store.ListCertificateKeyObservations(ctx, tenantID, info.SPKISHA256)
	if err != nil {
		return nil, err
	}
	out := make([]certificateKeyObservation, 0, len(rows))
	for _, row := range rows {
		var meta map[string]string
		_ = json.Unmarshal(row.Metadata, &meta)
		out = append(out, certificateKeyObservation{
			Agent: row.Agent, Path: row.Path, FileMode: meta["file_mode"], Encrypted: meta["encrypted"] == "true",
			KeyFormat: meta["key_format"], FirstObserved: row.FirstSeenAt.UTC(), LastObserved: row.LastSeenAt.UTC(),
		})
	}
	return out, nil
}

// maxIngestSourceLength bounds the free-text provenance label of an import.
const maxIngestSourceLength = 64

// validateIngestSource keeps an import's provenance label inside the import
// vocabulary: it can never claim trstctl issued the certificate or pose as a
// discovery, cloud, protocol, secret-store or inventory-export observation.
func validateIngestSource(source string) error {
	if len(source) > maxIngestSourceLength {
		return errStatus(http.StatusBadRequest, "source must be at most 64 bytes")
	}
	for _, r := range source {
		if r < 0x20 || r == 0x7f {
			return errStatus(http.StatusBadRequest, "source must not contain control characters")
		}
	}
	s := strings.ToLower(strings.TrimSpace(source))
	if s == "issued" || s == "pkisecret" ||
		strings.HasPrefix(s, "discovery:") || strings.HasPrefix(s, "cloud-") ||
		strings.HasPrefix(s, "protocol:") || strings.HasPrefix(s, "cbom:") {
		return errStatus(http.StatusBadRequest, "source is a label trstctl reserves for its own observations; use another label")
	}
	return nil
}

// preserveIssuedProvenance keeps the recorded owner, location and source of a
// certificate trstctl issued when an import of the same fingerprint arrives.
func preserveIssuedProvenance(prior store.Certificate, owner *string, location, source string) (*string, string, string) {
	if prior.IssuanceEventID == "" && prior.IssuanceIdempotencyKey == "" {
		return owner, location, source
	}
	return prior.OwnerID, prior.DeploymentLocation, prior.Source
}

// replacedNote says that a scan found another certificate where this one was served.
func replacedNote(c store.Certificate) string {
	if c.ReplacedAtAddress == "" || c.ReplacedAt == nil {
		return ""
	}
	return "Replaced: a scan on " + c.ReplacedAt.UTC().Format("2006-01-02") + " read another certificate at " + c.ReplacedAtAddress + "."
}
