// SPDX-License-Identifier: BUSL-1.1

// Package caevent holds the CA event facts shared by the relational projector
// and the isolated signer's retirement gate. It deliberately depends on no
// database, message bus, or HTTP package.
package caevent

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventspec"
)

const (
	EventCAIssuedCertificate     = "ca.certificate.issued"
	EventCAAuthorityImported     = "ca.authority.imported"
	EventCAAuthorityRekeyed      = "ca.authority.rekeyed"
	EventCAIntermediateCreated   = "ca.intermediate.created"
	EventCAIntermediateCSRIssued = "ca.intermediate_csr.issued"
	EventCAEndEntityIssued       = "ca.endentity.issued"
	EventCACrossSigned           = "ca.cross_signed"
	// EventEdgeDelegationIssued mints a CA-flagged sub-CA signed by the managed
	// CA key (B6, N0123): a dependent of that key until it expires.
	EventEdgeDelegationIssued = "edge.delegation.issued"
	// EdgeDelegationEventSchemaVersion is the current payload shape.
	EdgeDelegationEventSchemaVersion = 2
	// EventCACertificateInventoryRecovered gives a historical PKI-secret leaf
	// the inventory row its v1/v2 mint never projected (A111). It is not a
	// mint: the original event stays the issuance authority.
	EventCACertificateInventoryRecovered = "ca.certificate.inventory_recovered"
	// EventCACertificateTakenBack records again a certificate that one of the
	// installation's CAs signed and that the inventory no longer knew, for
	// example after a restore from an older backup.
	EventCACertificateTakenBack               = "ca.certificate.taken_back"
	CAAuthorityCreatedEventSchemaVersion      = 2
	CAIssuedCertificateEvidenceSchemaVersion  = 2
	CASecretInventorySchemaVersion            = 3
	CAEndEntityInventorySchemaVersion         = 3
	CAEndEntityApprovedInventorySchemaVersion = 4
)

// SignedIntermediateKeepsCertificate reports a ca.intermediate_csr.issued record that
// keeps the public CA certificate signed for a key held outside trstctl. Older records
// keep only its subject, serial and the digest of the request. The certificate is an
// optional field: the last release reads the record and skips it.
func SignedIntermediateKeepsCertificate(data []byte) bool {
	var signed struct {
		CertificateDER []byte `json:"certificate_der"`
	}
	return json.Unmarshal(data, &signed) == nil && len(signed.CertificateDER) > 0
}

// ManagedLeafInventoryVersion recognizes both inventory-bearing managed-leaf
// shapes. The approved shape adds one-use issuance authority to the same public
// certificate evidence.
func ManagedLeafInventoryVersion(version int) bool {
	return version == CAEndEntityInventorySchemaVersion ||
		version == CAEndEntityApprovedInventorySchemaVersion
}

// ManagedLeafApprovalEvidence binds a reviewed managed-CA leaf request to its
// public request digest, requested validity, profile revision and issuing CA.
func ManagedLeafApprovalEvidence(csrSHA256 string, ttlSeconds int64, profileName,
	profileID string, profileVersion int, profileDigest, requestedCAID, activeCAID string,
) []string {
	refs := []string{
		"managed_ca_csr_sha256:" + csrSHA256,
		"managed_ca_ttl_seconds:" + strconv.FormatInt(ttlSeconds, 10),
		"managed_ca_profile_name:" + profileName,
		"managed_ca_profile_id:" + profileID,
		"managed_ca_profile_version:" + strconv.Itoa(profileVersion),
		"managed_ca_profile_digest:" + profileDigest,
		"managed_ca_requested_id:" + requestedCAID,
		"managed_ca_active_id:" + activeCAID,
	}
	sort.Strings(refs)
	return refs
}

var ErrUnknownSchemaVersion = errors.New("caevent: unknown event schema version")

// IsDependencyEvent is the closed event-family set that can add a CA key
// dependent. A new mint family must enter this list before the signer can
// safely decide that a predecessor has no dependents.
func IsDependencyEvent(eventType string) bool {
	switch eventType {
	case EventCAIssuedCertificate, EventCAAuthorityImported, EventCAAuthorityRekeyed,
		EventCAIntermediateCreated, EventCAIntermediateCSRIssued, EventCAEndEntityIssued, EventCACrossSigned,
		EventEdgeDelegationIssued:
		return true
	default:
		return false
	}
}

// ValidateSchemaVersion rejects future payload shapes before either consumer
// derives retirement authority from an old decoder. Version zero is the
// historical event-log spelling of version one.
func ValidateSchemaVersion(e eventspec.Event) error {
	version := e.SchemaVersion
	if version == 0 {
		version = eventspec.DefaultSchemaVersion
	}
	accepted := false
	switch e.Type {
	case EventCAIssuedCertificate:
		accepted = version == 1 || version == CAIssuedCertificateEvidenceSchemaVersion ||
			version == CASecretInventorySchemaVersion
	case EventCAEndEntityIssued:
		accepted = version == 1 || version == CAIssuedCertificateEvidenceSchemaVersion ||
			ManagedLeafInventoryVersion(version)
	case EventCAAuthorityImported, EventCAIntermediateCreated:
		accepted = version == 1 || version == CAAuthorityCreatedEventSchemaVersion
	case EventCAAuthorityRekeyed, EventCAIntermediateCSRIssued, EventCACrossSigned:
		accepted = version == 1
	case EventEdgeDelegationIssued:
		accepted = version == 1 || version == EdgeDelegationEventSchemaVersion
	default:
		return nil
	}
	if !accepted {
		return fmt.Errorf("%w: type %q v%d (seq %d)", ErrUnknownSchemaVersion,
			e.Type, version, e.Sequence)
	}
	return nil
}

// LegacyManagedCAInventoryID preserves the exact historical v2 leaf identity
// across read-model rebuilds. The input bytes must not change after release.
func LegacyManagedCAInventoryID(e eventspec.Event) string {
	return crypto.UUIDv5OID([]byte("managed-ca-legacy-inventory\x00" + e.TenantID + "\x00" + e.ID))
}

// SecretPKIInventoryID binds one PKI-secret leaf to its immutable mint event.
func SecretPKIInventoryID(e eventspec.Event) string {
	return crypto.UUIDv5OID([]byte("secret-pki-inventory\x00" + e.TenantID + "\x00" + e.ID))
}

// RecoveredManagedResponderInventoryID is the inventory identity of a managed
// CA leaf whose v2 responder-form mint retained the public leaf but projected
// only its serial (A113). It is bound to that mint event.
func RecoveredManagedResponderInventoryID(tenantID, originalEventID string) string {
	return crypto.UUIDv5OID([]byte("managed-ca-responder-inventory\x00" + tenantID + "\x00" + originalEventID))
}

// RecoveredSecretPKIInventoryID is the inventory identity of a historical
// PKI-secret leaf recovered later (A111): the identity its original mint
// event would have had, so recovery never invents a second one.
func RecoveredSecretPKIInventoryID(tenantID, originalEventID string) string {
	return SecretPKIInventoryID(eventspec.Event{TenantID: tenantID, ID: originalEventID})
}
