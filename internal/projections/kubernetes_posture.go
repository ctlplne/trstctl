// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

const EventKubernetesControllerPostureReported = "kubernetes.controller.posture_reported"

const maxKubernetesPostureResources = 2000

// EventKubernetesControllerPostureObserved records a report that the last release cannot read:
// a section as a difference from the recorded one, or anything that came after that release
// (see LastReleaseReadsKubernetesPosture). It skips this type; it would refuse or misread the
// same report under the older one.
const EventKubernetesControllerPostureObserved = "kubernetes.controller.posture_observed"

// LastReleaseReadsKubernetesPosture reports a report that holds nothing but what the last
// release accepts, so it is recorded under the older type.
func LastReleaseReadsKubernetesPosture(report KubernetesControllerPostureReported) bool {
	if report.FullDigest != "" || report.NativeCertificates != nil {
		return false
	}
	for _, section := range []*KubernetesPostureSection{&report.CertificateSigning, &report.TrustBundles, report.CertificateRequests} {
		if section == nil {
			continue
		}
		if section.Delta != nil || section.Total != 0 || section.FailureCode == "too_many" {
			return false
		}
		for _, resource := range section.Resources {
			if resource.Reason == "secret_access_denied" || resource.Reason == "token_refused" {
				return false
			}
		}
	}
	return true
}

// MaxKubernetesPostureReportBytes is how large a report may be. The event log keeps an event's
// data as base64 and accepts one megabyte for an event, and a report is recorded in full at
// least once a day.
const MaxKubernetesPostureReportBytes = 744 << 10

// KubernetesPostureResource is the immutable, metadata-only observation of one
// Kubernetes object. PublicHash is a digest of public material; this event shape
// has no field capable of carrying a CSR, certificate, trust bundle, token, or key.
type KubernetesPostureResource struct {
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resource_version"`
	State           string `json:"state"`
	Reason          string `json:"reason"`
	PublicHash      string `json:"public_hash,omitempty"`
	ParentUID       string `json:"parent_uid,omitempty"`
	ParentName      string `json:"parent_name,omitempty"`
}

// KubernetesPostureSection is one independently honest controller surface. A
// failed/incomplete reconcile cannot be represented as a successful empty list.
type KubernetesPostureSection struct {
	Complete    bool                        `json:"complete"`
	FailureCode string                      `json:"failure_code,omitempty"`
	Resources   []KubernetesPostureResource `json:"resources"`
	// Total is how many objects the cluster holds when FailureCode is too_many and
	// Resources lists only part of them.
	Total int `json:"total,omitempty"`
	// Delta replaces Resources in an event: what changed since the list that the cluster's
	// section recorded, which has the digest Delta.BaseDigest.
	Delta *KubernetesPostureDelta `json:"delta,omitempty"`
}

// KubernetesPostureDelta is the difference between a recorded list and a reported one:
// the objects that are new or different, and the UIDs of those that are gone.
type KubernetesPostureDelta struct {
	BaseDigest string                      `json:"base_digest"`
	Changed    []KubernetesPostureResource `json:"changed"`
	Gone       []string                    `json:"gone"`
}

// KubernetesControllerPostureReported is emitted by the tenant-authenticated
// agent channel after a real controller reconcile. AgentID is derived from the
// verified client certificate by the server, never trusted from the request.
type KubernetesControllerPostureReported struct {
	ReportID                 string                    `json:"report_id"`
	AgentID                  string                    `json:"agent_id"`
	ClusterID                string                    `json:"cluster_id"`
	ReconcileIntervalSeconds int                       `json:"reconcile_interval_seconds"`
	CertificateSigning       KubernetesPostureSection  `json:"certificate_signing_requests"`
	CertificateRequests      *KubernetesPostureSection `json:"cert_manager_certificate_requests,omitempty"`
	NativeCertificates       *KubernetesPostureSection `json:"native_certificates,omitempty"`
	TrustBundles             KubernetesPostureSection  `json:"trust_bundles"`
	// FullDigest is the digest (KubernetesPostureDigest) of the report as the controller sent
	// it, before any section became a delta. Without it the event is digested as it is.
	FullDigest string `json:"full_digest,omitempty"`
}

func (p *Projector) applyKubernetesPostureTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventKubernetesControllerPostureReported && e.Type != EventKubernetesControllerPostureObserved {
		return false, nil
	}
	var payload KubernetesControllerPostureReported
	decoder := json.NewDecoder(bytes.NewReader(e.Data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("multiple JSON values")
		}
		return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	if err := validateKubernetesPostureReport(payload); err != nil {
		return true, fmt.Errorf("projections: %s: %w", e.Type, err)
	}
	if e.Type == EventKubernetesControllerPostureReported && hasKubernetesPostureDelta(payload) {
		return true, fmt.Errorf("projections: %s cannot carry a delta", e.Type)
	}
	// One controller agent per cluster, one cluster per agent. A report that
	// violates the binding projects nothing, so replay and directly appended
	// events cannot bypass the served RPC's check.
	digest := payload.FullDigest
	if digest == "" {
		var err error
		if digest, err = KubernetesPostureDigest(payload); err != nil {
			return true, err
		}
	}
	bound, err := p.store.BindKubernetesClusterControllerTx(ctx, tx, e.TenantID, payload.ClusterID, payload.AgentID, digest, e.Time, e.Sequence)
	if err != nil {
		return true, err
	}
	if !bound {
		return true, nil
	}
	sections := []struct {
		capability string
		posture    KubernetesPostureSection
	}{
		{store.KubernetesPostureCertificateSigningRequests, payload.CertificateSigning},
		{store.KubernetesPostureTrustBundles, payload.TrustBundles},
	}
	if payload.CertificateRequests != nil {
		sections = append(sections, struct {
			capability string
			posture    KubernetesPostureSection
		}{store.KubernetesPostureCertManagerRequests, *payload.CertificateRequests})
	}
	if payload.NativeCertificates != nil {
		sections = append(sections, struct {
			capability string
			posture    KubernetesPostureSection
		}{store.KubernetesPostureNativeCertificates, *payload.NativeCertificates})
	}
	for _, section := range sections {
		posture := store.KubernetesControllerPosture{
			TenantID: e.TenantID, ControllerID: payload.AgentID, ClusterID: payload.ClusterID,
			Capability: section.capability, ReportID: payload.ReportID,
			ReconcileComplete: section.posture.Complete, FailureCode: section.posture.FailureCode,
			Total: section.posture.Total, ReconcileIntervalSeconds: payload.ReconcileIntervalSeconds,
			ReportedAt: e.Time, EventSequence: e.Sequence,
		}
		// Only what the event carries is new: a delta's changed objects, else the whole list.
		carried := section.posture.Resources
		if delta := section.posture.Delta; delta != nil {
			carried = delta.Changed
			posture.Delta = &store.KubernetesPostureDelta{BaseDigest: delta.BaseDigest, Changed: storeKubernetesPostureResources(delta.Changed), Gone: delta.Gone}
		} else {
			posture.Resources = storeKubernetesPostureResources(carried)
		}
		if err := p.store.ApplyKubernetesControllerPostureTx(ctx, tx, posture); err != nil {
			return true, err
		}
		if section.capability == store.KubernetesPostureTrustBundles {
			// A138: the cluster's own report is what verifies a rollout there.
			if err := p.store.ObserveKubernetesTrustRolloutsTx(ctx, tx, e.TenantID, payload.ClusterID, payload.ReportID, posture.Resources, e.Time, e.Sequence); err != nil {
				return true, err
			}
		}
		if section.capability == store.KubernetesPostureCertManagerRequests || section.capability == store.KubernetesPostureNativeCertificates {
			for _, resource := range carried {
				if resource.State != "ready" || resource.PublicHash == "" {
					continue
				}
				if section.capability == store.KubernetesPostureNativeCertificates {
					// trstctl's own Certificate asks for itself; there is no request object.
					resource.ParentName, resource.ParentUID = resource.Name, resource.UID
				}
				if err := p.store.ApplyKubernetesCertificateProvenanceTx(ctx, tx, store.KubernetesCertificateProvenance{
					TenantID: e.TenantID, ClusterID: payload.ClusterID, Namespace: resource.Namespace,
					RequestName: resource.Name, RequestUID: resource.UID,
					CertificateName: resource.ParentName, CertificateUID: resource.ParentUID,
					Fingerprint: resource.PublicHash, ControllerID: payload.AgentID,
					ReportID: payload.ReportID, ObservedAt: e.Time, EventSequence: e.Sequence,
				}); err != nil {
					return true, err
				}
			}
		}
	}
	return true, nil
}

func storeKubernetesPostureResources(resources []KubernetesPostureResource) []store.KubernetesPostureResource {
	out := make([]store.KubernetesPostureResource, 0, len(resources))
	for _, resource := range resources {
		out = append(out, store.KubernetesPostureResource{
			Namespace: resource.Namespace, Name: resource.Name, UID: resource.UID,
			ResourceVersion: resource.ResourceVersion, State: resource.State,
			Reason: resource.Reason, PublicHash: resource.PublicHash,
			ParentUID: resource.ParentUID, ParentName: resource.ParentName,
		})
	}
	return out
}

func hasKubernetesPostureDelta(report KubernetesControllerPostureReported) bool {
	for _, section := range []*KubernetesPostureSection{&report.CertificateSigning, &report.TrustBundles, report.CertificateRequests, report.NativeCertificates} {
		if section != nil && section.Delta != nil {
			return true
		}
	}
	return false
}

// KubernetesPostureDeltaOf says how the list next differs from the recorded one. It returns
// nil when the difference is not smaller than the list itself.
func KubernetesPostureDeltaOf(recorded []store.KubernetesPostureResource, next []KubernetesPostureResource) *KubernetesPostureDelta {
	before := make(map[string]store.KubernetesPostureResource, len(recorded))
	for _, resource := range recorded {
		before[resource.UID] = resource
	}
	delta := &KubernetesPostureDelta{BaseDigest: store.KubernetesPostureListDigest(recorded), Changed: []KubernetesPostureResource{}, Gone: []string{}}
	for _, resource := range next {
		old, known := before[resource.UID]
		if !known || old != storeKubernetesPostureResources([]KubernetesPostureResource{resource})[0] {
			delta.Changed = append(delta.Changed, resource)
		}
		delete(before, resource.UID)
	}
	for uid := range before {
		delta.Gone = append(delta.Gone, uid)
	}
	sort.Strings(delta.Gone)
	if len(delta.Changed)+len(delta.Gone) >= len(next) {
		return nil
	}
	return delta
}

func validateKubernetesPostureReport(report KubernetesControllerPostureReported) error {
	if _, err := uuid.Parse(report.ReportID); err != nil {
		return fmt.Errorf("report_id must be a UUID")
	}
	if _, err := uuid.Parse(report.AgentID); err != nil {
		return fmt.Errorf("agent_id must be a UUID")
	}
	if !validKubernetesPublicIdentity(report.ClusterID) {
		return fmt.Errorf("cluster_id must be a sha256 public identity")
	}
	if report.ReconcileIntervalSeconds < 1 || report.ReconcileIntervalSeconds > 86400 {
		return fmt.Errorf("reconcile_interval_seconds must be between 1 and 86400")
	}
	if err := validateKubernetesPostureSection(report.CertificateSigning, store.KubernetesPostureCertificateSigningRequests); err != nil {
		return fmt.Errorf("certificate_signing_requests: %w", err)
	}
	if err := validateKubernetesPostureSection(report.TrustBundles, store.KubernetesPostureTrustBundles); err != nil {
		return fmt.Errorf("trust_bundles: %w", err)
	}
	if report.CertificateRequests != nil {
		if err := validateKubernetesPostureSection(*report.CertificateRequests, store.KubernetesPostureCertManagerRequests); err != nil {
			return fmt.Errorf("cert_manager_certificate_requests: %w", err)
		}
	}
	if report.NativeCertificates != nil {
		if err := validateKubernetesPostureSection(*report.NativeCertificates, store.KubernetesPostureNativeCertificates); err != nil {
			return fmt.Errorf("native_certificates: %w", err)
		}
	}
	return nil
}

func validateKubernetesPostureSection(section KubernetesPostureSection, capability string) error {
	if section.Complete && section.FailureCode != "" {
		return fmt.Errorf("a complete reconcile cannot carry failure_code")
	}
	if !section.Complete && section.FailureCode != "not_reconciled" && section.FailureCode != "reconcile_failed" && section.FailureCode != "too_many" {
		return fmt.Errorf("an incomplete reconcile requires a closed-set failure_code")
	}
	if len(section.Resources) > maxKubernetesPostureResources {
		return fmt.Errorf("resource count exceeds %d", maxKubernetesPostureResources)
	}
	if err := validateKubernetesPostureTotal(section); err != nil {
		return err
	}
	if section.Delta != nil {
		return validateKubernetesPostureDelta(section, capability)
	}
	return validateKubernetesPostureResources(section.Resources, capability)
}

func validateKubernetesPostureTotal(section KubernetesPostureSection) error {
	if section.FailureCode != "too_many" {
		if section.Total != 0 {
			return fmt.Errorf("total is only valid with failure_code too_many")
		}
		return nil
	}
	if section.Total <= 0 || section.Total > 1<<24 || (section.Delta == nil && section.Total <= len(section.Resources)) {
		return fmt.Errorf("failure_code too_many requires a total of more objects than are listed")
	}
	return nil
}

func validateKubernetesPostureDelta(section KubernetesPostureSection, capability string) error {
	delta := section.Delta
	if capability != store.KubernetesPostureCertManagerRequests && capability != store.KubernetesPostureNativeCertificates {
		return fmt.Errorf("a delta is only valid for certificate requests and certificates")
	}
	if len(section.Resources) != 0 {
		return fmt.Errorf("a delta replaces the list of resources")
	}
	if !validLowerHex(delta.BaseDigest, 64) {
		return fmt.Errorf("delta base_digest must be lowercase SHA-256 hex")
	}
	if len(delta.Changed) > maxKubernetesPostureResources || len(delta.Gone) > maxKubernetesPostureResources {
		return fmt.Errorf("delta count exceeds %d", maxKubernetesPostureResources)
	}
	gone := make(map[string]struct{}, len(delta.Gone))
	for _, uid := range delta.Gone {
		if _, duplicate := gone[uid]; duplicate || len(uid) > 128 || !validKubernetesOpaqueMetadata(uid) {
			return fmt.Errorf("delta gone must list distinct resource UIDs")
		}
		gone[uid] = struct{}{}
	}
	for _, resource := range delta.Changed {
		if _, both := gone[resource.UID]; both {
			return fmt.Errorf("a resource cannot be both changed and gone")
		}
	}
	return validateKubernetesPostureResources(delta.Changed, capability)
}

func validateKubernetesPostureResources(resources []KubernetesPostureResource, capability string) error {
	seen := make(map[string]struct{}, len(resources))
	for _, resource := range resources {
		if !validKubernetesDNSSubdomain(resource.Name, 253) || resource.UID == "" || len(resource.UID) > 128 || resource.ResourceVersion == "" || len(resource.ResourceVersion) > 128 || (resource.Namespace != "" && !validKubernetesDNSSubdomain(resource.Namespace, 63)) {
			return fmt.Errorf("resource identity/version fields are missing or over limit")
		}
		if strings.TrimSpace(resource.Name) != resource.Name || strings.TrimSpace(resource.Namespace) != resource.Namespace || strings.TrimSpace(resource.UID) != resource.UID || strings.TrimSpace(resource.ResourceVersion) != resource.ResourceVersion {
			return fmt.Errorf("resource identity/version fields must be canonical")
		}
		if !validKubernetesOpaqueMetadata(resource.UID) || !validKubernetesOpaqueMetadata(resource.ResourceVersion) {
			return fmt.Errorf("resource uid/version contains non-metadata characters")
		}
		if resource.State != "ready" && resource.State != "pending" && resource.State != "failed" {
			return fmt.Errorf("resource state %q is not allowed", resource.State)
		}
		if !validKubernetesPostureReason(resource.Reason, capability) {
			return fmt.Errorf("resource reason %q is not allowed", resource.Reason)
		}
		if resource.PublicHash != "" && !validLowerHex(resource.PublicHash, 64) {
			return fmt.Errorf("public_hash must be lowercase SHA-256 hex")
		}
		if capability == store.KubernetesPostureNativeCertificates && resource.Namespace == "" {
			return fmt.Errorf("certificate namespace is required")
		}
		if capability == store.KubernetesPostureCertManagerRequests {
			if resource.Namespace == "" {
				return fmt.Errorf("cert-manager request namespace is required")
			}
			if (resource.ParentUID == "") != (resource.ParentName == "") ||
				(resource.ParentUID != "" && (!validKubernetesOpaqueMetadata(resource.ParentUID) || len(resource.ParentUID) > 128 || !validKubernetesDNSSubdomain(resource.ParentName, 253))) {
				return fmt.Errorf("cert-manager parent identity is invalid")
			}
			if resource.State == "ready" && (resource.ParentUID == "" || resource.PublicHash == "") {
				return fmt.Errorf("ready cert-manager request requires parent UID and certificate fingerprint")
			}
		} else if resource.ParentUID != "" || resource.ParentName != "" {
			return fmt.Errorf("parent identity is only valid for cert-manager requests")
		}
		identity := resource.Namespace + "\x00" + resource.Name + "\x00" + resource.UID
		if _, duplicate := seen[identity]; duplicate {
			return fmt.Errorf("duplicate resource identity")
		}
		seen[identity] = struct{}{}
	}
	return nil
}

func validKubernetesDNSSubdomain(value string, limit int) bool {
	if value == "" || len(value) > limit || value[0] == '.' || value[len(value)-1] == '.' {
		return false
	}
	labelLength := 0
	for i, char := range value {
		switch {
		case char == '.':
			if labelLength == 0 || labelLength > 63 || value[i-1] == '-' {
				return false
			}
			labelLength = 0
		case char >= 'a' && char <= 'z', char >= '0' && char <= '9':
			labelLength++
		case char == '-':
			if labelLength == 0 {
				return false
			}
			labelLength++
		default:
			return false
		}
	}
	return labelLength > 0 && labelLength <= 63 && value[len(value)-1] != '-'
}

func validKubernetesOpaqueMetadata(value string) bool {
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || strings.ContainsRune("._:-/", char) {
			continue
		}
		return false
	}
	return value != ""
}

func validKubernetesPostureReason(reason, capability string) bool {
	switch reason {
	case "invalid_certificate", "invalid_request", "certificate_key_mismatch", "missing_owner", "approval_missing":
		return capability == store.KubernetesPostureCertManagerRequests
	case "secret_access_denied":
		return capability == store.KubernetesPostureNativeCertificates
	case "issuer_binding_mismatch", "invalid_signer_name":
		return capability == store.KubernetesPostureCertificateSigningRequests
	case "signed", "already_ready", "approval_pending", "issuer_not_found", "denied", "failed", "awaiting_sign", "distributed", "controller_error", "token_refused", "api_response_too_large":
		return true
	default:
		return false
	}
}

func validKubernetesPublicIdentity(identity string) bool {
	return strings.HasPrefix(identity, "sha256:") && validLowerHex(strings.TrimPrefix(identity, "sha256:"), 64)
}

func validLowerHex(value string, size int) bool {
	if len(value) != size {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

// MarshalKubernetesPostureReport returns the stable event payload used by the
// authenticated producer and tests. Keeping this in the projection contract
// prevents a second, subtly different event shape from emerging.
func MarshalKubernetesPostureReport(report KubernetesControllerPostureReported) ([]byte, error) {
	if err := validateKubernetesPostureReport(report); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	if len(payload) > MaxKubernetesPostureReportBytes {
		return nil, fmt.Errorf("report is %d bytes, over the limit of %d", len(payload), MaxKubernetesPostureReportBytes)
	}
	return payload, nil
}
