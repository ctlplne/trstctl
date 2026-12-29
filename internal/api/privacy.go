// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

type privacySubjectErasureRequest struct {
	Subject string `json:"subject"`
	Reason  string `json:"reason"`
	// ReviewedFingerprint is the request_fingerprint of the review the
	// caller read (C0116). The erase route refuses a request without it, or
	// one whose matched records changed since that review.
	ReviewedFingerprint string `json:"reviewed_fingerprint,omitempty"`
	// Names are the names of the person that the caller confirmed. The review finds them;
	// the erasure covers each of them.
	Names []string `json:"names,omitempty"`
}

// privacySubjectExportRequest names the data subject to export (PRIVACY-004
// data-subject access/portability). It is a read: it collects, but does not modify,
// the subject's records across the privacy catalog.
type privacySubjectExportRequest struct {
	Subject string `json:"subject"`
}

// privacySubjectExportResponse is the export over every name of the person.
type privacySubjectExportResponse struct {
	store.PrivacySubjectExport
	Person privacy.Person `json:"person"`
}

type privacyArchiveErasureAttestationRequest struct {
	Subject      string     `json:"subject"`
	ArtifactType string     `json:"artifact_type"`
	ArtifactURI  string     `json:"artifact_uri"`
	Action       string     `json:"action"`
	Reason       string     `json:"reason"`
	EvidenceRefs []string   `json:"evidence_refs"`
	HeldUntil    *time.Time `json:"held_until,omitempty"`
}

type privacySubjectErasureResponse struct {
	SubjectRef     string                        `json:"subject_ref"`
	RequestedByRef string                        `json:"requested_by_ref,omitempty"`
	Reason         string                        `json:"reason,omitempty"`
	Selectors      store.PrivacyErasureSelectors `json:"selectors"`
	Counts         map[string]int                `json:"counts"`
	ErasedAt       time.Time                     `json:"erased_at"`
	// AlsoErased holds the references of the person's further names, erased with the first.
	AlsoErased []string `json:"also_erased,omitempty"`
}

type privacySubjectErasurePreviewResponse struct {
	// Person lists every name the records give this person, and the names that somebody
	// else has too, which the erasure leaves alone.
	Person                 privacy.Person               `json:"person"`
	Capability             string                       `json:"capability"`
	Operation              string                       `json:"operation"`
	Ready                  bool                         `json:"ready"`
	EffectFree             bool                         `json:"effect_free"`
	RequestFingerprint     string                       `json:"request_fingerprint"`
	RequiredPermission     string                       `json:"required_permission"`
	NormalizedRequest      privacySubjectErasureRequest `json:"normalized_request"`
	SubjectRef             string                       `json:"subject_ref"`
	Counts                 map[string]int               `json:"counts"`
	TotalRecords           int                          `json:"total_records"`
	ArchiveAttestations    int                          `json:"archive_attestations"`
	ActiveLegalHolds       int                          `json:"active_legal_holds"`
	Prerequisites          []string                     `json:"prerequisites"`
	Blockers               []string                     `json:"blockers"`
	Warnings               []string                     `json:"warnings"`
	PreviewWrites          []string                     `json:"preview_writes"`
	PreviewExternalEffects []string                     `json:"preview_external_effects"`
	ExecuteWrites          []string                     `json:"execute_writes"`
	ExecuteExternalEffects []string                     `json:"execute_external_effects"`
	RecoverySteps          []string                     `json:"recovery_steps"`
	VerificationSteps      []string                     `json:"verification_steps"`
	SecretDataHandling     string                       `json:"secret_data_handling"`
}

type privacyRetentionPreviewResponse struct {
	Capability             string                          `json:"capability"`
	Operation              string                          `json:"operation"`
	Ready                  bool                            `json:"ready"`
	EffectFree             bool                            `json:"effect_free"`
	RequestFingerprint     string                          `json:"request_fingerprint"`
	RequiredPermission     string                          `json:"required_permission"`
	ReviewedAt             time.Time                       `json:"reviewed_at"`
	Cutoffs                privacyRetentionCutoffsResponse `json:"cutoffs"`
	Counts                 map[string]int                  `json:"counts"`
	TotalRecords           int                             `json:"total_records"`
	Prerequisites          []string                        `json:"prerequisites"`
	Blockers               []string                        `json:"blockers"`
	Warnings               []string                        `json:"warnings"`
	PreviewWrites          []string                        `json:"preview_writes"`
	PreviewExternalEffects []string                        `json:"preview_external_effects"`
	ExecuteWrites          []string                        `json:"execute_writes"`
	ExecuteExternalEffects []string                        `json:"execute_external_effects"`
	RecoverySteps          []string                        `json:"recovery_steps"`
	VerificationSteps      []string                        `json:"verification_steps"`
	SecretDataHandling     string                          `json:"secret_data_handling"`
}

type privacySubjectErasureListResponse struct {
	Items      []privacySubjectErasureResponse `json:"items"`
	NextCursor string                          `json:"next_cursor,omitempty"`
}

type privacyCatalogResponse struct {
	Items []privacy.CatalogEntry `json:"items"`
}

type privacyRetentionCutoffsResponse struct {
	OwnerInactiveBefore          time.Time `json:"owner_inactive_before"`
	IdentityTerminalBefore       time.Time `json:"identity_terminal_before"`
	CertificateTerminalBefore    time.Time `json:"certificate_terminal_before"`
	SSHStaleBefore               time.Time `json:"ssh_stale_before"`
	AccessTerminalBefore         time.Time `json:"access_terminal_before"`
	ApprovalActorBefore          time.Time `json:"approval_actor_before"`
	ProfileActorBefore           time.Time `json:"profile_actor_before"`
	AttestationEvidenceBefore    time.Time `json:"attestation_evidence_before"`
	AgentStaleBefore             time.Time `json:"agent_stale_before"`
	ThirdPartyScanFindingsBefore time.Time `json:"third_party_scan_findings_before"`
}

type privacyRetentionRunResponse struct {
	RunID          string                          `json:"run_id"`
	RequestedByRef string                          `json:"requested_by_ref,omitempty"`
	Cutoffs        privacyRetentionCutoffsResponse `json:"cutoffs"`
	Counts         map[string]int                  `json:"counts"`
	EnforcedAt     time.Time                       `json:"enforced_at"`
}

type privacyRetentionRunListResponse struct {
	Items      []privacyRetentionRunResponse `json:"items"`
	NextCursor string                        `json:"next_cursor,omitempty"`
}

type privacyArchiveErasureAttestationResponse struct {
	AttestationID  string     `json:"attestation_id"`
	SubjectRef     string     `json:"subject_ref"`
	RequestedByRef string     `json:"requested_by_ref,omitempty"`
	ArtifactType   string     `json:"artifact_type"`
	ArtifactURI    string     `json:"artifact_uri,omitempty"`
	Action         string     `json:"action"`
	Reason         string     `json:"reason,omitempty"`
	EvidenceRefs   []string   `json:"evidence_refs"`
	HeldUntil      *time.Time `json:"held_until,omitempty"`
	AttestedAt     time.Time  `json:"attested_at"`
}

type privacyArchiveErasureAttestationListResponse struct {
	Items      []privacyArchiveErasureAttestationResponse `json:"items"`
	NextCursor string                                     `json:"next_cursor,omitempty"`
}

func toPrivacySubjectErasureResponse(e store.PrivacySubjectErasure) privacySubjectErasureResponse {
	counts := e.Counts
	if counts == nil {
		counts = map[string]int{}
	}
	return privacySubjectErasureResponse{
		SubjectRef:     e.SubjectRef,
		RequestedByRef: e.RequestedByRef,
		Reason:         e.Reason,
		Selectors:      e.Selectors,
		Counts:         counts,
		ErasedAt:       e.ErasedAt,
	}
}

func toPrivacyRetentionRunResponse(r store.PrivacyRetentionRun) privacyRetentionRunResponse {
	counts := r.Counts
	if counts == nil {
		counts = map[string]int{}
	}
	return privacyRetentionRunResponse{
		RunID:          r.RunID,
		RequestedByRef: r.RequestedByRef,
		Cutoffs: privacyRetentionCutoffsResponse{
			OwnerInactiveBefore:          r.Cutoffs.OwnerInactiveBefore,
			IdentityTerminalBefore:       r.Cutoffs.IdentityTerminalBefore,
			CertificateTerminalBefore:    r.Cutoffs.CertificateTerminalBefore,
			SSHStaleBefore:               r.Cutoffs.SSHStaleBefore,
			AccessTerminalBefore:         r.Cutoffs.AccessTerminalBefore,
			ApprovalActorBefore:          r.Cutoffs.ApprovalActorBefore,
			ProfileActorBefore:           r.Cutoffs.ProfileActorBefore,
			AttestationEvidenceBefore:    r.Cutoffs.AttestationEvidenceBefore,
			AgentStaleBefore:             r.Cutoffs.AgentStaleBefore,
			ThirdPartyScanFindingsBefore: r.Cutoffs.ThirdPartyScanFindingsBefore,
		},
		Counts:     counts,
		EnforcedAt: r.EnforcedAt,
	}
}

func privacyCountTotal(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}

// privacySubjectExportCountTotal counts each matched record once. Subject
// exports expose both an aggregate read_models count and per-table read-model
// breakdowns; summing every map value would count those rows twice.
func privacySubjectExportCountTotal(counts map[string]int) int {
	total := 0
	for _, class := range []string{
		"owners", "identities", "certificates", "ssh_keys", "attestations",
		"tenant_members", "api_tokens", "approvals", "read_models",
	} {
		total += counts[class]
	}
	return total
}

func normalizePrivacySubjectErasureRequest(req privacySubjectErasureRequest) (privacySubjectErasureRequest, error) {
	req.Subject = strings.TrimSpace(req.Subject)
	req.Reason = strings.TrimSpace(req.Reason)
	if !privacy.ValidSubjectSelector(req.Subject) {
		return privacySubjectErasureRequest{}, errStatus(http.StatusBadRequest, "subject must identify a specific person or principal")
	}
	return req, nil
}

const (
	errPrivacyErasureNotReviewed = "review the erasure first (POST /api/v1/privacy/subject-erasures/preview) and send its request_fingerprint as reviewed_fingerprint"
	errPrivacyErasureChanged     = "the records this erasure matches changed since it was reviewed, or the request differs from the reviewed one; review it again"
)

func privacyReviewMatches(review privacySubjectErasureReview, reviewed string) bool {
	return crypto.ConstantTimeEqual([]byte(review.fingerprint), []byte(reviewed))
}

// withoutErasureApprovals leaves out of a review the approval requests that
// an assistant's erasure creates: the request that asks for it and the
// decisions on it. They name the subject, so they match it, yet they exist
// only because this erasure was asked for. A review that counted them would
// differ before and after the approval, and the approved erasure could never
// match the review it was approved for.
func withoutErasureApprovals(export store.PrivacySubjectExport) store.PrivacySubjectExport {
	erasures := map[string]bool{}
	for _, rec := range export.ReadModels {
		if rec.Table == "operation_approval_requests" && isErasureApprovalRecord(rec.Data) {
			erasures[rec.ID] = true
		}
	}
	if len(erasures) == 0 {
		return export
	}
	kept := make([]store.PrivacyReadModelRecord, 0, len(export.ReadModels))
	counts := maps.Clone(export.Counts)
	for _, rec := range export.ReadModels {
		if (rec.Table == "operation_approval_requests" && erasures[rec.ID]) ||
			(rec.Table == "operation_approval_decisions" && erasures[rec.ParentID]) {
			if counts[rec.Table]--; counts[rec.Table] <= 0 {
				delete(counts, rec.Table)
			}
			counts["read_models"]--
			continue
		}
		kept = append(kept, rec)
	}
	export.ReadModels, export.Counts = kept, counts
	return export
}

func isErasureApprovalRecord(data string) bool {
	var request struct {
		ResourceKind string   `json:"resource_kind"`
		EvidenceRefs []string `json:"evidence_refs"`
	}
	if json.Unmarshal([]byte(data), &request) != nil {
		return false
	}
	// The assistant's review of an erasure, and the erasure's own two-person request.
	return request.ResourceKind == "privacy_subject" ||
		request.ResourceKind == store.MCPApprovalKind && slices.Contains(request.EvidenceRefs, "operation:erasePrivacySubject")
}

// privacySubjectErasureReview is what one erasure review saw: the matched
// records, the archive evidence and the fingerprint over both.
type privacySubjectErasureReview struct {
	export           store.PrivacySubjectExport
	person           privacy.Person
	names            []string
	attestations     []store.PrivacyArchiveErasureAttestation
	activeLegalHolds int
	fingerprint      string
}

// reviewPrivacySubjectErasure reads what an erasure of the normalized request
// would match right now. The preview returns its fingerprint and the erase
// route recomputes it (C0116), so an erasure runs only over the records its
// caller reviewed.
func (a *API) reviewPrivacySubjectErasure(ctx context.Context, tenantID string, normalized privacySubjectErasureRequest) (privacySubjectErasureReview, error) {
	normalized.ReviewedFingerprint = ""
	person, names, err := a.resolvePrivacyPerson(ctx, tenantID, normalized.Subject, normalized.Names)
	if err != nil {
		return privacySubjectErasureReview{}, err
	}
	normalized.Names = names
	export, err := a.exportPrivacyPerson(ctx, tenantID, names)
	if err != nil {
		return privacySubjectErasureReview{}, err
	}
	attestations, err := a.listAllPrivacyArchiveAttestations(ctx, tenantID, export.SubjectRef)
	if err != nil {
		return privacySubjectErasureReview{}, err
	}
	now := time.Now().UTC()
	activeLegalHolds := 0
	for _, attestation := range attestations {
		if attestation.Action == "legal_hold" && (attestation.HeldUntil == nil || attestation.HeldUntil.After(now)) {
			activeLegalHolds++
		}
	}
	fingerprintBody, err := json.Marshal(struct {
		Domain           string                                   `json:"domain"`
		TenantID         string                                   `json:"tenant_id"`
		Request          privacySubjectErasureRequest             `json:"request"`
		SubjectRef       string                                   `json:"subject_ref"`
		Counts           map[string]int                           `json:"counts"`
		Attestations     []store.PrivacyArchiveErasureAttestation `json:"attestations"`
		ActiveLegalHolds int                                      `json:"active_legal_holds"`
	}{
		Domain: "trstctl.api.privacy-subject-erasure-preview.v1", TenantID: tenantID,
		Request: normalized, SubjectRef: export.SubjectRef, Counts: export.Counts, Attestations: attestations,
		ActiveLegalHolds: activeLegalHolds,
	})
	if err != nil {
		return privacySubjectErasureReview{}, err
	}
	return privacySubjectErasureReview{
		export: export, person: person, names: names, attestations: attestations, activeLegalHolds: activeLegalHolds,
		fingerprint: crypto.SHA256Hex(fingerprintBody),
	}, nil
}

// previewPrivacySubjectErasure is a structured read. It shows the exact records
// currently matched by the same tenant-scoped selector used by erasure, plus
// archive disposition evidence. It emits no event and changes no row.
func (a *API) previewPrivacySubjectErasure(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req privacySubjectErasureRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	normalized, err := normalizePrivacySubjectErasureRequest(req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	normalized.ReviewedFingerprint = ""
	review, err := a.reviewPrivacySubjectErasure(r.Context(), tenantID, normalized)
	if err != nil {
		a.writeError(w, err)
		return
	}
	export, attestations, activeLegalHolds := review.export, review.attestations, review.activeLegalHolds
	// The echoed request carries the fingerprint, so posting it unchanged to
	// the erase route binds the erasure to this review.
	normalized.ReviewedFingerprint = review.fingerprint
	normalized.Names = review.names
	warnings := []string{"Completed direct-data erasure is irreversible. Export any evidence you are allowed to retain before execution."}
	if len(attestations) == 0 {
		warnings = append(warnings, "No backup or signed-audit-archive disposition is recorded for this subject. Direct operational erasure can proceed, but archive removal must be evidenced separately.")
	}
	if activeLegalHolds > 0 {
		warnings = append(warnings, "An active archive legal hold preserves the held artifact. This direct operational erasure does not remove or override that hold.")
	}
	if len(review.person.Shared) > 0 {
		warnings = append(warnings, "Somebody else has one of these names too. The erasure leaves a shared name alone; erase it by itself if it belongs to nobody else.")
	}
	a.writeJSON(w, http.StatusOK, privacySubjectErasurePreviewResponse{
		Person: review.person, Capability: "F79", Operation: "erase_subject", Ready: true, EffectFree: true,
		RequestFingerprint: review.fingerprint, RequiredPermission: string(authz.PrivacyWrite),
		NormalizedRequest: normalized, SubjectRef: export.SubjectRef, Counts: export.Counts,
		TotalRecords: privacySubjectExportCountTotal(export.Counts), ArchiveAttestations: len(attestations), ActiveLegalHolds: activeLegalHolds,
		Prerequisites: []string{
			"Confirm the data-subject identifier and the tenant boundary shown in this review.",
			"Export any records that policy or law requires before irreversible direct-data erasure.",
			"Record backup or signed-audit-archive disposition separately when archived copies exist.",
		},
		Blockers: []string{}, Warnings: warnings, PreviewWrites: []string{}, PreviewExternalEffects: []string{},
		ExecuteWrites: []string{
			"Prepare a tenant-scoped crash-recovery record and rewrite affected direct operational data to a non-PII placeholder.",
			"Append one immutable privacy.subject.erased event and project subject-erasure evidence.",
			"Revoke subject-bound API tokens and preserve sanitized audit continuity.",
		},
		ExecuteExternalEffects: []string{},
		RecoverySteps: []string{
			"If the request is interrupted, retry the exact request with the same Idempotency-Key; the original result is returned instead of erasing twice.",
			"At startup, trstctl completes any prepared rewrite before normal service resumes.",
			"There is no rollback after completion. Use the pre-erasure export and archive disposition evidence for retained records.",
		},
		VerificationSteps: []string{
			"List subject-erasure evidence and match subject_ref, reason, counts, and erased_at.",
			"Export the same subject again and confirm direct operational record counts are zero or only policy-preserved evidence remains.",
			"Search the audit feed for the raw subject and confirm it no longer appears while the pseudonymized erasure event verifies.",
		},
		SecretDataHandling: "The authorized review may echo the submitted data-subject identifier. It never reads or returns token hashes, secret values, private keys, or credential material; the fingerprint is tenant-bound.",
	})
}

func (a *API) listAllPrivacyArchiveAttestations(ctx context.Context, tenantID, subjectRef string) ([]store.PrivacyArchiveErasureAttestation, error) {
	const pageSize = 500
	after := ""
	var out []store.PrivacyArchiveErasureAttestation
	for {
		page, err := a.store.ListPrivacyArchiveErasureAttestationsPage(ctx, tenantID, subjectRef, after, pageSize)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < pageSize {
			return out, nil
		}
		after = page[len(page)-1].AttestationID
	}
}

// previewPrivacyRetention resolves the effective tenant policy and performs the
// same read-only count selection as enforcement. It does not reserve a run ID,
// append an event, or pseudonymize a row.
func (a *API) previewPrivacyRetention(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	policy, err := privacy.ResolveRetentionPolicy(r.Context(), a.privacyRetentionSource, tenantID, a.privacyRetentionPolicy)
	if err != nil {
		a.writeError(w, err)
		return
	}
	reviewedAt := time.Now().UTC()
	selected, err := a.store.SelectPrivacyRetention(r.Context(), tenantID, "00000000-0000-0000-0000-000000000000", policy, reviewedAt)
	if err != nil {
		a.writeError(w, err)
		return
	}
	view := toPrivacyRetentionRunResponse(selected)
	fingerprintBody, err := json.Marshal(struct {
		Domain     string                          `json:"domain"`
		TenantID   string                          `json:"tenant_id"`
		ReviewedAt time.Time                       `json:"reviewed_at"`
		Cutoffs    privacyRetentionCutoffsResponse `json:"cutoffs"`
		Counts     map[string]int                  `json:"counts"`
	}{
		Domain: "trstctl.api.privacy-retention-preview.v1", TenantID: tenantID,
		ReviewedAt: reviewedAt, Cutoffs: view.Cutoffs, Counts: view.Counts,
	})
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, privacyRetentionPreviewResponse{
		Capability: "F79", Operation: "enforce_retention", Ready: true, EffectFree: true,
		RequestFingerprint: crypto.SHA256Hex(fingerprintBody), RequiredPermission: string(authz.PrivacyWrite),
		ReviewedAt: reviewedAt, Cutoffs: view.Cutoffs, Counts: view.Counts, TotalRecords: privacyCountTotal(view.Counts),
		Prerequisites: []string{
			"Review the effective tenant retention cutoffs and affected record classes.",
			"Confirm required legal holds and archive policies are recorded before pseudonymizing eligible operational rows.",
		},
		Blockers: []string{}, Warnings: []string{"Counts describe the reviewed instant. Re-review if time passes or tenant data changes before execution."},
		PreviewWrites: []string{}, PreviewExternalEffects: []string{},
		ExecuteWrites: []string{
			"Append one tenant-scoped privacy.retention.enforced event containing cutoffs and aggregate counts, never raw personal values.",
			"Project deterministic pseudonyms into eligible non-audit operational rows while retaining verifiable security evidence.",
		},
		ExecuteExternalEffects: []string{},
		RecoverySteps: []string{
			"Retry an interrupted request with the same Idempotency-Key; duplicate mutation is prevented.",
			"Run a fresh review after any policy correction, then execute a new run. Completed pseudonymization has no rollback.",
		},
		VerificationSteps: []string{
			"List retention runs and match the enforced cutoffs and aggregate counts.",
			"Run a new effect-free review; eligible counts should fall to zero unless newer rows crossed a cutoff.",
			"Verify the immutable privacy.retention.enforced audit event contains no raw data-subject value.",
		},
		SecretDataHandling: "Preview returns tenant-scoped aggregate counts and policy cutoffs only. It never returns raw matched values, token hashes, secrets, private keys, or credential material.",
	})
}

func toPrivacyArchiveErasureAttestationResponse(a store.PrivacyArchiveErasureAttestation) privacyArchiveErasureAttestationResponse {
	refs := a.EvidenceRefs
	if refs == nil {
		refs = []string{}
	}
	return privacyArchiveErasureAttestationResponse{
		AttestationID:  a.AttestationID,
		SubjectRef:     a.SubjectRef,
		RequestedByRef: a.RequestedByRef,
		ArtifactType:   a.ArtifactType,
		ArtifactURI:    a.ArtifactURI,
		Action:         a.Action,
		Reason:         a.Reason,
		EvidenceRefs:   refs,
		HeldUntil:      a.HeldUntil,
		AttestedAt:     a.AttestedAt,
	}
}

//trstctl:mutation
func (a *API) erasePrivacySubject(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	var req privacySubjectErasureRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	req, err := normalizePrivacySubjectErasureRequest(req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := privacySubjectErasureRequestBinding(r, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		// M0024: erasure offboards the member and revokes their sessions and
		// tokens, so it needs the permission that gates member offboarding.
		if caller, callerErr := requestAuthzPrincipal(ctx); callerErr != nil || !caller.Can(authz.AccessWrite, authz.Scope{TenantID: tenantID}) {
			return 0, nil, errStatus(http.StatusForbidden, "subject erasure also needs access:write, because it offboards the subject and revokes their tokens")
		}
		// The caller's review names every name of the person; a request without them is
		// one for this subject alone.
		names := []string{req.Subject}
		for _, name := range req.Names {
			if !privacy.ValidSubjectSelector(name) {
				return 0, nil, errStatus(http.StatusBadRequest, "each name must identify a specific person or principal")
			}
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		for _, name := range names {
			if err := a.requireErasureLeavesAnAdministrator(ctx, tenantID, name); err != nil {
				return 0, nil, err
			}
		}
		release, admitted := a.privacyErasures.admit(tenantID, idempotencyKey)
		if !admitted {
			return 0, nil, errPrivacyErasureBusy
		}
		defer release()
		// C0116: a new erasure runs only over the records its caller
		// reviewed. The check runs after recovery, so a retry of an erasure
		// that already ran is not measured against the records it erased. It
		// covers every name, so only the first erasure makes it.
		reviewed := func(reviewCtx context.Context) error {
			if req.ReviewedFingerprint == "" {
				return errStatus(http.StatusBadRequest, errPrivacyErasureNotReviewed)
			}
			// A request without names erases one name, so it matches only a review of one.
			asked := req
			if asked.Names == nil {
				asked.Names = []string{}
			}
			review, err := a.reviewPrivacySubjectErasure(reviewCtx, tenantID, asked)
			if err != nil {
				return err
			}
			if !privacyReviewMatches(review, req.ReviewedFingerprint) {
				return errStatus(http.StatusConflict, errPrivacyErasureChanged)
			}
			return nil
		}
		if err := a.decideErasure(ctx, tenantID, idempotencyKey, req, names, reviewed); err != nil {
			// Nothing was erased, so the same key sends the request again after the approval.
			return 0, nil, orchestrator.RefusedInput(err)
		}
		// The record of the erasure names the person only by the pseudonym, whichever of
		// their names the reason uses.
		reason := req.Reason
		for _, name := range names {
			reason, _ = events.PseudonymizeTextForSubject(reason, tenantID, name)
		}
		var response privacySubjectErasureResponse
		for i, name := range names {
			key, check := idempotencyKey, reviewed
			if i > 0 {
				key, check = idempotencyKey+"/name/"+strconv.Itoa(i), func(context.Context) error { return nil }
			}
			erasure, err := a.orch.ErasePrivacySubjectReviewed(ctx, tenantID, name, reason, key, binding, check)
			if err != nil {
				return 0, nil, err
			}
			if i == 0 {
				response = toPrivacySubjectErasureResponse(erasure)
				continue
			}
			response.AlsoErased = append(response.AlsoErased, erasure.SubjectRef)
			counts := maps.Clone(response.Counts)
			for category, n := range erasure.Counts {
				counts[category] += n
			}
			response.Counts = counts
		}
		return http.StatusCreated, response, nil
	})
}

// privacySubjectErasureRequestBinding prevents one raw Idempotency-Key from
// replaying a successful erasure for another caller, route, subject, or reason.
// Only the non-secret digest is persisted; the canonical bytes are wiped.
func privacySubjectErasureRequestBinding(r *http.Request, command privacySubjectErasureRequest) (string, error) {
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		return "", err
	}
	escapedPath := ""
	if r.URL != nil {
		escapedPath = r.URL.EscapedPath()
	}
	material, err := json.Marshal(struct {
		Domain      string                       `json:"domain"`
		Principal   string                       `json:"principal"`
		Method      string                       `json:"method"`
		EscapedPath string                       `json:"escaped_path"`
		Command     privacySubjectErasureRequest `json:"command"`
	}{
		Domain:      "trstctl.privacy-subject-erasure-command.v1",
		Principal:   principal,
		Method:      r.Method,
		EscapedPath: escapedPath,
		Command:     command,
	})
	if err != nil {
		return "", err
	}
	defer secret.Wipe(material)
	return crypto.SHA256Hex(material), nil
}

//trstctl:mutation
func (a *API) enforcePrivacyRetention(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		policy, err := privacy.ResolveRetentionPolicy(ctx, a.privacyRetentionSource, tenantID, a.privacyRetentionPolicy)
		if err != nil {
			return 0, nil, err
		}
		run, err := a.orch.EnforcePrivacyRetention(ctx, tenantID, policy, time.Now().UTC())
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toPrivacyRetentionRunResponse(run), nil
	})
}

//trstctl:mutation
func (a *API) attestPrivacyArchiveErasure(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req privacyArchiveErasureAttestationRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.Subject = strings.TrimSpace(req.Subject)
		req.ArtifactType = strings.TrimSpace(req.ArtifactType)
		req.Action = strings.TrimSpace(req.Action)
		if req.Subject == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "subject is required")
		}
		if req.ArtifactType != "backup" && req.ArtifactType != "signed_audit_archive" {
			return 0, nil, errStatus(http.StatusBadRequest, "artifact_type must be backup or signed_audit_archive")
		}
		if req.Action != "deleted" && req.Action != "legal_hold" && req.Action != "cryptographic_shred" {
			return 0, nil, errStatus(http.StatusBadRequest, "action must be deleted, legal_hold, or cryptographic_shred")
		}
		att, err := a.orch.AttestPrivacyArchiveErasure(ctx, tenantID, req.Subject, store.PrivacyArchiveErasureAttestation{
			ArtifactType: req.ArtifactType,
			ArtifactURI:  req.ArtifactURI,
			Action:       req.Action,
			Reason:       req.Reason,
			EvidenceRefs: req.EvidenceRefs,
			HeldUntil:    req.HeldUntil,
		})
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toPrivacyArchiveErasureAttestationResponse(att), nil
	})
}

func (a *API) listPrivacySubjectErasures(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	after := ""
	if c := r.URL.Query().Get("cursor"); c != "" {
		after, err = decodeStringCursor(c)
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
			return
		}
	}
	erasures, err := a.store.ListPrivacySubjectErasuresPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]privacySubjectErasureResponse, 0, len(erasures))
	for _, erasure := range erasures {
		items = append(items, toPrivacySubjectErasureResponse(erasure))
	}
	next := ""
	if len(erasures) == limit {
		next = encodeStringCursor(erasures[len(erasures)-1].SubjectRef)
	}
	a.writeJSON(w, http.StatusOK, privacySubjectErasureListResponse{Items: items, NextCursor: next})
}

func (a *API) listPrivacyRetentionRuns(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	after := ""
	if c := r.URL.Query().Get("cursor"); c != "" {
		after, err = decodeStringCursor(c)
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
			return
		}
	}
	runs, err := a.store.ListPrivacyRetentionRunsPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]privacyRetentionRunResponse, 0, len(runs))
	for _, run := range runs {
		items = append(items, toPrivacyRetentionRunResponse(run))
	}
	next := ""
	if len(runs) == limit {
		next = encodeStringCursor(runs[len(runs)-1].RunID)
	}
	a.writeJSON(w, http.StatusOK, privacyRetentionRunListResponse{Items: items, NextCursor: next})
}

func (a *API) listPrivacyArchiveErasureAttestations(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	after := ""
	if c := r.URL.Query().Get("cursor"); c != "" {
		after, err = decodeStringCursor(c)
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
			return
		}
	}
	subjectRef := strings.TrimSpace(r.URL.Query().Get("subject_ref"))
	atts, err := a.store.ListPrivacyArchiveErasureAttestationsPage(r.Context(), tenantID, subjectRef, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]privacyArchiveErasureAttestationResponse, 0, len(atts))
	for _, att := range atts {
		items = append(items, toPrivacyArchiveErasureAttestationResponse(att))
	}
	next := ""
	if len(atts) == limit {
		next = encodeStringCursor(atts[len(atts)-1].AttestationID)
	}
	a.writeJSON(w, http.StatusOK, privacyArchiveErasureAttestationListResponse{Items: items, NextCursor: next})
}

// exportPrivacySubject answers a data-subject access/portability request
// (PRIVACY-004): it collects every record tied to the named subject across the
// privacy catalog (owners, identities, certificates, SSH keys, attestations, tenant
// members, API tokens, dual-control approvals) for the caller's tenant only (AN-1,
// under RLS). It is a READ — no state changes, so it carries no Idempotency-Key — and
// it returns no secret material (API-token hashes are never included). It is the
// inverse of the existing subject erasure: erase removes the subject's data, export
// discloses it.
func (a *API) exportPrivacySubject(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req privacySubjectExportRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	req.Subject = strings.TrimSpace(req.Subject)
	if !privacy.ValidSubjectSelector(req.Subject) {
		a.writeError(w, errStatus(http.StatusBadRequest, "subject must identify a specific person or principal"))
		return
	}
	person, names, err := a.resolvePrivacyPerson(r.Context(), tenantID, req.Subject, nil)
	if err != nil {
		a.writeError(w, err)
		return
	}
	export, err := a.exportPrivacyPerson(r.Context(), tenantID, names)
	if err != nil {
		a.writeError(w, err)
		return
	}
	caller := ""
	if principal, ok := r.Context().Value(principalCtxKey).(authz.Principal); ok {
		caller = principal.Subject
		export = limitPrivacyExportToPrincipal(principal, authz.Scope{TenantID: tenantID}, export)
	}
	// The disclosure is recorded before it is returned (C0060). The event holds
	// the caller, the tenant-bound subject reference and counts, never the raw
	// subject or any exported value.
	if err := a.auditPrivacySubjectExport(r.Context(), tenantID, caller, export); err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, privacySubjectExportResponse{PrivacySubjectExport: emptyListsInPrivacyExport(export), Person: person})
}

// emptyListsInPrivacyExport turns every record list the subject has no rows
// in into an empty array: the document types them as non-nullable arrays, and
// a client iterating the export should not meet null.
func emptyListsInPrivacyExport(e store.PrivacySubjectExport) store.PrivacySubjectExport {
	if e.Owners == nil {
		e.Owners = []store.PrivacyOwnerRecord{}
	}
	if e.Identities == nil {
		e.Identities = []store.PrivacyIdentityRecord{}
	}
	if e.Certificates == nil {
		e.Certificates = []store.PrivacyCertificateRecord{}
	}
	if e.SSHKeys == nil {
		e.SSHKeys = []store.PrivacySSHKeyRecord{}
	}
	if e.Attestations == nil {
		e.Attestations = []store.PrivacyAttestationRecord{}
	}
	if e.Members == nil {
		e.Members = []store.PrivacyMemberRecord{}
	}
	if e.Tokens == nil {
		e.Tokens = []store.PrivacyTokenRecord{}
	}
	if e.Approvals == nil {
		e.Approvals = []store.PrivacyApprovalRecord{}
	}
	if e.ReadModels == nil {
		e.ReadModels = []store.PrivacyReadModelRecord{}
	}
	return e
}

// auditPrivacySubjectExport appends privacy.subject.exported for one export.
func (a *API) auditPrivacySubjectExport(ctx context.Context, tenantID, caller string, export store.PrivacySubjectExport) error {
	if a.log == nil {
		return errStatus(http.StatusServiceUnavailable, "privacy export audit is not configured")
	}
	records := len(export.Owners) + len(export.Identities) + len(export.Certificates) + len(export.SSHKeys) +
		len(export.Attestations) + len(export.Members) + len(export.Tokens) + len(export.Approvals) + len(export.ReadModels)
	payload, err := json.Marshal(struct {
		Caller     string   `json:"caller"`
		SubjectRef string   `json:"subject_ref"`
		Records    int      `json:"records"`
		Truncated  []string `json:"truncated,omitempty"`
	}{caller, export.SubjectRef, records, export.Truncated})
	if err != nil {
		return err
	}
	_, err = a.log.Append(ctx, events.Event{Type: "privacy.subject.exported", TenantID: tenantID, Data: payload})
	return err
}

// limitPrivacyExportToPrincipal withholds the categories whose own routes need
// a permission privacy:read does not carry, so a read-only viewer or an MCP
// token cannot read approval requests (approvals:review) or lease records
// (secrets:read) through a subject export (C0060). Counts follow what is kept.
func limitPrivacyExportToPrincipal(p authz.Principal, scope authz.Scope, export store.PrivacySubjectExport) store.PrivacySubjectExport {
	canReview := p.Can(authz.ApprovalsReview, scope)
	canReadSecrets := p.Can(authz.SecretsRead, scope)
	if canReview && canReadSecrets {
		return export
	}
	if !canReview {
		export.Approvals = nil
	}
	kept := make([]store.PrivacyReadModelRecord, 0, len(export.ReadModels))
	for _, rec := range export.ReadModels {
		switch rec.Table {
		case "operation_approval_requests", "operation_approval_decisions", "access_change_requests", "access_change_request_decisions":
			if !canReview {
				continue
			}
		case "dynamic_secret_leases":
			if !canReadSecrets {
				continue
			}
		}
		kept = append(kept, rec)
	}
	export.ReadModels = kept
	counts := map[string]int{}
	for k, v := range export.Counts {
		counts[k] = v
	}
	counts["approvals"] = len(export.Approvals)
	counts["read_models"] = len(kept)
	for _, table := range []string{"operation_approval_requests", "operation_approval_decisions", "access_change_requests", "access_change_request_decisions", "dynamic_secret_leases"} {
		delete(counts, table)
	}
	for _, rec := range kept {
		switch rec.Table {
		case "operation_approval_requests", "operation_approval_decisions", "access_change_requests", "access_change_request_decisions", "dynamic_secret_leases":
			counts[rec.Table]++
		}
	}
	export.Counts = counts
	return export
}

func (a *API) getPrivacyCatalog(w http.ResponseWriter, r *http.Request) {
	a.writeJSON(w, http.StatusOK, privacyCatalogResponse{Items: privacy.Catalog()})
}

func encodeStringCursor(value string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(value))
}

func decodeStringCursor(cursor string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", errors.New("empty cursor")
	}
	return string(b), nil
}

// decideErasure records, and where a second person decides first asks for, one erasure. It
// asks only for a request that its review still matches.
func (a *API) decideErasure(ctx context.Context, tenantID, command string, req privacySubjectErasureRequest, names []string, reviewed func(context.Context) error) error {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if a.governsChanges() {
		if err := reviewed(ctx); err != nil {
			return err
		}
	}
	// Each name stands alone as a line, so that the erasure rewrites it in this record too.
	statement := append([]string{"Records and history that hold these names are rewritten. This cannot be undone."}, names...)
	return a.decideGovernanceChange(ctx, tenantID, principal.Subject, command, governedChange{
		Change: "privacy.erase", ResourceKind: "privacy_subject", Action: "erase",
		ResourceID: privacy.SubjectRef(tenantID, req.Subject), Name: req.Subject, From: req.ReviewedFingerprint, Reason: req.Reason,
		Statement: statement,
	})
}
