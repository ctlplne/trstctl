// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var (
	ErrSSHWorkflowUnavailable = errors.New("api: ssh workflow is not enabled")
	ErrSSHWorkflowInvalid     = errors.New("api: invalid ssh workflow request")
	ErrSSHWorkflowRejected    = errors.New("api: ssh workflow rejected")
	ErrSSHWorkflowNotFound    = errors.New("api: ssh workflow record not found")
)

// SSHWorkflowService is the tenant-scoped product surface that stitches the SSH
// journey together: discovery creates source/run records, this service records
// rollout evidence, issues attestation-gated SSH certs, publishes KRL revocation
// status, and records host retirement.
type SSHWorkflowService interface {
	SSHStatus(ctx context.Context, tenantID string) (SSHStatus, error)
	RecordSSHTrustRollout(ctx context.Context, tenantID, idempotencyKey string, req SSHTrustRolloutRequest) (SSHTrustRollout, error)
	PreviewSSHCertificate(ctx context.Context, tenantID string, req SSHCertificateRequest) (SSHCertificatePreview, error)
	IssueSSHCertificate(ctx context.Context, tenantID, idempotencyKey string, req SSHCertificateRequest) (SSHCertificate, error)
	PreviewAttestedSSHUserCert(ctx context.Context, tenantID string, req SSHAttestedUserCertRequest) (SSHAttestedUserCertPreview, error)
	IssueAttestedSSHUserCert(ctx context.Context, tenantID, idempotencyKey string, req SSHAttestedUserCertRequest) (SSHAttestedUserCert, error)
	RevokeSSHCertificate(ctx context.Context, tenantID, idempotencyKey string, req SSHRevokeCertificateRequest) (SSHStatus, error)
	RetireSSHHost(ctx context.Context, tenantID, idempotencyKey string, req SSHHostRetireRequest) (SSHHostRetirement, error)
	AdoptSSHKRL(ctx context.Context, tenantID, idempotencyKey string, input SSHKRLAdoptionInput) (SSHKRLAdoption, error)
	SSHKRLFleet(ctx context.Context, tenantID string) (SSHKRLFleet, error)
	// SSHKRLAdoptions, SSHKRLAdoptionRecord and ResetSSHKRLAdoption back the
	// signed reset of one adopted list (C0463).
	SSHKRLAdoptions(ctx context.Context, tenantID string) (SSHKRLAdoptionList, error)
	SSHKRLAdoptionRecord(ctx context.Context, tenantID, adoptionID string) (SSHKRLAdoptionRecord, error)
	ResetSSHKRLAdoption(ctx context.Context, tenantID, idempotencyKey string, input SSHKRLResetInput) (SSHKRLReset, error)
	// SSHRevocationAdoption backs the operations ledger's SSH revocations
	// (A245-L1).
	SSHRevocationAdoption(ctx context.Context, tenantID string, eventIDs []string) (SSHRevocationAdoption, error)
}

// WithSSHWorkflow wires the served SSH-at-scale workflow API. Without it, routes
// fail closed with 503.
func WithSSHWorkflow(svc SSHWorkflowService) Option {
	return func(c *config) { c.sshWorkflow = svc }
}

type SSHStatus struct {
	HostPrincipalsConfigured bool   `json:"host_principals_configured"`
	UserPrincipalsConfigured bool   `json:"user_principals_configured"`
	Served                   bool   `json:"served"`
	TenantID                 string `json:"tenant_id"`
	// HostPrincipals and UserPrincipals are the names a certificate may carry.
	// Only a caller who may issue certificates is told them.
	HostPrincipals []string `json:"host_principals,omitempty"`
	UserPrincipals []string `json:"user_principals,omitempty"`
	AuthorityKey   string   `json:"authority_key,omitempty"`
	KRLVersion     uint64   `json:"krl_version"`
	RevokedCount   int      `json:"revoked_count"`
	Attestors      []string `json:"attestors,omitempty"`
	// Reach is set only in the answer to a revocation: which hosts hold the
	// list that carries it.
	Reach *SSHRevocationReach `json:"revocation_reach,omitempty"`
}

// SSHRevocationReach says where a revocation is enforced. A host refuses a
// revoked SSH certificate only once it holds the revocation list that names
// it; trstctl ends the certificate here at once, but the hosts load the list
// on their own. Hosts are the enrolled host agents that report their list.
type SSHRevocationReach struct {
	ListVersion uint64 `json:"list_version"`
	// HostsWithList counts the hosts whose list is the served one.
	HostsWithList int `json:"hosts_with_list"`
	// HostsWithoutList names the hosts that do not have it yet, at most 50.
	HostsWithoutList []string `json:"hosts_without_list"`
	// NoAgentKeepsList is true when no host agent reports a list: every host
	// has to fetch it itself.
	NoAgentKeepsList bool `json:"no_agent_keeps_list"`
	// FetchCommand fetches the list on a host that does not have it.
	FetchCommand string `json:"fetch_command,omitempty"`
}

type SSHTrustRolloutRequest struct {
	SourceID               string   `json:"source_id"`
	TargetHosts            []string `json:"target_hosts"`
	CandidateCAFingerprint string   `json:"candidate_ca_fingerprint"`
	ReloadCommand          string   `json:"reload_command"`
	HealthCommand          string   `json:"health_command"`
	RollbackPlan           string   `json:"rollback_plan"`
	Status                 string   `json:"status"`
	Confirmed              bool     `json:"confirmed"`
}

type SSHTrustRollout struct {
	ID                     string    `json:"id"`
	TenantID               string    `json:"tenant_id"`
	SourceID               string    `json:"source_id"`
	TargetHosts            []string  `json:"target_hosts"`
	CandidateCAFingerprint string    `json:"candidate_ca_fingerprint"`
	ReloadCommand          string    `json:"reload_command"`
	HealthCommand          string    `json:"health_command"`
	RollbackPlan           string    `json:"rollback_plan"`
	Status                 string    `json:"status"`
	Confirmed              bool      `json:"confirmed"`
	RecordedAt             time.Time `json:"recorded_at"`
}

type SSHAttestedUserCertRequest struct {
	Method          string   `json:"method"`
	Payload         []byte   `json:"-"`
	PublicKey       string   `json:"public_key"`
	KeyID           string   `json:"key_id,omitempty"`
	TTLSeconds      int64    `json:"ttl_seconds,omitempty"`
	Approver        string   `json:"approver"`
	Principals      []string `json:"principals,omitempty"`
	SourceAddresses []string `json:"source_addresses,omitempty"`
	ForceCommand    string   `json:"force_command,omitempty"`
}

// sshAttestedUserCertJSON keeps bearer proof bytes in wipeable buffers at the
// HTTP boundary. PublicKey is public OpenSSH material; the matching private key
// never enters this process.
type sshAttestedUserCertJSON struct {
	Method          string          `json:"method"`
	PayloadBase64   secretJSONBytes `json:"payload_base64"`
	PublicKey       string          `json:"public_key"`
	KeyID           string          `json:"key_id,omitempty"`
	TTLSeconds      int64           `json:"ttl_seconds,omitempty"`
	Approver        string          `json:"approver"`
	Principals      []string        `json:"principals,omitempty"`
	SourceAddresses []string        `json:"source_addresses,omitempty"`
	ForceCommand    string          `json:"force_command,omitempty"`
}

func (r *sshAttestedUserCertJSON) wipeSecrets() {
	r.PayloadBase64.wipe()
	r.PayloadBase64 = nil
}

func sshAttestedUserCertRequestFromJSON(req sshAttestedUserCertJSON) (SSHAttestedUserCertRequest, error) {
	defer req.PayloadBase64.wipe()
	payload := make([]byte, base64.StdEncoding.DecodedLen(len(req.PayloadBase64)))
	n, err := base64.StdEncoding.Decode(payload, req.PayloadBase64)
	if err != nil || n == 0 {
		secret.Wipe(payload)
		return SSHAttestedUserCertRequest{}, errStatus(http.StatusBadRequest, "payload_base64 must be non-empty standard base64")
	}
	return SSHAttestedUserCertRequest{
		Method: strings.TrimSpace(req.Method), Payload: payload[:n], PublicKey: req.PublicKey,
		KeyID: req.KeyID, TTLSeconds: req.TTLSeconds, Approver: req.Approver,
		Principals: append([]string(nil), req.Principals...), SourceAddresses: append([]string(nil), req.SourceAddresses...),
		ForceCommand: req.ForceCommand,
	}, nil
}

// SSHAttestedUserCertPreview is the exact, effect-free F45 plan. Proof
// verification remains execution-only because a verifier may consume one-time
// evidence or emit audit records.
type SSHAttestedUserCertPreview struct {
	Capability               string   `json:"capability"`
	Ready                    bool     `json:"ready"`
	EffectFree               bool     `json:"effect_free"`
	Method                   string   `json:"method"`
	SupportedMethods         []string `json:"supported_methods"`
	KeyID                    string   `json:"key_id"`
	Approver                 string   `json:"approver"`
	Principals               []string `json:"principals"`
	SourceAddresses          []string `json:"source_addresses"`
	ForceCommand             string   `json:"force_command"`
	RequestedTTLSeconds      int64    `json:"requested_ttl_seconds"`
	EffectiveTTLSeconds      int64    `json:"effective_ttl_seconds"`
	TTLDefaulted             bool     `json:"ttl_defaulted"`
	TTLClamped               bool     `json:"ttl_clamped"`
	PublicKeyType            string   `json:"public_key_type"`
	PublicKeyFingerprint     string   `json:"public_key_fingerprint"`
	AuthorityFingerprint     string   `json:"authority_fingerprint"`
	RequiredPermission       string   `json:"required_permission"`
	AttestationVerification  string   `json:"attestation_verification"`
	PayloadSHA256            string   `json:"payload_sha256"`
	PreviewWrites            []string `json:"preview_writes"`
	PreviewExternalEffects   []string `json:"preview_external_effects"`
	PreviewSignerCalls       []string `json:"preview_signer_calls"`
	ExecutionWrites          []string `json:"execution_writes"`
	ExecutionExternalEffects []string `json:"execution_external_effects"`
	ExecutionSignerCalls     []string `json:"execution_signer_calls"`
	Blockers                 []string `json:"blockers"`
	RecoverySteps            []string `json:"recovery_steps"`
	DataHandling             []string `json:"data_handling"`
}

type SSHAttestedUserCert struct {
	Certificate     string             `json:"certificate"`
	Serial          uint64             `json:"serial"`
	KeyID           string             `json:"key_id"`
	Subject         string             `json:"subject"`
	Principals      []string           `json:"principals"`
	ValidBefore     string             `json:"valid_before"`
	Approver        string             `json:"approver"`
	SourceAddresses []string           `json:"source_addresses,omitempty"`
	ForceCommand    string             `json:"force_command,omitempty"`
	Attestation     attest.Attestation `json:"attestation"`
}

// SSHCertificateRequest asks the tenant SSH CA for a host or user certificate.
// PublicKey is public material in OpenSSH authorized_keys form; a private key is
// never accepted by this API.
type SSHCertificateRequest struct {
	CertificateType string            `json:"certificate_type"`
	PublicKey       string            `json:"public_key"`
	KeyID           string            `json:"key_id"`
	Principals      []string          `json:"principals"`
	TTLSeconds      int64             `json:"ttl_seconds,omitempty"`
	CriticalOptions map[string]string `json:"critical_options,omitempty"`
	Extensions      map[string]string `json:"extensions,omitempty"`
}

// SSHCertificatePreview is the normalized, effect-free plan used by the UI and
// CLI before issuance. It explicitly separates what preview did from what a
// later issuance will do so an operator never has to infer side effects.
type SSHCertificatePreview struct {
	Capability              string            `json:"capability"`
	Ready                   bool              `json:"ready"`
	EffectFree              bool              `json:"effect_free"`
	CertificateType         string            `json:"certificate_type"`
	KeyID                   string            `json:"key_id"`
	Principals              []string          `json:"principals"`
	RequestedTTLSeconds     int64             `json:"requested_ttl_seconds"`
	EffectiveTTLSeconds     int64             `json:"effective_ttl_seconds"`
	TTLDefaulted            bool              `json:"ttl_defaulted"`
	TTLClamped              bool              `json:"ttl_clamped"`
	PublicKeyType           string            `json:"public_key_type"`
	PublicKeyFingerprint    string            `json:"public_key_fingerprint"`
	AuthorityFingerprint    string            `json:"authority_fingerprint"`
	CriticalOptions         map[string]string `json:"critical_options"`
	Extensions              map[string]string `json:"extensions"`
	PreviewWrites           []string          `json:"preview_writes"`
	PreviewExternalEffects  []string          `json:"preview_external_effects"`
	PreviewSignerCalls      []string          `json:"preview_signer_calls"`
	IssuanceWrites          []string          `json:"issuance_writes"`
	IssuanceExternalEffects []string          `json:"issuance_external_effects"`
	IssuanceSignerCalls     []string          `json:"issuance_signer_calls"`
	Blockers                []string          `json:"blockers"`
	RecoverySteps           []string          `json:"recovery_steps"`
	SecretDataHandling      []string          `json:"secret_data_handling"`
}

// SSHCertificate is public certificate material returned after one signer call.
type SSHCertificate struct {
	Certificate          string            `json:"certificate"`
	CertificateType      string            `json:"certificate_type"`
	Serial               uint64            `json:"serial"`
	KeyID                string            `json:"key_id"`
	Principals           []string          `json:"principals"`
	ValidBefore          string            `json:"valid_before"`
	CriticalOptions      map[string]string `json:"critical_options"`
	Extensions           map[string]string `json:"extensions"`
	AuthorityFingerprint string            `json:"authority_fingerprint"`
	KRLVersion           uint64            `json:"krl_version"`
}

type SSHRevokeCertificateRequest struct {
	Serial uint64 `json:"serial,omitempty"`
	KeyID  string `json:"key_id,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// MaxSSHKRLAdoptionBytes bounds the predecessor KRL an adoption reads.
const MaxSSHKRLAdoptionBytes = 4 << 20

// SSHKRLAdoption reports a predecessor control plane's KRL carried into this
// one (A110): what it revoked, now revoked here under the same CA scope, and
// this list's version, which has moved past the predecessor's.
type SSHKRLAdoption struct {
	// Status is "adopted", or "pending_approval" when a second admin must
	// approve first: nothing is recorded and ApprovalRequestID names the
	// request to approve and then send back (C0463).
	Status             string                `json:"status"`
	PredecessorSHA256  string                `json:"predecessor_sha256"`
	PredecessorVersion uint64                `json:"predecessor_version"`
	Parts              int                   `json:"parts"`
	AlreadyCarried     bool                  `json:"already_carried"`
	Carried            SSHKRLAdoptionCarried `json:"carried"`
	// SoleOperator marks an adoption one operator made alone, on a typed
	// confirmation, in a tenant with no second admin.
	SoleOperator         bool      `json:"sole_operator"`
	ApprovalRequestID    string    `json:"approval_request_id,omitempty"`
	ApprovalIntentDigest string    `json:"approval_intent_digest,omitempty"`
	RequiredApprovals    int       `json:"required_approvals,omitempty"`
	ApprovalCount        int       `json:"approval_count,omitempty"`
	KRL                  SSHStatus `json:"krl"`
}

// SSH KRL adoption states.
const (
	SSHKRLAdoptionAdopted         = "adopted"
	SSHKRLAdoptionPendingApproval = "pending_approval"
	// SSHKRLAdoptionReset marks an adopted list a signed reset took out again.
	SSHKRLAdoptionReset = "reset"
)

// SSHKRLAdoptionRecord is one predecessor list this tenant adopted. Its
// release list is an OpenSSH binary KRL holding exactly what the adoption
// added; a reset signs that list's SHA-256.
type SSHKRLAdoptionRecord struct {
	ID                 string `json:"id"` // SHA-256 of the adopted list
	Status             string `json:"status"`
	PredecessorVersion uint64 `json:"predecessor_version"`
	Entries            int    `json:"entries"`
	ReleaseSHA256      string `json:"release_sha256"`
	// Release is the release list, base64. Only a single-record read carries it.
	Release       string     `json:"release,omitempty"`
	ResetBy       string     `json:"reset_by,omitempty"`
	ResetNotAfter *time.Time `json:"reset_not_after,omitempty"`
}

// SSHKRLAdoptionList lists a tenant's adoptions.
type SSHKRLAdoptionList struct {
	Items []SSHKRLAdoptionRecord `json:"items"`
	// ResetKeysConfigured reports whether this control plane pins any reset
	// key. Without one it accepts no reset.
	ResetKeysConfigured bool `json:"reset_keys_configured"`
}

// SSHKRLResetRequest carries a signed reset.
type SSHKRLResetRequest struct {
	// Reset is the base64 signature `trstctl-agent --ssh-krl-reset-sign` wrote.
	Reset string `json:"reset"`
}

// MaxSSHKRLResetBytes bounds a decoded reset.
const MaxSSHKRLResetBytes = 512

// SSHKRLResetInput is one reset call.
type SSHKRLResetInput struct {
	AdoptionID string
	Reset      []byte
	Requester  string
}

// SSHKRLReset reports an accepted reset: the adopted list is out of the
// served KRL, and hosts that pin the signing key take the narrower list until
// ResetNotAfter.
type SSHKRLReset struct {
	AdoptionID    string    `json:"adoption_id"`
	ReleaseSHA256 string    `json:"release_sha256"`
	ResetBy       string    `json:"reset_by"`
	ResetNotAfter time.Time `json:"reset_not_after"`
	KRL           SSHStatus `json:"krl"`
}

// SSHKRLAdoptionInput is one adoption call: the predecessor's binary KRL, who
// sent it, and either the approved request (a tenant with two or more admins)
// or the list's SHA-256 repeated as a confirmation (a tenant with one).
type SSHKRLAdoptionInput struct {
	KRL               []byte
	Requester         string
	ApprovalRequestID string
	ConfirmSHA256     string
}

// SSHKRLAdoptionCarried counts what an adopted list revokes.
type SSHKRLAdoptionCarried struct {
	SerialRanges int `json:"serial_ranges"`
	KeyIDs       int `json:"key_ids"`
	Keys         int `json:"keys"`
	KeyHashes    int `json:"key_hashes"`
	// ScopedToCA counts the serial ranges and key IDs the predecessor revoked
	// under one named CA; they stay under that CA here (C0463).
	ScopedToCA int `json:"scoped_to_ca"`
}

// SSHRevocationAdoption is where SSH revocations stand in the served KRL and
// on the hosts (A245-L1). ListedIn maps a revocation's event ID to the KRL
// version that first listed it; a revocation the served list does not reach
// yet is absent. HostInstalledVersions holds the KRL version each reporting
// host agent says its sshd enforces.
type SSHRevocationAdoption struct {
	ListedIn              map[string]uint64
	HostInstalledVersions []uint64
}

// SSHKRLFleet is the served KRL beside what each reporting host's sshd
// enforces (A109), from the signed receipts enrolled host agents put on their
// heartbeats.
type SSHKRLFleet struct {
	TenantID          string             `json:"tenant_id"`
	Served            SSHKRLServed       `json:"served"`
	Summary           SSHKRLFleetSummary `json:"summary"`
	Hosts             []SSHKRLHost       `json:"hosts"`
	StaleAfterSeconds int64              `json:"stale_after_seconds"`
}

// SSHKRLServed is the list this control plane serves at /ssh/krl now.
type SSHKRLServed struct {
	KRLVersion   uint64 `json:"krl_version"`
	SHA256       string `json:"sha256"`
	RevokedCount int    `json:"revoked_count"`
}

// SSHKRLFleetSummary counts reporting hosts by state.
type SSHKRLFleetSummary struct {
	Hosts    int `json:"hosts"`
	Current  int `json:"current"`
	Behind   int `json:"behind"`
	Refusing int `json:"refusing"`
	Failing  int `json:"failing"`
	Stale    int `json:"stale"`
}

// SSH KRL host states: current enforces the served list; behind enforces an
// older list it has not replaced yet; refusing keeps its list because the
// served one is not newer or would drop revocations; failing could not fetch
// or apply; stale has not reported or checked within the expected window.
const (
	SSHKRLHostCurrent  = "current"
	SSHKRLHostBehind   = "behind"
	SSHKRLHostRefusing = "refusing"
	SSHKRLHostFailing  = "failing"
	SSHKRLHostStale    = "stale"
)

// SSHKRLHost is one host agent's newest receipt and its state against the
// served list. Installed* were read back from the host's RevokedKeys file.
type SSHKRLHost struct {
	AgentID           string         `json:"agent_id"`
	Agent             string         `json:"agent"`
	State             string         `json:"state"`
	Outcome           string         `json:"outcome"`
	InstalledVersion  uint64         `json:"installed_version"`
	InstalledSHA256   string         `json:"installed_sha256"`
	FetchedVersion    uint64         `json:"fetched_version,omitempty"`
	FetchedSHA256     string         `json:"fetched_sha256,omitempty"`
	Dropped           *SSHKRLDropped `json:"dropped,omitempty"`
	CheckedAt         time.Time      `json:"checked_at"`
	InstalledAt       *time.Time     `json:"installed_at,omitempty"`
	PollEverySeconds  int64          `json:"poll_every_seconds"`
	ReportedAt        time.Time      `json:"reported_at"`
	SignerFingerprint string         `json:"signer_fingerprint"`
}

// SSHKRLDropped counts what a refused served list would stop revoking.
type SSHKRLDropped struct {
	Serials   uint64 `json:"serials"`
	KeyIDs    int    `json:"key_ids"`
	Keys      int    `json:"keys"`
	KeyHashes int    `json:"key_hashes"`
}

type SSHHostRetireRequest struct {
	Host       string `json:"host"`
	SourceID   string `json:"source_id,omitempty"`
	RunID      string `json:"run_id,omitempty"`
	IdentityID string `json:"identity_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type SSHHostRetirement struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	Host       string    `json:"host"`
	SourceID   string    `json:"source_id,omitempty"`
	RunID      string    `json:"run_id,omitempty"`
	IdentityID string    `json:"identity_id,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Status     string    `json:"status"`
	RecordedAt time.Time `json:"recorded_at"`
}

func (a *API) getSSHStatus(w http.ResponseWriter, r *http.Request) {
	if a.sshWorkflow == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "ssh workflow is not enabled"))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	status, err := a.sshWorkflow.SSHStatus(r.Context(), tenantID)
	if err != nil {
		if a.writeSSHWorkflowError(w, err) {
			return
		}
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, sshStatusFor(r.Context(), tenantID, status))
}

// sshStatusFor leaves the names that a certificate may carry to callers who may issue one.
func sshStatusFor(ctx context.Context, tenantID string, status SSHStatus) SSHStatus {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if !principal.Can(authz.CertsAttest, authz.Scope{TenantID: tenantID}) {
		status.HostPrincipals, status.UserPrincipals = nil, nil
	}
	return status
}

func (a *API) previewSSHCertificate(w http.ResponseWriter, r *http.Request) {
	if a.sshWorkflow == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "ssh workflow is not enabled"))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	var req SSHCertificateRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	if err := CheckSSHUserRules(r.Context(), a.sshUserRules, req); err != nil {
		a.writeError(w, err)
		return
	}
	preview, err := a.sshWorkflow.PreviewSSHCertificate(r.Context(), tenantID, req)
	if err != nil {
		if a.writeSSHWorkflowError(w, err) {
			return
		}
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, preview)
}

//trstctl:mutation
func (a *API) issueSSHCertificate(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.sshWorkflow == nil {
			return 0, nil, ErrSSHWorkflowUnavailable
		}
		var req SSHCertificateRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if err := CheckSSHUserRules(ctx, a.sshUserRules, req); err != nil {
			return 0, nil, err
		}
		out, err := a.sshWorkflow.IssueSSHCertificate(ctx, tenantID, idempotencyKey, req)
		return http.StatusCreated, out, err
	})
}

//trstctl:mutation
func (a *API) recordSSHTrustRollout(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.sshWorkflow == nil {
			return 0, nil, ErrSSHWorkflowUnavailable
		}
		var req SSHTrustRolloutRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		out, err := a.sshWorkflow.RecordSSHTrustRollout(ctx, tenantID, idempotencyKey, req)
		return http.StatusCreated, out, err
	})
}

// previewAttestedSSHUserCert reads tenant trust and normalizes the exact request
// without verifying proof, writing state, emitting audit evidence, or calling the
// signer. Verification remains part of the explicit mutation because proofs may
// be one-time credentials.
func (a *API) previewAttestedSSHUserCert(w http.ResponseWriter, r *http.Request) {
	if a.sshWorkflow == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "ssh workflow is not enabled"))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	var wire sshAttestedUserCertJSON
	defer wire.wipeSecrets()
	if err := decodeJSON(r, &wire); err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	req, err := sshAttestedUserCertRequestFromJSON(wire)
	if err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(req.Payload)
	preview, err := a.sshWorkflow.PreviewAttestedSSHUserCert(r.Context(), tenantID, req)
	if err != nil {
		if a.writeSSHWorkflowError(w, err) {
			return
		}
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, preview)
}

//trstctl:mutation
func (a *API) issueAttestedSSHUserCert(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.sshWorkflow == nil {
			return 0, nil, ErrSSHWorkflowUnavailable
		}
		var wire sshAttestedUserCertJSON
		defer wire.wipeSecrets()
		if err := decodeJSON(r, &wire); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req, err := sshAttestedUserCertRequestFromJSON(wire)
		if err != nil {
			return 0, nil, err
		}
		defer secret.Wipe(req.Payload)
		out, err := a.sshWorkflow.IssueAttestedSSHUserCert(ctx, tenantID, idempotencyKey, req)
		return http.StatusCreated, out, err
	})
}

//trstctl:mutation
func (a *API) revokeSSHCertificate(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.sshWorkflow == nil {
			return 0, nil, ErrSSHWorkflowUnavailable
		}
		var req SSHRevokeCertificateRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		out, err := a.sshWorkflow.RevokeSSHCertificate(ctx, tenantID, idempotencyKey, req)
		return http.StatusOK, sshStatusFor(ctx, tenantID, out), err
	})
}

// getSSHKRLFleet compares the served KRL with each reporting host's receipt.
func (a *API) getSSHKRLFleet(w http.ResponseWriter, r *http.Request) {
	if a.sshWorkflow == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "ssh workflow is not enabled"))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	fleet, err := a.sshWorkflow.SSHKRLFleet(r.Context(), tenantID)
	if err != nil {
		if a.writeSSHWorkflowError(w, err) {
			return
		}
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, fleet)
}

// adoptSSHKRL carries a predecessor control plane's binary KRL, sent as the
// request body, into this one.
//
//trstctl:mutation
func (a *API) adoptSSHKRL(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateWithBodyLimit(w, r, idempotencyKey, MaxSSHKRLAdoptionBytes, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.sshWorkflow == nil {
			return 0, nil, ErrSSHWorkflowUnavailable
		}
		krl, err := io.ReadAll(io.LimitReader(r.Body, MaxSSHKRLAdoptionBytes+1))
		if err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "cannot read the predecessor KRL")
		}
		if len(krl) == 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "send the predecessor's binary KRL as the request body")
		}
		if len(krl) > MaxSSHKRLAdoptionBytes {
			return 0, nil, errStatus(http.StatusRequestEntityTooLarge, "the predecessor KRL is larger than 4 MiB")
		}
		requester, err := requestPrincipalSubject(ctx)
		if err != nil {
			return 0, nil, err
		}
		out, err := a.sshWorkflow.AdoptSSHKRL(ctx, tenantID, idempotencyKey, SSHKRLAdoptionInput{
			KRL: krl, Requester: requester,
			ApprovalRequestID: r.URL.Query().Get("approval_request_id"),
			ConfirmSHA256:     r.URL.Query().Get("confirm_sha256"),
		})
		return http.StatusOK, out, err
	})
}

// listSSHKRLAdoptions lists the predecessor lists this tenant adopted.
func (a *API) listSSHKRLAdoptions(w http.ResponseWriter, r *http.Request) {
	a.readSSHKRLAdoption(w, r, func(tenantID string) (any, error) {
		return a.sshWorkflow.SSHKRLAdoptions(r.Context(), tenantID)
	})
}

// getSSHKRLAdoption reads one adoption with its release list.
func (a *API) getSSHKRLAdoption(w http.ResponseWriter, r *http.Request) {
	a.readSSHKRLAdoption(w, r, func(tenantID string) (any, error) {
		return a.sshWorkflow.SSHKRLAdoptionRecord(r.Context(), tenantID, r.PathValue("id"))
	})
}

func (a *API) readSSHKRLAdoption(w http.ResponseWriter, r *http.Request, read func(tenantID string) (any, error)) {
	if a.sshWorkflow == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "ssh workflow is not enabled"))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	out, err := read(tenantID)
	if err != nil {
		if a.writeSSHWorkflowError(w, err) {
			return
		}
		a.writeProblem(w, problem.New(http.StatusInternalServerError, "cannot read SSH KRL adoptions"))
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

// resetSSHKRLAdoption takes one adopted list out of the served KRL under a
// reset signed offline by a pinned key.
//
//trstctl:mutation
func (a *API) resetSSHKRLAdoption(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.sshWorkflow == nil {
			return 0, nil, ErrSSHWorkflowUnavailable
		}
		var req SSHKRLResetRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		reset, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Reset))
		if err != nil || len(reset) == 0 || len(reset) > MaxSSHKRLResetBytes {
			return 0, nil, errStatus(http.StatusBadRequest, "reset must be the base64 signed reset, at most 512 bytes decoded")
		}
		requester, err := requestPrincipalSubject(ctx)
		if err != nil {
			return 0, nil, err
		}
		out, err := a.sshWorkflow.ResetSSHKRLAdoption(ctx, tenantID, idempotencyKey, SSHKRLResetInput{
			AdoptionID: r.PathValue("id"), Reset: reset, Requester: requester,
		})
		return http.StatusOK, out, err
	})
}

//trstctl:mutation
func (a *API) retireSSHHost(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.sshWorkflow == nil {
			return 0, nil, ErrSSHWorkflowUnavailable
		}
		var req SSHHostRetireRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		out, err := a.sshWorkflow.RetireSSHHost(ctx, tenantID, idempotencyKey, req)
		return http.StatusOK, out, err
	})
}

func (a *API) writeSSHWorkflowError(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, ErrSSHWorkflowUnavailable):
		detail := strings.TrimPrefix(err.Error(), ErrSSHWorkflowUnavailable.Error()+": ")
		if detail == "" || detail == err.Error() {
			detail = "ssh workflow is temporarily unavailable"
		}
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, detail))
	case errors.Is(err, ErrSSHWorkflowInvalid):
		a.writeProblem(w, problem.New(http.StatusUnprocessableEntity, strings.TrimPrefix(err.Error(), ErrSSHWorkflowInvalid.Error()+": ")))
	case errors.Is(err, ErrSSHWorkflowNotFound):
		a.writeProblem(w, problem.New(http.StatusNotFound, strings.TrimPrefix(err.Error(), ErrSSHWorkflowNotFound.Error()+": ")))
	case errors.Is(err, ErrSSHWorkflowRejected):
		a.writeProblem(w, problem.New(http.StatusForbidden, strings.TrimPrefix(err.Error(), ErrSSHWorkflowRejected.Error()+": ")))
	default:
		return false
	}
	return true
}
