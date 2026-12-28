// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	guuid "github.com/google/uuid"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/accessweb"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

const PAMSessionStatusActive = "active"

var (
	ErrPAMUnavailable    = errors.New("api: PAM broker is not enabled")
	ErrPAMInvalid        = errors.New("api: invalid PAM session request")
	ErrPAMRejected       = errors.New("api: PAM session rejected")
	ErrPAMTerminal       = errors.New("api: PAM session already ending or ended")
	ErrPAMTargetConflict = errors.New("api: PAM target conflicts with existing registration")
	// ErrPAMNotRecorded means there is no recording to read, and says why.
	ErrPAMNotRecorded = errors.New("api: PAM session is not recorded")
)

// PAMService is the served privileged-access broker. The API owns the
// tenant-scoped HTTP contract; the server implementation owns the attestation
// verifier, target adapters, SSH CA, event append, projection, and expiry worker.
type PAMService interface {
	RegisterPAMTarget(ctx context.Context, tenantID, actor string, target PAMTarget) (PAMTarget, error)
	ListPAMTargets(ctx context.Context, tenantID string) ([]PAMTarget, error)
	GetPAMTarget(ctx context.Context, tenantID, targetType, id string) (PAMTarget, error)
	DisablePAMTarget(ctx context.Context, tenantID, targetType, id, actor, reason string) (PAMTarget, error)
	RequestPAMSession(ctx context.Context, tenantID, requester string, req PAMSessionRequest) (PAMApprovalRequest, error)
	GetPAMRequestProgress(ctx context.Context, tenantID, requester, approvalID string) (PAMRequestProgress, error)
	OpenPAMSession(ctx context.Context, tenantID, idempotencyKey, requester string, req PAMSessionRequest) (PAMSession, error)
	GetPAMSession(ctx context.Context, tenantID, id string) (PAMSession, error)
	ListPAMSessions(ctx context.Context, tenantID string, limit int, cursor string) ([]PAMSession, string, error)
	RevokePAMSession(ctx context.Context, tenantID, id, requester, reason, idempotencyKey string) (PAMSession, error)
}

// PAMAgentSessionRevoker ends the live privileged sessions an agent opened,
// itself or through an access bundle run that acts as it (A257). The served
// PAM broker implements it beside PAMService; Q4's one-call revoke of the
// agent's identity calls it.
type PAMAgentSessionRevoker interface {
	RevokeAgentPAMSessions(ctx context.Context, tenantID, agent, actor, reason, idempotencyKey string) ([]PAMSession, error)
}

// PAMRecordingService reads gateway session recordings (A255). The served
// PAM broker implements it beside PAMService.
type PAMRecordingService interface {
	GetPAMRecording(ctx context.Context, tenantID, sessionID string) (PAMRecording, error)
	VerifyPAMRecording(ctx context.Context, tenantID, sessionID string) (PAMRecordingVerification, error)
	ReadPAMRecordingFrames(ctx context.Context, tenantID, sessionID, actor string, from, limit int, wait time.Duration) (PAMRecordingFrames, error)
	ReadPAMRecordingIndex(ctx context.Context, tenantID, sessionID, actor, query string, limit int) (PAMRecordingIndex, error)
	ExportPAMRecording(ctx context.Context, tenantID, sessionID, actor string) (PAMRecordingExport, error)
	SetPAMRecordingLegalHold(ctx context.Context, tenantID, sessionID, actor string, hold bool, reason string) (PAMRecording, error)
	TerminatePAMSession(ctx context.Context, tenantID, id, actor, reason, idempotencyKey string) (PAMSession, error)
}

// PAMRecordingIndex is a recording's index (A269): what happened in the
// session — who signed in where, each refused redirection, window titles where
// the protocol carries them, the end — never pixels, keystrokes or clipboard.
type PAMRecordingIndex struct {
	SessionID string                   `json:"session_id"`
	Status    string                   `json:"status"`
	Items     []PAMRecordingIndexEntry `json:"items"`
}

// PAMRecordingIndexEntry is one index entry, at its time in the recording.
type PAMRecordingIndexEntry struct {
	AtMillis int64  `json:"t"`
	Conn     int    `json:"conn"`
	Kind     string `json:"kind"`
	Text     string `json:"text,omitempty"`
}

// PAMRecordingFrames is one page of a recording's frames, each a JSON object
// as the gateway recorded it (already masked); Next is where the next page
// starts. A recording still being made may have more pages later.
type PAMRecordingFrames struct {
	SessionID string            `json:"session_id"`
	Status    string            `json:"status"`
	Next      int               `json:"next"`
	Frames    []json.RawMessage `json:"frames"`
}

// PAMRecordingExport is a sealed recording whole: its manifest, the audit
// key's JWS over it, and every frame.
type PAMRecordingExport struct {
	SessionID         string            `json:"session_id"`
	Manifest          json.RawMessage   `json:"manifest"`
	ManifestSignature string            `json:"manifest_signature"`
	Frames            []json.RawMessage `json:"frames"`
}

// PAMRecording is a gateway session's recording index (A255): how much is
// stored and whether it is sealed. The frames themselves are read separately.
type PAMRecording struct {
	Scope          string     `json:"scope,omitempty"`
	SessionID      string     `json:"session_id"`
	Status         string     `json:"status"`
	Chunks         int        `json:"chunks"`
	Bytes          int64      `json:"bytes"`
	StartedAt      time.Time  `json:"started_at"`
	LastChunkAt    time.Time  `json:"last_chunk_at"`
	SealedAt       *time.Time `json:"sealed_at,omitempty"`
	FinalReceived  bool       `json:"final_received"`
	ChainHead      string     `json:"chain_head"`
	ManifestSHA256 string     `json:"manifest_sha256,omitempty"`
	// PendingChunks (A278) are accepted chunks still waiting for the object
	// store; the recording is sealed only once none wait.
	PendingChunks int `json:"pending_chunks"`
	// LegalHold keeps the recording past retention; DeletedAt is when
	// retention removed its objects.
	LegalHold       bool       `json:"legal_hold"`
	LegalHoldReason string     `json:"legal_hold_reason,omitempty"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
}

// PAMRecordingVerification is the outcome of verifying a sealed recording
// against its signed manifest.
type PAMRecordingVerification struct {
	Scope    string   `json:"scope,omitempty"`
	Verified bool     `json:"verified"`
	Chunks   int      `json:"chunks"`
	Problems []string `json:"problems,omitempty"`
}

// PAMTarget is routing policy, never a credential. PostgreSQL administrator
// material stays in the tenant-bound dynamic-secret provider's protected ref.
// PAMAccountInventoryID is a brokered account's NHI inventory record (A276):
// the record ownership assignments, attestations and reviews name.
func PAMAccountInventoryID(targetType, id string) string {
	return "pam-account/" + targetType + "/" + id
}

type PAMTarget struct {
	AllowPersonalSessions bool       `json:"allow_personal_sessions,omitempty"`
	ID                    string     `json:"id"`
	TargetType            string     `json:"target_type"`
	ProviderID            string     `json:"provider_id,omitempty"`
	AllowedRoles          []string   `json:"allowed_roles,omitempty"`
	Host                  string     `json:"host,omitempty"`
	Port                  int        `json:"port,omitempty"`
	Principals            []string   `json:"principals,omitempty"`
	Enabled               bool       `json:"enabled"`
	Source                string     `json:"source"`
	RegisteredBy          string     `json:"registered_by,omitempty"`
	RegisteredAt          *time.Time `json:"registered_at,omitempty"`
	DisabledBy            string     `json:"disabled_by,omitempty"`
	DisabledReason        string     `json:"disabled_reason,omitempty"`
	DisabledAt            *time.Time `json:"disabled_at,omitempty"`
	// GatewayAgentID and GatewayAddress (A254): the gateway-role agent that
	// serves this target and where clients reach it. A session to a bound
	// target is delivered through that gateway; the requester never receives
	// the upstream credential.
	GatewayAgentID string `json:"gateway_agent_id,omitempty"`
	GatewayAddress string `json:"gateway_address,omitempty"`
	// HostKeyFingerprints pin the host keys the gateway accepts from an SSH
	// target (SHA256:...); a gateway-bound SSH target names at least one.
	HostKeyFingerprints []string `json:"host_key_fingerprints,omitempty"`
	// HardwareKeyHolders (A272) is who holds a break-glass account's hardware
	// security keys, read from its provider; the keys stay with them.
	HardwareKeyHolders []string `json:"hardware_key_holders,omitempty"`
	// OwnerID (A276) is the brokered account's accountable owner: the
	// ownership assignment of its inventory record (PAMAccountInventoryID).
	OwnerID string `json:"owner_id,omitempty"`
	// Health (A258) is the last read-only sign-in check of the credential a
	// provider-backed target's provider holds; absent before its first check.
	Health *PAMAccountHealth `json:"health,omitempty"`
	// AccountSecret (A261) names the application secret holding one account's
	// current credential: a vaulted database target's sessions are delivered
	// through its gateway signed in as that account, with no per-session
	// lease. An A240 static rotation keeps the secret current.
	AccountSecret string `json:"account_secret,omitempty"`
	// Folder (A261 part 3) names the folder whose template the target's
	// requests take.
	Folder string `json:"folder,omitempty"`
	// Web (A273) is a webconsole target's route: the console's origin, CA and
	// server name.
	Web *accessweb.Route `json:"web,omitempty"`
	// Revision counts a registered target's saves; a change names the one it
	// read. Deployment-configured targets carry none.
	Revision int64 `json:"revision,omitempty"`
}

// PAMTargetUpdater changes a registered target in place. The served PAM broker
// implements it beside PAMService.
type PAMTargetUpdater interface {
	UpdatePAMTarget(ctx context.Context, tenantID, actor, idempotencyKey string, target PAMTarget) (PAMTarget, error)
}

// PAMAccountHealth is a brokered account's credential health (A258).
type PAMAccountHealth struct {
	Status       string     `json:"status"`
	Attempts     int        `json:"attempts"`
	CheckedAt    time.Time  `json:"checked_at"`
	FailingSince *time.Time `json:"failing_since,omitempty"`
	// NotRetried says the server judged and refused the credential: no
	// scheduled check signs in with it again until it changes.
	NotRetried bool `json:"not_retried"`
	// Cause names where a failed check stopped: target_unreachable,
	// target_certificate_untrusted or target_refused_sign_in. It is never the
	// database's own text.
	Cause string `json:"cause,omitempty"`
}

// PAMAccountHealthChecker checks one brokered account's credential now
// (A258); the served PAM broker implements it beside PAMService.
type PAMAccountHealthChecker interface {
	CheckPAMAccountHealth(ctx context.Context, tenantID, targetType, id string) (PAMTarget, error)
}

// WithPAM wires the served PAM broker. When unset, routes fail closed with 503.
func WithPAM(svc PAMService) Option {
	return func(c *config) { c.pam = svc }
}

// PAMPersonalMethod is reserved for an interactive sign-in, never an
// attestor selected by a tenant or a client-supplied identity assertion.
const PAMPersonalMethod = store.PAMPersonalMethod

// PAMPersonalSignIn returns a time only for the authenticated browser
// principal on this tenant's request. No request field can provide it.
func PAMPersonalSignIn(ctx context.Context, tenantID, subject string) time.Time {
	p, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || tenantID == "" || subject == "" || p.TenantID != tenantID || p.Subject != subject ||
		p.TokenID != "" || p.RunID != "" || p.HostOrigin || p.Delegated {
		return time.Time{}
	}
	return p.AuthTime
}

// Only the server can revalidate a previously recorded grant. A cached
// response belongs to a subject, but the same subject may now be using
// another browser session or a bearer token.
type personalPAMReplay interface {
	CheckPAMPersonalReplay(ctx context.Context, tenantID, requester, key, sessionID string, req PAMSessionRequest) error
}

func (a *API) checkPAMPersonalReplay(ctx context.Context, tenantID, key, sessionID string, req PAMSessionRequest) error {
	if req.Method != PAMPersonalMethod {
		return nil
	}
	checker, ok := a.pam.(personalPAMReplay)
	if !ok {
		return ErrPAMUnavailable
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	req.SignedInAt, req.RunID = principal.AuthTime, principal.RunID
	return checker.CheckPAMPersonalReplay(ctx, tenantID, principal.Subject, key, sessionID, req)
}

type PAMSessionRequest struct {
	// Resolved metadata is filled by the server; the HTTP request type cannot supply it.
	ResolvedCommandPolicy *accessrules.Policy
	ResolvedWebSignIn     *accessweb.SignIn
	ResolvedTemplateRefs  []string
	// ResolvedUnrecorded says why the session will not be recorded, or "".
	ResolvedUnrecorded string
	// ResolvedDatabaseGatewayRequestDigest is set by the control plane before
	// template resolution, from the decoded command and authenticated requester.
	ResolvedDatabaseGatewayRequestDigest string
	TemplateResolved                     bool
	OriginalTemplateReason               string
	RequestID                            string
	ApprovalRequestID                    string
	IntentDigest                         string
	TargetType                           string
	TargetID                             string
	Role                                 string
	Reason                               string
	Method                               string
	Payload                              []byte
	TTLSeconds                           int64
	SSHPublicKey                         []byte
	SSHPrincipal                         string
	TemplateID                           string
	// Browser is set on an open for the browser (A259); it is not part of
	// the reviewed command.
	Browser bool
	// SignedInAt (A277) is when the caller last authenticated, from its
	// browser session; zero for an API token. ResolvedReauthenticateWithin
	// is the template's fresh-sign-in window, filled by the server.
	SignedInAt                   time.Time
	ResolvedReauthenticateWithin time.Duration
	// RunID is set when the requester is an access bundle run (A251): a
	// standing approval of one of its bundles may approve the request
	// (OD-9). It is not part of the reviewed command.
	RunID string
}

// PAMReauthenticationRequired refuses a session or credential release
// through a high-risk template (A277) when the caller signed in longer ago
// than MaxAge, or cannot say when (an API token).
type PAMReauthenticationRequired struct{ MaxAge time.Duration }

func (e *PAMReauthenticationRequired) Error() string {
	return fmt.Sprintf("api: this access template requires a sign-in within the last %d seconds", int64(e.MaxAge/time.Second))
}

type pamSessionJSON struct {
	RequestID         string `json:"request_id"`
	ApprovalRequestID string `json:"approval_request_id"`
	IntentDigest      string `json:"intent_digest"`
	TargetType        string `json:"target_type"`
	TargetID          string `json:"target_id"`
	Role              string `json:"role"`
	Reason            string `json:"reason"`
	Method            string `json:"method"`
	PayloadBase64     string `json:"payload_base64"`
	TTLSeconds        int64  `json:"ttl_seconds"`
	SSHPublicKey      string `json:"ssh_public_key,omitempty"`
	SSHPrincipal      string `json:"ssh_principal,omitempty"`
	// TemplateID names an access template (A258): its reason is recorded,
	// its approvals raise the quorum and its maximum length bounds the
	// session.
	TemplateID string `json:"template_id,omitempty"`
	// Browser (A259) opens the session for the browser: the control plane
	// keeps its ticket and the reply carries none.
	Browser bool `json:"browser,omitempty"`
}

// PAMApprovalRequest is the non-secret result of proposing one exact privileged
// access command. A reviewer must decide the returned digest before activation.
type PAMApprovalRequest struct {
	RequestID         string    `json:"request_id"`
	ApprovalRequestID string    `json:"approval_request_id"`
	IntentDigest      string    `json:"intent_digest"`
	Status            string    `json:"status"`
	Subject           string    `json:"subject"`
	TargetType        string    `json:"target_type"`
	TargetID          string    `json:"target_id"`
	Role              string    `json:"role"`
	ApprovalCount     int       `json:"approval_count"`
	RequiredApprovals int       `json:"required_approvals"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// PAMRequestProgress is the current non-secret review state of one request.
// Only its original requester can read it through the PAM route.
type PAMRequestProgress struct {
	RequestID         string    `json:"request_id"`
	ApprovalRequestID string    `json:"approval_request_id"`
	IntentDigest      string    `json:"intent_digest"`
	Status            string    `json:"status"`
	ApprovalCount     int       `json:"approval_count"`
	RequiredApprovals int       `json:"required_approvals"`
	ExpiresAt         time.Time `json:"expires_at"`
}

type PAMSession struct {
	CommandPolicy         *accessrules.Policy `json:"command_policy,omitempty"`
	ID                    string              `json:"id"`
	TargetID              string              `json:"target_id"`
	TargetType            string              `json:"target_type"`
	Role                  string              `json:"role"`
	Status                string              `json:"status"`
	Subject               string              `json:"subject"`
	RequestedBy           string              `json:"requested_by"`
	Reason                string              `json:"reason,omitempty"`
	StartedAt             time.Time           `json:"started_at"`
	ExpiresAt             time.Time           `json:"expires_at"`
	EndedAt               *time.Time          `json:"ended_at,omitempty"`
	RevocationRequestedBy string              `json:"revocation_requested_by,omitempty"`
	RevocationReason      string              `json:"revocation_reason,omitempty"`
	RevocationRequestedAt *time.Time          `json:"revocation_requested_at,omitempty"`
	RevocationFailure     string              `json:"revocation_failure,omitempty"`
	RevocationFailedAt    *time.Time          `json:"revocation_failed_at,omitempty"`
	// Older sessions did not retain verified facts. Omit their attestation
	// instead of presenting a zero verification time as evidence.
	Attestation *attest.Attestation    `json:"attestation,omitempty"`
	Postgres    *PAMPostgresCredential `json:"postgres,omitempty"`
	SSH         *PAMSSHCredential      `json:"ssh,omitempty"`
	// Gateway (A254) is how to reach a session delivered through a gateway;
	// its ticket is returned once, by the open. Such a session never carries
	// Postgres or SSH credentials.
	Gateway *PAMGatewayDelivery `json:"gateway,omitempty"`
	// DatabaseGatewayReplay selects ticket-free HTTP idempotency storage.
	DatabaseGatewayReplay bool `json:"-"`
	// Delivery is "direct" or "gateway".
	Delivery string `json:"delivery,omitempty"`
	// UnrecordedReason says why the session is not recorded; a recorded
	// session has none.
	UnrecordedReason string `json:"unrecorded_reason,omitempty"`
	// GatewayEnd (A255) is the gateway's own report that it ended the
	// session. A revoked or terminated gateway session without one is
	// uncertain until UncertainUntil, its native deadline: the gateway may be
	// cut off, and the credential stops working then regardless.
	GatewayEnd     *PAMGatewayEnd `json:"gateway_end,omitempty"`
	UncertainUntil *time.Time     `json:"uncertain_until,omitempty"`
	// GatewayLost (A278): the pooled gateway that owned the session stopped
	// reporting, so it was revoked; it may still serve until UncertainUntil.
	GatewayLost bool           `json:"gateway_lost,omitempty"`
	Audit       map[string]any `json:"audit,omitempty"`
	// Emergency (A258) marks a session a named responder opened without
	// approval, with its post-incident review.
	Emergency *PAMEmergencyGrant `json:"emergency,omitempty"`
}

// PAMGatewayEnd is how and when the gateway ended a session: "deadline" or
// "recalled" (by a revocation or termination).
type PAMGatewayEnd struct {
	Ended   string    `json:"ended"`
	EndedAt time.Time `json:"ended_at"`
}

// PAMGatewayDelivery names the gateway a session is delivered through and how
// a client verifies it: the gateway's agent certificate chains to CAPEM and
// carries exactly SPIFFEID. Ticket admits the client's connections; it is
// shown once and is not the upstream credential.
type PAMGatewayDelivery struct {
	AWSService string          `json:"aws_service,omitempty"`
	AWSRegion  string          `json:"aws_region,omitempty"`
	AgentID    string          `json:"agent_id"`
	Address    string          `json:"address"`
	SPIFFEID   string          `json:"spiffe_id"`
	CAPEM      string          `json:"ca_pem,omitempty"`
	Ticket     secretJSONBytes `json:"ticket,omitempty"`
}

type PAMPostgresCredential struct {
	Username string          `json:"username"`
	DSN      secretJSONBytes `json:"dsn"`
}

func NewPAMPostgresCredential(username string, dsn []byte) *PAMPostgresCredential {
	return &PAMPostgresCredential{Username: username, DSN: secretJSONBytes(dsn)}
}

type PAMSSHCredential struct {
	Certificate secretJSONBytes `json:"certificate"`
	Principal   string          `json:"principal"`
	KeyID       string          `json:"key_id"`
	Serial      uint64          `json:"serial"`
	ValidBefore time.Time       `json:"valid_before"`
}

func NewPAMSSHCredential(certificate []byte, principal, keyID string, serial uint64, validBefore time.Time) *PAMSSHCredential {
	return &PAMSSHCredential{
		Certificate: secretJSONBytes(certificate),
		Principal:   principal,
		KeyID:       keyID,
		Serial:      serial,
		ValidBefore: validBefore,
	}
}

func (r *PAMSession) wipeSecrets() {
	if r == nil {
		return
	}
	if r.Postgres != nil {
		r.Postgres.DSN.wipe()
	}
	if r.SSH != nil {
		r.SSH.Certificate.wipe()
	}
	if r.Gateway != nil {
		secret.Wipe(r.Gateway.Ticket)
	}
}

//trstctl:mutation
func (a *API) requestPAMSession(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	submitted := false
	submit := func(ctx context.Context, tenantID string) (int, any, error) {
		if a.pam == nil {
			return 0, nil, ErrPAMUnavailable
		}
		req, err := decodePAMSessionRequest(r)
		if err != nil {
			return 0, nil, err
		}
		defer secret.Wipe(req.Payload)
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if principal.Subject == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "an authenticated requester is required")
		}
		if err := a.requireDelegatedAccount(ctx, tenantID, principal, req); err != nil {
			return 0, nil, err
		}
		req.SignedInAt, req.RunID = principal.AuthTime, principal.RunID
		submitted = true
		pending, err := a.pam.RequestPAMSession(ctx, tenantID, principal.Subject, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, pending, nil
	}
	present := func(ctx context.Context, tenantID string, body []byte, _ bool) ([]byte, error) {
		if submitted {
			return body, nil
		}
		req, err := decodePAMSessionRequest(r)
		if err != nil {
			return nil, err
		}
		defer secret.Wipe(req.Payload)
		if err := a.checkPAMPersonalReplay(ctx, tenantID, key, "", req); err != nil {
			return nil, err
		}
		return body, nil
	}
	a.mutateWithReferenceView(w, r, key, "", submit, false, present)
}

func (a *API) getPAMRequestProgress(w http.ResponseWriter, r *http.Request) {
	if a.pam == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "PAM broker is not enabled").WithExtension("code", "pam_broker_disabled"))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if principal.Subject == "" {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	progress, err := a.pam.GetPAMRequestProgress(r.Context(), tenantID, principal.Subject, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		if errors.Is(err, store.ErrApprovalRequestNotFound) {
			a.writeError(w, approvalAPIError(err))
			return
		}
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, progress)
}

func decodePAMSessionRequest(r *http.Request) (PAMSessionRequest, error) {
	var body pamSessionJSON
	if err := decodeJSON(r, &body); err != nil {
		return PAMSessionRequest{}, errWithStatus(http.StatusBadRequest, err)
	}
	var payload []byte
	if strings.TrimSpace(body.Method) == PAMPersonalMethod {
		if body.PayloadBase64 != "" {
			return PAMSessionRequest{}, errStatus(http.StatusBadRequest, "browser_session uses your sign-in and accepts no payload")
		}
	} else {
		var err error
		payload, err = base64.StdEncoding.DecodeString(body.PayloadBase64)
		if err != nil || len(payload) == 0 {
			secret.Wipe(payload)
			return PAMSessionRequest{}, errStatus(http.StatusBadRequest, "payload_base64 must be non-empty standard base64")
		}
	}
	return PAMSessionRequest{
		RequestID:         strings.TrimSpace(body.RequestID),
		ApprovalRequestID: strings.TrimSpace(body.ApprovalRequestID),
		IntentDigest:      strings.TrimSpace(body.IntentDigest),
		TargetType:        strings.TrimSpace(body.TargetType), TargetID: strings.TrimSpace(body.TargetID),
		Role: strings.TrimSpace(body.Role), Reason: strings.TrimSpace(body.Reason),
		Method: strings.TrimSpace(body.Method), Payload: payload, TTLSeconds: body.TTLSeconds,
		SSHPublicKey: []byte(strings.TrimSpace(body.SSHPublicKey)), SSHPrincipal: strings.TrimSpace(body.SSHPrincipal),
		TemplateID: strings.TrimSpace(body.TemplateID),
		Browser:    body.Browser,
	}, nil
}

// pamDatabaseGatewayResponse records a reference for AN-5. The presentation
// step derives its ticket only after checking the retained activation.
type pamDatabaseGatewayResponse struct {
	SessionID string `json:"database_gateway_session_id"`
}

type pamDatabaseGatewayReplay interface {
	ReplayDatabaseGatewayPAMSession(ctx context.Context, tenantID, idempotencyKey, requester, sessionID string, req PAMSessionRequest) (PAMSession, error)
}

// openPAMSession opens a short-lived brokered access session for a configured
// target. Exact replays return the original grant without creating a new one.
//
//trstctl:mutation
func (a *API) openPAMSession(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	var decoded PAMSessionRequest
	decodedRequest := false
	defer func() { secret.Wipe(decoded.Payload) }()
	readRequest := func(ctx context.Context, tenantID string) (PAMSessionRequest, string, error) {
		if !decodedRequest {
			var err error
			decoded, err = decodePAMSessionRequest(r)
			if err != nil {
				return PAMSessionRequest{}, "", err
			}
			decodedRequest = true
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if principal.Subject == "" {
			return PAMSessionRequest{}, "", errStatus(http.StatusUnauthorized, "an authenticated requester is required")
		}
		req := decoded
		if err := a.requireDelegatedAccount(ctx, tenantID, principal, req); err != nil {
			return PAMSessionRequest{}, "", err
		}
		req.SignedInAt, req.RunID = principal.AuthTime, principal.RunID
		return req, principal.Subject, nil
	}
	open := func(ctx context.Context, tenantID string) (int, any, error) {
		start := time.Now()
		var opErr error
		defer func() { a.observeFeature("pam", "open_session", start, opErr) }()
		if a.pam == nil {
			opErr = ErrPAMUnavailable
			return 0, nil, ErrPAMUnavailable
		}
		req, requester, err := readRequest(ctx, tenantID)
		if err != nil {
			opErr = err
			return 0, nil, err
		}
		session, err := a.pam.OpenPAMSession(ctx, tenantID, idempotencyKey, requester, req)
		if err != nil {
			opErr = err
			return 0, nil, err
		}
		if session.DatabaseGatewayReplay {
			session.wipeSecrets()
			return http.StatusCreated, pamDatabaseGatewayResponse{SessionID: session.ID}, nil
		}
		if req.Browser {
			// A259: the control plane keeps a browser session's ticket for
			// its opener; the reply, and its cached replay, carry none.
			if err := a.holdBrowserTicket(tenantID, requester, &session); err != nil {
				opErr = err
				return 0, nil, err
			}
		}
		return http.StatusCreated, &session, nil
	}
	present := func(ctx context.Context, tenantID string, body []byte, _ bool) ([]byte, error) {
		var cached pamDatabaseGatewayResponse
		if err := json.Unmarshal(body, &cached); err != nil {
			return nil, err
		}
		if cached.SessionID == "" {
			if !decodedRequest {
				req, _, err := readRequest(ctx, tenantID)
				if err != nil {
					return nil, err
				}
				if req.Method == PAMPersonalMethod {
					var grant struct {
						ID string `json:"id"`
					}
					if json.Unmarshal(body, &grant) != nil || grant.ID == "" {
						return nil, ErrPAMTerminal
					}
					if err := a.checkPAMPersonalReplay(ctx, tenantID, idempotencyKey, grant.ID, req); err != nil {
						return nil, err
					}
				}
			}
			return body, nil
		}
		replay, ok := a.pam.(pamDatabaseGatewayReplay)
		if !ok {
			return nil, ErrPAMUnavailable
		}
		req, requester, err := readRequest(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		session, err := replay.ReplayDatabaseGatewayPAMSession(ctx, tenantID, idempotencyKey, requester, cached.SessionID, req)
		if err != nil {
			return nil, err
		}
		defer session.wipeSecrets()
		if req.Browser {
			if err := a.holdBrowserTicket(tenantID, requester, &session); err != nil {
				return nil, err
			}
		}
		return json.Marshal(&session)
	}
	a.mutateWithReferenceView(w, r, idempotencyKey, "", open, false, present)
}

func (a *API) listPAMSessions(w http.ResponseWriter, r *http.Request) {
	if a.pam == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "PAM broker is not enabled").WithExtension("code", "pam_broker_disabled"))
		return
	}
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
	cursor := strings.TrimSpace(r.URL.Query().Get("cursor"))
	sessions, next, err := a.pam.ListPAMSessions(r.Context(), tenantID, limit, cursor)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, struct {
		Items      []PAMSession `json:"items"`
		NextCursor string       `json:"next_cursor,omitempty"`
	}{Items: sessions, NextCursor: next})
}

func (a *API) getPAMSession(w http.ResponseWriter, r *http.Request) {
	if a.pam == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "PAM broker is not enabled").WithExtension("code", "pam_broker_disabled"))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	session, err := a.pam.GetPAMSession(r.Context(), tenantID, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, session)
}

// getPAMRecording and verifyPAMRecording read a session's recording index
// and check its seal (A255).
func (a *API) getPAMRecording(w http.ResponseWriter, r *http.Request) {
	a.pamRecordingRead(w, r, func(svc PAMRecordingService, tenantID, id string) (any, error) {
		rec, err := svc.GetPAMRecording(r.Context(), tenantID, id)
		if err != nil {
			return nil, err
		}
		return a.withHoldReason(r, tenantID, rec)
	})
}

// withHoldReason leaves out why a recording is held for everybody who may not
// hold it themselves, and always for whoever held or asked for the session.
func (a *API) withHoldReason(r *http.Request, tenantID string, rec PAMRecording) (PAMRecording, error) {
	if rec.LegalHoldReason == "" {
		return rec, nil
	}
	principal, err := requestAuthzPrincipal(r.Context())
	if err != nil {
		return rec, err
	}
	in, err := a.inSession(r.Context(), tenantID, rec.SessionID, principal.Subject)
	if err != nil {
		return rec, err
	}
	if in || !a.Permits(r, tenantID, authz.RecordingsExport) {
		rec.LegalHoldReason = ""
	}
	return rec, nil
}

// inSession reports whether the person held or asked for the session.
func (a *API) inSession(ctx context.Context, tenantID, sessionID, subject string) (bool, error) {
	session, err := a.store.GetPAMSession(ctx, tenantID, sessionID)
	if store.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, who := range []string{session.Subject, session.RequestedBy} {
		if who == "" {
			continue
		}
		own, err := a.ownRequest(ctx, tenantID, who, subject)
		if err != nil || own {
			return own, err
		}
	}
	return false, nil
}

func (a *API) verifyPAMRecording(w http.ResponseWriter, r *http.Request) {
	a.pamRecordingRead(w, r, func(svc PAMRecordingService, tenantID, id string) (any, error) {
		return svc.VerifyPAMRecording(r.Context(), tenantID, id)
	})
}

// readPAMRecordingFrames plays a recording back by pages; with wait (seconds,
// at most 25) it long-polls for frames still being recorded — live watching.
func (a *API) readPAMRecordingFrames(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, _ := strconv.Atoi(q.Get("from"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	waitSeconds, _ := strconv.Atoi(q.Get("wait"))
	a.pamRecordingRead(w, r, func(svc PAMRecordingService, tenantID, id string) (any, error) {
		return svc.ReadPAMRecordingFrames(r.Context(), tenantID, id, principalSubject(r.Context()), from, limit, time.Duration(waitSeconds)*time.Second)
	})
}

func (a *API) readPAMRecordingIndex(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	a.pamRecordingRead(w, r, func(svc PAMRecordingService, tenantID, id string) (any, error) {
		return svc.ReadPAMRecordingIndex(r.Context(), tenantID, id, principalSubject(r.Context()), q.Get("q"), limit)
	})
}

func (a *API) exportPAMRecording(w http.ResponseWriter, r *http.Request) {
	a.pamRecordingRead(w, r, func(svc PAMRecordingService, tenantID, id string) (any, error) {
		return svc.ExportPAMRecording(r.Context(), tenantID, id, principalSubject(r.Context()))
	})
}

//trstctl:mutation
func (a *API) placePAMRecordingLegalHold(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), a.pamRecordingLegalHold(r, true))
}

//trstctl:mutation
func (a *API) releasePAMRecordingLegalHold(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), a.pamRecordingLegalHold(r, false))
}

// pamRecordingLegalHold places (hold) or releases a recording's legal hold.
func (a *API) pamRecordingLegalHold(r *http.Request, hold bool) func(ctx context.Context, tenantID string) (int, any, error) {
	return func(ctx context.Context, tenantID string) (int, any, error) {
		svc, ok := a.pam.(PAMRecordingService)
		if a.pam == nil || !ok {
			return 0, nil, ErrPAMUnavailable
		}
		var body struct {
			Reason string `json:"reason"`
		}
		if hold {
			if err := decodeJSON(r, &body); err != nil {
				return 0, nil, errWithStatus(http.StatusBadRequest, err)
			}
		}
		actor := principalSubject(r.Context())
		if actor == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "authenticated actor required")
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if !hold {
			if err := a.mayEndHolds(ctx, tenantID, r, id, actor); err != nil {
				return 0, nil, err
			}
		}
		out, err := svc.SetPAMRecordingLegalHold(ctx, tenantID, id, actor, hold, body.Reason)
		if err != nil {
			return 0, nil, err
		}
		if cases, ok := a.pamCases.(PAMCaseHoldKeeper); ok && !hold {
			if err := cases.HoldsEndedElsewhere(ctx, tenantID, id, actor); err != nil {
				return 0, nil, err
			}
		}
		out, err = a.withHoldReason(r, tenantID, out)
		return http.StatusOK, out, err
	}
}

// mayEndHolds is what releasing a recording takes, beside the right to hold it:
// it was not the caller's own session, no case is reviewing what it keeps, and,
// where a second person releases the other legal holds, one releases this one.
func (a *API) mayEndHolds(ctx context.Context, tenantID string, r *http.Request, sessionID, actor string) error {
	if _, err := guuid.Parse(sessionID); err != nil {
		return nil // the release reports the missing recording
	}
	in, err := a.inSession(ctx, tenantID, sessionID, actor)
	if err != nil {
		return err
	}
	if in {
		return errStatus(http.StatusForbidden, "you held or asked for this session, so somebody else releases its recording")
	}
	if cases, ok := a.pamCases.(PAMCaseHoldKeeper); ok {
		reviewing, err := cases.HoldInReview(ctx, tenantID, sessionID)
		if err != nil {
			return err
		}
		if reviewing {
			return errStatus(http.StatusConflict, "a review is deciding whether this recording stays; its reviewer releases it or keeps it")
		}
	}
	return a.decideHoldRelease(ctx, tenantID, r, sessionID, "the recording of session "+sessionID)
}

// terminatePAMSession ends another principal's live gateway session (A255).
//
//trstctl:mutation
func (a *API) terminatePAMSession(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		svc, ok := a.pam.(PAMRecordingService)
		if a.pam == nil || !ok {
			return 0, nil, ErrPAMUnavailable
		}
		var body struct {
			Reason string `json:"reason"`
		}
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		actor := principalSubject(r.Context())
		if actor == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "authenticated actor required")
		}
		session, err := svc.TerminatePAMSession(ctx, tenantID, strings.TrimSpace(r.PathValue("id")), actor, body.Reason, r.Header.Get("Idempotency-Key"))
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, session, nil
	})
}

func (a *API) pamRecordingRead(w http.ResponseWriter, r *http.Request, read func(PAMRecordingService, string, string) (any, error)) {
	svc, ok := a.pam.(PAMRecordingService)
	if a.pam == nil || !ok {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "session recordings are not enabled"))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	out, err := read(svc, tenantID, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		if errors.Is(err, ErrPAMNotRecorded) {
			a.writePAMError(w, err)
			return
		}
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

//trstctl:mutation
func (a *API) revokePAMSession(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if a.pam == nil {
			return 0, nil, ErrPAMUnavailable
		}
		var body struct {
			Reason string `json:"reason"`
		}
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		body.Reason = strings.TrimSpace(body.Reason)
		if body.Reason == "" || len(body.Reason) > 1000 {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "a revocation reason of 1-1000 characters is required")
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if principal.Subject == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "an authenticated revoker is required")
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if !principal.Can(authz.AccessWrite, authz.Scope{TenantID: tenantID}) {
			// access:sessions.open (A257) revokes the caller's own sessions
			// only; another principal's needs access:write.
			current, err := a.pam.GetPAMSession(ctx, tenantID, id)
			if err != nil && !store.IsNotFound(err) {
				return 0, nil, err
			}
			// A session that does not exist is refused like one that is not theirs.
			if err != nil || current.RequestedBy != principal.Subject {
				return 0, nil, errStatus(http.StatusForbidden, "access:sessions.open revokes your own sessions; another principal's needs access:write")
			}
		}
		session, err := a.pam.RevokePAMSession(ctx, tenantID, id, principal.Subject, body.Reason, r.Header.Get("Idempotency-Key"))
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, session, nil
	})
}

// requireDelegatedAccount refuses an access bundle run's session request for
// an account its bundles do not delegate (A257): a run may reach only the
// (target type, target, role) its live grants' bundles name. A principal
// that is not a run is limited by its permissions alone, as before.
func (a *API) requireDelegatedAccount(ctx context.Context, tenantID string, principal authz.Principal, req PAMSessionRequest) error {
	if principal.RunID == "" {
		return nil
	}
	targets, err := a.store.RunAccessTargets(ctx, tenantID, principal.RunID, time.Now())
	if err != nil {
		return err
	}
	for _, t := range targets {
		if t.TargetType == req.TargetType && t.TargetID == req.TargetID && slices.Contains(t.Roles, req.Role) {
			return nil
		}
	}
	return errStatus(http.StatusForbidden, fmt.Sprintf("%s/%s as %s is not among the accounts this run's access bundles delegate", req.TargetType, req.TargetID, req.Role))
}

func (a *API) writePAMError(w http.ResponseWriter, err error) bool {
	var reauth *PAMReauthenticationRequired
	switch {
	case errors.As(err, &reauth):
		// A277 / RFC 9470: a step-up challenge naming how old a sign-in may
		// be. The console answers it with a fresh sign-in and retries.
		maxAge := int64(reauth.MaxAge / time.Second)
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_user_authentication", error_description="A fresh sign-in is required", max_age="%d"`, maxAge))
		a.writeProblem(w, problem.New(http.StatusUnauthorized, fmt.Sprintf(
			"Sign in again in the console within %d seconds and retry. An API token cannot prove a fresh sign-in.", maxAge)).
			WithExtension("error", "insufficient_user_authentication").WithExtension("max_age", maxAge))
	case errors.Is(err, ErrPAMUnavailable):
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "PAM broker is not enabled").WithExtension("code", "pam_broker_disabled"))
	case errors.Is(err, ErrPAMNotRecorded):
		a.writeProblem(w, problem.New(http.StatusNotFound, "There is no recording: "+strings.TrimPrefix(err.Error(), ErrPAMNotRecorded.Error()+": ")).
			WithExtension("code", "pam_session_not_recorded"))
	case errors.Is(err, ErrPAMInvalid):
		a.writeProblem(w, problem.New(http.StatusUnprocessableEntity, strings.TrimPrefix(err.Error(), ErrPAMInvalid.Error()+": ")))
	case errors.Is(err, ErrPAMRejected):
		a.writeProblem(w, problem.New(http.StatusForbidden, strings.TrimPrefix(err.Error(), ErrPAMRejected.Error()+": ")))
	case errors.Is(err, ErrPAMTerminal):
		a.writeProblem(w, problem.New(http.StatusConflict, "PAM session is already ending or ended"))
	case errors.Is(err, ErrPAMTargetConflict):
		a.writeProblem(w, problem.New(http.StatusConflict, strings.TrimPrefix(err.Error(), ErrPAMTargetConflict.Error()+": ")))
	case errors.Is(err, store.ErrApprovalDenied):
		a.writeProblem(w, problem.New(http.StatusConflict, "A reviewer denied this request, so nothing is waiting. Make a new request if the access is still needed."))
	case errors.Is(err, store.ErrApprovalWithdrawn):
		a.writeProblem(w, problem.New(http.StatusConflict, "You withdrew this request, so it cannot start a session. Make a new request if the access is still needed."))
	case errors.Is(err, store.ErrApprovalNotReady):
		a.writeProblem(w, problem.New(http.StatusConflict, "PAM session is awaiting distinct approval"))
	case errors.Is(err, store.ErrApprovalExpired):
		a.writeProblem(w, problem.New(http.StatusConflict, "PAM approval expired; request a new review"))
	case errors.Is(err, store.ErrApprovalSuperseded), errors.Is(err, store.ErrApprovalConsumed):
		a.writeProblem(w, problem.New(http.StatusConflict, "PAM approval can no longer activate this session"))
	case errors.Is(err, store.ErrApprovalDrifted), errors.Is(err, store.ErrApprovalDigestMismatch):
		a.writeProblem(w, problem.New(http.StatusForbidden, "PAM command differs from the approved intent"))
	case errors.Is(err, store.ErrPAMTargetNotFound):
		a.writeProblem(w, problem.New(http.StatusNotFound, "PAM target not found"))
	default:
		return false
	}
	return true
}
