// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/bodylimit"
	"trstctl.com/trstctl/internal/protocols/spiffe"
	"trstctl.com/trstctl/internal/protocols/ssh"
	"trstctl.com/trstctl/internal/signing"
)

// sshProtocol is the served SSH CA surface (EXC-WIRE-02 / F43). SSH has no single
// standardized issuance wire protocol, so trstctl exposes a small JSON API for cert
// issuance plus the two artifacts a host needs: the CA authority key (for
// TrustedUserCAKeys / @cert-authority) and the OpenSSH BINARY KRL (for sshd's
// RevokedKeys; INTEROP-009). The SSH CA key lives in the signer (AN-4) and issuance
// is tenant-scoped, audited (AN-2), and bulkheaded (AN-7) by the wrapped ssh.CA.
type sshProtocol struct {
	ca       *ssh.CA
	krl      *ssh.KRL
	tenantID string
	// resetKeysFile is protocols.ssh_krl_reset_keys_file: the reset public
	// keys this control plane checks a reset against. Empty accepts none.
	resetKeysFile string
	// layers holds what krl is the union of, so one adopted list can be taken
	// out again under a signed reset (C0463).
	layers sshKRLLayers
	mux    *http.ServeMux

	// guard serves the three MUTATING routes. Issuance and revocation are not
	// public: an SSH user certificate names its own principals, so an anonymous
	// caller could otherwise mint `root` for any host that trusts this CA, and an
	// anonymous revoker could poison the KRL. The guard is the API's own mutation
	// guard (authentication, RBAC, the ABAC deny overlay, the per-tenant rate
	// limit, the event actor and Idempotency-Key replay), so the raw routes cannot
	// drift from /api/v1/ssh/certificates. The two GET routes stay public because
	// they serve trust material a host must fetch before it can authenticate
	// anything (the CA public key and the binary KRL), exactly like a CRL
	// distribution point.
	guard sshMutationGuard

	// workflow is the product SSH workflow the raw routes delegate to, so a raw
	// request gets the same normalization, principal allowlist, option checks and
	// durable revocation record as the product API.
	workflow sshRawWorkflow

	// userPrincipals is protocols.ssh_user_principals: the only login names a
	// direct (non-attested) user certificate may carry. Empty refuses direct user
	// certificates.
	userPrincipals []string
	// userRules is protocols.ssh_user_certificate_rules, which holds the raw
	// user route as it holds the API's.
	userRules []config.SSHUserCertificateRule
	// hostPrincipals is protocols.ssh_host_principals: exact operator-approved
	// host identities. Empty refuses host certificates on both served routes.
	hostPrincipals []string
	// attestedPrincipalClaims lists method-qualified verified claim keys the
	// operator permits to become a user principal after the user allowlist gate.
	attestedPrincipalClaims []string

	// krlVersion is the monotonic OpenSSH KRL version a host uses to reject an older
	// KRL; it advances only on tenant publication events, so replicas at the same
	// log position serve the same version.
	krlVersion atomic.Uint64
	// Guarded by syncMu. These travel with the staged version during replay.
	krlTimestamps  bool
	krlGeneratedAt time.Time

	// The served KRL is a read model of the tenant's ssh.cert.revoked events
	// (AN-2). syncMu serializes catch-up; applied is the highest event sequence
	// read; syncedFrom is when the last successful catch-up started.
	log        *events.Log
	syncMu     sync.Mutex
	applied    uint64
	syncedFrom time.Time
	// verifiedSnapshot is the exact stream state whose payloads passed Replay.
	// Equal metadata means there is no new payload to inspect. Generation,
	// deletion and retained-size changes force another full safety preflight.
	verifiedSnapshot events.StreamSnapshot
	replayCount      uint64 // guarded by syncMu; exposes repeated full scans to tests
	// rebuild is private until a replacement generation has been read through
	// its head and proven to retain every revocation already served to hosts.
	rebuild *sshKRLRebuild
	// listedIn maps each applied ssh.cert.revoked event's ID to the KRL
	// version that first listed it (A245-L1), guarded by syncMu. A host whose
	// installed list carries that version or a newer one enforces the
	// revocation: served lists only grow, and a host refuses one that drops a
	// revocation it enforces.
	listedIn map[string]uint64
	// signedContent is the list signed last, signed its bytes with the CA's
	// signature, and signedVersion the highest version signed; all guarded by
	// signMu.
	signMu        sync.Mutex
	signedContent []byte
	signed        []byte
	signedVersion uint64
}

type sshKRLRebuild struct {
	name       string
	generation string
	candidate  *sshProtocol
}

// sshMutationGuard wraps a raw SSH mutation in the API mutation guard for perm.
type sshMutationGuard func(perm authz.Permission, fn api.ProtocolMutationFunc) http.HandlerFunc

// sshRawWorkflow is the slice of the product SSH workflow the raw routes use.
type sshRawWorkflow interface {
	IssueSSHCertificate(ctx context.Context, tenantID, idempotencyKey string, req api.SSHCertificateRequest) (api.SSHCertificate, error)
	RevokeSSHCertificate(ctx context.Context, tenantID, idempotencyKey string, req api.SSHRevokeCertificateRequest) (api.SSHStatus, error)
}

// sshKRLSyncTimeout bounds how long a KRL read waits to catch up with the event
// log before it reports 503 and the host keeps its last KRL.
const sshKRLSyncTimeout = 5 * time.Second

// sshKRLSyncInterval bounds how often an unauthenticated KRL read may trigger a
// catch-up. A replay re-reads history for the scheduler sanitation floor, so
// public reads inspect the active stream metadata first and replay only when it
// changed. A revocation recorded on another replica is listed within about
// this long.
const sshKRLSyncInterval = 2 * time.Second

// A public host poll must not make one request consume an arbitrarily long
// source tail. A lagging replica advances in finite pages, as many as fit in the
// request's time, and refuses to serve a partial KRL until it reaches the
// captured head. Startup is a separate recovery operation and must rebuild the
// entire retained source before HTTP.
const sshKRLRequestReplayLimit uint64 = 8192

var errSSHKRLBehind = errors.New("server: SSH revocation projection is behind the event log")

// newSSHProtocol wires the served SSH CA surface over a built ssh.CA. A fresh KRL is
// attached so revocations published through it render as a binary KRL sshd consumes.
//
// guard and workflow must be non-nil: without them the mutating routes would be
// anonymous or unrecorded, so construction fails closed rather than serving an
// open CA.
func newSSHProtocol(ca *ssh.CA, tenantID string, guard sshMutationGuard, workflow sshRawWorkflow) (*sshProtocol, error) {
	if guard == nil {
		return nil, fmt.Errorf("server: served SSH CA requires the API mutation guard")
	}
	if workflow == nil {
		return nil, fmt.Errorf("server: served SSH CA requires the SSH workflow")
	}
	p := &sshProtocol{ca: ca, krl: ssh.NewKRL(), tenantID: tenantID, guard: guard, workflow: workflow}
	mux := http.NewServeMux()
	// Public trust material — a host must read these before it can trust anything.
	mux.HandleFunc("GET /ssh/ca", p.authorityKey)
	mux.HandleFunc("GET /ssh/krl", func(w http.ResponseWriter, r *http.Request) {
		p.serveKRL(w, r, func() ([]byte, error) { return p.KRLBytes(), nil })
	})
	mux.HandleFunc("GET /ssh/krl/signed", func(w http.ResponseWriter, r *http.Request) { p.serveKRL(w, r, p.signedKRL) })
	mux.HandleFunc("GET /ssh/krl/resets", p.serveKRLResets)
	// Mutating routes: issuance needs certs:issue; revocation needs certs:write,
	// the authority the product revoke route requires.
	mux.HandleFunc("POST /ssh/issue/user", guard(authz.CertsIssue, p.issue("user")))
	mux.HandleFunc("POST /ssh/issue/host", guard(authz.CertsIssue, p.issue("host")))
	mux.HandleFunc("POST /ssh/revoke", guard(authz.CertsWrite, p.revoke))
	p.mux = mux
	return p, nil
}

// ServeHTTP implements http.Handler.
func (p *sshProtocol) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.mux.ServeHTTP(w, r) }

// authorityKey serves the SSH CA public key (authorized_keys form) for
// TrustedUserCAKeys / @cert-authority known_hosts lines.
func (p *sshProtocol) authorityKey(w http.ResponseWriter, _ *http.Request) {
	key, err := p.ca.AuthorityKey()
	if err != nil {
		http.Error(w, "ssh: CA key unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write(key)
}

// sshIssueRequest is the JSON body for an SSH cert issuance.
type sshIssueRequest struct {
	PublicKey       string            `json:"public_key"`  // subject SSH public key (authorized_keys form)
	KeyID           string            `json:"key_id"`      // certificate key id (logged)
	Principals      []string          `json:"principals"`  // usernames (user cert) or hostnames (host cert)
	TTLSeconds      int64             `json:"ttl_seconds"` // requested validity
	CriticalOptions map[string]string `json:"critical_options,omitempty"`
	Extensions      map[string]string `json:"extensions,omitempty"`
}

// sshIssueResponse is the JSON response carrying the issued certificate.
type sshIssueResponse struct {
	Certificate string `json:"certificate"` // OpenSSH cert (authorized_keys form)
	Serial      uint64 `json:"serial"`
	KeyID       string `json:"key_id"`
	ValidBefore string `json:"valid_before"` // RFC3339
}

const maxSSHJSONBody = 1 << 16

// readSSHJSON reads a bounded raw SSH request body into v.
func readSSHJSON(r *http.Request, v any) error {
	body, err := bodylimit.ReadAll(r.Body, maxSSHJSONBody)
	if errors.Is(err, bodylimit.ErrTooLarge) {
		return api.ProtocolRequestError(http.StatusRequestEntityTooLarge, "ssh: request body too large")
	}
	if err != nil {
		return api.ProtocolRequestError(http.StatusBadRequest, "ssh: cannot read body")
	}
	if err := inputtext.OneSpelling(body); errors.Is(err, inputtext.ErrSecondSpelling) {
		return api.ProtocolRequestError(http.StatusBadRequest, "ssh: "+err.Error())
	}
	if err := json.Unmarshal(body, v); err != nil {
		return api.ProtocolRequestError(http.StatusBadRequest, "ssh: malformed request")
	}
	return nil
}

// issue mints an SSH user or host certificate through the product SSH workflow:
// the same normalization (TTL clamp, deduplicated principals, host certificates
// without user permit-* defaults or critical options), the principal allowlist
// for user certificates, and the audited signer-backed issuance.
func (p *sshProtocol) issue(certificateType string) api.ProtocolMutationFunc {
	return func(ctx context.Context, tenantID string, r *http.Request) (int, any, error) {
		var req sshIssueRequest
		if err := readSSHJSON(r, &req); err != nil {
			return 0, nil, err
		}
		request := api.SSHCertificateRequest{
			CertificateType: certificateType,
			PublicKey:       req.PublicKey,
			KeyID:           req.KeyID,
			Principals:      req.Principals,
			TTLSeconds:      req.TTLSeconds,
			CriticalOptions: req.CriticalOptions,
			Extensions:      req.Extensions,
		}
		if err := api.CheckSSHUserRules(ctx, p.userRules, request); err != nil {
			return 0, nil, err
		}
		issued, err := p.workflow.IssueSSHCertificate(ctx, tenantID, r.Header.Get("Idempotency-Key"), request)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, sshIssueResponse{
			Certificate: issued.Certificate,
			Serial:      issued.Serial,
			KeyID:       issued.KeyID,
			ValidBefore: issued.ValidBefore,
		}, nil
	}
}

// sshRevokeRequest revokes an SSH certificate by serial or key id.
type sshRevokeRequest struct {
	Serial uint64 `json:"serial,omitempty"`
	KeyID  string `json:"key_id,omitempty"`
}

// revoke records an SSH certificate revocation through the product workflow: the
// tenant's ssh.cert.revoked event is appended first, and the served KRL is a read
// model of those events, so the revocation survives restart and reaches every
// replica.
func (p *sshProtocol) revoke(ctx context.Context, tenantID string, r *http.Request) (int, any, error) {
	var req sshRevokeRequest
	if err := readSSHJSON(r, &req); err != nil {
		return 0, nil, err
	}
	if _, err := p.workflow.RevokeSSHCertificate(ctx, tenantID, r.Header.Get("Idempotency-Key"), api.SSHRevokeCertificateRequest{
		Serial: req.Serial,
		KeyID:  req.KeyID,
	}); err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

func (p *sshProtocol) Revoke(serial uint64, keyID string) {
	for _, list := range []*ssh.KRL{p.krl, p.layers.ownList()} {
		if serial != 0 {
			list.RevokeSerial(serial)
		}
		if keyID != "" {
			list.RevokeKeyID(keyID)
		}
	}
	p.krlVersion.Add(1)
}

// restoreRevocations rebuilds the served in-memory KRL from its tenant's
// immutable events before the HTTP surface is exposed, and keeps the log so
// later reads can catch up. The event log remains the source of truth (AN-2);
// without this replay, every control-plane restart would briefly publish an
// empty KRL and could let a revoked certificate work again. Malformed matching
// history fails startup closed instead of serving a partial revocation view.
func (p *sshProtocol) restoreRevocations(ctx context.Context, log *events.Log) error {
	if p == nil || p.krl == nil {
		return errors.New("server: SSH protocol is unavailable during revocation replay")
	}
	if log == nil {
		return errors.New("server: SSH revocation replay requires the event log")
	}
	p.syncMu.Lock()
	p.log = log
	p.syncMu.Unlock()
	return p.syncRevocationsWithLimit(ctx, true, 0)
}

const eventSSHKRLTimestampEnabled = "ssh.krl.timestamps.enabled"
const sshKRLTimestampPayload = `{"format":"openssh-generated-date-v1"}`

// enableKRLTimestamps runs once at SSH mount, before serving requests. A host
// refuses new bytes at an installed nonempty version. A durable format change
// advances that version exactly once and leaves an empty bootstrap at zero.
// Concurrent mounts use the same event ID. GET /ssh/krl never writes an event.
func (p *sshProtocol) enableKRLTimestamps(ctx context.Context) error {
	if p.krlTimestamps {
		return nil
	}
	id := uuid.NewSHA1(uuid.NameSpaceURL, []byte("trstctl/ssh/krl/generated-date/v1/"+p.tenantID)).String()
	if _, err := p.log.Append(ctx, events.Event{
		ID: id, Type: eventSSHKRLTimestampEnabled, TenantID: p.tenantID, Data: []byte(sshKRLTimestampPayload),
	}); err != nil {
		return fmt.Errorf("server: record SSH KRL timestamp activation: %w", err)
	}
	if err := p.syncRevocationsWithLimit(ctx, true, 0); err != nil {
		return err
	}
	if !p.krlTimestamps {
		return errors.New("server: SSH KRL timestamp activation missing after replay")
	}
	return nil
}

// syncRevocations applies tenant ssh.cert.revoked events appended since the
// last source cut this process read, whichever replica appended them. Catch-ups are
// serialized and coalesced. Unless force is set (startup or after a local
// revocation), a caller skips within sshKRLSyncInterval. Outside that window,
// an unchanged generation/head/retained-state snapshot skips the indexed read.
// Every changed snapshot still passes the full event-history safety floor.
func (p *sshProtocol) syncRevocations(ctx context.Context, force bool) error {
	ctx, cancel := context.WithTimeout(ctx, sshKRLSyncTimeout)
	defer cancel()
	// A page of the source is bounded; the request is bounded by its time. After
	// a burst of events one answer pages to the head instead of failing and
	// leaving the next requests to cover the rest.
	for {
		err := p.syncRevocationsWithLimit(ctx, force, sshKRLRequestReplayLimit)
		if !errors.Is(err, errSSHKRLBehind) || ctx.Err() != nil {
			return err
		}
	}
}

func (p *sshProtocol) syncRevocationsWithLimit(ctx context.Context, force bool, limit uint64) error {
	arrived := time.Now()
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	if p.log == nil {
		return errors.New("server: SSH revocation sync requires the event log")
	}
	if !p.syncedFrom.IsZero() {
		if p.syncedFrom.After(arrived) || (!force && arrived.Sub(p.syncedFrom) < sshKRLSyncInterval) {
			return nil
		}
	}
	before, err := p.log.Snapshot(ctx)
	if err != nil {
		return fmt.Errorf("server: inspect SSH revocation generation: %w", err)
	}
	generationChanged := p.verifiedSnapshot.Generation != "" &&
		(before.Name != p.verifiedSnapshot.Name || before.Generation != p.verifiedSnapshot.Generation)
	if generationChanged {
		if err := p.log.HistoryRewriteReady(); err != nil {
			return fmt.Errorf("server: SSH replacement generation lacks the signed rewrite verifier: %w", err)
		}
	}
	if !generationChanged && p.applied > before.LastSequence {
		return errors.New("server: SSH revocation cursor is beyond the retained event log head")
	}
	started := time.Now()
	if !force && before == p.verifiedSnapshot {
		p.rebuild = nil
		p.syncedFrom = started
		return nil
	}
	// Pin the cut explicitly. An append during replay belongs to the next
	// bounded catch-up; a rewrite or deletion of the verified prefix fails
	// closed rather than publishing an incomplete KRL.
	// Stage into a private copy. A decode error, timeout, or rewrite cannot
	// advance the live cursor or publish a partial revocation list.
	// The candidate collects only this catch-up's revocations; they join
	// listedIn when the catch-up is published.
	var candidate *sshProtocol
	if generationChanged {
		if p.rebuild == nil || p.rebuild.name != before.Name || p.rebuild.generation != before.Generation {
			p.rebuild = &sshKRLRebuild{name: before.Name, generation: before.Generation,
				candidate: &sshProtocol{krl: ssh.NewKRL(), tenantID: p.tenantID, listedIn: map[string]uint64{}}}
		}
		previous := p.rebuild.candidate
		candidate = &sshProtocol{krl: previous.krl.Clone(), layers: previous.layers.clone(), tenantID: p.tenantID,
			applied: previous.applied, listedIn: maps.Clone(previous.listedIn)}
		candidate.krlVersion.Store(previous.krlVersion.Load())
		candidate.krlTimestamps, candidate.krlGeneratedAt = previous.krlTimestamps, previous.krlGeneratedAt
	} else {
		p.rebuild = nil
		candidate = &sshProtocol{krl: p.krl.Clone(), layers: p.layers.clone(), tenantID: p.tenantID,
			applied: p.applied, listedIn: map[string]uint64{}}
		candidate.krlVersion.Store(p.krlVersion.Load())
		candidate.krlTimestamps, candidate.krlGeneratedAt = p.krlTimestamps, p.krlGeneratedAt
	}
	through := before.LastSequence
	if candidate.applied > through {
		return errors.New("server: SSH revocation rebuild cursor is beyond the replacement head")
	}
	if limit != 0 && through-candidate.applied > limit {
		through = candidate.applied + limit
	}
	p.replayCount++
	// The indexed selector must include every event applyRevocationEvent can
	// use to change the KRL. Omitting a type makes a durable PAM revocation
	// invisible even though the decoder below knows how to apply it.
	if err := p.log.ReplayTenantTypesThrough(ctx, p.tenantID, candidate.applied+1, through,
		[]string{eventSSHCertRevoked, eventSSHKRLTimestampEnabled, eventSSHKRLAdopted, eventSSHKRLAdoptionReset, projections.EventPAMSessionRevocationRequested, projections.EventPAMSSHSigningRecoveryRequested}, candidate.applyRevocationEvent); err != nil {
		return fmt.Errorf("server: replay SSH revocations: %w", err)
	}
	after, err := p.log.Snapshot(ctx)
	if err != nil {
		return fmt.Errorf("server: verify SSH revocation generation: %w", err)
	}
	if after.Name != before.Name || after.Generation != before.Generation ||
		after.FirstSequence != before.FirstSequence || after.NumDeleted != before.NumDeleted ||
		after.LastSequence < before.LastSequence || after.Messages < before.Messages || after.Bytes < before.Bytes ||
		after.Messages-before.Messages != after.LastSequence-before.LastSequence {
		return errors.New("server: SSH revocation generation changed during replay")
	}
	if through > candidate.applied {
		candidate.applied = through // a retained trailing gap is still covered
	}
	if generationChanged {
		if through < before.LastSequence {
			p.rebuild.candidate = candidate
			p.syncedFrom = time.Time{}
			return fmt.Errorf("%w: rebuilt %d of %d replacement positions", errSSHKRLBehind, through, before.LastSequence)
		}
		if p.krlTimestamps && (!candidate.krlTimestamps || candidate.KRLVersion() == p.KRLVersion() && !candidate.krlGeneratedAt.Equal(p.krlGeneratedAt)) {
			return errors.New("server: replacement SSH history changed a published KRL generation time")
		}
		// A replacement history may narrow the list only by a reset this
		// process already applied or the replacement itself records.
		if !candidate.krl.ContainsAll(p.krl) && !candidate.layers.withReleased(candidate.krl).ContainsAll(p.krl) || candidate.krlVersion.Load() < p.krlVersion.Load() {
			return errors.New("server: replacement SSH revocation generation omits an already served denial")
		}
	}
	p.krl = candidate.krl
	p.layers = candidate.layers
	p.krlTimestamps, p.krlGeneratedAt = candidate.krlTimestamps, candidate.krlGeneratedAt
	p.krlVersion.Store(candidate.krlVersion.Load())
	p.applied = candidate.applied
	if generationChanged {
		p.listedIn = candidate.listedIn
		p.rebuild = nil
	} else if p.listedIn == nil {
		p.listedIn = make(map[string]uint64, len(candidate.listedIn))
	}
	if !generationChanged {
		maps.Copy(p.listedIn, candidate.listedIn)
	}
	if through < before.LastSequence {
		// Keep the verified head and poll throttle behind the source. The
		// partial projection is private to this process; every served read
		// returns 503 until a later page reaches the current head.
		p.syncedFrom = time.Time{}
		return fmt.Errorf("%w: covered %d of %d", errSSHKRLBehind, through, before.LastSequence)
	}
	p.verifiedSnapshot = before
	p.syncedFrom = started
	return nil
}

// applyRevocationEvent applies one selected event under syncMu. The caller
// advances the source cursor to the verified cut, including unrelated gaps.
func (p *sshProtocol) applyRevocationEvent(event events.Event) error {
	previous := p.KRLVersion()
	if event.Type == eventSSHKRLTimestampEnabled && event.TenantID == p.tenantID {
		var activation struct {
			Format string `json:"format"`
		}
		if err := json.Unmarshal(event.Data, &activation); err != nil || activation.Format != "openssh-generated-date-v1" {
			return fmt.Errorf("decode SSH KRL format event %d: invalid format", event.Sequence)
		}
		if !p.krlTimestamps && previous > 0 {
			p.krlVersion.Add(1)
		}
		p.krlTimestamps = true
	}
	if event.Type == eventSSHCertRevoked && event.TenantID == p.tenantID {
		var req sshRevokeRequest
		if err := json.Unmarshal(event.Data, &req); err != nil {
			return fmt.Errorf("decode ssh.cert.revoked event %d: %w", event.Sequence, err)
		}
		req.KeyID = strings.TrimSpace(req.KeyID)
		if req.Serial == 0 && req.KeyID == "" {
			return fmt.Errorf("decode ssh.cert.revoked event %d: serial or key_id is required", event.Sequence)
		}
		if events.ContainsPrivacyErasurePlaceholder(req.KeyID) {
			return fmt.Errorf("decode ssh.cert.revoked event %d: key_id is not a durable revocation selector", event.Sequence)
		}
		p.Revoke(req.Serial, req.KeyID)
		if p.listedIn != nil {
			p.listedIn[event.ID] = p.krlVersion.Load()
		}
	}
	if event.Type == eventSSHKRLAdopted && event.TenantID == p.tenantID {
		if err := p.applySSHKRLAdoption(event); err != nil {
			return err
		}
	}
	if event.Type == eventSSHKRLAdoptionReset && event.TenantID == p.tenantID {
		if err := p.applySSHKRLAdoptionReset(event); err != nil {
			return err
		}
	}
	if event.Type == projections.EventPAMSessionRevocationRequested && event.TenantID == p.tenantID {
		var req struct {
			ID     string `json:"id"`
			Serial uint64 `json:"ssh_serial"`
			KeyID  string `json:"ssh_key_id"`
		}
		if err := json.Unmarshal(event.Data, &req); err != nil {
			return fmt.Errorf("decode PAM SSH revocation event %d: %w", event.Sequence, err)
		}
		// A direct session's one certificate is revoked by serial and key ID.
		// A gateway session (A254) is opened with no certificate (serial 0):
		// its gateway's certificates, signed per claim, all carry the
		// session's key ID, which revokes every one of them.
		if req.KeyID == "pam:"+req.ID {
			p.Revoke(req.Serial, req.KeyID)
		}
	}
	if event.Type == projections.EventPAMSSHSigningRecoveryRequested && event.TenantID == p.tenantID {
		var req projections.PAMSSHSigningRecoveryRequested
		if err := json.Unmarshal(event.Data, &req); err != nil {
			return fmt.Errorf("decode PAM SSH signing recovery event %d: %w", event.Sequence, err)
		}
		if req.ID == "" || req.KeyID != "pam:"+req.ID {
			return fmt.Errorf("decode PAM SSH signing recovery event %d: invalid key ID", event.Sequence)
		}
		p.Revoke(0, req.KeyID)
	}
	if version := p.KRLVersion(); version != previous {
		if version < previous {
			return errors.New("server: SSH KRL version exhausted")
		}
		if p.krlTimestamps {
			if event.Time.Unix() <= 0 {
				return fmt.Errorf("server: missing generation time on SSH KRL event %d", event.Sequence)
			}
			p.krlGeneratedAt = event.Time.UTC()
		}
	}
	if event.Sequence > p.applied {
		p.applied = event.Sequence
	}
	return nil
}

func (p *sshProtocol) KRLVersion() uint64 { return p.krlVersion.Load() }

// revocationsListedIn returns the KRL version that first listed each named
// ssh.cert.revoked event; an event this replica has not applied yet is absent.
func (p *sshProtocol) revocationsListedIn(eventIDs []string) map[string]uint64 {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	out := make(map[string]uint64, len(eventIDs))
	for _, id := range eventIDs {
		if version, ok := p.listedIn[id]; ok {
			out[id] = version
		}
	}
	return out
}

func (p *sshProtocol) RevokedCount() int {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	return p.krl.Count()
}

// serveKRL emits the current KRL in the OpenSSH BINARY KRL format (PROTOCOL.krl) —
// the artifact sshd's RevokedKeys directive consumes and `ssh-keygen -Qf` reads
// (INTEROP-009). The JSON snapshot sshd cannot load is deliberately not served here.
// It first catches up with the event log (at most once per sshKRLSyncInterval), so
// a KRL from any replica lists every revocation recorded more than that long
// before the request; if it cannot, it answers 503 and the host keeps its last
// KRL rather than loading an incomplete one.
//
// The list with the CA's signature has a path of its own. Agents of earlier versions refuse a
// signed list, and a host that cannot read its list would go on accepting what was revoked.
func (p *sshProtocol) serveKRL(w http.ResponseWriter, r *http.Request, list func() ([]byte, error)) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Trstctl-Tenant-ID", p.tenantID)
	ctx, cancel := context.WithTimeout(r.Context(), sshKRLSyncTimeout)
	defer cancel()
	if err := p.syncRevocations(ctx, false); err != nil {
		http.Error(w, "ssh: the revocation list cannot be brought up to date; keep the last KRL and retry", http.StatusServiceUnavailable)
		return
	}
	der, err := list()
	if err != nil {
		http.Error(w, "ssh: the revocation list cannot be signed; keep the last KRL and retry", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="trstctl.krl"`)
	_, _ = w.Write(der)
}

// AuthorityKey exposes the SSH CA public key for the assembled-server acceptance test
// (so it can verify an issued cert against the CA without an HTTP round-trip).
func (p *sshProtocol) AuthorityKey() ([]byte, error) { return p.ca.AuthorityKey() }

// CA exposes the wrapped ssh.CA for the acceptance test.
func (p *sshProtocol) CA() *ssh.CA { return p.ca }

// KRLBytes returns the current binary KRL (for the acceptance test / ssh-keygen -Qf).
func (p *sshProtocol) KRLBytes() []byte {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	return p.krl.DistributeKRLAt(p.krlVersion.Load(), p.krlGeneratedAt)
}

// errSSHKRLVersionBackwards stops a list whose version is lower than one
// already signed here. Hosts refuse such a list; signing it would only make a
// replica look newer than it is.
var errSSHKRLVersionBackwards = errors.New("server: the SSH revocation list version would go backwards")

// signedKRL is the current list with the SSH CA's signature, made in the
// signer. One content is signed once: the same bytes answer every read until
// the list changes, so a host sees the same digest on every poll.
func (p *sshProtocol) signedKRL() ([]byte, error) {
	content := p.KRLBytes()
	p.signMu.Lock()
	defer p.signMu.Unlock()
	if p.signedContent != nil && bytes.Equal(p.signedContent, content) {
		return p.signed, nil
	}
	if len(content) < 20 || binary.BigEndian.Uint64(content[12:20]) < p.signedVersion {
		return nil, errSSHKRLVersionBackwards
	}
	signed, err := p.ca.SignKRL(content)
	if err != nil {
		return nil, err
	}
	p.signedContent, p.signed, p.signedVersion = content, signed, binary.BigEndian.Uint64(content[12:20])
	return signed, nil
}

// spiffeProtocol holds the assembled SPIFFE Workload API gRPC server and its UDS
// path. It is served over the socket by Server.RunSPIFFE (a gRPC service, not on the
// HTTP mux).
type spiffeProtocol struct {
	// entries are the registration entries as the Workload API serves them.
	entries                []spiffe.RegistrationEntry
	server                 *spiffe.WorkloadAPIServer
	socket                 string
	tenantID               string
	registrationEntryCount int
	bulkheadReady          bool
	// activated is the listener an eval profile's activation bound. It is set
	// before the activation gate opens and read only after it.
	activated net.Listener
	// localWorkloadsServed (A85): protocols.spiffe.serve_local_workloads.
	localWorkloadsServed bool
	running              atomic.Bool
	// hostEntries are the entries the settings name for host agents, and issued
	// holds the newest SVID fetched for each (epic B8).
	hostEntries []config.SPIFFEEntry
	issued      *spiffeIssuanceLedger
	// wl is the underlying issuance server, kept so the agent channel can reach
	// it for node-scoped fetches (epic B3). The Workload API server above wraps
	// the same value for the control plane's own socket; the agent path needs
	// the node-scoped entry point the wrapper does not expose.
	wl *spiffe.Server
	// trustDomain is carried for the console's per-host status view.
	trustDomain string
	// issuer signs the token exchange's JWT-SVIDs (M4) with the SPIFFE JWT key.
	issuer tenantSPIFFEIssuer
	// oidcIssuerBase is protocols.spiffe.oidc_issuer_url: each tenant's
	// published OpenID issuer is <base>/oidc/<tenant-id> (N5).
	oidcIssuerBase string
	// jwtKeys is the rotating JWT signing key behind issuer (N5-L3).
	jwtKeys *workloadJWTKeyRing
	// opaqueAudiences are protocols.spiffe.opaque_token_audiences: an access
	// token for them is opaque, introspected by their resource servers (M4-L3).
	opaqueAudiences map[string]bool
	// exchanges are protocols.spiffe.exchange_tenants by lower-case tenant ID,
	// each with its own trust domain and JWT key ring (M4-L5).
	exchanges map[string]*workloadExchange
	// exchangeLimiter bounds each client address's POST /oauth2/token
	// requests (M4-L6).
	exchangeLimiter *clientRateLimiter
	// exchangeEndpoint bounds the whole route regardless of how many client
	// addresses call it (C0486).
	exchangeEndpoint *clientRateLimiter
	// allTenants serves every live tenant's exchange, each created on first
	// use under tenantSuffix (N5-L2).
	allTenants   bool
	tenantSuffix string
	jwtClient    *signing.Client
	jwtAlgorithm crypto.Algorithm
	lazyMu       sync.Mutex
	lazy         map[string]*workloadExchange
}

// RunSPIFFE serves the SPIFFE Workload API gRPC server on its UDS until ctx is
// canceled (EXC-WIRE-02 / INTEROP-004). The production runtime prebinds the
// socket, then starts this worker; an unexpected serve failure stops HTTP.
func (s *Server) RunSPIFFE(ctx context.Context) {
	if err := s.runSPIFFE(ctx, s.spiffeBoundListener); err != nil && ctx.Err() == nil {
		if s.spiffeRuntimeFailure != nil {
			select {
			case s.spiffeRuntimeFailure <- fmt.Errorf("SPIFFE Workload API: %w", err):
			default:
			}
			return
		}
		s.logger.Error("spiffe workload API server stopped", "error", err.Error())
	}
}

func (s *Server) runSPIFFE(ctx context.Context, bound net.Listener) error {
	if s.protocols == nil || s.protocols.spiffe == nil {
		if bound != nil {
			_ = bound.Close()
		}
		return nil
	}
	if !s.protocols.activation.Wait(ctx) {
		if bound != nil {
			_ = bound.Close()
		}
		return nil
	}
	sp := s.protocols.spiffe
	if bound == nil {
		bound = sp.activated
	}
	sp.running.Store(true)
	defer sp.running.Store(false)
	if bound != nil {
		return spiffe.ServeWorkloadAPIListener(ctx, bound, sp.server)
	}
	return spiffe.ServeWorkloadAPI(ctx, sp.socket, sp.server)
}

// SPIFFESocket returns the UDS path the SPIFFE Workload API is served on, or "" when
// SPIFFE is not served. Exposed for the acceptance test (it dials this socket).
func (s *Server) SPIFFESocket() string {
	if s.protocols == nil || s.protocols.spiffe == nil {
		return ""
	}
	return s.protocols.spiffe.socket
}
