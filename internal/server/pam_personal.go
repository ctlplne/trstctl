// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
)

// Personal access requires a recent authentication even on a target with
// no template. A shorter template window takes precedence at both stages.
func personalWindow(req api.PAMSessionRequest) time.Duration {
	const window = 5 * time.Minute
	if req.ResolvedReauthenticateWithin > 0 {
		return min(window, req.ResolvedReauthenticateWithin)
	}
	return window
}

func personalAccessOff() error {
	return fmt.Errorf("%w: this target requires workload evidence. Choose a target registered for personal sessions", api.ErrPAMRejected)
}

// personalSignIn is local to one PAM operation. Never register it as a
// workload identity source. Evidence comes from the authenticated request,
// and an interactive reauthentication must preserve the same subject.
// The attestation timestamps the check. Its stable claims let a new sign-in
// by the original applicant complete the exact reviewed request.
type personalSignIn struct {
	tenantID, subject string
	window            time.Duration
	service           *pamService
}

func (personalSignIn) Method() string { return api.PAMPersonalMethod }
func (p personalSignIn) Attest(ctx context.Context, payload []byte) (attest.Attestation, error) {
	if len(payload) != 0 {
		return attest.Attestation{}, fmt.Errorf("%w: personal sign-in takes no payload", api.ErrPAMRejected)
	}
	signed := api.PAMPersonalSignIn(ctx, p.tenantID, p.subject)
	if err := p.service.requireFreshSignIn(p.window, signed); err != nil {
		return attest.Attestation{}, err
	}
	return attest.Attestation{Subject: p.subject, Selectors: []string{"identity_source:" + api.PAMPersonalMethod},
		Claims: map[string]string{"identity_source": api.PAMPersonalMethod, "tenant_id": p.tenantID}}, nil
}

func (s *pamService) verifyPersonalSignIn(ctx context.Context, tenantID, requester string, req api.PAMSessionRequest) (*attest.Verifier, attest.Attestation, error) {
	source := personalSignIn{tenantID: tenantID, subject: requester, service: s, window: personalWindow(req)}
	verifier, err := attest.NewVerifier(attest.Config{TenantID: tenantID, Attestors: []attest.Attestor{source}, Clock: s.clock, Audit: s.audit})
	if err != nil {
		return nil, attest.Attestation{}, err
	}
	att, err := verifier.Verify(ctx, req.Method, req.Payload)
	if err != nil {
		return nil, attest.Attestation{}, fmt.Errorf("%w: %w", api.ErrPAMRejected, err)
	}
	return verifier, att, nil
}

// CheckPAMPersonalReplay checks the current session on HTTP cache hits.
// A cached proposal is only a receipt. Returning a direct credential also
// requires the exact grant to still be active and its target unchanged.
// Database gateway reference replays perform their own checks via preparePAMSessionOpen.
func (s *Server) CheckPAMPersonalReplay(ctx context.Context, tenantID, requester, key, sessionID string, req api.PAMSessionRequest) error {
	if s.pam == nil {
		return api.ErrPAMUnavailable
	}
	if req.Method != api.PAMPersonalMethod {
		return api.ErrPAMRejected
	}
	p := s.pam
	req, _, _, err := p.withTemplate(ctx, tenantID, req)
	if err != nil {
		return err
	}
	if err := p.validate(ctx, tenantID, key, requester, req); err != nil {
		return err
	}
	if sessionID == "" {
		return nil
	}
	if sessionID != pamSessionID(tenantID, key) {
		return api.ErrPAMRejected
	}
	rec, err := p.store.GetPAMSession(ctx, tenantID, sessionID)
	if err != nil {
		return err
	}
	if rec.Status != api.PAMSessionStatusActive || !p.clock().Before(rec.ExpiresAt) {
		return api.ErrPAMTerminal
	}
	live := pamSessionFromStore(rec)
	if rec.RequestedBy != requester || rec.Subject != requester || live.Attestation == nil || live.Attestation.Method != api.PAMPersonalMethod {
		return api.ErrPAMRejected
	}
	approval, err := p.store.GetOperationApproval(ctx, tenantID, req.ApprovalRequestID)
	if err != nil {
		return err
	}
	digest, err := p.approvalCommandDigest(ctx, tenantID, requester, req, *live.Attestation)
	if err != nil {
		return err
	}
	if approval.Requester != requester || approval.IntentDigest != req.IntentDigest || !containsExactString(approval.EvidenceRefs, "pam-command-sha256:"+digest) {
		return api.ErrPAMRejected
	}
	return nil
}
