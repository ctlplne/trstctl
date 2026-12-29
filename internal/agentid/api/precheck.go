// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditsink"
)

// ErrDelegationRefused is a request that can never be issued as it is. Its text
// names the hop and what is wrong.
var ErrDelegationRefused = errors.New("agentid api: delegation refused")

// IssuanceStatusRefused ends a queued request that turned out not to be
// allowed. It is not tried again.
const IssuanceStatusRefused = "refused"

// precheck refuses, before anything is queued, what the signer would refuse for
// reasons that are already known. A refusal is recorded once.
func (s *service) precheck(ctx context.Context, tenantID string, req IssueChainBoundRequest) error {
	if s.repo == nil || len(req.Chain) == 0 {
		return nil
	}
	var body delegation.PreconditionsBody
	if err := json.Unmarshal(req.Chain, &body); err != nil {
		return fmt.Errorf("decode delegation chain: %w", ErrInvalidIssuanceChain)
	}
	registered, err := s.repo.ListRootAnchors(ctx, tenantID)
	if err != nil {
		return err
	}
	anchors := make(map[string]delegation.RootAnchor, len(registered))
	for _, a := range registered {
		anchors[a.KeyID] = delegation.RootAnchor{PublicDER: a.PublicDER, AuthRef: a.AuthRef}
	}
	reader := revoke.NewDirectiveRevocationReader(s.repo, ctx)
	gone, err := reader.IsSubjectRevoked(tenantID, req.AgentID)
	if err != nil {
		return err
	}
	sentence := delegation.Precheck(delegation.PrecheckInput{
		TenantID: tenantID, AgentID: req.AgentID, DesignatedClass: req.DesignatedClass,
		ResourceValues: req.ResourceValues, DeclaredTools: req.DeclaredTools,
		Chain: body.Chain, HeadKeyProof: body.HeadKeyProof, SubjectRepr: req.AgentStackRepr,
		RequestedTTL: time.Duration(req.TTLSeconds) * time.Second,
		Anchors:      anchors, Revocations: reader, Now: time.Now(),
	})
	// A chain's own refusal names the hop; say this only when nothing else does.
	if sentence == "" && gone {
		sentence = fmt.Sprintf("agent %q was withdrawn", req.AgentID)
	}
	if sentence == "" {
		return nil
	}
	if strings.HasSuffix(sentence, "revocation reader error") {
		return errors.New("agentid api: the withdrawals could not be read; retry")
	}
	if s.log != nil && auditsink.AdmitRefusal(tenantID, "agent.identity.refused", time.Now()) {
		if err := auditsink.Emit(ctx, audit.NewAuditor(s.log), nil, "agent.identity.refused", tenantID,
			auditsink.Object("agent_id", req.AgentID, "reason", sentence)); err != nil {
			return fmt.Errorf("agentid api: record the refusal: %w", err)
		}
	}
	return fmt.Errorf("%w: %s", ErrDelegationRefused, sentence)
}
