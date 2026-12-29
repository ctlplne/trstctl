// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"fmt"
	"time"
)

type issuerLifetime struct {
	backdate time.Duration
	fallback time.Duration
}

// WithIssuerLifetime accounts for a backdated start when the issuer measures
// TTL from now and rounds it up to seconds. A nil option leaves other CAs alone.
func WithIssuerLifetime(backdate, fallback time.Duration) Option {
	return func(s *IssuanceService) {
		s.issuerLifetime = &issuerLifetime{backdate: backdate, fallback: fallback}
	}
}

func (s *IssuanceService) providerPayload(req IssueRequest) (ExternalIssuePayload, error) {
	cmd := newExternalIssuePayload(s.outboxAuthorityID, req)
	policy := s.issuerLifetime
	if policy == nil || req.resolvedProfile == nil || req.resolvedProfile.MaxValidity <= 0 {
		return cmd, nil
	}
	limit := time.Duration(req.resolvedProfile.MaxValidity)
	if policy.backdate < 0 || policy.backdate >= limit || limit-policy.backdate < time.Second {
		return ExternalIssuePayload{}, fmt.Errorf("%w: issuer backdating leaves less than one second of validity", ErrExternalProfileRefused)
	}
	// Leave room for the full signed interval, including the issuer's backdate.
	// The signed result is still independently checked against the pinned profile.
	capTTL := (limit - policy.backdate).Truncate(time.Second)
	requested := req.TTL
	if requested <= 0 {
		requested = policy.fallback
	}
	if requested <= 0 || requested > capTTL {
		cmd.ProviderTTLNanos = int64(capTTL)
	} else if req.TTL <= 0 {
		cmd.ProviderTTLNanos = int64(requested)
	}
	return cmd, nil
}
