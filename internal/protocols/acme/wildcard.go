// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"fmt"
	"strings"
)

// The transient DNS-01 solver publishes wildcard records at the base name.
// The served protocol can also verify an explicitly enabled standing record.
func wildcardMethod(method string) bool {
	return method == ChallengeDNS01 || method == ChallengeDNSPersist01
}

// IsWildcard reports whether an identifier is a wildcard request.
func IsWildcard(domain string) bool { return strings.HasPrefix(domain, "*.") }

// WildcardPolicy is the per-profile governance decision for wildcard requests.
type WildcardPolicy struct {
	// AllowWildcards permits `*.<domain>` issuance under the bound profile. Default false:
	// wildcards are refused unless a profile opts in.
	AllowWildcards bool
}

// CheckWildcard applies the profile decision to the transient DNS-01 solver.
func (p WildcardPolicy) CheckWildcard(domain, method string) error {
	if !IsWildcard(domain) {
		return nil
	}
	if !p.AllowWildcards {
		return fmt.Errorf("acme: wildcard issuance for %q is not permitted by the bound profile", domain)
	}
	if method != ChallengeDNS01 {
		return fmt.Errorf("acme: wildcard %q requires dns-01 validation, not %q", domain, method)
	}
	return nil
}

func (s *Server) checkWildcardPermission(ctx context.Context, policy orderPolicy, domain string) error {
	if !IsWildcard(domain) {
		return nil
	}
	allowed := policy.allowWildcards
	if !policy.bound && s.unboundWildcardPolicy != nil {
		var err error
		allowed, err = s.unboundWildcardPolicy(ctx, domain)
		if err != nil {
			return err
		}
	}
	if !allowed {
		return fmt.Errorf("%w: wildcard issuance is disabled. The issuing policy must enable allow_wildcards and require DNS proof", errDVMethodNotAllowed)
	}
	return nil
}

// A replayed ready order may predate wildcard validation. Require the
// validated DNS challenge for the exact wildcard on this order. A valid
// authorization for the bare name is a separate decision.
func (s *Server) wildcardProof(o *order, domain string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range o.authzIDs {
		az := s.authzs[id]
		if az == nil || az.orderID != o.id || az.domain != domain || az.status != statusValid {
			continue
		}
		for _, ch := range az.challenges {
			if ch != nil && ch.authzID == id && ch.status == statusValid && wildcardMethod(ch.typ) {
				return ch.typ
			}
		}
	}
	return ""
}
