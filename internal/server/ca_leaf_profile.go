// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// requestLeafProfile applies the certificate profile that a managed-CA request
// names to the authority's leaf profile: the profile's extended key usages,
// validity ceiling, key rules and names then bind the signing, and a profile
// bound to a CA signs only from that CA. A request without a profile name
// keeps the authority's profile as it is.
func (h *caHierarchyService) requestLeafProfile(ctx context.Context, tenantID string, requestedCAID string, ca store.CAAuthority,
	name string, csrDER []byte, ttl time.Duration, base crypto.LeafProfile,
) (crypto.LeafProfile, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return base, nil
	}
	record, err := h.store.GetActiveProfile(ctx, tenantID, name)
	if store.IsNotFound(err) {
		return crypto.LeafProfile{}, fmt.Errorf("%w: profile %q is not active; create it first with profiles create", api.ErrCAHierarchyInvalid, name)
	}
	if err != nil {
		return crypto.LeafProfile{}, err
	}
	var spec profile.CertificateProfile
	if err := json.Unmarshal(record.Spec, &spec); err != nil {
		return crypto.LeafProfile{}, fmt.Errorf("server: decode profile %q: %w", name, err)
	}
	if spec.ManagedCAID != "" && spec.ManagedCAID != ca.ID && spec.ManagedCAID != requestedCAID {
		return crypto.LeafProfile{}, fmt.Errorf("%w: profile %q is bound to another CA (%s); issue from that CA or use a profile bound to this one",
			api.ErrCAHierarchyInvalid, name, spec.ManagedCAID)
	}
	// The protocol list of a profile bound to a CA names the protocols that clients enroll
	// with. An operator who issues from that CA directly is no enrollment client, and the
	// list cannot name the API, so the check does not apply to this call.
	protocol := "api"
	if spec.ManagedCAID != "" {
		protocol = ""
	}
	info, err := crypto.InspectCSR(csrDER)
	if err != nil {
		return crypto.LeafProfile{}, fmt.Errorf("%w: the certificate request cannot be read: %v", api.ErrCAHierarchyInvalid, err)
	}
	if err := spec.Validate(profile.Request{
		KeyAlgorithm: info.KeyAlgorithm, KeyBits: info.KeyBits, RequestedEKUs: info.RequestedEKUs, TTL: ttl, Protocol: protocol,
		DNSNames: info.DNSNames, IPAddresses: info.IPAddresses, EmailAddresses: info.EmailAddresses, URIs: info.URIs,
	}); err != nil {
		var refusal *profile.Refusal
		if errors.As(err, &refusal) {
			return crypto.LeafProfile{}, fmt.Errorf("%w: %v", api.ErrCAHierarchyInvalid, err)
		}
		return crypto.LeafProfile{}, err
	}
	return spec.LeafProfile(base, spec.EffectiveEKUs()), nil
}
