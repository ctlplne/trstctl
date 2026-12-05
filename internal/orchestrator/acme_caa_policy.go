// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/projections"
)

// ErrACMECAAIssuerDomain rejects a CAA issuer that is not a DNS name.
var ErrACMECAAIssuerDomain = errors.New("orchestrator: the CAA issuer must be a DNS name such as ca.example.com, or empty to turn the check off")

// SetACMECAAPolicy records the tenant's CAA issuer (M0084, owner decision
// 2026-12-05). With an issuer set, the tenant's ACME server checks live CAA
// records for every order before finalizing; an empty issuer turns the
// tenant-wide check off.
func (o *Orchestrator) SetACMECAAPolicy(ctx context.Context, tenantID, issuerDomain, setBy string) (projections.ACMECAAPolicySet, error) {
	issuerDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(issuerDomain), "."))
	setBy = strings.TrimSpace(setBy)
	if setBy == "" {
		return projections.ACMECAAPolicySet{}, errors.New("orchestrator: a CAA issuer change needs the operator who made it")
	}
	if issuerDomain != "" && !caaIssuerDomainValid(issuerDomain) {
		return projections.ACMECAAPolicySet{}, ErrACMECAAIssuerDomain
	}
	set := projections.ACMECAAPolicySet{IssuerDomain: issuerDomain, SetBy: setBy, SetAt: time.Now().UTC()}
	raw, err := json.Marshal(set)
	if err != nil {
		return projections.ACMECAAPolicySet{}, err
	}
	if _, err := o.emit(ctx, projections.EventACMECAAPolicySet, tenantID, raw); err != nil {
		return projections.ACMECAAPolicySet{}, err
	}
	return set, nil
}

// caaIssuerDomainValid reports a lower-case DNS name of at least two labels
// (RFC 8659 section 4.2 issuer-domain-name).
func caaIssuerDomainValid(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
