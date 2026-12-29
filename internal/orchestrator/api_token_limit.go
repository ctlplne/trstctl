// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// APITokenLimit limits a token to one certificate authority and one certificate rule.
type APITokenLimit struct {
	AuthorityID string
	ProfileName string
}

// IsSet reports whether either half of the limit is named.
func (l APITokenLimit) IsSet() bool { return l.AuthorityID != "" || l.ProfileName != "" }

// APITokenLimitError says why a token cannot carry the limit it asks for. The text is
// meant for the person who made the request.
type APITokenLimitError struct{ Detail string }

func (e *APITokenLimitError) Error() string { return e.Detail }

// ValidateAPITokenLimit refuses a limit that the token cannot carry. Only a token whose scopes
// are exactly certs:issue may be limited, and both the authority and the rule must be
// active in the tenant, so that a typo does not make a token that issues nothing.
func (o *Orchestrator) ValidateAPITokenLimit(ctx context.Context, tenantID string, scopes []string, limit APITokenLimit) error {
	if !limit.IsSet() {
		return nil
	}
	if limit.AuthorityID == "" || limit.ProfileName == "" {
		return &APITokenLimitError{"name both the certificate authority and the certificate rule: a token is limited to one authority and one rule together"}
	}
	if len(scopes) != 1 || scopes[0] != "certs:issue" {
		return &APITokenLimitError{"only a token whose scope is exactly certs:issue can be limited to one authority and one rule: any other scope would reach beyond them"}
	}
	authority, err := o.store.GetCAAuthority(ctx, tenantID, limit.AuthorityID)
	if store.IsNotFound(err) {
		return &APITokenLimitError{fmt.Sprintf("certificate authority %q does not exist in this tenant; list the authorities and use one of their IDs", limit.AuthorityID)}
	}
	if err != nil {
		return err
	}
	if authority.Status != "active" {
		return &APITokenLimitError{fmt.Sprintf("certificate authority %q is %s; limit the token to an active authority", limit.AuthorityID, authority.Status)}
	}
	record, err := o.store.GetActiveProfile(ctx, tenantID, limit.ProfileName)
	if store.IsNotFound(err) {
		return &APITokenLimitError{fmt.Sprintf("certificate rule %q is not active in this tenant; create the rule first", limit.ProfileName)}
	}
	if err != nil {
		return err
	}
	var spec profile.CertificateProfile
	if err := json.Unmarshal(record.Spec, &spec); err != nil {
		return fmt.Errorf("orchestrator: decode profile %q: %w", limit.ProfileName, err)
	}
	if spec.ManagedCAID != "" && spec.ManagedCAID != authority.ID {
		return &APITokenLimitError{fmt.Sprintf("certificate rule %q is bound to another authority (%s) and would refuse every request from %s", limit.ProfileName, spec.ManagedCAID, authority.ID)}
	}
	return nil
}

// CreateLimitedAPIToken is CreateAPIToken for a token limited to one authority and one rule.
// It refuses a limit that ValidateAPITokenLimit refuses.
func (o *Orchestrator) CreateLimitedAPIToken(ctx context.Context, tenantID, subject string, scopes []string, expiresAt *time.Time, limit APITokenLimit) (store.APITokenRecord, []byte, error) {
	limit.AuthorityID, limit.ProfileName = strings.TrimSpace(limit.AuthorityID), strings.TrimSpace(limit.ProfileName)
	if err := o.ValidateAPITokenLimit(ctx, tenantID, scopes, limit); err != nil {
		return store.APITokenRecord{}, nil, err
	}
	return o.createAPIToken(ctx, tenantID, subject, scopes, expiresAt, apiTokenShape{limit: limit})
}
