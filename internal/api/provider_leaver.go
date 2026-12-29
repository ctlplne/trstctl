// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ProviderLeaver is a provider's operator whose access ends in every customer. Identifiers are
// the names the person goes by: directory ID, identity-provider subject, user name and email.
type ProviderLeaver struct {
	OperatorID string
	Names      []ProviderName
	By         string
	// SignedOutOnly ends the work sessions and leaves the host tokens: the identity provider
	// signed the person out, and they have not left.
	SignedOutOnly bool
}

// ProviderName is one name a person goes by, and what kind of name it is.
type ProviderName struct {
	Kind, Name string
}

// ProviderMailName is the kind of name that is compared without regard to case.
const ProviderMailName = "email address"

// matchProviderName answers which of the leaver's names a token's subject is: the whole name,
// never a part of it.
func matchProviderName(names []ProviderName, subject string) string {
	for _, name := range names {
		if name.Name != "" && (name.Name == subject || name.Kind == ProviderMailName && strings.EqualFold(name.Name, subject)) {
			return name.Kind
		}
	}
	return ""
}

// ProviderHostCredential is a token made on the provider's host.
type ProviderHostCredential struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	MadeBy  string `json:"made_by,omitempty"`
	// MatchedBy says which of the leaver's names the subject is, so that a person can check it.
	MatchedBy string `json:"matched_by,omitempty"`
}

// ProviderLeft is what ending a leaver's access did in one customer. Kept lists the other tokens
// of the provider's host that still work there, for a person to judge. The customer's own tokens
// are neither touched nor listed.
type ProviderLeft struct {
	WorkEnded     int                      `json:"work_sessions_ended"`
	TokensRevoked []ProviderHostCredential `json:"tokens_revoked"`
	TokensKept    []ProviderHostCredential `json:"host_tokens_kept"`
}

const providerLeaverTokenPage = 500

// EndProviderOperator ends a leaver's work sessions in the tenant and revokes the tokens of the
// provider's host that act as them.
func (a *API) EndProviderOperator(ctx context.Context, tenantID string, leaver ProviderLeaver) (ProviderLeft, error) {
	out := ProviderLeft{TokensRevoked: []ProviderHostCredential{}, TokensKept: []ProviderHostCredential{}}
	if a.store == nil || a.orch == nil || leaver.OperatorID == "" {
		return out, errors.New("api: ending a provider operator's access is not configured")
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: authz.ProviderSubject(leaver.By)})
	own, _, err := a.store.ProviderPermissionsFor(ctx, tenantID)
	if err != nil {
		return out, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, work := range own.Work {
		if work.OperatorID != leaver.OperatorID || !work.Open(now) {
			continue
		}
		if err := a.orch.EndProviderWork(ctx, tenantID, projections.ProviderWorkChanged{ID: work.ID, OperatorID: work.OperatorID,
			Operator: work.Operator, At: now, ExpiresAt: work.ExpiresAt, EndedBy: authz.ProviderSubject(leaver.By)}); err != nil {
			return out, err
		}
		if err := a.store.ExpireProviderWorkBootstrapTokens(ctx, tenantID, work.ID); err != nil {
			return out, err
		}
		if err := a.endProviderAccess(ctx, tenantID, work, authz.ProviderSubject(leaver.By), "provider-leaver:"+work.ID); err != nil {
			return out, err
		}
		out.WorkEnded++
	}
	if leaver.SignedOutOnly {
		return out, nil
	}
	after := store.ZeroUUID
	for {
		tokens, err := a.store.ListAPITokensPage(ctx, tenantID, after, "", false, providerLeaverTokenPage)
		if err != nil {
			return out, err
		}
		for _, token := range tokens {
			after = token.ID
			if token.Origin != store.APITokenOriginHostCLI {
				continue
			}
			credential := ProviderHostCredential{ID: token.ID, Subject: token.Subject, MadeBy: token.MadeOnHostBy}
			if credential.MatchedBy = matchProviderName(leaver.Names, token.Subject); credential.MatchedBy == "" {
				out.TokensKept = append(out.TokensKept, credential)
				continue
			}
			if err := a.orch.RevokeAPIToken(ctx, tenantID, token.ID, "the provider's operator left"); err != nil {
				return out, err
			}
			out.TokensRevoked = append(out.TokensRevoked, credential)
		}
		if len(tokens) < providerLeaverTokenPage {
			return out, nil
		}
	}
}
