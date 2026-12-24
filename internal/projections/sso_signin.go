// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
)

// Sign-in events of people who come through an identity provider or a
// directory. They have no member record, so these events are what the audit
// log and People and roles know about them.
const (
	// EventSSOSignInSucceeded records one completed sign-in through OIDC, SAML,
	// LDAP or a Windows method: one event per sign-in, none per request.
	EventSSOSignInSucceeded = "auth.sso.signin_succeeded"
	// EventSSOSessionsEnded records that an administrator ended every open
	// browser session of one person.
	EventSSOSessionsEnded = "auth.sso.sessions_ended"
)

// Where the roles of a sign-in came from.
const (
	SSORolesFromGroupRule    = "group_rule"
	SSORolesFromMemberRecord = "member_record"
)

// SSOSignInSucceeded is the payload of auth.sso.signin_succeeded.
type SSOSignInSucceeded struct {
	Subject     string    `json:"subject"`
	DisplayName string    `json:"display_name"`
	Email       string    `json:"email"`
	Method      string    `json:"method"`
	Roles       []string  `json:"roles"`
	RolesFrom   string    `json:"roles_from"`
	At          time.Time `json:"at"`
}

// SSOSessionsEnded is the payload of auth.sso.sessions_ended.
type SSOSessionsEnded struct {
	Subject string    `json:"subject"`
	At      time.Time `json:"at"`
}

func init() {
	for _, t := range []string{EventSSOSignInSucceeded, EventSSOSessionsEnded} {
		knownSchemaVersions[t] = map[int]bool{1: true}
	}
}

func (p *Projector) applySSOSignInTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventSSOSignInSucceeded:
		var pl SSOSignInSucceeded
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplySSOSignInTx(ctx, tx, e.TenantID, privacy.SubjectRef(e.TenantID, pl.Subject), pl.Subject,
			pl.DisplayName, pl.Email, pl.Method, pl.Roles, pl.RolesFrom, pl.At, e.Sequence)
	case EventSSOSessionsEnded:
		var pl SSOSessionsEnded
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.RevokeBrowserSessionsBySubjectTx(ctx, tx, e.TenantID, privacy.SubjectRef(e.TenantID, pl.Subject), pl.At)
	}
	return false, nil
}

func ssoSignInPrivacyPolicies() map[string]events.PrivacyEventPolicy {
	const (
		exact  = events.PrivacyFieldIdentityExact
		token  = events.PrivacyFieldSubjectToken
		opaque = events.PrivacyFieldOpaqueExact
	)
	return map[string]events.PrivacyEventPolicy{
		EventSSOSignInSucceeded: privacyRules(
			privacyRule("/subject", exact), privacyRule("/display_name", token), privacyRule("/email", exact),
			privacyRule("/method", opaque), privacyRule("/roles", opaque), privacyRule("/roles_from", opaque), privacyRule("/at", opaque)),
		EventSSOSessionsEnded: privacyRules(privacyRule("/subject", exact), privacyRule("/at", opaque)),
	}
}
