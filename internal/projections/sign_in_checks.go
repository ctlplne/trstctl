// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// Asking the source of a sign-in again.
const (
	// EventSignInChecksSet records how often an organization asks, and how long a
	// session goes on without an answer.
	EventSignInChecksSet = "tenant.sign_in_checks.set"
	// EventSSOProviderRefused records that the source no longer lets a person in:
	// deleted, disabled, their session ended, or in no group that gives access.
	EventSSOProviderRefused = "auth.sso.provider_refused"
	// EventSSORolesChanged records that a later answer gave other roles.
	EventSSORolesChanged = "auth.sso.roles_changed"
)

// Why a source refused a person.
const (
	SignInRefusedByProvider = "provider_refused"
	SignInRefusedNoAccess   = "no_access"
)

// SignInChecksSet is the payload of tenant.sign_in_checks.set.
type SignInChecksSet struct {
	IntervalSeconds int64     `json:"interval_seconds"`
	SilenceSeconds  int64     `json:"silence_seconds"`
	SetBy           string    `json:"set_by"`
	SetAt           time.Time `json:"set_at"`
}

// SSOProviderRefused is the payload of auth.sso.provider_refused.
type SSOProviderRefused struct {
	Subject string    `json:"subject"`
	Method  string    `json:"method"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
}

// SSORolesChanged is the payload of auth.sso.roles_changed.
type SSORolesChanged struct {
	Subject string    `json:"subject"`
	Method  string    `json:"method"`
	Roles   []string  `json:"roles"`
	At      time.Time `json:"at"`
}

func init() {
	for _, t := range []string{EventSignInChecksSet, EventSSOProviderRefused, EventSSORolesChanged} {
		knownSchemaVersions[t] = map[int]bool{1: true}
	}
}

func (p *Projector) applySignInCheckTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventSignInChecksSet:
		var pl SignInChecksSet
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		if pl.IntervalSeconds <= 0 || pl.SilenceSeconds < 0 || pl.SetBy == "" {
			return true, errors.New("projections: a sign-in check rule needs an interval and who set it")
		}
		return true, p.store.ApplySignInCheckSettingTx(ctx, tx, store.SignInCheckSetting{
			TenantID: e.TenantID, Interval: time.Duration(pl.IntervalSeconds) * time.Second,
			Silence: time.Duration(pl.SilenceSeconds) * time.Second, SetBy: pl.SetBy, SetAt: pl.SetAt,
		})
	case EventSSOProviderRefused:
		var pl SSOProviderRefused
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplyProviderRefusedTx(ctx, tx, e.TenantID, privacy.SubjectRef(e.TenantID, pl.Subject), pl.Method, pl.At)
	case EventSSORolesChanged:
		var pl SSORolesChanged
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplyProviderRolesTx(ctx, tx, e.TenantID, privacy.SubjectRef(e.TenantID, pl.Subject), pl.Roles, pl.At)
	}
	return false, nil
}

func signInCheckPrivacyPolicies() map[string]events.PrivacyEventPolicy {
	const (
		exact  = events.PrivacyFieldIdentityExact
		opaque = events.PrivacyFieldOpaqueExact
	)
	return map[string]events.PrivacyEventPolicy{
		EventSignInChecksSet: privacyRules(privacyRule("/interval_seconds", opaque), privacyRule("/silence_seconds", opaque),
			privacyRule("/set_by", exact), privacyRule("/set_at", opaque)),
		EventSSOProviderRefused: privacyRules(privacyRule("/subject", exact), privacyRule("/method", opaque),
			privacyRule("/reason", opaque), privacyRule("/at", opaque)),
		EventSSORolesChanged: privacyRules(privacyRule("/subject", exact), privacyRule("/method", opaque),
			privacyRule("/roles", opaque), privacyRule("/at", opaque)),
	}
}
