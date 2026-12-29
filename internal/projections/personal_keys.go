// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventPersonalKeysSet records an organization's rule for personal access keys.
const EventPersonalKeysSet = "tenant.personal_keys.set"

// PersonalKeysSet is the payload of tenant.personal_keys.set.
type PersonalKeysSet struct {
	Enabled            bool  `json:"enabled"`
	MaxLifetimeSeconds int64 `json:"max_lifetime_seconds"`
	// SignInMaxAgeSeconds is absent in a rule set before there was one.
	SignInMaxAgeSeconds int64 `json:"sign_in_max_age_seconds,omitempty"`
	// AssistantKeys is absent for the default, keys that only read, so that rule
	// reads as it did before there was a choice.
	AssistantKeys string    `json:"assistant_keys,omitempty"`
	SetBy         string    `json:"set_by"`
	SetAt         time.Time `json:"set_at"`
}

func (p *Projector) applyPersonalKeysSetTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var pl PersonalKeysSet
	if err := decode(e, &pl); err != nil {
		return err
	}
	if pl.MaxLifetimeSeconds <= 0 || pl.SetBy == "" {
		return errors.New("projections: personal key rule needs a lifetime and who set it")
	}
	signIn := time.Duration(pl.SignInMaxAgeSeconds) * time.Second
	if signIn <= 0 {
		signIn = store.DefaultPersonalKeySignInAge
	}
	assistants := pl.AssistantKeys
	if assistants == "" {
		assistants = store.AssistantKeysRead
	}
	return p.store.ApplyPersonalKeySettingTx(ctx, tx, store.PersonalKeySetting{
		TenantID: e.TenantID, Enabled: pl.Enabled, MaxLifetime: time.Duration(pl.MaxLifetimeSeconds) * time.Second,
		SignInMaxAge: signIn, AssistantKeys: assistants, SetBy: pl.SetBy, SetAt: pl.SetAt,
	})
}
