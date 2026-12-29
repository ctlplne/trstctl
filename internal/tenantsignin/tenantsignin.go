// SPDX-License-Identifier: BUSL-1.1

// Package tenantsignin describes a sign-in that was set up for one organization while the
// product runs, beside the ones in the settings file.
package tenantsignin

import (
	"context"
	"errors"
)

// The kinds of recorded sign-in.
const (
	// KindOwn is an OpenID Connect provider that belongs to the organization.
	KindOwn = "own"
	// KindGroup is a group at the deployment's own OpenID Connect provider.
	KindGroup = "group"
)

// Mapping gives the members of one group of the identity provider their roles.
type Mapping struct {
	Group string   `json:"group"`
	Roles []string `json:"roles"`
}

// Settings is one recorded sign-in. It holds a reference to the client secret, never the
// secret.
type Settings struct {
	Kind            string    `json:"kind"`
	Issuer          string    `json:"issuer,omitempty"`
	ClientID        string    `json:"client_id,omitempty"`
	ClientSecretRef string    `json:"client_secret_ref,omitempty"`
	GroupsClaim     string    `json:"groups_claim,omitempty"`
	Scopes          []string  `json:"scopes,omitempty"`
	Groups          []Mapping `json:"groups"`
}

// State is what an organization has recorded.
type State struct {
	// Live is the sign-in that is switched on.
	Live *Settings `json:"live,omitempty"`
	// Draft waits for a test sign-in and to be switched on.
	Draft        *Settings `json:"draft,omitempty"`
	DraftVersion int       `json:"draft_version"`
	// Tested reports that a test sign-in of this draft let an administrator in.
	Tested bool `json:"tested"`
	// Used reports that somebody has signed in through the live way.
	Used bool `json:"used"`
}

var (
	// ErrNotKept is an organization that nobody keeps here, so only the settings file applies.
	ErrNotKept = errors.New("no provider keeps this organization; the deployment operator sets its sign-in in the settings file (auth.oidc)")
	// ErrInvalid is a sign-in that cannot be recorded. The message says what to change.
	ErrInvalid = errors.New("the sign-in settings are not complete")
	// ErrTaken is an identity provider or group that already belongs to another organization.
	ErrTaken = errors.New("this identity provider or group already lets people into another organization on this installation")
	// ErrNotTested is switching on a draft that no administrator has tested.
	ErrNotTested = errors.New("sign in once through the test link as a member of an administrator group, then switch on")
	// ErrNothingRecorded is switching off or testing where nothing was recorded.
	ErrNothingRecorded = errors.New("no sign-in is recorded for this organization")
)

// Source holds the recorded sign-ins. A build without one knows the settings file only.
type Source interface {
	// Organization finds an organization by its ID or its short name.
	Organization(ctx context.Context, ref string) (tenantID string, found bool, err error)
	// State reads what the organization has recorded. It goes on answering when the license
	// has lapsed, so that people can still sign in.
	State(ctx context.Context, tenantID string) (State, error)
	// GroupTenants returns, for each organization with a live group sign-in that names one
	// of groups, the mappings that matched.
	GroupTenants(ctx context.Context, groups []string) (map[string][]Mapping, error)
	// Save records a draft; SwitchOn makes the tested draft live; SwitchOff removes the
	// live one. by names the person, and a repeat with the same idempotency key does nothing
	// more. Only the organization's own identity provider may be changed through these.
	// SwitchOn takes the version of the draft that was decided; a draft saved since then is
	// refused.
	Save(ctx context.Context, tenantID string, s Settings, by, idempotencyKey string) error
	SwitchOn(ctx context.Context, tenantID string, version int, by, idempotencyKey string) error
	SwitchOff(ctx context.Context, tenantID, by, idempotencyKey string) error
	// Tested records that a test sign-in of the draft let an administrator in.
	Tested(ctx context.Context, tenantID string, version int) error
	// Used records the first sign-in through the live way.
	Used(ctx context.Context, tenantID string) error
}
