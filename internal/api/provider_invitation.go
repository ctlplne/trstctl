// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// ProviderInvitationService is how the Provider plane makes and withdraws the link of a
// customer's first administrator.
type ProviderInvitationService interface {
	InviteCustomerAdministrator(ctx context.Context, tenantID, operator, username, idempotencyKey string) (CustomerAdministratorLink, error)
	WithdrawCustomerAdministratorInvitation(ctx context.Context, tenantID, operator, id, idempotencyKey string) error
	// SwitchOnCustomerSignIn switches a customer's sign-in on after the customer's people
	// agreed where they have to.
	SwitchOnCustomerSignIn(ctx context.Context, tenantID, operator string, switchOn func(context.Context, int) error) error
}

// CustomerAdministratorLink is the link, shown once. Link holds the secret in its fragment,
// which a browser never sends to the server.
type CustomerAdministratorLink struct {
	ID        string    `json:"invitation_id"`
	Username  string    `json:"username"`
	Link      string    `json:"link"`
	ExpiresAt time.Time `json:"expires_at"`
}

// errNoLocalAccounts is an installation on which nobody can sign in with a passphrase.
var errNoLocalAccounts = errors.New("this installation has no local accounts, so it cannot make this link; the deployment operator turns local sign-in on")

// errInvalidInvitationName is a user name that a local account cannot have.
var errInvalidInvitationName = errors.New("enter a user name for the administrator, such as jane.doe")

// InviteCustomerAdministrator makes the link. The caller has checked the operator's
// authority over the customer.
func (a *API) InviteCustomerAdministrator(ctx context.Context, tenantID, operator, username, idempotencyKey string) (CustomerAdministratorLink, error) {
	if a.localSignIn == nil || a.orch == nil || len(a.localSignIn.cfg.DeviceKey) < 32 {
		return CustomerAdministratorLink{}, errNoLocalAccounts
	}
	name, ok := localUsername(username)
	if !ok {
		return CustomerAdministratorLink{}, errInvalidInvitationName
	}
	grant, err := a.orch.IssueProviderAdministratorInvitation(ctx, orchestrator.ProviderInvitationInput{Tenant: tenantID,
		Operator: operator, Subject: name, IdempotencyKey: idempotencyKey, LinkKey: a.localSignIn.cfg.DeviceKey})
	if err != nil {
		return CustomerAdministratorLink{}, err
	}
	defer secret.Wipe(grant.Code)
	origin := ""
	if scheme, host, ok := a.publicOrigin(); ok {
		origin = scheme + "://" + host
	}
	fragment := url.Values{"invite": {grant.ID}, "code": {string(grant.Code)}, "user": {name}, "org": {tenantID}}
	return CustomerAdministratorLink{ID: grant.ID, Username: name, ExpiresAt: grant.ExpiresAt,
		Link: strings.TrimRight(origin, "/") + "/setup#" + fragment.Encode()}, nil
}

// WithdrawCustomerAdministratorInvitation ends an unused link.
func (a *API) WithdrawCustomerAdministratorInvitation(ctx context.Context, tenantID, operator, id, idempotencyKey string) error {
	if a.orch == nil {
		return errNoLocalAccounts
	}
	return a.orch.WithdrawProviderAdministratorInvitation(ctx, tenantID, operator, id, idempotencyKey)
}

// CustomerInvitationRefusal reports whether err is one that the operator can act on.
func CustomerInvitationRefusal(err error) (conflict, invalid bool) {
	conflict = errors.Is(err, errNoLocalAccounts) || errors.Is(err, store.ErrTenantHasAdministrator) ||
		errors.Is(err, store.ErrInvitationSubjectTaken) || errors.Is(err, store.ErrInvitationUnavailable) ||
		errors.Is(err, store.ErrLocalSigninDisabled)
	return conflict, errors.Is(err, errInvalidInvitationName)
}
