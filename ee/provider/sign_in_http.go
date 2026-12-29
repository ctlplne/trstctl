// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/api"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantsignin"
)

// CustomerSignIn is how a customer's people sign in, as its provider sees it.
type CustomerSignIn struct {
	// FixedMappings are the lines of the settings file; they cannot be changed here.
	FixedMappings []api.AuthTenantMapping `json:"fixed_mappings"`
	tenantsignin.State
	// SignInPath and TestPath are where a sign-in and a test of the draft start.
	SignInPath string `json:"sign_in_path"`
	TestPath   string `json:"test_path"`
}

// CustomerFirstAdministrator says whether the customer has its administrator, and what became
// of the newest link for one.
type CustomerFirstAdministrator struct {
	HasAdministrator bool                          `json:"has_administrator"`
	Invitation       *corestore.ProviderInvitation `json:"invitation,omitempty"`
}

// AdministratorInvitationRequest names the account that the link creates.
type AdministratorInvitationRequest struct {
	Username string `json:"username"`
}

func (s *Service) customerSignIn(ctx context.Context, tenantID string) (CustomerSignIn, error) {
	path := "/auth/login?organization=" + url.QueryEscape(tenantID)
	out := CustomerSignIn{FixedMappings: []api.AuthTenantMapping{}, SignInPath: path, TestPath: path + "&test=1"}
	for _, m := range s.signIns.File.TenantMappings {
		if m.TenantID == tenantID {
			out.FixedMappings = append(out.FixedMappings, api.AuthTenantMapping{Subject: m.Subject, Claim: m.Claim, Group: m.Group, TenantID: m.TenantID, Roles: m.Roles})
		}
	}
	state, err := s.signIns.State(ctx, tenantID)
	out.State = state
	return out, err
}

func (s *Service) firstAdministrator(ctx context.Context, tenantID string) (CustomerFirstAdministrator, error) {
	var out CustomerFirstAdministrator
	had, err := s.signIns.store.TenantHadAdministrator(ctx, tenantID)
	if err != nil {
		return out, err
	}
	out.HasAdministrator = had
	latest, found, err := s.signIns.store.LatestProviderInvitation(ctx, tenantID)
	if found {
		out.Invitation = &latest
	}
	return out, err
}

func isTakeOnRoute(path string) bool {
	_, _, _, ok := takeOnRoute(path)
	return ok
}

// takeOnRoute splits /provider/v1/tenants/{id}/{sign-in|administrator-invitation}[/...].
func takeOnRoute(path string) (tenantID, part, rest string, ok bool) {
	after, ok := strings.CutPrefix(path, "/provider/v1/tenants/")
	if !ok {
		return "", "", "", false
	}
	tenantID, after, ok = strings.Cut(after, "/")
	if !ok || tenantID == "" {
		return "", "", "", false
	}
	part, rest, _ = strings.Cut(after, "/")
	if part != "sign-in" && part != "administrator-invitation" {
		return "", "", "", false
	}
	return tenantID, part, rest, true
}

func (h *handler) serveTakeOn(w http.ResponseWriter, r *http.Request, tenantID, part, rest string) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	if h.svc.signIns == nil || h.svc.invitations == nil {
		writeProviderError(w, ErrNotFound)
		return
	}
	read := r.Method == http.MethodGet && rest == ""
	ctx := r.Context()
	var audit AuditEvent
	var err error
	if read {
		err = h.svc.authorize(ctx, op, tenantID, OpRead, ClassRead)
	} else {
		if r, ok = h.withMutationKey(w, r); !ok {
			return
		}
		ctx, audit, err = h.svc.changeCustomerSetup(r.Context(), op, tenantID)
		if err == nil && part == "sign-in" {
			// Deciding who gets in, or that nobody does this way, is one right. Once the customer's own people
			// hold it, the provider may do that only if they allow it to enroll.
			err = h.svc.checkCustomerPermission(ctx, op, tenantID, ClassEnroll, true)
		}
	}
	if err != nil {
		writeProviderError(w, err)
		return
	}
	key := mutationKeyFromContext(ctx)
	var out any
	switch {
	case part == "sign-in" && read:
		out, err = h.svc.customerSignIn(ctx, tenantID)
	case part == "sign-in" && r.Method == http.MethodPut && rest == "":
		var body tenantsignin.Settings
		if err = decodeProviderBody(r, &body); err != nil {
			err = operatorInput(err)
		} else if err = h.svc.signIns.save(ctx, tenantID, body, key, audit); err == nil {
			out, err = h.svc.customerSignIn(ctx, tenantID)
		}
	case part == "sign-in" && r.Method == http.MethodPost && rest == "switch-on":
		if err = h.svc.invitations.SwitchOnCustomerSignIn(ctx, tenantID, operatorName(audit), func(ctx context.Context, version int) error {
			return h.svc.signIns.switchOn(ctx, tenantID, version, key, false, audit)
		}); err == nil {
			out, err = h.svc.customerSignIn(ctx, tenantID)
		}
	case part == "sign-in" && r.Method == http.MethodDelete && rest == "":
		if err = h.svc.signIns.switchOff(ctx, tenantID, key, false, audit); err == nil {
			out, err = h.svc.customerSignIn(ctx, tenantID)
		}
	case part == "administrator-invitation" && read:
		out, err = h.svc.firstAdministrator(ctx, tenantID)
	case part == "administrator-invitation" && r.Method == http.MethodPost && rest == "":
		var body AdministratorInvitationRequest
		if err = decodeProviderBody(r, &body); err != nil {
			err = operatorInput(err)
		} else {
			var link api.CustomerAdministratorLink
			link, err = h.svc.invitations.InviteCustomerAdministrator(ctx, tenantID, operatorName(audit), body.Username, key)
			if err == nil {
				writeJSON(w, http.StatusCreated, link)
				return
			}
		}
	case part == "administrator-invitation" && r.Method == http.MethodDelete && rest != "":
		if err = h.svc.invitations.WithdrawCustomerAdministratorInvitation(ctx, tenantID, operatorName(audit), rest, key); err == nil {
			out, err = h.svc.firstAdministrator(ctx, tenantID)
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeProviderError(w, takeOnRefusal(err))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func operatorName(audit AuditEvent) string {
	return firstNonEmptyString(audit.OperatorEmail, audit.OperatorID)
}

// takeOnRefusal gives a refusal of Core the Provider plane's answer.
func takeOnRefusal(err error) error {
	conflict, invalid := api.CustomerInvitationRefusal(err)
	switch {
	case api.DecisionPending(err):
		return fmt.Errorf("%w: %v", ErrForbidden, err)
	case invalid, errors.Is(err, tenantsignin.ErrInvalid):
		return operatorInput(err)
	case conflict, errors.Is(err, tenantsignin.ErrTaken), errors.Is(err, tenantsignin.ErrNotTested),
		errors.Is(err, tenantsignin.ErrNothingRecorded), errors.Is(err, tenantsignin.ErrNotKept):
		return stateConflict{err}
	}
	return err
}

// stateConflict is a change that the customer's present state does not allow.
type stateConflict struct{ error }

func (c stateConflict) Is(target error) bool { return target == ErrTenantStateConflict }
func (c stateConflict) Unwrap() error        { return c.error }
