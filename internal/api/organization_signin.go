// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	guuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/tenantsignin"
)

// OrganizationSignInBuilder turns one recorded sign-in of an organization into the OpenID
// Connect configuration that runs it.
type OrganizationSignInBuilder func(tenantID string, settings tenantsignin.Settings) (*AuthConfig, error)

// WithOrganizationSignIn adds the sign-ins that were set up while the product runs. Every
// request reads them again, so a change holds on every replica at once.
func WithOrganizationSignIn(source tenantsignin.Source, build OrganizationSignInBuilder) Option {
	return func(c *config) { c.signInSource, c.signInBuild = source, build }
}

// The two ways to run a recorded sign-in: the live one opens a session, a test of the draft
// only reports whether an administrator got in.
const (
	organizationSignInLive = "live"
	organizationSignInTest = "test"
	organizationStateMark  = "org."
)

// organizationSignIn is the configuration of one sign-in attempt at one organization.
type organizationSignIn struct {
	cfg      *AuthConfig
	tenantID string
	version  int
	test     bool
	recorded bool
}

var errNoOrganizationSignIn = errors.New("this organization has no sign-in of this kind; ask who runs your installation")

// organizationAuth is the sign-in of one organization. Whatever its identity provider says
// about a person, the only organization this configuration can let them into is this one.
func (a *API) organizationAuth(ctx context.Context, ref, mode string) (organizationSignIn, error) {
	out := organizationSignIn{test: mode == organizationSignInTest}
	if a.signInSource == nil || a.auth == nil {
		return out, errNoOrganizationSignIn
	}
	tenantID, found, err := a.signInSource.Organization(ctx, ref)
	if err != nil {
		return out, err
	}
	if !found {
		return out, errNoOrganizationSignIn
	}
	state, err := a.signInSource.State(ctx, tenantID)
	if err != nil {
		return out, err
	}
	settings := state.Live
	if out.test {
		settings, out.version = state.Draft, state.DraftVersion
	}
	out.tenantID, out.recorded = tenantID, settings != nil
	switch {
	case settings == nil && (out.test || !a.auth.OIDCEnabled):
		return out, errNoOrganizationSignIn
	case settings != nil && settings.Kind == tenantsignin.KindOwn:
		if a.signInBuild == nil {
			return out, errNoOrganizationSignIn
		}
		cfg, err := a.signInBuild(tenantID, *settings)
		if err != nil {
			return out, err
		}
		out.cfg = cfg
		out.cfg.ResolveTenant = recordedGroupsOnly(tenantID, settings.Groups)
	default:
		if !a.auth.OIDCEnabled {
			return out, errNoOrganizationSignIn
		}
		shared := *a.auth
		var groups []tenantsignin.Mapping
		if settings != nil {
			groups = settings.Groups
		}
		shared.ResolveTenant = a.sharedProviderResolver(tenantID, groups)
		out.cfg = &shared
	}
	return out, nil
}

// recordedGroupsOnly admits a person to tenantID with the roles of the recorded groups they
// are in, and nobody else.
func recordedGroupsOnly(tenantID string, mappings []tenantsignin.Mapping) func(auth.Claims) (string, []string, error) {
	return func(claims auth.Claims) (string, []string, error) {
		roles := rolesOfGroups(mappings, claims.Groups)
		if len(roles) == 0 {
			return "", nil, auth.ErrNoTenant
		}
		return tenantID, roles, nil
	}
}

// sharedProviderResolver is the deployment's own sign-in narrowed to one organization: the
// recorded groups first, then whatever the settings file says, if it names this organization.
func (a *API) sharedProviderResolver(tenantID string, mappings []tenantsignin.Mapping) func(auth.Claims) (string, []string, error) {
	recorded := recordedGroupsOnly(tenantID, mappings)
	file := a.auth.ResolveTenant
	return func(claims auth.Claims) (string, []string, error) {
		if tenant, roles, err := recorded(claims); err == nil {
			return tenant, roles, nil
		}
		if file == nil {
			return "", nil, auth.ErrNoTenant
		}
		tenant, roles, err := file(claims)
		if err != nil || tenant != tenantID {
			return "", nil, auth.ErrNoTenant
		}
		return tenant, roles, nil
	}
}

func rolesOfGroups(mappings []tenantsignin.Mapping, groups []string) []string {
	var roles []string
	for _, m := range mappings {
		if !slices.Contains(groups, m.Group) {
			continue
		}
		for _, role := range m.Roles {
			if !slices.Contains(roles, role) {
				roles = append(roles, role)
			}
		}
	}
	return roles
}

// resolveSharedLogin places a person who signed in without naming an organization. A line of
// the settings file that names them wins; then a recorded group of exactly one organization;
// then the settings file's fallbacks. A person in the groups of two organizations is placed in
// neither and has to name one.
// recorded reports that a recorded group placed them.
func (a *API) resolveSharedLogin(ctx context.Context, claims auth.Claims) (tenantID string, roles []string, recorded bool, err error) {
	named := slices.ContainsFunc(a.auth.TenantMappings, func(m AuthTenantMapping) bool {
		return (m.Subject != "" && m.Subject == claims.Subject) || (m.Claim != "" && m.Claim == claims.Tenant) ||
			(m.Group != "" && slices.Contains(claims.Groups, m.Group))
	})
	if !named && a.signInSource != nil && len(claims.Groups) != 0 {
		tenants, err := a.signInSource.GroupTenants(ctx, claims.Groups)
		if err != nil {
			return "", nil, false, err
		}
		if len(tenants) > 1 {
			return "", nil, false, fmt.Errorf("%w: the account is in the groups of more than one organization", auth.ErrNoTenant)
		}
		for tenant, mappings := range tenants {
			return tenant, rolesOfGroups(mappings, claims.Groups), true, nil
		}
	}
	tenantID, roles, err = a.resolveLoginTenant(claims)
	return tenantID, roles, false, err
}

// organizationState is the state value of a sign-in at one organization. The server keeps its
// digest, so the callback can trust the organization it names.
func organizationState(tenantID string, test bool, random string) string {
	mode := organizationSignInLive
	if test {
		mode = organizationSignInTest
	}
	return organizationStateMark + mode + "." + tenantID + "." + random
}

func parseOrganizationState(state string) (tenantID, mode string, ok bool) {
	rest, ok := strings.CutPrefix(state, organizationStateMark)
	if !ok {
		return "", "", false
	}
	parts := strings.SplitN(rest, ".", 3)
	if len(parts) != 3 {
		return "", "", false
	}
	return parts[1], parts[0], true
}

// finishSignInTest reports the outcome of a test sign-in. It opens no session.
func (a *API) finishSignInTest(w http.ResponseWriter, r *http.Request, org organizationSignIn, roles []string, resolveErr error, clear ...string) {
	for _, name := range clear {
		a.clearCookie(w, name)
	}
	passed := resolveErr == nil && slices.Contains(roles, "admin")
	if passed {
		if err := a.signInSource.Tested(r.Context(), org.tenantID, org.version); err != nil {
			a.writeError(w, err)
			return
		}
	}
	outcome := "failed"
	if passed {
		outcome = "passed"
	}
	http.Redirect(w, r, "/login?organization="+url.QueryEscape(org.tenantID)+"&test="+outcome, http.StatusSeeOther)
}

// noteOrganizationSignInUsed records that the recorded way has let somebody in. A failure to
// record it does not undo the sign-in.
func (a *API) noteOrganizationSignInUsed(ctx context.Context, tenantID string) {
	if err := a.signInSource.Used(context.WithoutCancel(ctx), tenantID); err != nil {
		slog.Warn("api: the first use of an organization's sign-in was not recorded",
			slog.String("tenant_id", tenantID), slog.Any("error", err))
	}
}

// TenantSignIn is the sign-in of the tenant as its administrator sees it.
type TenantSignIn struct {
	// FixedMappings are the lines of the settings file that lead to this organization.
	FixedMappings []AuthTenantMapping `json:"fixed_mappings"`
	tenantsignin.State
	// Recordable is true where this organization records its own sign-in while the product
	// runs. Elsewhere the settings file of the installation decides, and only it.
	Recordable bool `json:"recordable"`
	// SignInPath and TestPath are where a sign-in and a test of the draft start.
	SignInPath string `json:"sign_in_path"`
	TestPath   string `json:"test_path"`
}

// organizationLoginPath starts a sign-in at one organization.
func organizationLoginPath(tenantID string) string {
	return "/auth/login?organization=" + url.QueryEscape(tenantID)
}

func (a *API) tenantSignIn(ctx context.Context, tenantID string) (TenantSignIn, error) {
	out := TenantSignIn{FixedMappings: []AuthTenantMapping{}, SignInPath: organizationLoginPath(tenantID),
		TestPath: organizationLoginPath(tenantID) + "&test=1"}
	if a.auth != nil {
		for _, m := range a.auth.TenantMappings {
			if m.TenantID == tenantID {
				out.FixedMappings = append(out.FixedMappings, m)
			}
		}
	}
	if a.signInSource == nil {
		return out, nil
	}
	_, kept, err := a.signInSource.Organization(ctx, tenantID)
	if err != nil {
		return out, err
	}
	out.Recordable = kept
	state, err := a.signInSource.State(ctx, tenantID)
	out.State = state
	return out, err
}

func (a *API) signInRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/tenant/sign-in", opID: "getTenantSignIn", summary: "Read how people of this tenant sign in: the lines of the settings file, the recorded sign-in and a draft that waits for its test", handler: a.getTenantSignIn, resSchema: "TenantSignIn", successCode: "200", perm: authz.ProviderPermissionsWrite},
		{method: "PUT", path: "/api/v1/tenant/sign-in", opID: "putTenantSignIn", summary: "Save a draft of this tenant's own identity provider (administrator only)", handler: a.putTenantSignIn, reqSchema: "TenantSignInInput", resSchema: "TenantSignIn", successCode: "200", mutation: true, perm: authz.ProviderPermissionsWrite},
		{method: "POST", path: "/api/v1/tenant/sign-in/switch-on", opID: "switchOnTenantSignIn", summary: "Switch on the draft sign-in after its test sign-in (administrator only)", handler: a.switchOnTenantSignIn, resSchema: "TenantSignIn", successCode: "200", mutation: true, perm: authz.ProviderPermissionsWrite},
		{method: "DELETE", path: "/api/v1/tenant/sign-in", opID: "switchOffTenantSignIn", summary: "Switch off the recorded sign-in; people who are signed in stay signed in (administrator only)", handler: a.switchOffTenantSignIn, resSchema: "TenantSignIn", successCode: "200", mutation: true, perm: authz.ProviderPermissionsWrite},
	}
}

func (a *API) getTenantSignIn(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	out, err := a.tenantSignIn(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

//trstctl:mutation
func (a *API) putTenantSignIn(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, key, a.tenantSignInChange(func(ctx context.Context, tenantID, by string) error {
		var body struct {
			Issuer          string                 `json:"issuer"`
			ClientID        string                 `json:"client_id"`
			ClientSecretRef string                 `json:"client_secret_ref"`
			GroupsClaim     string                 `json:"groups_claim"`
			Scopes          []string               `json:"scopes"`
			Groups          []tenantsignin.Mapping `json:"groups"`
		}
		if err := decodeJSON(r, &body); err != nil {
			return errWithStatus(http.StatusBadRequest, err)
		}
		return a.signInSource.Save(ctx, tenantID, tenantsignin.Settings{Kind: tenantsignin.KindOwn, Issuer: body.Issuer,
			ClientID: body.ClientID, ClientSecretRef: body.ClientSecretRef, GroupsClaim: body.GroupsClaim,
			Scopes: body.Scopes, Groups: body.Groups}, by, key)
	}))
}

//trstctl:mutation
func (a *API) switchOnTenantSignIn(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, key, a.tenantSignInChange(func(ctx context.Context, tenantID, by string) error {
		return a.switchOnSignIn(ctx, tenantID, by, func(ctx context.Context, version int) error {
			return a.signInSource.SwitchOn(ctx, tenantID, version, by, key)
		})
	}))
}

//trstctl:mutation
func (a *API) switchOffTenantSignIn(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, key, a.tenantSignInChange(func(ctx context.Context, tenantID, by string) error {
		return a.signInSource.SwitchOff(ctx, tenantID, by, key)
	}))
}

// tenantSignInChange runs one change of the organization's own sign-in and answers with the
// sign-in as it is then.
func (a *API) tenantSignInChange(change func(ctx context.Context, tenantID, by string) error) func(context.Context, string) (int, any, error) {
	return func(ctx context.Context, tenantID string) (int, any, error) {
		if a.signInSource == nil {
			return 0, nil, errStatus(http.StatusConflict, tenantsignin.ErrNotKept.Error())
		}
		if err := change(ctx, tenantID, principalSubject(ctx)); err != nil {
			return 0, nil, signInRefusal(err)
		}
		out, err := a.tenantSignIn(ctx, tenantID)
		return http.StatusOK, out, err
	}
}

func signInRefusal(err error) error {
	switch {
	case errors.Is(err, tenantsignin.ErrInvalid):
		return errStatusFrom(http.StatusBadRequest, err)
	case errors.Is(err, tenantsignin.ErrNotKept), errors.Is(err, tenantsignin.ErrTaken),
		errors.Is(err, tenantsignin.ErrNotTested), errors.Is(err, tenantsignin.ErrNothingRecorded):
		return errStatusFrom(http.StatusConflict, err)
	}
	return err
}

// localAccountsTenant says which tenant a local sign-in is for. Without a name it is the
// installation's own. A tenant whose provider made a link for its first administrator has
// local accounts too, and is named by its ID.
func (a *API) localAccountsTenant(ctx context.Context, organization string) (string, bool, error) {
	owner, found, err := a.store.LocalSignInTenant(ctx)
	if err != nil || organization == "" || (found && organization == owner) {
		return owner, found && err == nil, err
	}
	if _, err := guuid.Parse(organization); err != nil {
		return "", false, nil
	}
	invited, err := a.store.LocalAccountsForInvitedTenant(ctx, organization)
	return organization, invited && err == nil, err
}

// namedOrganization is the organization of a local sign-in request: the one it names, or, for
// a signed-in person who confirms who they are, the one they are signed in to.
func (a *API) namedOrganization(r *http.Request, named string) string {
	if named == "" && r.Header.Get("X-Trstctl-Reauthenticate") != "" {
		if session, ok := a.sessionFrom(r); ok && session.Source == "local" {
			return session.TenantID
		}
	}
	return named
}
