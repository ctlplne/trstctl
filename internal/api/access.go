// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

type roleResponse struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions"`
	// Custom marks a tenant custom role (A207).
	Custom bool `json:"custom,omitempty"`
	// Holders counts the members who hold a custom role: whom a change of it reaches.
	Holders *int `json:"holders,omitempty"`
}

type roleListResponse struct {
	Items []roleResponse `json:"items"`
}

type oidcMappingResponse struct {
	Enabled            bool                `json:"enabled"`
	TenantClaim        string              `json:"tenant_claim,omitempty"`
	GroupsClaim        string              `json:"groups_claim,omitempty"`
	ClaimIsTenant      bool                `json:"claim_is_tenant"`
	DefaultRoles       []string            `json:"default_roles,omitempty"`
	DefaultTenant      string              `json:"default_tenant,omitempty"`
	AllowDefaultTenant bool                `json:"allow_default_tenant"`
	TenantMappings     []AuthTenantMapping `json:"tenant_mappings"`
}

type memberRequest struct {
	DisplayName  string              `json:"display_name"`
	Email        string              `json:"email"`
	Roles        []string            `json:"roles"`
	Source       string              `json:"source"`
	SCIMIdentity *store.SCIMIdentity `json:"scim_identity,omitempty"`
	// Reason says why the roles change. Required where a second person decides the grant of
	// a role that decides requests or administers.
	Reason string `json:"reason,omitempty"`
}

type memberResponse struct {
	TenantID       string              `json:"tenant_id"`
	Subject        string              `json:"subject"`
	DisplayName    string              `json:"display_name,omitempty"`
	Email          string              `json:"email,omitempty"`
	Roles          []string            `json:"roles"`
	Source         string              `json:"source"`
	SCIMIdentity   *store.SCIMIdentity `json:"scim_identity,omitempty"`
	Status         string              `json:"status"`
	CreatedAt      time.Time           `json:"created_at"`
	UpdatedAt      time.Time           `json:"updated_at"`
	OffboardedAt   *time.Time          `json:"offboarded_at,omitempty"`
	OffboardedBy   string              `json:"offboarded_by,omitempty"`
	OffboardReason string              `json:"offboard_reason,omitempty"`
	// LastSignInAt and LastSignInNetwork (M1-L2) are the member's last
	// recorded browser sign-in and the client network it came from.
	LastSignInAt      *time.Time `json:"last_sign_in_at,omitempty"`
	LastSignInNetwork string     `json:"last_sign_in_network,omitempty"`
	// LastSignInSeeded (M1-L4) says the last sign-in was read from the
	// session store when usage began, not observed from a network.
	LastSignInSeeded bool `json:"last_sign_in_seeded,omitempty"`
}

type memberListResponse struct {
	Items      []memberResponse `json:"items"`
	NextCursor string           `json:"next_cursor"`
}

type offboardMemberRequest struct {
	Reason string `json:"reason"`
}

type offboardMemberResponse struct {
	Member            memberResponse    `json:"member"`
	RevokedTokenCount int               `json:"revoked_token_count"`
	RotationEvidence  string            `json:"rotation_evidence"`
	Ended             MemberAccessEnded `json:"ended"`
}

// MemberAccessEnded counts what an offboarding call ended beyond the person's
// sign-ins and API tokens. A repeated call counts only what was still open.
type MemberAccessEnded struct {
	PAMSessions         int `json:"pam_sessions"`
	SSHCertificates     int `json:"ssh_certificates"`
	ApprovalRequests    int `json:"approval_requests"`
	EmergencyResponders int `json:"emergency_responders"`
	SecretProjects      int `json:"secret_projects"`
	// CertificateRequests are the person's open certificate requests, which
	// this call canceled.
	CertificateRequests []EndedCertificateRequest `json:"certificate_requests,omitempty"`
	// SSHReach says which hosts already refuse the person's SSH certificates:
	// only those that hold the revocation list that names them. Set when the
	// call ended any.
	SSHReach *SSHRevocationReach `json:"ssh_reach,omitempty"`
}

// EndedCertificateRequest names one certificate request that an offboarding
// canceled.
type EndedCertificateRequest struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
}

// MemberAccessEnder ends the access an offboarded person holds outside the
// console and API tokens: open privileged sessions, unexpired SSH
// certificates, waiting requests, memberships of secrets projects and the
// emergency responder entry. Each step
// is repeatable. The server implements it beside PAMService.
type MemberAccessEnder interface {
	EndMemberAccess(ctx context.Context, tenantID, subject, actor, reason, idempotencyKey string) (MemberAccessEnded, error)
}

type apiTokenCreateRequest struct {
	Subject   string     `json:"subject"`
	Scopes    []string   `json:"scopes"`
	ExpiresAt *time.Time `json:"expires_at"`
	// AuthorityID and ProfileName limit the token to one certificate authority and one rule.
	AuthorityID string `json:"authority_id"`
	ProfileName string `json:"profile_name"`
	// Assistant makes a key for an AI assistant: accepted by the assistant interface alone.
	// Subject then names the assistant, and OwnerID may name the owner record of the team
	// or person that answers for it.
	Assistant bool   `json:"assistant"`
	OwnerID   string `json:"owner_id"`
}

type apiTokenResponse struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Subject  string `json:"subject"`
	MintedBy string `json:"minted_by"`
	// MadeOnHostBy and MadeOnHost say who ran the host command that made the token, and where:
	// the operating-system user and the host name. They are empty for any other token.
	MadeOnHostBy string `json:"made_on_host_by,omitempty"`
	MadeOnHost   string `json:"made_on_host,omitempty"`
	// Origin is where the token was minted: "api" for the served API, or
	// "host_cli" for `trstctl token create` on the deployment host (or a token
	// minted by one that was). A claimed tenant's trust switches refuse a
	// host_cli token.
	Origin string   `json:"origin"`
	Scopes []string `json:"scopes"`
	// EffectiveScopes is what of Scopes the key can use now. It is present only
	// when the roles of its person give less.
	EffectiveScopes *[]string `json:"effective_scopes,omitempty"`
	// RestsBecause says why the key can do nothing now.
	RestsBecause string `json:"rests_because,omitempty"`
	// AuthorityID and ProfileName are the one certificate authority and the one rule that the
	// token is limited to. They are empty for a token without a limit.
	AuthorityID string     `json:"authority_id,omitempty"`
	ProfileName string     `json:"profile_name,omitempty"`
	Assistant   bool       `json:"assistant"`
	OwnerID     string     `json:"owner_id,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	// EndsSoon asks for a new token now, so that what uses this one does not stop.
	EndsSoon         bool       `json:"ends_soon"`
	CreatedAt        time.Time  `json:"created_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevokedBy        string     `json:"revoked_by,omitempty"`
	RevocationReason string     `json:"revocation_reason,omitempty"`
}

type apiTokenCreateResponse struct {
	apiTokenResponse
	Token secretJSONBytes `json:"token"`
}

func (r *apiTokenCreateResponse) wipeSecrets() { r.Token.wipe() }

type apiTokenListResponse struct {
	Items      []apiTokenResponse `json:"items"`
	NextCursor string             `json:"next_cursor"`
}

type apiTokenRevokeRequest struct {
	Reason string `json:"reason"`
}

func (a *API) listAccessRoles(w http.ResponseWriter, r *http.Request) {
	roles := a.roles.Roles()
	items := make([]roleResponse, 0, len(roles))
	for _, role := range roles {
		perms := make([]string, 0, len(role.Permissions))
		for _, p := range role.Permissions {
			perms = append(perms, string(p))
		}
		items = append(items, roleResponse{Name: role.Name, Permissions: perms})
	}
	if tenantID, ok := a.tenant(r); ok && a.store != nil {
		custom, err := a.store.ListTenantCustomRoles(r.Context(), tenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		var holders map[string]int
		if len(custom) > 0 {
			if holders, err = a.store.TenantRoleHolderCounts(r.Context(), tenantID); err != nil {
				a.writeError(w, err)
				return
			}
		}
		for _, role := range custom {
			count := holders[role.Name]
			items = append(items, roleResponse{Name: role.Name, Description: role.Description, Permissions: role.Permissions, Custom: true, Holders: &count})
		}
	}
	a.writeJSON(w, http.StatusOK, roleListResponse{Items: items})
}

func (a *API) getOIDCMappingStatus(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.auth == nil {
		a.writeJSON(w, http.StatusOK, oidcMappingResponse{Enabled: false, TenantMappings: []AuthTenantMapping{}})
		return
	}
	// Authentication mappings are deployment configuration, so database RLS does
	// not filter them. Publish only the authenticated tenant's rules; subjects,
	// groups and the fallback tenant can identify other customers.
	mappings := make([]AuthTenantMapping, 0)
	for _, mapping := range a.auth.TenantMappings {
		if mapping.TenantID == tenantID {
			mappings = append(mappings, mapping)
		}
	}
	defaultTenant := ""
	allowDefaultTenant := false
	if a.auth.DefaultTenant == tenantID {
		defaultTenant = a.auth.DefaultTenant
		allowDefaultTenant = a.auth.AllowDefaultTenant
	}
	a.writeJSON(w, http.StatusOK, oidcMappingResponse{
		Enabled: a.auth.OIDCEnabled, TenantClaim: a.auth.TenantClaim, GroupsClaim: a.auth.GroupsClaim,
		ClaimIsTenant: a.auth.ClaimIsTenant, DefaultRoles: append([]string(nil), a.auth.DefaultRoles...),
		DefaultTenant: defaultTenant, AllowDefaultTenant: allowDefaultTenant,
		TenantMappings: mappings,
	})
}

func (a *API) listMembers(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	after, err := accessCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
		return
	}
	includeOffboarded := r.URL.Query().Get("include_offboarded") == "true"
	members, err := a.store.ListTenantMembersPage(r.Context(), tenantID, after, includeOffboarded, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	// M1-L2: each member's last browser sign-in, read by its subject reference.
	refs := make([]string, 0, len(members))
	for _, m := range members {
		refs = append(refs, privacy.SubjectRef(tenantID, m.Subject))
	}
	signIns, err := a.store.CredentialUsageFor(r.Context(), tenantID, store.CredentialUsageBrowserSession, refs)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]memberResponse, 0, len(members))
	for i, m := range members {
		item := toMemberResponse(m)
		if use, ok := signIns[refs[i]]; ok && !use.LastUsedAt.IsZero() {
			at := use.LastUsedAt.UTC()
			item.LastSignInAt = &at
			// A sign-in seeded from the session store (M1-L4) has no network.
			if _, err := netip.ParsePrefix(use.LastSource); err == nil {
				item.LastSignInNetwork = use.LastSource
			}
			item.LastSignInSeeded = use.LastSource == store.CredentialUsageSeedSessionStore
		}
		items = append(items, item)
	}
	next := ""
	if len(members) == limit {
		next = encodeAccessCursor(members[len(members)-1].Subject)
	}
	a.writeJSON(w, http.StatusOK, memberListResponse{Items: items, NextCursor: next})
}

//trstctl:mutation
func (a *API) upsertMember(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.PathValue("subject"))
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if subject == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "member subject is required")
		}
		if auth.ReservedSubject(subject) {
			return 0, nil, errStatus(http.StatusBadRequest, "member subjects starting with "+auth.ReservedSubjectPrefix+" are reserved for the control plane")
		}
		var req memberRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if len(subject) > 1024 || len(req.DisplayName) > 1024 || len(req.Email) > 320 || len(req.Roles) > 128 {
			return 0, nil, errStatus(http.StatusBadRequest,
				"member subject/display_name is limited to 1024 bytes, email to 320 bytes, and roles to 128 entries")
		}
		// Member upsert replaces the entire record. A missing/null roles array
		// would erase a restricted role set without role-assignment authorization
		// and can restore broader OIDC sign-in defaults. OpenAPI requires roles;
		// callers use [] to request a deliberate, authorized clear.
		if req.Roles == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "roles array is required for member upsert; use [] to clear roles")
		}
		if err := a.validateRoleNames(ctx, tenantID, req.Roles); err != nil {
			return 0, nil, err
		}
		if err := a.authorizeRoleAssignment(ctx, tenantID, subject, req.Roles, req.Roles != nil); err != nil {
			return 0, nil, err
		}
		if !validMemberSourceLabel(req.Source) {
			return 0, nil, errStatus(http.StatusBadRequest, "source must be a short lowercase label and not a reserved one")
		}
		source := req.Source
		if source == "" {
			source = "manual"
		}
		if source != "scim" && a.store != nil {
			existing, gerr := a.store.GetTenantMember(ctx, tenantID, subject)
			if gerr != nil && !store.IsNotFound(gerr) {
				return 0, nil, gerr
			}
			if gerr == nil {
				admin := false
				if p, perr := requestAuthzPrincipal(ctx); perr == nil {
					admin = p.Can(authz.Wildcard, authz.Scope{TenantID: tenantID})
				}
				if memberKeepsSCIMSource(existing.Source, req.Source, admin) {
					source = "scim"
					req.SCIMIdentity = existing.SCIM
				}
			}
		}
		if source == "scim" {
			if req.SCIMIdentity == nil {
				return 0, nil, errStatus(http.StatusBadRequest, "adopting a SCIM member requires the exact scim_identity binding")
			}
			identity := *req.SCIMIdentity
			identity.UserName = strings.TrimSpace(identity.UserName)
			identity.ExternalID = strings.TrimSpace(identity.ExternalID)
			if identity.UserName == "" ||
				(identity.SubjectAttribute != "userName" && identity.SubjectAttribute != "externalId") ||
				(identity.SubjectAttribute == "userName" && identity.UserName != subject) ||
				(identity.SubjectAttribute == "externalId" && identity.ExternalID != subject) {
				return 0, nil, errStatus(http.StatusBadRequest, "scim_identity must bind the selected login-subject attribute to this exact member subject")
			}
			req.SCIMIdentity = &identity
		} else if req.SCIMIdentity != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "scim_identity requires source scim")
		}
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		var held []string
		if a.store != nil {
			existing, gerr := a.store.GetTenantMember(ctx, tenantID, subject)
			if gerr != nil && !store.IsNotFound(gerr) {
				return 0, nil, gerr
			}
			if gerr == nil && existing.Status == "active" {
				held = existing.Roles
			}
		}
		ctx, err = a.decideRoleGrant(ctx, tenantID, principal.Subject, idempotencyKey, subject, held, req.Roles, req.Reason)
		if err != nil {
			return 0, nil, err
		}
		member, err := a.orch.UpsertTenantMemberWithAdmission(ctx, tenantID, store.TenantMember{
			Subject: subject, DisplayName: req.DisplayName, Email: req.Email,
			Roles: req.Roles, Source: source, SCIM: req.SCIMIdentity,
		}, a.memberAdmission(principal, req.Roles, false))
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, toMemberResponse(member), nil
	})
}

// validMemberSourceLabel accepts the operator's label for where a member came
// from ("manual", "ldap", "scim", ...): empty, or up to 32 lowercase letters,
// digits, "_" or "-". "baseline" is written only by a tenant baseline, so a
// caller may not claim it (C0307).
func validMemberSourceLabel(source string) bool {
	if source == "baseline" || len(source) > 32 {
		return false
	}
	for _, c := range []byte(source) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// memberKeepsSCIMSource reports whether an upsert must leave a directory-owned
// member on source scim (C0307). Only a full administrator who explicitly asks
// for source manual may detach one, so IdP deprovisioning keeps offboarding it.
func memberKeepsSCIMSource(existingSource, requestedSource string, admin bool) bool {
	return existingSource == "scim" && (requestedSource != "manual" || !admin)
}

func (a *API) authorizeRoleAssignment(ctx context.Context, tenantID, subject string, roles []string, rolesProvided bool) error {
	if !rolesProvided {
		return nil
	}
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || principal.Subject == "" {
		return errStatus(http.StatusUnauthorized, "missing authenticated principal for role assignment")
	}
	reason, err := a.roleAssignmentRefusal(ctx, tenantID, principal, subject, roles)
	if err != nil {
		return err
	}
	if reason != "" {
		if err := a.recordRoleAssignDecision(ctx, tenantID, principal, subject, roles, "deny", reason); err != nil {
			return err
		}
		return errStatus(http.StatusForbidden, reason)
	}
	return a.recordRoleAssignDecision(ctx, tenantID, principal, subject, roles, "allow", "")
}

// roleAssignmentRefusal is why principal may not grant roles to subject, or ""
// when it may: the checks authorizeRoleAssignment records, run without
// recording, so a reviewed change set's plan (A248) refuses what applying it
// would.
func (a *API) roleAssignmentRefusal(ctx context.Context, tenantID string, principal authz.Principal, subject string, roles []string) (string, error) {
	if principal.Subject == subject {
		return "self role assignment is not allowed", nil
	}
	target := authz.Scope{TenantID: tenantID}
	if !principal.Can(authz.AccessRoleAssign, target) {
		return string(authz.AccessRoleAssign) + " is required to assign member roles", nil
	}
	// Only a caller that holds every permission may grant a role that holds every
	// permission, so an operator or a role-provisioning token cannot create an
	// administrator (F266). Other roles stay assignable with access:role.assign.
	if !principal.Can(authz.Wildcard, target) {
		comeBack, err := a.signInRolesThatComeBack(ctx, tenantID, subject, roles)
		if err != nil {
			return "", err
		}
		roles = append(slices.Clone(roles), comeBack...)
		resolved, err := a.resolveRoles(ctx, tenantID, roles)
		if err != nil {
			return "", err
		}
		for _, name := range roles {
			role, ok := resolved[strings.TrimSpace(name)]
			if !ok {
				continue
			}
			if role.Allows(authz.Wildcard) {
				return "only an administrator can grant the " + role.Name + " role, which holds every permission", nil
			}
			// A207/CR-023: the same hold-what-you-grant rule applies to
			// built-in and custom roles. Built-in names are not trusted grants.
			for _, p := range role.Permissions {
				if !principal.Can(p, target) {
					return "granting the " + role.Name + " role needs " + string(p) + ", which you do not hold", nil
				}
			}
		}
	}
	return "", nil
}

func (a *API) recordRoleAssignDecision(ctx context.Context, tenantID string, principal authz.Principal, subject string, roles []string, decision, reason string) error {
	if a.orch == nil {
		return nil
	}
	return a.orch.RecordAuthzDecision(ctx, tenantID, orchestrator.AuthzDecision{
		Actor:      principal.Subject,
		Permission: string(authz.AccessRoleAssign),
		Resource:   "tenant_member",
		Target:     subject,
		Decision:   decision,
		Reason:     reason,
		Roles:      append([]string(nil), roles...),
	})
}

//trstctl:mutation
func (a *API) offboardMember(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.PathValue("subject"))
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if subject == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "member subject is required")
		}
		var req offboardMemberRequest
		if err := decodeOptionalJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if len(subject) > 1024 || len(req.Reason) > 2048 {
			return 0, nil, errStatus(http.StatusBadRequest,
				"member subject is limited to 1024 bytes and offboard reason to 2048 bytes")
		}
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		member, revoked, err := a.orch.OffboardTenantMemberWithAdmission(ctx, tenantID, subject, req.Reason,
			a.memberAdmission(principal, nil, true))
		if err != nil {
			return 0, nil, err
		}
		var ended MemberAccessEnded
		if ender, ok := a.pam.(MemberAccessEnder); ok {
			if ended, err = ender.EndMemberAccess(ctx, tenantID, subject, principal.Subject,
				req.Reason, idempotencyKey); err != nil {
				return 0, nil, err
			}
		}
		requests, err := a.orch.CloseIssuanceRequestsOfMember(ctx, tenantID, subject, principal.Subject, req.Reason)
		if err != nil {
			return 0, nil, err
		}
		for _, request := range requests {
			ended.CertificateRequests = append(ended.CertificateRequests, EndedCertificateRequest{ID: request.ID, Subject: request.Subject})
		}
		return http.StatusOK, offboardMemberResponse{
			Member:            toMemberResponse(member),
			RevokedTokenCount: revoked,
			RotationEvidence:  "active API tokens for the offboarded subject were revoked; replacement tokens must be minted explicitly through this served admin surface",
			Ended:             ended,
		}, nil
	})
}

func (a *API) listAPITokens(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	subject := r.URL.Query().Get("subject")
	includeRevoked := r.URL.Query().Get("include_revoked") == "true"
	a.writeAPITokenPage(w, r, tenantID, after, subject, includeRevoked, false, limit)
}

//trstctl:mutation
func (a *API) createAPIToken(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req apiTokenCreateRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.Subject = strings.TrimSpace(req.Subject)
		if req.Subject == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "subject is required")
		}
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		if principal.RunID != "" {
			return 0, nil, errStatus(http.StatusForbidden, "an access bundle run cannot mint a lasting API token")
		}
		if req.Assistant {
			if err := a.shapeAssistantKey(ctx, tenantID, &req); err != nil {
				return 0, nil, err
			}
		} else if req.OwnerID != "" {
			return 0, nil, errStatus(http.StatusBadRequest, "owner_id names who answers for a key for an assistant; send assistant: true with it")
		}
		if !req.Assistant && req.Subject != principal.Subject {
			return 0, nil, errStatus(http.StatusForbidden, "an access key is made for the subject that asks for it: make your own, or let a machine sign in with a machine login; a host administrator can run trstctl token create --subject <name> for a machine. To make a key for an AI assistant, send assistant: true")
		}
		if !req.Assistant && strings.HasPrefix(req.Subject, auth.AssistantSubjectPrefix) {
			return 0, nil, errStatus(http.StatusBadRequest, "token subjects starting with "+auth.AssistantSubjectPrefix+" are for assistant keys: send assistant: true")
		}
		if auth.ReservedSubject(req.Subject) {
			return 0, nil, errStatus(http.StatusBadRequest, "token subjects starting with "+auth.ReservedSubjectPrefix+" are reserved for the control plane")
		}
		if len(req.Scopes) == 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "at least one scope is required")
		}
		if err := a.validatePermissionScopes(req.Scopes); err != nil {
			return 0, nil, err
		}
		if err := a.authorizeTokenScopeGrant(ctx, tenantID, req.Scopes); err != nil {
			return 0, nil, err
		}
		if !principal.TokenExpiresAt.IsZero() {
			if req.ExpiresAt == nil {
				expiry := principal.TokenExpiresAt
				req.ExpiresAt = &expiry
			} else if req.ExpiresAt.After(principal.TokenExpiresAt) {
				return 0, nil, errStatus(http.StatusUnprocessableEntity,
					"expires_at is later than the calling API token's expiry")
			}
		}
		// A served token expires (F267): without expires_at it gets the deployment's
		// maximum lifetime, and a later expiry is refused.
		if limit := a.apiTokenMaxLifetime; limit > 0 {
			latest := time.Now().Add(limit)
			if req.ExpiresAt == nil {
				req.ExpiresAt = &latest
			} else if req.ExpiresAt.After(latest) {
				return 0, nil, errStatus(http.StatusUnprocessableEntity, fmt.Sprintf(
					"expires_at is later than the maximum API token lifetime of %s (auth.api_tokens.max_lifetime); ask for an earlier expiry",
					formatTokenLifetime(limit)))
			}
		}
		limit := orchestrator.APITokenLimit{AuthorityID: strings.TrimSpace(req.AuthorityID), ProfileName: strings.TrimSpace(req.ProfileName)}
		mint := orchestrator.WithMintingCredential(ctx, principal.TokenID)
		var rec store.APITokenRecord
		var raw []byte
		if req.Assistant {
			rec, raw, err = a.orch.CreateAssistantKey(mint, tenantID, req.Subject, req.Scopes, req.ExpiresAt, req.OwnerID)
		} else {
			rec, raw, err = a.orch.CreateLimitedAPIToken(mint, tenantID, req.Subject, req.Scopes, req.ExpiresAt, limit)
		}
		var refused *orchestrator.APITokenLimitError
		if errors.As(err, &refused) {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, refused.Detail)
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, &apiTokenCreateResponse{apiTokenResponse: toAPITokenResponse(rec), Token: secretJSONBytes(raw)}, nil
	})
}

//trstctl:mutation
func (a *API) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req apiTokenRevokeRequest
		if r.Body != nil && r.ContentLength != 0 {
			if err := decodeJSON(r, &req); err != nil {
				return 0, nil, errWithStatus(http.StatusBadRequest, err)
			}
		}
		if token, err := a.store.GetAPIToken(ctx, tenantID, id); err == nil {
			if err := a.requireTokenRevocationAuthority(ctx, tenantID, token); err != nil {
				return 0, nil, err
			}
		} else if !store.IsNotFound(err) {
			return 0, nil, err
		}
		if err := a.orch.RevokeAPIToken(ctx, tenantID, id, req.Reason); err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

func (a *API) validateRoleNames(ctx context.Context, tenantID string, roles []string) error {
	for _, name := range roles {
		if name == "" {
			return errStatus(http.StatusBadRequest, "role names must be non-empty")
		}
	}
	resolved, err := a.resolveRoles(ctx, tenantID, roles)
	if err != nil {
		return err
	}
	for _, name := range roles {
		if _, ok := resolved[name]; !ok {
			return errStatus(http.StatusUnprocessableEntity, "unknown role "+name)
		}
	}
	return nil
}

// authorizeTokenScopeGrant enforces privilege ATTENUATION: a caller may only
// put scopes into a token that the caller itself holds.
//
// Without it, minting a token was an escalation primitive. validatePermissionScopes
// accepts authz.Wildcard, so any holder of access:write could mint a "*" token
// and then act with authority the platform deliberately withheld from them —
// access:role.assign and agents:relay.grant are separated precisely so one
// principal cannot both assign roles and grant relay capability, and a wildcard
// token collapses that separation in a single call.
func (a *API) authorizeTokenScopeGrant(ctx context.Context, tenantID string, scopes []string) error {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || principal.Subject == "" {
		return errStatus(http.StatusUnauthorized, "missing authenticated principal for token creation")
	}
	target := authz.Scope{TenantID: tenantID}
	for _, scope := range scopes {
		// A token bound to keys mints nothing that signs with another.
		key, oneKey := authz.SigningKeyOf(authz.Permission(scope))
		widens := principal.SigningKeys != nil && (authz.Permission(scope) == authz.KeysSign || oneKey && !principal.MaySignWith(key))
		if widens || !principal.Can(authz.Permission(scope), target) {
			return errStatus(http.StatusForbidden,
				"cannot grant a token the scope "+scope+" that you do not hold")
		}
	}
	return nil
}

func (a *API) validatePermissionScopes(scopes []string) error {
	// The host command lists these scopes, so this route accepts the same list.
	// Granting one still needs the scope in the caller's own hands.
	allowed := map[string]bool{}
	for _, known := range authz.KnownPermissions() {
		allowed[known] = true
	}
	for _, role := range a.roles.Roles() {
		for _, p := range role.Permissions {
			allowed[string(p)] = true
		}
	}
	for _, scope := range scopes {
		if strings.TrimSpace(scope) == "" {
			return errStatus(http.StatusBadRequest, "scopes must be non-empty")
		}
		key, oneKey := authz.SigningKeyOf(authz.Permission(scope))
		if boundToKey := oneKey && codeSigningKeyName.MatchString(key); !allowed[scope] && !boundToKey {
			return errStatus(http.StatusUnprocessableEntity, "unknown permission scope "+scope)
		}
	}
	return nil
}

func toMemberResponse(m store.TenantMember) memberResponse {
	return memberResponse{
		TenantID: m.TenantID, Subject: m.Subject, DisplayName: m.DisplayName, Email: m.Email,
		Roles: append([]string{}, m.Roles...), Source: m.Source, SCIMIdentity: m.SCIM, Status: m.Status,
		CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt, OffboardedAt: m.OffboardedAt,
		OffboardedBy: m.OffboardedBy, OffboardReason: m.OffboardReason,
	}
}

func toAPITokenResponse(t store.APITokenRecord) apiTokenResponse {
	return apiTokenResponse{
		ID: t.ID, TenantID: t.TenantID, Subject: t.Subject, MintedBy: t.MintedBy, MadeOnHostBy: t.MadeOnHostBy, MadeOnHost: t.MadeOnHost, Origin: t.EffectiveOrigin(), Scopes: append([]string(nil), t.Scopes...),
		AuthorityID: t.LimitAuthorityID, ProfileName: t.LimitProfileName, Assistant: t.Assistant(), OwnerID: t.OwnerID,
		ExpiresAt: t.ExpiresAt, EndsSoon: t.EndsSoon(time.Now()), CreatedAt: t.CreatedAt, RevokedAt: t.RevokedAt,
		RevokedBy: t.RevokedBy, RevocationReason: t.RevocationReason,
	}
}

func accessCursor(c string) (string, error) {
	if c == "" {
		return "", nil
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func encodeAccessCursor(v string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(v))
}

// formatTokenLifetime renders a lifetime in whole days when it is one.
func formatTokenLifetime(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		days := int(d / (24 * time.Hour))
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	}
	return d.String()
}
