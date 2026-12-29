// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"trstctl.com/trstctl/ee/enterpriseauth/scim"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const (
	scimMaxBody         = 1 << 20
	scimProvisionerRole = "scim-provisioner"
)

type scimToken struct {
	SubjectAttribute string
	Name             string
	TenantID         string
	TokenHash        string
	// GroupRoles maps a directory group to the role its members hold (A207).
	GroupRoles map[string]string
}

type scimHTTPError struct {
	status   int
	scimType string
	detail   string
}

func (e scimHTTPError) Error() string { return e.detail }

func normalizeSCIM(cfg *api.SCIMConfig) map[string]scimToken {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	out := map[string]scimToken{}
	for _, tok := range cfg.Tokens {
		if normalized, ok := normalizeSCIMToken(tok.Name, tok.TenantID, tok.TokenHash, tok.SubjectAttribute, tok.GroupRoles); ok {
			out[tok.TokenHash] = normalized
		}
	}
	return out
}

func normalizeSCIMToken(name, tenantID, hash, subjectAttribute string, groupRoles map[string]string) (scimToken, bool) {
	if tenantID == "" || hash == "" {
		return scimToken{}, false
	}
	if name == "" {
		name = "scim"
	}
	attribute := strings.TrimSpace(subjectAttribute)
	if attribute == "" {
		attribute = "userName"
	}
	if attribute != "userName" && attribute != "externalId" {
		return scimToken{}, false
	}
	roles := make(map[string]string, len(groupRoles))
	for group, role := range groupRoles {
		roles[strings.TrimSpace(group)] = strings.TrimSpace(role)
	}
	return scimToken{Name: name, TenantID: tenantID, TokenHash: hash, SubjectAttribute: attribute, GroupRoles: roles}, true
}

// mapsTo reports whether a group_roles entry targets the role.
func (t scimToken) mapsTo(role string) bool {
	for _, target := range t.GroupRoles {
		if target == role {
			return true
		}
	}
	return false
}

func (a *scimHandler) scimTenant(r *http.Request) (scimToken, string, bool) {
	if a.scimTokens.empty() {
		return scimToken{}, "", false
	}
	raw := bearerTokenBytes(r)
	if len(raw) == 0 {
		return scimToken{}, "", false
	}
	defer secret.Wipe(raw)
	hash := crypto.SHA256Hex(raw)
	got, ok := a.scimTokens.lookup(hash)
	return got, hash, ok
}

func (a *scimHandler) scimServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	tok, hash, ok := a.scimTenant(r)
	if !a.allowSCIMSpecialRouteRequest(w, r, tok, hash, ok) {
		return
	}
	if !ok {
		writeSCIMError(w, http.StatusUnauthorized, "", "invalid or missing bearer token")
		return
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas":          []string{scim.SchemaSPConfig},
		"documentationUri": "https://trstctl.com/docs/configuration/#scim-provisioning",
		"patch":            map[string]any{"supported": true},
		"bulk":             map[string]any{"supported": true, "maxOperations": scimBulkMaxOperations, "maxPayloadSize": scimMaxBody},
		"filter":           map[string]any{"supported": true, "maxResults": 200},
		"changePassword":   map[string]any{"supported": false},
		"sort":             map[string]any{"supported": false},
		"etag":             map[string]any{"supported": false},
		"authenticationSchemes": []any{map[string]any{
			"type": "oauthbearertoken", "name": "OAuth Bearer Token",
			"description": "Per-tenant SCIM bearer token",
		}},
	})
}

func (a *scimHandler) scimCreateUser(w http.ResponseWriter, r *http.Request) {
	tok, raw, ok := a.prepareSCIMMutation(w, r)
	if !ok {
		return
	}
	defer secret.Wipe(raw)
	var in scim.User
	if !decodeSCIMRaw(w, raw, &in) {
		return
	}
	if !bytes.Contains(raw, []byte(`"active"`)) {
		in.Active = true
	}
	subject, err := scimLoginSubject(tok, in)
	if err != nil {
		writeSCIMMappedError(w, err)
		return
	}
	key, prevKey := scimIdempotencyKey(r, raw)
	a.scimMutate(w, r, tok, key, prevKey, raw, func(ctx context.Context, _ string) (int, any, error) {
		status, body, _, err := a.opCreateUser(ctx, tok, scimBase(r), subject, in)
		return status, body, err
	})
}

func (a *scimHandler) scimListUsers(w http.ResponseWriter, r *http.Request) {
	tok, ok := a.scimRead(w, r)
	if !ok {
		return
	}
	filter := scimEqFilter(r.URL.Query().Get("filter"), "userName")
	start := atoiDefault(r.URL.Query().Get("startIndex"), 1)
	count := atoiDefault(r.URL.Query().Get("count"), 100)
	if count < 0 {
		count = 100
	}
	base := scimBase(r)
	members, err := a.store.ListTenantMembersPage(r.Context(), tok.TenantID, "", true, 5000)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "list users failed")
		return
	}
	filtered := members[:0]
	for _, m := range members {
		if scimMemberVisible(tok, m) && (filter == "" || strings.EqualFold(userToSCIM(m, base).UserName, filter)) {
			filtered = append(filtered, m)
		}
	}
	total := len(filtered)
	filtered = pageMembers(filtered, start, count)
	resources := make([]any, 0, len(filtered))
	for _, m := range filtered {
		resources = append(resources, userToSCIM(m, base))
	}
	writeSCIM(w, http.StatusOK, scim.NewList(resources, total, start, len(resources)))
}

func (a *scimHandler) scimGetUser(w http.ResponseWriter, r *http.Request) {
	tok, ok := a.scimRead(w, r)
	if !ok {
		return
	}
	m, err := a.store.GetTenantMember(r.Context(), tok.TenantID, r.PathValue("id"))
	if err != nil || !scimMemberVisible(tok, m) {
		writeSCIMError(w, http.StatusNotFound, "", "user not found")
		return
	}
	writeSCIM(w, http.StatusOK, userToSCIM(m, scimBase(r)))
}

func (a *scimHandler) scimPutUser(w http.ResponseWriter, r *http.Request) {
	tok, raw, ok := a.prepareSCIMMutation(w, r)
	if !ok {
		return
	}
	defer secret.Wipe(raw)
	var in scim.User
	if !decodeSCIMRaw(w, raw, &in) {
		return
	}
	subject := strings.TrimSpace(r.PathValue("id"))
	if subject == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "user id is required")
		return
	}
	if in.UserName == "" && tok.SubjectAttribute == "userName" {
		in.UserName = subject
	}
	key, prevKey := scimIdempotencyKey(r, raw)
	a.scimMutate(w, r, tok, key, prevKey, raw, func(ctx context.Context, _ string) (int, any, error) {
		return a.opPutUser(ctx, tok, scimBase(r), subject, in)
	})
}

func (a *scimHandler) scimPatchUser(w http.ResponseWriter, r *http.Request) {
	tok, raw, ok := a.prepareSCIMMutation(w, r)
	if !ok {
		return
	}
	defer secret.Wipe(raw)
	var patch scim.PatchOp
	if !decodeSCIMRaw(w, raw, &patch) {
		return
	}
	subject := strings.TrimSpace(r.PathValue("id"))
	if subject == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "user id is required")
		return
	}
	key, prevKey := scimIdempotencyKey(r, raw)
	a.scimMutate(w, r, tok, key, prevKey, raw, func(ctx context.Context, _ string) (int, any, error) {
		return a.opPatchUser(ctx, tok, scimBase(r), subject, patch)
	})
}

func (a *scimHandler) scimDeleteUser(w http.ResponseWriter, r *http.Request) {
	tok, raw, ok := a.prepareSCIMMutation(w, r)
	if !ok {
		return
	}
	defer secret.Wipe(raw)
	subject := strings.TrimSpace(r.PathValue("id"))
	if subject == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "user id is required")
		return
	}
	key, prevKey := scimIdempotencyKey(r, raw)
	a.scimMutate(w, r, tok, key, prevKey, raw, func(ctx context.Context, _ string) (int, any, error) {
		return a.opDeleteUser(ctx, tok, subject)
	})
}

func (a *scimHandler) applySCIMUser(ctx context.Context, tok scimToken, subject string, in scim.User) (store.TenantMember, error) {
	// Validate alias uniqueness and append its event under one cross-replica
	// fence. Ordinary role changes never claim aliases and need no such lock.
	var member store.TenantMember
	err := a.store.WithProjectionLock(ctx, func(lockCtx context.Context) error {
		var err error
		member, err = a.applySCIMUserLocked(lockCtx, tok, subject, in)
		return err
	})
	return member, err
}

func (a *scimHandler) applySCIMUserLocked(ctx context.Context, tok scimToken, subject string, in scim.User) (store.TenantMember, error) {
	tenantID := tok.TenantID
	boundSubject, err := scimLoginSubject(tok, in)
	if err != nil {
		return store.TenantMember{}, err
	}
	if boundSubject != subject {
		return store.TenantMember{}, scimHTTPError{status: http.StatusBadRequest, scimType: "mutability", detail: "the configured login-subject attribute cannot change for an existing SCIM resource"}
	}
	current, currentErr := a.store.GetTenantMember(ctx, tenantID, subject)
	if currentErr != nil && !store.IsNotFound(currentErr) {
		return store.TenantMember{}, currentErr
	}
	if currentErr == nil && !scimMemberInScope(tok, current) {
		return store.TenantMember{}, scimHTTPError{status: http.StatusConflict, detail: "subject is managed outside this SCIM token"}
	}
	if store.IsNotFound(currentErr) && !bool(in.Active) {
		activeTokens, err := a.store.CountActiveAPITokensForSubject(ctx, tenantID, subject)
		if err != nil {
			return store.TenantMember{}, err
		}
		if activeTokens > 0 {
			return store.TenantMember{}, scimHTTPError{status: http.StatusNotFound, detail: "SCIM user not found"}
		}
	}
	if currentErr == nil && current.SCIM != nil && current.SCIM.SubjectAttribute != tok.SubjectAttribute {
		return store.TenantMember{}, scimHTTPError{status: http.StatusConflict, scimType: "mutability", detail: "this principal already has a different explicit SCIM subject binding"}
	}
	if auth.ReservedSubject(subject) {
		// C0448: a provisioned user may not take the control plane's own namespace.
		return store.TenantMember{}, scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue", detail: "subjects starting with " + auth.ReservedSubjectPrefix + " are reserved"}
	}
	if a.lapsed() && bool(in.Active) && (currentErr != nil || current.Status != "active") {
		return store.TenantMember{}, scimLapsedRefusal()
	}
	identity := &store.SCIMIdentity{UserName: strings.TrimSpace(in.UserName), ExternalID: strings.TrimSpace(in.ExternalID), SubjectAttribute: tok.SubjectAttribute}
	exists, err := a.store.TenantMemberSCIMUserNameExists(ctx, tenantID, identity.UserName, subject)
	if err != nil {
		return store.TenantMember{}, err
	}
	if exists {
		return store.TenantMember{}, scimHTTPError{status: http.StatusConflict, scimType: "uniqueness", detail: "userName is already bound to another SCIM principal in this tenant"}
	}
	if !in.Active {
		if err := a.requireSCIMAdminSurvivor(ctx, tok, current); err != nil {
			return store.TenantMember{}, err
		}
		member, _, err := a.orch.OffboardSCIMTenantMember(ctx, tenantID, subject, "scim active=false", identity)
		if errors.Is(err, store.ErrSCIMMemberOutOfScope) {
			return store.TenantMember{}, scimHTTPError{status: http.StatusNotFound, detail: "SCIM user not found"}
		}
		return member, err
	}
	roles := []string{}
	if currentErr == nil && current.Status == "active" {
		roles = append(roles, current.Roles...)
	}
	displayName := in.FullName()
	email := in.PrimaryEmail()
	if email == "" {
		email = in.UserName
	}
	member, err := a.orch.UpsertSCIMTenantMember(ctx, tenantID, store.TenantMember{
		Subject: subject, DisplayName: displayName, Email: email, Roles: roles, Source: "scim", SCIM: identity,
	})
	if errors.Is(err, store.ErrSCIMMemberOutOfScope) {
		return store.TenantMember{}, scimHTTPError{status: http.StatusConflict, detail: "subject is managed outside this SCIM token"}
	}
	return member, err
}

func (a *scimHandler) scimCreateGroup(w http.ResponseWriter, r *http.Request) {
	tok, raw, ok := a.prepareSCIMMutation(w, r)
	if !ok {
		return
	}
	defer secret.Wipe(raw)
	var in scim.Group
	if !decodeSCIMRaw(w, raw, &in) {
		return
	}
	if _, err := a.scimGroupTarget(tok, in.DisplayName); err != nil {
		writeSCIMMappedError(w, err)
		return
	}
	key, prevKey := scimIdempotencyKey(r, raw)
	a.scimMutate(w, r, tok, key, prevKey, raw, func(ctx context.Context, _ string) (int, any, error) {
		status, body, _, err := a.opCreateGroup(ctx, tok, scimBase(r), in)
		return status, body, err
	})
}

func (a *scimHandler) scimListGroups(w http.ResponseWriter, r *http.Request) {
	tok, ok := a.scimRead(w, r)
	if !ok {
		return
	}
	base := scimBase(r)
	roles := a.roles.Roles()
	resources := make([]any, 0, len(roles)+len(tok.GroupRoles))
	for _, group := range a.scimGroupNames(tok) {
		role, _ := a.scimGroupTarget(tok, group)
		g, err := a.groupToSCIM(r.Context(), tok, group, role, base)
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "list groups failed")
			return
		}
		resources = append(resources, g)
	}
	writeSCIM(w, http.StatusOK, scim.NewList(resources, len(resources), 1, len(resources)))
}

func (a *scimHandler) scimGetGroup(w http.ResponseWriter, r *http.Request) {
	tok, ok := a.scimRead(w, r)
	if !ok {
		return
	}
	group := strings.TrimSpace(r.PathValue("id"))
	roleName, err := a.scimGroupTarget(tok, group)
	if err != nil {
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}
	g, err := a.groupToSCIM(r.Context(), tok, group, roleName, scimBase(r))
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "get group failed")
		return
	}
	writeSCIM(w, http.StatusOK, g)
}

func (a *scimHandler) scimPatchGroup(w http.ResponseWriter, r *http.Request) {
	tok, raw, ok := a.prepareSCIMMutation(w, r)
	if !ok {
		return
	}
	defer secret.Wipe(raw)
	group := strings.TrimSpace(r.PathValue("id"))
	if _, err := a.scimGroupTarget(tok, group); err != nil {
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}
	var patch scim.PatchOp
	if !decodeSCIMRaw(w, raw, &patch) {
		return
	}
	if err := scimGroupPatchRename(group, patch); err != nil {
		writeSCIMMappedError(w, err)
		return
	}
	key, prevKey := scimIdempotencyKey(r, raw)
	a.scimMutate(w, r, tok, key, prevKey, raw, func(ctx context.Context, _ string) (int, any, error) {
		return a.opPatchGroup(ctx, tok, scimBase(r), group, patch)
	})
}

func (a *scimHandler) scimDeleteGroup(w http.ResponseWriter, r *http.Request) {
	tok, raw, ok := a.prepareSCIMMutation(w, r)
	if !ok {
		return
	}
	defer secret.Wipe(raw)
	group := strings.TrimSpace(r.PathValue("id"))
	if _, err := a.scimGroupTarget(tok, group); err != nil {
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}
	key, prevKey := scimIdempotencyKey(r, raw)
	a.scimMutate(w, r, tok, key, prevKey, raw, func(ctx context.Context, _ string) (int, any, error) {
		return a.opDeleteGroup(ctx, tok, group)
	})
}

// addRoleToMember runs under the same projection lock as removeRoleFromMember,
// so a concurrent removal for the same member cannot be undone by this
// read-modify-write of the whole role list (C0212).
func (a *scimHandler) addRoleToMember(ctx context.Context, tok scimToken, group, subject, roleName string) error {
	if strings.TrimSpace(subject) == "" {
		return nil
	}
	if a.lapsed() {
		member, err := a.store.GetTenantMember(ctx, tok.TenantID, strings.TrimSpace(subject))
		if err == nil && member.Status == "active" && slices.Contains(member.Roles, roleName) && scimMemberVisible(tok, member) {
			return nil
		}
		if err != nil && !store.IsNotFound(err) {
			return err
		}
		return scimLapsedRefusal()
	}
	// Where two people decide, a group gives a role that decides or administers only after
	// two people approved that mapping.
	ctx, err := a.decideRole(ctx, tok.TenantID, tok.Name, strings.TrimSpace(group), strings.TrimSpace(subject), roleName)
	if err != nil {
		return err
	}
	return a.store.WithProjectionLock(ctx, func(locked context.Context) error {
		return a.addRoleToMemberLocked(locked, tok, subject, roleName)
	})
}

func (a *scimHandler) addRoleToMemberLocked(ctx context.Context, tok scimToken, subject, roleName string) error {
	tenantID := tok.TenantID
	subject = strings.TrimSpace(subject)
	member, err := a.store.GetTenantMember(ctx, tenantID, subject)
	if err != nil {
		if store.IsNotFound(err) {
			return scimHTTPError{status: http.StatusNotFound, detail: "bound SCIM user not found"}
		}
		return err
	}
	if !scimMemberVisible(tok, member) {
		return scimHTTPError{status: http.StatusNotFound, detail: "bound SCIM user not found"}
	}
	// A group delta is not an account-reactivation command. In explicit mapping
	// mode, a group member must also name a previously bound SCIM resource.
	if err == nil && member.Status == "offboarded" {
		return scimHTTPError{status: http.StatusConflict, scimType: "invalidValue", detail: "provision the user as active before adding group membership"}
	}
	roles := appendRole(member.Roles, roleName)
	if member.DisplayName == "" {
		member.DisplayName = subject
	}
	if member.Email == "" && strings.Contains(subject, "@") {
		member.Email = subject
	}
	_, err = a.orch.UpsertActiveTenantMember(ctx, tenantID, store.TenantMember{
		Subject: subject, DisplayName: member.DisplayName, Email: member.Email, Roles: roles, Source: "scim",
	})
	if errors.Is(err, store.ErrSCIMMemberOutOfScope) {
		return scimHTTPError{status: http.StatusNotFound, detail: "bound SCIM user not found"}
	}
	if errors.Is(err, store.ErrTenantMemberOffboarded) {
		return scimHTTPError{status: http.StatusConflict, scimType: "invalidValue", detail: "provision the user as active before adding group membership"}
	}
	return err
}

func (a *scimHandler) removeRoleFromMember(ctx context.Context, tok scimToken, subject, roleName string) error {
	return a.store.WithProjectionLock(ctx, func(locked context.Context) error {
		return a.removeRoleFromMemberLocked(locked, tok, subject, roleName)
	})
}

func (a *scimHandler) removeRoleFromMemberLocked(ctx context.Context, tok scimToken, subject, roleName string) error {
	tenantID := tok.TenantID
	member, err := a.store.GetTenantMember(ctx, tenantID, subject)
	if err != nil {
		if store.IsNotFound(err) {
			return scimHTTPError{status: http.StatusNotFound, detail: "bound SCIM user not found"}
		}
		return err
	}
	// Offboarding already removes all effective permissions. A delayed group
	// removal must remain a no-op, not emit the active-member upsert below, also
	// for a person whom the directory deleted first.
	if !scimMemberInScope(tok, member) {
		return scimHTTPError{status: http.StatusNotFound, detail: "bound SCIM user not found"}
	}
	if member.Status == "offboarded" {
		return nil
	}
	if roleName == "admin" && slices.Contains(member.Roles, "admin") {
		if err := a.requireSCIMAdminSurvivor(ctx, tok, member); err != nil {
			return err
		}
	}
	roles := removeRole(member.Roles, roleName)
	_, err = a.orch.UpsertActiveTenantMember(ctx, tenantID, store.TenantMember{
		Subject: member.Subject, DisplayName: member.DisplayName, Email: member.Email, Roles: roles, Source: "scim",
	})
	if errors.Is(err, store.ErrSCIMMemberOutOfScope) {
		return scimHTTPError{status: http.StatusNotFound, detail: "bound SCIM user not found"}
	}
	if errors.Is(err, store.ErrTenantMemberOffboarded) {
		return nil
	}
	return err
}

func (a *scimHandler) groupToSCIM(ctx context.Context, tok scimToken, group, roleName, base string) (scim.Group, error) {
	tenantID := tok.TenantID
	members, err := a.store.ListTenantMembersByRole(ctx, tenantID, roleName)
	if err != nil {
		return scim.Group{}, err
	}
	g := scim.Group{
		Schemas:     []string{scim.SchemaGroup},
		ID:          group,
		DisplayName: group,
		Meta:        &scim.Meta{ResourceType: "Group", Location: base + "/Groups/" + url.PathEscape(group)},
	}
	for _, m := range members {
		if scimMemberVisible(tok, m) {
			g.Members = append(g.Members, scim.Member{Value: m.Subject, Display: m.DisplayName, Ref: base + "/Users/" + url.PathEscape(m.Subject)})
		}
	}
	return g, nil
}

func (a *scimHandler) scimRead(w http.ResponseWriter, r *http.Request) (scimToken, bool) {
	tok, hash, ok := a.scimTenant(r)
	if !a.allowSCIMSpecialRouteRequest(w, r, tok, hash, ok) {
		return scimToken{}, false
	}
	if !ok {
		writeSCIMError(w, http.StatusUnauthorized, "", "invalid or missing bearer token")
		return scimToken{}, false
	}
	if a.store == nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "", "SCIM store is not configured")
		return scimToken{}, false
	}
	return tok, true
}

func (a *scimHandler) allowSCIMSpecialRouteRequest(w http.ResponseWriter, r *http.Request, tok scimToken, tokenHash string, matched bool) bool {
	tokenKey, tenantID := "", ""
	if tokenHash != "" {
		tokenKey = "scim:" + tokenHash
	}
	if matched {
		tenantID = tok.TenantID
	}
	if a.allowRequest == nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "", "SCIM route admission is not configured")
		return false
	}
	return a.allowRequest(w, r, tenantID, tokenKey)
}

func (a *scimHandler) prepareSCIMMutation(w http.ResponseWriter, r *http.Request) (scimToken, []byte, bool) {
	tok, ok := a.scimRead(w, r)
	if !ok {
		return scimToken{}, nil, false
	}
	raw, ok := readSCIMBody(w, r)
	if !ok {
		return scimToken{}, nil, false
	}
	return tok, raw, true
}

func (a *scimHandler) scimMutate(w http.ResponseWriter, r *http.Request, tok scimToken, idempotencyKey, previousBucketKey string, requestBody []byte, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	if a.idem == nil || a.orch == nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "", "SCIM mutation spine is not configured")
		return
	}
	if idempotencyKey == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "Idempotency-Key header or deterministic SCIM request body is required")
		return
	}
	binding, err := scimMutationBinding(tok, r, requestBody)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "SCIM request binding failed")
		return
	}
	ctx := events.ContextWithActor(r.Context(), events.Actor{Subject: "scim:" + tok.Name, Roles: []string{scimProvisionerRole}})
	if previousBucketKey != "" {
		// A derived key is a wall-clock bucket; a byte-identical retry sent
		// moments after the boundary hashes into a fresh bucket. Consult the
		// previous bucket's COMPLETED result first so the promised dedupe
		// holds across exactly one boundary (I3/V9).
		if cached, found, lookErr := a.idem.LookupBound(ctx, tok.TenantID, previousBucketKey, binding); lookErr == nil && found {
			a.writeSCIMCached(w, cached, binding)
			return
		}
	}
	cacheRaw, err := a.idem.DoBound(ctx, tok.TenantID, idempotencyKey, binding, func(ctx context.Context) ([]byte, error) {
		status, body, err := fn(ctx, tok.TenantID)
		if err != nil {
			return nil, err
		}
		bodyJSON := json.RawMessage("null")
		if body != nil {
			bj, mErr := json.Marshal(body)
			if mErr != nil {
				return nil, mErr
			}
			defer secret.Wipe(bj)
			bodyJSON = bj
		}
		return json.Marshal(cachedResponse{Status: status, Body: bodyJSON, Binding: binding})
	})
	if err != nil {
		writeSCIMMappedError(w, err)
		return
	}
	a.writeSCIMCached(w, cacheRaw, binding)
}

// writeSCIMCached decodes and serves one recorded mutation result, verifying
// the stored binding against the authenticated request.
func (a *scimHandler) writeSCIMCached(w http.ResponseWriter, cacheRaw []byte, binding string) {
	defer secret.Wipe(cacheRaw)
	var c cachedResponse
	if err := json.Unmarshal(cacheRaw, &c); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "SCIM replay cache decode failed")
		return
	}
	defer secret.Wipe(c.Body)
	if !crypto.ConstantTimeEqual([]byte(c.Binding), []byte(binding)) {
		writeSCIMError(w, http.StatusConflict, "", "Idempotency-Key was already used for a different authenticated SCIM request")
		return
	}
	if c.Status == http.StatusNoContent {
		w.WriteHeader(c.Status)
		return
	}
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(c.Status)
	_, _ = w.Write(c.Body)
}

func readSCIMBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Body == nil {
		return nil, true
	}
	defer func() { _ = r.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(r.Body, scimMaxBody+1))
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "failed to read SCIM body")
		return nil, false
	}
	if len(raw) > scimMaxBody {
		secret.Wipe(raw)
		writeSCIMError(w, http.StatusRequestEntityTooLarge, "tooLarge", "SCIM body exceeds size cap")
		return nil, false
	}
	if !utf8.Valid(raw) || inputtext.ValidateJSONStrings(raw) != nil {
		secret.Wipe(raw)
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "SCIM body contains unsafe text")
		return nil, false
	}
	if err := inputtext.OneSpelling(raw); errors.Is(err, inputtext.ErrSecondSpelling) {
		secret.Wipe(raw)
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", err.Error())
		return nil, false
	}
	return raw, true
}

func decodeSCIMRaw(w http.ResponseWriter, raw []byte, dst any) bool {
	if len(raw) == 0 {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "SCIM body is required")
		return false
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed SCIM body")
		return false
	}
	return true
}

// scimRetryWindow bounds how long an AUTO-DERIVED SCIM idempotency key dedupes.
//
// A provider that sends no Idempotency-Key gets one derived from its request. If
// that derivation is over method+path+body alone, it is stable FOREVER — so two
// genuinely separate operations that happen to look identical collapse into one.
// The realistic sequence is deprovision -> reprovision -> deprovision: the second
// deprovision has a byte-identical body, so it was treated as a replay of the
// first, returned its recorded result, and never ran. The user stayed
// provisioned while SCIM reported success.
//
// Bucketing by time keeps the property that actually matters — a retry lands
// in the same OR the immediately previous bucket and dedupes (scimMutate
// consults the previous bucket's recorded result before executing, so a retry
// that straddles a bucket boundary is still deduplicated; AUD-201 follow-up
// I3/V9) — while a deliberate repeat more than a full window later is its own
// operation.
const scimRetryWindow = 5 * time.Minute

// scimRetryStraddleGrace bounds how far into a bucket the previous-bucket dedupe
// consult stays active. Only a retry within this grace of the boundary can
// straddle it; past it a byte-identical request is a deliberate repeat and must
// execute rather than be deduped against a result up to a full window old.
const scimRetryStraddleGrace = 10 * time.Second

// scimNow is the derivation clock, injectable so boundary behavior is
// testable without wall-time flakiness.
var scimNow = time.Now

// scimIdempotencyKey derives the operation key and, for derived keys, the
// PREVIOUS bucket's key. An explicit Idempotency-Key is used verbatim and has
// no previous bucket — the provider owns dedupe entirely.
func scimIdempotencyKey(r *http.Request, body []byte) (key, previous string) {
	if key := strings.TrimSpace(r.Header.Get("Idempotency-Key")); key != "" {
		return key, ""
	}
	derive := func(bucket time.Time) string {
		material := []byte(r.Method + "\x00" + r.URL.Path + "\x00" + bucket.UTC().Format(time.RFC3339) + "\x00")
		material = append(material, body...)
		defer secret.Wipe(material)
		return "scim:" + crypto.SHA256Hex(material)
	}
	now := scimNow().UTC()
	bucket := now.Truncate(scimRetryWindow)
	// The previous bucket is consulted only for a retry that STRADDLES the
	// boundary — such a retry arrives moments into the new bucket. Past the grace
	// period a byte-identical request is a deliberate repeat (e.g. a second
	// deprovision after an out-of-band re-enable) and must execute, not be
	// deduped against a result up to a full window old (AUD-201 follow-up,
	// previous-bucket recency bound).
	if now.Sub(bucket) > scimRetryStraddleGrace {
		return derive(bucket), ""
	}
	return derive(bucket), derive(bucket.Add(-scimRetryWindow))
}

func scimMutationBinding(tok scimToken, r *http.Request, body []byte) (string, error) {
	escapedPath := ""
	if r.URL != nil {
		escapedPath = r.URL.EscapedPath()
	}
	material, err := json.Marshal(struct {
		Domain           string `json:"domain"`
		TokenHash        string `json:"token_hash"`
		Method           string `json:"method"`
		EscapedPath      string `json:"escaped_path"`
		BodySHA256       string `json:"body_sha256"`
		SubjectAttribute string `json:"subject_attribute,omitempty"`
	}{
		Domain:           "trstctl.api.scim-mutation-binding.v1",
		TokenHash:        tok.TokenHash,
		Method:           r.Method,
		EscapedPath:      escapedPath,
		BodySHA256:       crypto.SHA256Hex(body),
		SubjectAttribute: scimNonLegacySubjectAttribute(tok),
	})
	if err != nil {
		return "", err
	}
	defer secret.Wipe(material)
	return crypto.SHA256Hex(material), nil
}

func writeSCIM(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func writeSCIMMappedError(w http.ResponseWriter, err error) {
	status, scimType, detail := scimMappedError(err)
	writeSCIMError(w, status, scimType, detail)
}

// scimMappedError maps a mutation error to its SCIM status, type and detail;
// the single HTTP path and each Bulk operation share one mapping.
func scimMappedError(err error) (int, string, string) {
	var scimErr scimHTTPError
	var refusal scim.BulkRefusal
	if errors.As(err, &refusal) {
		return refusal.Status, refusal.ScimType, refusal.Detail
	}
	if errors.Is(err, orchestrator.ErrIdempotencyConflict) {
		return http.StatusConflict, "", "Idempotency-Key was already used for a different authenticated SCIM request"
	}
	if errors.Is(err, store.ErrTenantMemberOffboarded) {
		return http.StatusConflict, "invalidValue", "member offboarding is in progress; retry explicit activation after recovery"
	}
	if errors.Is(err, orchestrator.ErrDecisionRequired) {
		return http.StatusForbidden, "", err.Error()
	}
	if errors.As(err, &scimErr) {
		return scimErr.status, scimErr.scimType, scimErr.detail
	}
	if store.IsNotFound(err) {
		return http.StatusNotFound, "", "resource not found"
	}
	return http.StatusInternalServerError, "", "SCIM mutation failed"
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(scim.NewError(status, scimType, detail))
}

func userToSCIM(m store.TenantMember, base string) scim.User {
	active := scim.Flag(m.Status != "offboarded")
	u := scim.User{
		Schemas:     []string{scim.SchemaUser},
		ID:          m.Subject,
		UserName:    m.Subject,
		DisplayName: m.DisplayName,
		Active:      active,
		Meta: &scim.Meta{
			ResourceType: "User",
			Created:      ptrTime(m.CreatedAt),
			LastModified: ptrTime(m.UpdatedAt),
			Location:     base + "/Users/" + url.PathEscape(m.Subject),
		},
	}
	if m.SCIM != nil {
		u.UserName = m.SCIM.UserName
		u.ExternalID = m.SCIM.ExternalID
	}
	if m.Email != "" {
		u.Emails = []scim.Email{{Value: m.Email, Primary: true}}
	}
	if m.DisplayName != "" {
		u.Name = &scim.Name{Formatted: m.DisplayName}
	}
	return u
}

func scimBase(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		scheme = "http"
	}
	return scheme + "://" + r.Host + "/scim/v2"
}

func scimEqFilter(filter, attr string) string {
	f := strings.TrimSpace(filter)
	low := strings.ToLower(f)
	prefix := strings.ToLower(attr) + " eq "
	if !strings.HasPrefix(low, prefix) {
		return ""
	}
	return strings.Trim(strings.TrimSpace(f[len(prefix):]), `"`)
}

func pageMembers(m []store.TenantMember, start, count int) []store.TenantMember {
	if start < 1 {
		start = 1
	}
	i := start - 1
	if i >= len(m) {
		return nil
	}
	m = m[i:]
	if count >= 0 && count < len(m) {
		m = m[:count]
	}
	return m
}

func atoiDefault(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return def
}

func appendRole(roles []string, role string) []string {
	for _, got := range roles {
		if got == role {
			return append([]string(nil), roles...)
		}
	}
	out := append([]string(nil), roles...)
	return append(out, role)
}

func removeRole(roles []string, role string) []string {
	out := make([]string, 0, len(roles))
	for _, got := range roles {
		if got != role {
			out = append(out, got)
		}
	}
	return out
}

func ptrTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// externalId is client-issued, not inherently an OIDC subject. Only the explicit
// tenant-token configuration selects it; payloads cannot select their own mode.
func scimLoginSubject(tok scimToken, in scim.User) (string, error) {
	if strings.TrimSpace(in.UserName) == "" {
		return "", scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue", detail: "userName is required"}
	}
	if tok.SubjectAttribute == "externalId" {
		subject := strings.TrimSpace(in.ExternalID)
		if subject == "" {
			return "", scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue", detail: "externalId is required because this provisioning token explicitly uses it as the login subject"}
		}
		return subject, nil
	}
	return strings.TrimSpace(in.UserName), nil
}

func scimNonLegacySubjectAttribute(tok scimToken) string {
	if tok.SubjectAttribute == "externalId" {
		return tok.SubjectAttribute
	}
	// Keep the pre-upgrade request binding byte-identical for default userName.
	return ""
}

// scimMemberVisible reports whether the directory still has this person as a resource.
// One that it deleted answers 404 from then on and can be created again (RFC 7644
// section 3.6); one that it only deactivated stays readable as inactive.
func scimMemberVisible(tok scimToken, member store.TenantMember) bool {
	deleted := member.Status == "offboarded" && member.OffboardReason == store.SCIMDeletedReason
	return !deleted && scimMemberInScope(tok, member)
}

// scimMemberInScope reports whether a member belongs to this token's directory.
func scimMemberInScope(tok scimToken, member store.TenantMember) bool {
	if member.Source != "scim" {
		return false
	}
	if member.SCIM == nil {
		return tok.SubjectAttribute == "userName"
	}
	if member.SCIM.SubjectAttribute != tok.SubjectAttribute {
		return false
	}
	if tok.SubjectAttribute == "externalId" {
		return member.SCIM.ExternalID == member.Subject
	}
	return member.SCIM.UserName == member.Subject
}

// The caller holds the projection lock across this read and the resulting
// member command. Two SCIM removals cannot each count the other as survivor.
// Local and recovery members are outside SCIM's mutation scope altogether.
func (a *scimHandler) requireSCIMAdminSurvivor(ctx context.Context, tok scimToken, member store.TenantMember) error {
	if member.Status != "active" || !slices.Contains(member.Roles, "admin") {
		return nil
	}
	admins, err := a.store.ListTenantMembersByRole(ctx, tok.TenantID, "admin")
	if err != nil {
		return err
	}
	for _, admin := range admins {
		if admin.Subject != member.Subject && admin.Status == "active" {
			return nil
		}
	}
	return scimHTTPError{status: http.StatusConflict, detail: "cannot remove the last active administrator"}
}

// NewSCIMHandler mounts the tenant protocol on the core-owned dependencies.
func NewSCIMHandler(cfg api.SCIMConfig, d api.SCIMHandlerDeps) http.Handler {
	tokens := normalizeSCIM(&cfg)
	if len(tokens) == 0 {
		return nil
	}
	return newSCIMHandler(staticSCIMTokens(tokens), d, cfg.Writable)
}

func newSCIMHandler(tokens *scimTokenSet, d api.SCIMHandlerDeps, writable func() bool) http.Handler {
	h := &scimHandler{writable: writable, store: d.Store, orch: d.Orchestrator, idem: d.Idempotency, roles: d.Roles, scimTokens: tokens, allowRequest: d.AllowRequest, decideRole: d.DecideDirectoryRole}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /scim/v2/ServiceProviderConfig", h.scimServiceProviderConfig)
	mux.HandleFunc("POST /scim/v2/Bulk", h.scimBulk)
	mux.HandleFunc("POST /scim/v2/Users", h.scimCreateUser)
	mux.HandleFunc("GET /scim/v2/Users", h.scimListUsers)
	mux.HandleFunc("GET /scim/v2/Users/{id}", h.scimGetUser)
	mux.HandleFunc("PUT /scim/v2/Users/{id}", h.scimPutUser)
	mux.HandleFunc("PATCH /scim/v2/Users/{id}", h.scimPatchUser)
	mux.HandleFunc("DELETE /scim/v2/Users/{id}", h.scimDeleteUser)
	mux.HandleFunc("POST /scim/v2/Groups", h.scimCreateGroup)
	mux.HandleFunc("GET /scim/v2/Groups", h.scimListGroups)
	mux.HandleFunc("GET /scim/v2/Groups/{id}", h.scimGetGroup)
	mux.HandleFunc("PATCH /scim/v2/Groups/{id}", h.scimPatchGroup)
	mux.HandleFunc("DELETE /scim/v2/Groups/{id}", h.scimDeleteGroup)
	return mux
}

type scimHandler struct {
	store        *store.Store
	orch         *orchestrator.Orchestrator
	idem         *orchestrator.Idempotency
	roles        *authz.Registry
	scimTokens   *scimTokenSet
	allowRequest func(http.ResponseWriter, *http.Request, string, string) bool
	decideRole   func(ctx context.Context, tenantID, token, group, subject, role string) (context.Context, error)
	// writable is false when the license ran out; nil means no limit.
	writable func() bool
}

func (a *scimHandler) lapsed() bool { return a.writable != nil && !a.writable() }

// scimLapsedRefusal answers what a directory may not do after the license ran out.
func scimLapsedRefusal() error {
	return scimHTTPError{status: http.StatusForbidden, scimType: "mutability", detail: "The Enterprise license has run out: " +
		"the directory can still delete and deactivate people and take them out of groups, but it cannot add or reactivate " +
		"a person or add to a group. Renew the license to do that."}
}

// Preserve the persisted idempotency wire envelope across the package move.
type cachedResponse struct {
	Status      int             `json:"s"`
	Body        json.RawMessage `json:"b"`
	Binding     string          `json:"h,omitempty"`
	ContentType string          `json:"c,omitempty"`
}

func bearerTokenBytes(r *http.Request) []byte {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, prefix) {
		return []byte(strings.TrimSpace(h[len(prefix):]))
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Vault-Token")); tok != "" {
		return []byte(tok)
	}
	return nil
}

// The per-operation logic below is shared by the single routes and Bulk
// (A72): one implementation of each SCIM mutation, called from the HTTP
// handler and from each Bulk operation alike.

func (a *scimHandler) opCreateUser(ctx context.Context, tok scimToken, base, subject string, in scim.User) (int, any, string, error) {
	member, err := a.applySCIMUser(ctx, tok, subject, in)
	if err != nil {
		return 0, nil, "", err
	}
	return http.StatusCreated, userToSCIM(member, base), member.Subject, nil
}

func (a *scimHandler) opPutUser(ctx context.Context, tok scimToken, base, subject string, in scim.User) (int, any, error) {
	current, err := a.store.GetTenantMember(ctx, tok.TenantID, subject)
	if err != nil || !scimMemberVisible(tok, current) {
		return 0, nil, scimHTTPError{status: http.StatusNotFound, detail: "user not found"}
	}
	member, err := a.applySCIMUser(ctx, tok, subject, in)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, userToSCIM(member, base), nil
}

func (a *scimHandler) opPatchUser(ctx context.Context, tok scimToken, base, subject string, patch scim.PatchOp) (int, any, error) {
	cur, err := a.store.GetTenantMember(ctx, tok.TenantID, subject)
	if err != nil || !scimMemberVisible(tok, cur) {
		return 0, nil, scimHTTPError{status: http.StatusNotFound, detail: "user not found"}
	}
	su := userToSCIM(cur, base)
	if err := scim.ApplyUserPatch(&su, patch.Operations); err != nil {
		return 0, nil, scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue", detail: "invalid user patch"}
	}
	member, err := a.applySCIMUser(ctx, tok, subject, su)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, userToSCIM(member, base), nil
}

func (a *scimHandler) opDeleteUser(ctx context.Context, tok scimToken, subject string) (int, any, error) {
	err := a.store.WithProjectionLock(ctx, func(locked context.Context) error {
		current, err := a.store.GetTenantMember(locked, tok.TenantID, subject)
		if err != nil || !scimMemberVisible(tok, current) {
			return scimHTTPError{status: http.StatusNotFound, detail: "user not found"}
		}
		if err := a.requireSCIMAdminSurvivor(locked, tok, current); err != nil {
			return err
		}
		identity := current.SCIM
		if identity == nil {
			identity = &store.SCIMIdentity{UserName: subject, SubjectAttribute: "userName"}
		}
		_, _, err = a.orch.OffboardSCIMTenantMember(locked, tok.TenantID, subject, store.SCIMDeletedReason, identity)
		if errors.Is(err, store.ErrSCIMMemberOutOfScope) {
			return scimHTTPError{status: http.StatusNotFound, detail: "user not found"}
		}
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// scimGroupTarget resolves a SCIM group to the role its members hold (A207):
// the token's group_roles entry first, then a built-in or configured role of
// the same name that no entry targets. Any other group is refused, so a group
// grants nothing unless it is mapped or named for a role; groups never create
// roles.
func (a *scimHandler) scimGroupTarget(tok scimToken, group string) (string, error) {
	group = strings.TrimSpace(group)
	if group == "" {
		return "", scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue", detail: "displayName is required"}
	}
	if role, ok := tok.GroupRoles[group]; ok {
		return role, nil
	}
	if _, ok := a.roles.Role(group); ok && !tok.mapsTo(group) {
		return group, nil
	}
	return "", scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue", detail: "SCIM group must match a configured RBAC role or a group_roles mapping"}
}

// scimGroupNames lists a token's groups: its mapped groups, then each built-in
// or configured role no mapping targets.
func (a *scimHandler) scimGroupNames(tok scimToken) []string {
	names := make([]string, 0, len(tok.GroupRoles))
	for group := range tok.GroupRoles {
		names = append(names, group)
	}
	sort.Strings(names)
	for _, role := range a.roles.Roles() {
		if _, mapped := tok.GroupRoles[role.Name]; !mapped && !tok.mapsTo(role.Name) {
			names = append(names, role.Name)
		}
	}
	return names
}

// requireTenantRole refuses a group whose mapped custom role the tenant has
// not defined, so the push grants nothing rather than a dangling name.
func (a *scimHandler) requireTenantRole(ctx context.Context, tok scimToken, group, role string) error {
	if _, ok := a.roles.Role(role); ok {
		return nil
	}
	if _, err := a.store.GetTenantCustomRole(ctx, tok.TenantID, role); err != nil {
		if store.IsNotFound(err) {
			return scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue",
				detail: "group " + group + " maps to role " + role + ", which this tenant has not defined"}
		}
		return err
	}
	return nil
}

func scimGroupPatchRename(group string, patch scim.PatchOp) error {
	gp, err := scim.ParseGroupPatchStrict(patch.Operations)
	if err != nil {
		return scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue", detail: "invalid group patch"}
	}
	if gp.DisplayName != nil && strings.TrimSpace(*gp.DisplayName) != group {
		return scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue", detail: "renaming SCIM groups is not supported; group id is its name"}
	}
	return nil
}

func (a *scimHandler) opCreateGroup(ctx context.Context, tok scimToken, base string, in scim.Group) (int, any, string, error) {
	group := strings.TrimSpace(in.DisplayName)
	roleName, err := a.scimGroupTarget(tok, group)
	if err != nil {
		return 0, nil, "", err
	}
	if err := a.requireTenantRole(ctx, tok, group, roleName); err != nil {
		return 0, nil, "", err
	}
	for _, m := range in.Members {
		if strings.TrimSpace(m.Value) == "" {
			continue
		}
		if err := a.addRoleToMember(ctx, tok, group, m.Value, roleName); err != nil {
			return 0, nil, "", err
		}
	}
	g, err := a.groupToSCIM(ctx, tok, group, roleName, base)
	if err != nil {
		return 0, nil, "", err
	}
	return http.StatusCreated, g, group, nil
}

func (a *scimHandler) opPatchGroup(ctx context.Context, tok scimToken, base, group string, patch scim.PatchOp) (int, any, error) {
	roleName, err := a.scimGroupTarget(tok, group)
	if err != nil {
		return 0, nil, scimHTTPError{status: http.StatusNotFound, detail: "group not found"}
	}
	if err := a.requireTenantRole(ctx, tok, group, roleName); err != nil {
		return 0, nil, err
	}
	gp, parseErr := scim.ParseGroupPatchStrict(patch.Operations)
	if parseErr != nil {
		return 0, nil, scimHTTPError{status: http.StatusBadRequest, scimType: "invalidValue", detail: "invalid group patch"}
	}
	remove := func() error {
		for _, m := range gp.Remove {
			if err := a.removeRoleFromMember(ctx, tok, m, roleName); err != nil {
				return err
			}
		}
		return nil
	}
	// A refused addition must not keep a removal of the same push from happening.
	if a.lapsed() {
		if err := remove(); err != nil {
			return 0, nil, err
		}
		gp.Remove = nil
	}
	if gp.ReplaceAll != nil {
		current, err := a.store.ListTenantMembersByRole(ctx, tok.TenantID, roleName)
		if err != nil {
			return 0, nil, err
		}
		want := map[string]bool{}
		for _, m := range *gp.ReplaceAll {
			if strings.TrimSpace(m) != "" {
				want[m] = true
			}
		}
		for _, m := range current {
			if scimMemberVisible(tok, m) && !want[m.Subject] {
				if err := a.removeRoleFromMember(ctx, tok, m.Subject, roleName); err != nil {
					return 0, nil, err
				}
			}
		}
		for m := range want {
			if err := a.addRoleToMember(ctx, tok, group, m, roleName); err != nil {
				return 0, nil, err
			}
		}
	}
	for _, m := range gp.Add {
		if err := a.addRoleToMember(ctx, tok, group, m, roleName); err != nil {
			return 0, nil, err
		}
	}
	if err := remove(); err != nil {
		return 0, nil, err
	}
	g, err := a.groupToSCIM(ctx, tok, group, roleName, base)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, g, nil
}

func (a *scimHandler) opDeleteGroup(ctx context.Context, tok scimToken, group string) (int, any, error) {
	roleName, err := a.scimGroupTarget(tok, group)
	if err != nil {
		return 0, nil, scimHTTPError{status: http.StatusNotFound, detail: "group not found"}
	}
	members, err := a.store.ListTenantMembersByRole(ctx, tok.TenantID, roleName)
	if err != nil {
		return 0, nil, err
	}
	for _, m := range members {
		if !scimMemberVisible(tok, m) {
			continue
		}
		if err := a.removeRoleFromMember(ctx, tok, m.Subject, roleName); err != nil {
			return 0, nil, err
		}
	}
	return http.StatusNoContent, nil, nil
}
