// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func pamTargetNameOK(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for _, ch := range id {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) RegisterPAMTarget(ctx context.Context, tenantID, actor string, target api.PAMTarget) (api.PAMTarget, error) {
	if s.pam == nil {
		return api.PAMTarget{}, api.ErrPAMUnavailable
	}
	return s.pam.RegisterPAMTarget(ctx, tenantID, actor, target)
}
func (s *Server) UpdatePAMTarget(ctx context.Context, tenantID, actor, idempotencyKey string, target api.PAMTarget) (api.PAMTarget, error) {
	if s.pam == nil {
		return api.PAMTarget{}, api.ErrPAMUnavailable
	}
	return s.pam.UpdatePAMTarget(ctx, tenantID, actor, idempotencyKey, target)
}
func (s *Server) ListPAMTargets(ctx context.Context, tenantID string) ([]api.PAMTarget, error) {
	if s.pam == nil {
		return nil, api.ErrPAMUnavailable
	}
	return s.pam.ListPAMTargets(ctx, tenantID)
}
func (s *Server) GetPAMTarget(ctx context.Context, tenantID, targetType, id string) (api.PAMTarget, error) {
	if s.pam == nil {
		return api.PAMTarget{}, api.ErrPAMUnavailable
	}
	return s.pam.GetPAMTarget(ctx, tenantID, targetType, id)
}
func (s *Server) DisablePAMTarget(ctx context.Context, tenantID, targetType, id, actor, reason string) (api.PAMTarget, error) {
	if s.pam == nil {
		return api.PAMTarget{}, api.ErrPAMUnavailable
	}
	return s.pam.DisablePAMTarget(ctx, tenantID, targetType, id, actor, reason)
}

func (s *pamService) RegisterPAMTarget(ctx context.Context, tenantID, actor string, target api.PAMTarget) (api.PAMTarget, error) {
	var result api.PAMTarget
	err := s.store.WithPAMCatalogLock(ctx, tenantID, func() error {
		if err := s.requirePAMFolder(ctx, tenantID, target.Folder); err != nil {
			return err
		}
		var err error
		result, err = s.registerPAMTarget(ctx, tenantID, actor, target)
		return err
	})
	return result, err
}

// normalPAMTarget is a target's settings as they are recorded: a vaulted
// account target's only role is its secret, and lists are sorted copies.
func normalPAMTarget(target api.PAMTarget) api.PAMTarget {
	switch target.TargetType {
	case pamTargetWindowsLocal, pamTargetAccount, pamTargetBreakGlass:
		if len(target.AllowedRoles) == 0 {
			target.AllowedRoles = []string{target.AccountSecret}
		}
	}
	target.AllowedRoles = append([]string(nil), target.AllowedRoles...)
	target.Principals = append([]string(nil), target.Principals...)
	sort.Strings(target.AllowedRoles)
	sort.Strings(target.Principals)
	target.HostKeyFingerprints = append([]string(nil), target.HostKeyFingerprints...)
	return target
}

// checkPAMTarget holds a target's settings to what its type allows, against
// the tenant's providers, gateways and secrets as they are now. Registration
// and a later change answer to the same checks.
func (s *pamService) checkPAMTarget(ctx context.Context, tenantID, actor string, target api.PAMTarget) (api.PAMTarget, error) {
	if _, err := uuid.Parse(tenantID); err != nil || actor == "" || !pamTargetNameOK(target.ID) {
		return api.PAMTarget{}, fmt.Errorf("%w: tenant, actor, and a lowercase target id are required", api.ErrPAMInvalid)
	}
	key := pamTargetID{tenantID, target.ID}
	target = normalPAMTarget(target)
	if err := s.validateGatewayBinding(ctx, tenantID, target); err != nil {
		return api.PAMTarget{}, err
	}
	switch {
	case isPAMDatabaseType(target.TargetType):
		if s.databases[pamDatabaseID{tenantID, target.TargetType, target.ID}] != nil {
			return api.PAMTarget{}, fmt.Errorf("%w: operator-configured target already exists", api.ErrPAMTargetConflict)
		}
		if target.Host != "" || target.Port != 0 || len(target.Principals) != 0 {
			return api.PAMTarget{}, fmt.Errorf("%w: %s target has SSH-only fields", api.ErrPAMInvalid, target.TargetType)
		}
		if _, err := s.buildDatabaseTarget(PAMDatabaseTarget{TargetType: target.TargetType, TenantID: tenantID, ID: target.ID,
			ProviderID: target.ProviderID, AllowedRoles: target.AllowedRoles,
			GatewayAgentID: target.GatewayAgentID, GatewayAddress: target.GatewayAddress, AccountSecret: target.AccountSecret, Web: target.Web}); err != nil {
			return api.PAMTarget{}, fmt.Errorf("%w: %v", api.ErrPAMInvalid, err)
		}
		if target.AccountSecret != "" {
			// The vaulted account's secret must be readable now.
			if s.secretReader == nil {
				return api.PAMTarget{}, fmt.Errorf("%w: vaulted accounts need the secrets API", api.ErrPAMInvalid)
			}
			value, _, err := s.secretReader(ctx, tenantID, target.AccountSecret)
			if err != nil {
				return api.PAMTarget{}, fmt.Errorf("%w: account secret %q is not readable: %v", api.ErrPAMInvalid, target.AccountSecret, err)
			}
			secret.Wipe(value)
		}
	case target.TargetType == pamTargetWindowsLocal:
		// A268: one Windows local administrator account, vaulted in the
		// application secret its native provider rotates on the enrolled host.
		if target.Host != "" || target.Port != 0 || len(target.Principals) != 0 || target.GatewayAgentID != "" ||
			target.GatewayAddress != "" || len(target.HostKeyFingerprints) != 0 {
			return api.PAMTarget{}, fmt.Errorf("%w: a windows_local target names only its native provider and account secret", api.ErrPAMInvalid)
		}
		if err := s.windowsLocalAccount(tenantID, target.ProviderID, target.AccountSecret, target.AllowedRoles); err != nil {
			return api.PAMTarget{}, err
		}
		value, _, err := s.secretReader(ctx, tenantID, target.AccountSecret)
		if err != nil {
			return api.PAMTarget{}, fmt.Errorf("%w: account secret %q is not readable: %v", api.ErrPAMInvalid, target.AccountSecret, err)
		}
		secret.Wipe(value)
	case target.TargetType == pamTargetBreakGlass:
		// A272: a break-glass identity provider administrator; released only
		// through emergency access.
		if target.Host != "" || target.Port != 0 || len(target.Principals) != 0 || target.GatewayAgentID != "" ||
			target.GatewayAddress != "" || len(target.HostKeyFingerprints) != 0 {
			return api.PAMTarget{}, fmt.Errorf("%w: a break-glass target names only its provider and account secret", api.ErrPAMInvalid)
		}
		if _, err := s.breakGlassAccount(tenantID, target.ProviderID, target.AccountSecret, target.AllowedRoles); err != nil {
			return api.PAMTarget{}, err
		}
		value, _, err := s.secretReader(ctx, tenantID, target.AccountSecret)
		if err != nil {
			return api.PAMTarget{}, fmt.Errorf("%w: account secret %q is not readable: %v", api.ErrPAMInvalid, target.AccountSecret, err)
		}
		secret.Wipe(value)
	case target.TargetType == pamTargetAccount:
		// A271: an account its provider rotates in place, vaulted in an
		// application secret; checked out, never a session.
		if target.Host != "" || target.Port != 0 || len(target.Principals) != 0 || target.GatewayAgentID != "" ||
			target.GatewayAddress != "" || len(target.HostKeyFingerprints) != 0 {
			return api.PAMTarget{}, fmt.Errorf("%w: an account target names only its provider and account secret", api.ErrPAMInvalid)
		}
		if err := s.inPlaceAccount(tenantID, target.ProviderID, target.AccountSecret, target.AllowedRoles); err != nil {
			return api.PAMTarget{}, err
		}
		value, _, err := s.secretReader(ctx, tenantID, target.AccountSecret)
		if err != nil {
			return api.PAMTarget{}, fmt.Errorf("%w: account secret %q is not readable: %v", api.ErrPAMInvalid, target.AccountSecret, err)
		}
		secret.Wipe(value)
	case target.TargetType == pamTargetSSH:
		if _, ok := s.sshTargets[key]; ok {
			return api.PAMTarget{}, fmt.Errorf("%w: operator-configured target already exists", api.ErrPAMTargetConflict)
		}
		if target.ProviderID != "" || len(target.AllowedRoles) != 0 || target.AccountSecret != "" {
			return api.PAMTarget{}, fmt.Errorf("%w: SSH target has database-only fields", api.ErrPAMInvalid)
		}
		if strings.ContainsAny(target.Host, "/@ \t\r\n") {
			return api.PAMTarget{}, fmt.Errorf("%w: SSH host must be a hostname or IP address", api.ErrPAMInvalid)
		}
		d := s.targetDeps
		d.Config.SSHTargets = []PAMSSHTarget{{TenantID: tenantID, ID: target.ID, Host: target.Host, Port: target.Port, Principals: target.Principals,
			GatewayAgentID: target.GatewayAgentID, GatewayAddress: target.GatewayAddress, HostKeyFingerprints: target.HostKeyFingerprints}}
		if _, err := buildPAMSSHTargets(d); err != nil {
			return api.PAMTarget{}, fmt.Errorf("%w: %v", api.ErrPAMInvalid, err)
		}
		if err := requireRegisteredSSHPrincipals(d.SSHProtocol, target.Principals); err != nil {
			return api.PAMTarget{}, fmt.Errorf("%w: %v", api.ErrPAMInvalid, err)
		}
	default:
		return api.PAMTarget{}, fmt.Errorf("%w: target_type must be one of %s", api.ErrPAMInvalid, pamTargetTypesText())
	}
	if target.AllowPersonalSessions && !isPAMDatabaseType(target.TargetType) && target.TargetType != pamTargetSSH {
		return api.PAMTarget{}, fmt.Errorf("%w: personal sessions require a session-capable target", api.ErrPAMInvalid)
	}
	return target, nil
}

func (s *pamService) registerPAMTarget(ctx context.Context, tenantID, actor string, target api.PAMTarget) (api.PAMTarget, error) {
	target, err := s.checkPAMTarget(ctx, tenantID, actor, target)
	if err != nil {
		return api.PAMTarget{}, err
	}
	if _, err := s.store.GetPAMTarget(ctx, tenantID, target.TargetType, target.ID); err == nil {
		return api.PAMTarget{}, fmt.Errorf("%w: target id already registered", api.ErrPAMTargetConflict)
	} else if !errors.Is(err, store.ErrPAMTargetNotFound) {
		return api.PAMTarget{}, err
	}
	payload := projections.PAMTargetRegistered{AllowPersonalSessions: target.AllowPersonalSessions, TargetType: target.TargetType, ID: target.ID,
		ProviderID: target.ProviderID, AllowedRoles: target.AllowedRoles, Host: target.Host, Port: target.Port,
		Principals: target.Principals, RegisteredBy: actor, GatewayAgentID: target.GatewayAgentID, GatewayAddress: target.GatewayAddress,
		HostKeyFingerprints: target.HostKeyFingerprints, AccountSecret: target.AccountSecret, Folder: target.Folder, Web: target.Web}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("trstctl-pam-target:"+tenantID+":"+target.TargetType+":"+target.ID)).String()
	if err := s.appendCanonicalPAMTarget(ctx, tenantID, id, projections.EventPAMTargetRegistered, payload); err != nil {
		return api.PAMTarget{}, err
	}
	return s.GetPAMTarget(ctx, tenantID, target.TargetType, target.ID)
}

// UpdatePAMTarget replaces a registered target's settings. A session or
// check-out in progress keeps the destination its reviewers saw, so the change
// waits for it to end.
func (s *pamService) UpdatePAMTarget(ctx context.Context, tenantID, actor, idempotencyKey string, target api.PAMTarget) (api.PAMTarget, error) {
	if idempotencyKey == "" {
		return api.PAMTarget{}, fmt.Errorf("%w: idempotency key is required", api.ErrPAMInvalid)
	}
	eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("trstctl-pam-target-updated:"+tenantID+":"+idempotencyKey)).String()
	err := s.store.WithPAMCatalogLock(ctx, tenantID, func() error {
		if s.databases[pamDatabaseID{tenantID, target.TargetType, target.ID}] != nil ||
			(target.TargetType == pamTargetSSH && s.sshTargets[pamTargetID{tenantID, target.ID}].ID != "") {
			return fmt.Errorf("%w: this target comes from the server settings file; change it there", api.ErrPAMTargetConflict)
		}
		current, err := s.store.GetPAMTarget(ctx, tenantID, target.TargetType, target.ID)
		if err != nil {
			return err
		}
		if made, err := s.completeRetainedTargetUpdate(ctx, tenantID, actor, eventID, current.Revision, target); made || err != nil {
			return err
		}
		if !current.Enabled {
			return fmt.Errorf("%w: a disabled target cannot be changed; register a new one", api.ErrPAMTargetConflict)
		}
		if current.Revision != target.Revision {
			return fmt.Errorf("%w: the target is at revision %d; read it again", api.ErrPAMTargetConflict, current.Revision)
		}
		inUse, err := s.store.PAMTargetInUse(ctx, tenantID, target.TargetType, target.ID)
		if err != nil {
			return err
		}
		if inUse {
			return fmt.Errorf("%w: a session or check-out is open on this target; end it, then change the target", api.ErrPAMTargetConflict)
		}
		if err := s.requirePAMFolder(ctx, tenantID, target.Folder); err != nil {
			return err
		}
		checked, err := s.checkPAMTarget(ctx, tenantID, actor, target)
		if err != nil {
			return err
		}
		return s.appendCanonicalPAMTarget(ctx, tenantID, eventID, projections.EventPAMTargetUpdated,
			pamTargetUpdate(checked, current.Revision+1, actor))
	})
	if err != nil {
		return api.PAMTarget{}, err
	}
	return s.GetPAMTarget(ctx, tenantID, target.TargetType, target.ID)
}

func pamTargetUpdate(t api.PAMTarget, revision int64, actor string) projections.PAMTargetUpdated {
	return projections.PAMTargetUpdated{AllowPersonalSessions: t.AllowPersonalSessions, TargetType: t.TargetType, ID: t.ID,
		ProviderID: t.ProviderID, AllowedRoles: t.AllowedRoles, Host: t.Host, Port: t.Port, Principals: t.Principals,
		GatewayAgentID: t.GatewayAgentID, GatewayAddress: t.GatewayAddress, HostKeyFingerprints: t.HostKeyFingerprints,
		AccountSecret: t.AccountSecret, Folder: t.Folder, Web: t.Web, Revision: revision, UpdatedBy: actor}
}

// completeRetainedTargetUpdate answers a retry whose change is already in the
// event log: the control plane stopped after recording it and before storing
// its reply. The same key with other settings is a conflict.
func (s *pamService) completeRetainedTargetUpdate(ctx context.Context, tenantID, actor, eventID string, revision int64, target api.PAMTarget) (bool, error) {
	recorded, found, err := s.log.EventByID(ctx, eventID)
	if err != nil || !found {
		return false, err
	}
	asked := pamTargetUpdate(normalPAMTarget(target), target.Revision+1, actor)
	data, err := json.Marshal(asked)
	if err != nil {
		return false, err
	}
	if recorded.Type != projections.EventPAMTargetUpdated || recorded.TenantID != tenantID || !bytes.Equal(recorded.Data, data) {
		return false, fmt.Errorf("%w: this Idempotency-Key already made a different change", api.ErrPAMTargetConflict)
	}
	// Project it only if that did not happen: applying it over a later change
	// would undo the later one.
	if revision < asked.Revision {
		return true, s.projector.Apply(ctx, recorded)
	}
	return true, nil
}

// requireTargetUnchangedSince refuses to open a session on settings saved
// after its approval was spent: its reviewers did not see them.
func (s *pamService) requireTargetUnchangedSince(ctx context.Context, tenantID, targetType, id string, approved time.Time) error {
	rec, err := s.store.GetPAMTarget(ctx, tenantID, targetType, id)
	if errors.Is(err, store.ErrPAMTargetNotFound) {
		return nil // a deployment-configured target has no saved settings
	}
	if err != nil {
		return err
	}
	if rec.UpdatedAt != nil && rec.UpdatedAt.After(approved) {
		return fmt.Errorf("%w: the target changed while this session was opening; request it again", api.ErrPAMRejected)
	}
	return nil
}

func (s *pamService) appendCanonicalPAMTarget(ctx context.Context, tenantID, id, kind string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	candidate := events.Event{ID: id, Type: kind, TenantID: tenantID, Data: data}
	if actor, ok := events.ActorFromContext(ctx); ok {
		candidate.Actor = &actor
	}
	e, err := s.log.Append(ctx, candidate)
	if err != nil {
		return err
	}
	if e.Type != kind || e.TenantID != tenantID || !bytes.Equal(e.Data, data) {
		return fmt.Errorf("%w: PAM target event has a different canonical payload", api.ErrPAMTargetConflict)
	}
	return s.projector.Apply(ctx, e)
}

func targetFromStore(rec store.PAMTarget) api.PAMTarget {
	return api.PAMTarget{AllowPersonalSessions: rec.AllowPersonalSessions, ID: rec.ID, TargetType: rec.TargetType, ProviderID: rec.ProviderID,
		AllowedRoles: rec.AllowedRoles, Host: rec.Host, Port: rec.Port, Principals: rec.Principals,
		Enabled: rec.Enabled, Source: "tenant", RegisteredBy: rec.RegisteredBy,
		RegisteredAt: &rec.RegisteredAt, DisabledBy: rec.DisabledBy,
		DisabledReason: rec.DisabledReason, DisabledAt: rec.DisabledAt,
		GatewayAgentID: rec.GatewayAgentID, GatewayAddress: rec.GatewayAddress, HostKeyFingerprints: rec.HostKeyFingerprints,
		AccountSecret: rec.AccountSecret, Folder: rec.Folder, Web: rec.Web, Revision: rec.Revision}
}

// operatorDatabaseTarget and operatorSSHTarget are the reads of
// operator-configured targets, with their gateway bindings.
func operatorDatabaseTarget(id string, t *pamDatabaseTarget) api.PAMTarget {
	return api.PAMTarget{AllowPersonalSessions: t.cfg.AllowPersonalSessions, ID: id, TargetType: t.cfg.TargetType, ProviderID: t.cfg.ProviderID, AllowedRoles: t.cfg.AllowedRoles, Enabled: true, Source: "operator",
		GatewayAgentID: t.cfg.GatewayAgentID, GatewayAddress: t.cfg.GatewayAddress, Web: t.cfg.Web}
}

func operatorSSHTarget(id string, t PAMSSHTarget) api.PAMTarget {
	return api.PAMTarget{AllowPersonalSessions: t.AllowPersonalSessions, ID: id, TargetType: pamTargetSSH, Host: t.Host, Port: t.Port, Principals: t.Principals, Enabled: true, Source: "operator",
		GatewayAgentID: t.GatewayAgentID, GatewayAddress: t.GatewayAddress, HostKeyFingerprints: t.HostKeyFingerprints}
}

// pamAccountOwners is each brokered account's owner (A276), by the
// ownership assignment of its inventory record.
func (s *pamService) pamAccountOwners(ctx context.Context, tenantID string) (map[string]string, error) {
	assignments, err := s.store.ListOwnershipAssignments(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(assignments))
	for _, a := range assignments {
		if strings.HasPrefix(a.InventoryID, "pam-account/") {
			out[a.InventoryID] = a.OwnerID
		}
	}
	return out, nil
}

func (s *pamService) GetPAMTarget(ctx context.Context, tenantID, targetType, id string) (api.PAMTarget, error) {
	target, err := s.getPAMTarget(ctx, tenantID, targetType, id)
	if err != nil {
		return target, err
	}
	owners, err := s.pamAccountOwners(ctx, tenantID)
	if err != nil {
		return api.PAMTarget{}, err
	}
	target.OwnerID = owners[api.PAMAccountInventoryID(target.TargetType, target.ID)]
	if !isPAMDatabaseType(targetType) && targetType != pamTargetBreakGlass {
		return target, nil
	}
	health, err := s.store.ListPAMAccountHealth(ctx, tenantID)
	if err != nil {
		return api.PAMTarget{}, err
	}
	if h, ok := health[[2]string{target.TargetType, target.ID}]; ok {
		target.Health = healthView(h)
	}
	return target, nil
}

func (s *pamService) getPAMTarget(ctx context.Context, tenantID, targetType, id string) (api.PAMTarget, error) {
	switch {
	case isPAMDatabaseType(targetType):
		if t := s.databases[pamDatabaseID{tenantID, targetType, id}]; t != nil {
			return operatorDatabaseTarget(id, t), nil
		}
	case targetType == pamTargetSSH:
		if t, ok := s.sshTargets[pamTargetID{tenantID, id}]; ok {
			return operatorSSHTarget(id, t), nil
		}
	case targetType == pamTargetWindowsLocal || targetType == pamTargetAccount || targetType == pamTargetBreakGlass:
		// Tenant-registered only.
	default:
		return api.PAMTarget{}, fmt.Errorf("%w: unknown target type", api.ErrPAMInvalid)
	}
	rec, err := s.store.GetPAMTarget(ctx, tenantID, targetType, id)
	if err != nil {
		return api.PAMTarget{}, err
	}
	target := targetFromStore(rec)
	if targetType == pamTargetBreakGlass {
		target.HardwareKeyHolders = s.breakGlassHardwareKeys(tenantID, rec.ProviderID, rec.AccountSecret)
	}
	return target, nil
}

func (s *pamService) ListPAMTargets(ctx context.Context, tenantID string) ([]api.PAMTarget, error) {
	recs, err := s.store.ListPAMTargets(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]api.PAMTarget, 0, len(recs)+len(s.databases)+len(s.sshTargets))
	for _, rec := range recs {
		out = append(out, targetFromStore(rec))
	}
	for key, target := range s.databases {
		if key.tenantID == tenantID {
			out = append(out, operatorDatabaseTarget(key.id, target))
		}
	}
	for key, target := range s.sshTargets {
		if key.tenantID == tenantID {
			out = append(out, operatorSSHTarget(key.id, target))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TargetType == out[j].TargetType {
			return out[i].ID < out[j].ID
		}
		return out[i].TargetType < out[j].TargetType
	})
	health, err := s.store.ListPAMAccountHealth(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	owners, err := s.pamAccountOwners(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if h, ok := health[[2]string{out[i].TargetType, out[i].ID}]; ok {
			out[i].Health = healthView(h)
		}
		out[i].OwnerID = owners[api.PAMAccountInventoryID(out[i].TargetType, out[i].ID)]
	}
	return out, nil
}

func (s *pamService) DisablePAMTarget(ctx context.Context, tenantID, targetType, id, actor, reason string) (api.PAMTarget, error) {
	if actor == "" || strings.TrimSpace(reason) == "" || len(reason) > 1000 {
		return api.PAMTarget{}, fmt.Errorf("%w: actor and disable reason are required", api.ErrPAMInvalid)
	}
	if s.databases[pamDatabaseID{tenantID, targetType, id}] != nil || (targetType == pamTargetSSH && s.sshTargets[pamTargetID{tenantID, id}].ID != "") {
		return api.PAMTarget{}, fmt.Errorf("%w: operator-configured targets must be removed from deployment configuration", api.ErrPAMTargetConflict)
	}
	rec, err := s.store.GetPAMTarget(ctx, tenantID, targetType, id)
	if err != nil {
		return api.PAMTarget{}, err
	}
	if !rec.Enabled {
		return api.PAMTarget{}, fmt.Errorf("%w: target already disabled", api.ErrPAMTargetConflict)
	}
	payload := projections.PAMTargetDisabled{TargetType: targetType, ID: id, DisabledBy: actor, Reason: strings.TrimSpace(reason)}
	eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("trstctl-pam-target-disabled:"+tenantID+":"+targetType+":"+id)).String()
	if err := s.appendCanonicalPAMTarget(ctx, tenantID, eventID, projections.EventPAMTargetDisabled, payload); err != nil {
		return api.PAMTarget{}, err
	}
	return s.GetPAMTarget(ctx, tenantID, targetType, id)
}

// databaseTarget is a database target of the given type: the deployment's
// own, or a tenant-registered one checked again against its provider now.
func (s *pamService) databaseTarget(ctx context.Context, tenantID, targetType, id string) (*pamDatabaseTarget, error) {
	if t := s.databases[pamDatabaseID{tenantID, targetType, id}]; t != nil {
		return t, nil
	}
	rec, err := s.store.GetPAMTarget(ctx, tenantID, targetType, id)
	if errors.Is(err, store.ErrPAMTargetNotFound) {
		return nil, fmt.Errorf("%w: unknown %s target %q", api.ErrPAMInvalid, targetType, id)
	}
	if err != nil {
		return nil, err
	}
	if !rec.Enabled {
		return nil, fmt.Errorf("%w: %s target %q is disabled", api.ErrPAMRejected, targetType, id)
	}
	target, err := s.buildDatabaseTarget(PAMDatabaseTarget{AllowPersonalSessions: rec.AllowPersonalSessions, TargetType: targetType, TenantID: tenantID, ID: id, ProviderID: rec.ProviderID,
		AllowedRoles: rec.AllowedRoles, GatewayAgentID: rec.GatewayAgentID, GatewayAddress: rec.GatewayAddress, AccountSecret: rec.AccountSecret, Web: rec.Web})
	if err != nil {
		return nil, fmt.Errorf("%w: registered %s target %q is no longer valid: %v", api.ErrPAMRejected, targetType, id, err)
	}
	return target, nil
}

// buildDatabaseTarget checks one database target as the deployment's own are
// checked, against its tenant's providers.
func (s *pamService) buildDatabaseTarget(target PAMDatabaseTarget) (*pamDatabaseTarget, error) {
	d := s.targetDeps
	d.Config.PostgresTargets, d.Config.DatabaseTargets = nil, []PAMDatabaseTarget{target}
	targets, err := buildPAMDatabaseTargets(d)
	if err != nil {
		return nil, err
	}
	return targets[pamDatabaseID{target.TenantID, target.TargetType, strings.TrimSpace(target.ID)}], nil
}

// requireRegisteredSSHPrincipals holds a tenant-registered SSH target to the
// deployment's protocols.ssh_user_principals allowlist, the same list direct
// and attested SSH user certificates answer to. A tenant cannot name a login
// (for example root) the operator never listed and have a session certificate
// signed for it (C0071). Operator-configured targets are the operator's own
// statement and are not narrowed by it.
func requireRegisteredSSHPrincipals(p *sshProtocol, principals []string) error {
	if p == nil {
		return nil
	}
	return p.allowUserPrincipals(principals)
}

func (s *pamService) sshTarget(ctx context.Context, tenantID, id string) (PAMSSHTarget, error) {
	// Direct and gateway sessions sign with the CA directly. Check the live
	// tenant binding and activation on every admission, including gateway claims.
	if available := s.targetDeps.SSHWorkflowAvailable; available == nil || !available(tenantID) {
		return PAMSSHTarget{}, fmt.Errorf("%w: the SSH authority is unavailable for this workspace", api.ErrPAMRejected)
	}
	return s.configuredSSHTarget(ctx, tenantID, id)
}

func (s *pamService) configuredSSHTarget(ctx context.Context, tenantID, id string) (PAMSSHTarget, error) {
	if t, ok := s.sshTargets[pamTargetID{tenantID, id}]; ok {
		return t, nil
	}
	rec, err := s.store.GetPAMTarget(ctx, tenantID, pamTargetSSH, id)
	if errors.Is(err, store.ErrPAMTargetNotFound) {
		return PAMSSHTarget{}, fmt.Errorf("%w: unknown ssh target %q", api.ErrPAMInvalid, id)
	}
	if err != nil {
		return PAMSSHTarget{}, err
	}
	if !rec.Enabled {
		return PAMSSHTarget{}, fmt.Errorf("%w: ssh target %q is disabled", api.ErrPAMRejected, id)
	}
	d := s.targetDeps
	d.Config.SSHTargets = []PAMSSHTarget{{AllowPersonalSessions: rec.AllowPersonalSessions, TenantID: tenantID, ID: id, Host: rec.Host, Port: rec.Port, Principals: rec.Principals,
		GatewayAgentID: rec.GatewayAgentID, GatewayAddress: rec.GatewayAddress, HostKeyFingerprints: rec.HostKeyFingerprints}}
	targets, err := buildPAMSSHTargets(d)
	if err != nil {
		return PAMSSHTarget{}, fmt.Errorf("%w: registered ssh target %q is no longer valid: %v", api.ErrPAMRejected, id, err)
	}
	if err := requireRegisteredSSHPrincipals(d.SSHProtocol, rec.Principals); err != nil {
		return PAMSSHTarget{}, fmt.Errorf("%w: registered ssh target %q: %v", api.ErrPAMRejected, id, err)
	}
	return targets[pamTargetID{tenantID, id}], nil
}

// pamVaultedRef prefixes a vaulted session's backend reference: the
// application secret holding the account it signs in as (A261).
const pamVaultedRef = "secret:"

// isPAMVaultedSession reports whether a database session signs in as a
// vaulted account rather than a per-session lease (A261).
func isPAMVaultedSession(rec store.PAMSession) bool {
	return isPAMDatabaseType(rec.TargetType) && strings.HasPrefix(rec.BackendRef, pamVaultedRef)
}

// windowsLocalAccount checks a windows_local target's account (A268): its
// provider rotates the account secret's role as one exact Windows local SAM
// account on its enrolled host, and that role is the target's only one.
func (s *pamService) windowsLocalAccount(tenantID, providerID, accountSecret string, roles []string) error {
	switch {
	case providerID == "" || accountSecret == "" || len(roles) != 1 || roles[0] != accountSecret:
		return fmt.Errorf("%w: a windows_local target names its native Windows provider and one account secret, which is its only role", api.ErrPAMInvalid)
	case s.secretReader == nil || s.rotation.native == nil:
		return fmt.Errorf("%w: windows_local accounts need the secrets API", api.ErrPAMInvalid)
	case !s.rotation.native(tenantID, providerID, accountSecret):
		return fmt.Errorf("%w: provider %q does not rotate %q as an exact Windows local account on an enrolled host", api.ErrPAMInvalid,
			providerID, accountSecret)
	}
	return nil
}

// pamInPlaceAccountTypes are the providers whose account an account target
// vaults (A271): each rotates one account per role in place and can put the
// predecessor back.
var pamInPlaceAccountTypes = map[string]bool{"esxi": true, "vcenter-sso": true, "redfish": true,
	"iosxe": true, "junos": true, "eos": true, "fortigate": true, "bigip": true}

// inPlaceAccount checks an account target's provider and secret: the
// provider is one of pamInPlaceAccountTypes in this tenant and rotates the
// secret's role in place as a static credential, which is the target's only
// role.
func (s *pamService) inPlaceAccount(tenantID, providerID, accountSecret string, roles []string) error {
	if providerID == "" || accountSecret == "" || len(roles) != 1 || roles[0] != accountSecret {
		return fmt.Errorf("%w: an account target names its provider and one account secret, which is its only role", api.ErrPAMInvalid)
	}
	if s.secretReader == nil || s.rotation.check == nil || s.rotation.queue == nil {
		return fmt.Errorf("%w: account targets need the secrets API", api.ErrPAMInvalid)
	}
	return inPlaceAccountProvider(s.providers, tenantID, providerID, accountSecret)
}

// inPlaceAccountProvider checks that a provider in the tenant is one of
// pamInPlaceAccountTypes and rotates the account secret in place as a static
// credential: account targets (A271) and the web consoles whose account
// rotates after each session (A273-O4).
func inPlaceAccountProvider(providers DynamicSecretProviderRegistry, tenantID, providerID, accountSecret string) error {
	if providers == nil {
		return fmt.Errorf("%w: no dynamic-secret provider %s in this tenant", api.ErrPAMInvalid, providerID)
	}
	for _, provider := range providers.ForTenant(tenantID) {
		if provider == nil || provider.Name() != providerID {
			continue
		}
		profile, ok := provider.(interface{ DynamicSecretProviderType() string })
		static, isStatic := provider.(dynsecret.StaticRotationProvider)
		phaser, phased := provider.(dynsecret.RotationPhaser)
		_, restores := provider.(dynsecret.StaticCredentialRestorer)
		switch {
		case !ok || !pamInPlaceAccountTypes[profile.DynamicSecretProviderType()]:
			return fmt.Errorf("%w: provider %q is not an ESXi, vCenter single sign-on, Redfish or network device provider", api.ErrPAMInvalid, providerID)
		case !isStatic || !static.AllowsStaticRotation(accountSecret) || !phased || phaser.RotationPhase(accountSecret) != dynsecret.RotationSinglePhase || !restores:
			return fmt.Errorf("%w: provider %q does not rotate %q in place as a static credential", api.ErrPAMInvalid, providerID, accountSecret)
		}
		return nil
	}
	return fmt.Errorf("%w: no dynamic-secret provider %s in this tenant", api.ErrPAMInvalid, providerID)
}
