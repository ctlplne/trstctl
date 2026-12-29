// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/projections"
)

// The secrets workspace (A235): each change is one event.

// CreateSecretProject records a project and its first environments.
func (o *Orchestrator) CreateSecretProject(ctx context.Context, tenantID string, created projections.SecretProjectCreated) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretProjectCreated, created)
}

// AddSecretProjectEnvironment records a new environment of a project.
func (o *Orchestrator) AddSecretProjectEnvironment(ctx context.Context, tenantID string, added projections.SecretProjectEnvironmentAdded) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretProjectEnvironmentAdded, added)
}

// GrantSecretProjectMember records a subject's access to a project.
func (o *Orchestrator) GrantSecretProjectMember(ctx context.Context, tenantID string, granted projections.SecretProjectMemberGranted) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretProjectMemberGranted, granted)
}

// RevokeSecretProjectMember records that a subject no longer has access.
func (o *Orchestrator) RevokeSecretProjectMember(ctx context.Context, tenantID string, revoked projections.SecretProjectMemberRevoked) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretProjectMemberRevoked, revoked)
}

// RenameSecretProject records a project's new display name (A235-L3).
func (o *Orchestrator) RenameSecretProject(ctx context.Context, tenantID string, renamed projections.SecretProjectRenamed) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretProjectRenamed, renamed)
}

// RenameSecretProjectEnvironment records an environment's new display name
// (A235-L3).
func (o *Orchestrator) RenameSecretProjectEnvironment(ctx context.Context, tenantID string, renamed projections.SecretProjectEnvironmentRenamed) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretProjectEnvironmentRenamed, renamed)
}

// EndSecretProjectMemberships removes an offboarded person from every secrets project, so that an
// old grant does not come back with them, and a project whose only administrator left can be
// given a new one. It returns how many memberships ended, and can be repeated.
func (o *Orchestrator) EndSecretProjectMemberships(ctx context.Context, tenantID, subject, actor string) (int, error) {
	projects, err := o.store.SecretProjectsOfMember(ctx, tenantID, subject)
	if err != nil {
		return 0, err
	}
	for ended, project := range projects {
		if err := o.RevokeSecretProjectMember(ctx, tenantID, projections.SecretProjectMemberRevoked{Project: project, Subject: subject, RevokedBy: actor}); err != nil {
			return ended, err
		}
	}
	return len(projects), nil
}

func (o *Orchestrator) emitSecretProjectEvent(ctx context.Context, tenantID, eventType string, payload any) error {
	if err := authz.MayWrite(ctx, tenantID, "a secret project and who reads it"); err != nil {
		return err
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, eventType, tenantID, data)
	return err
}
