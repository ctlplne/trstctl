// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secretsync"
	"trstctl.com/trstctl/internal/store"
)

// What trstctl put into accounts and other targets can be listed, and the copies of secrets
// removed: a preview that reads the target, then the removal by its digest, with one
// approval where two people decide.

const (
	footprintSecret      = "secret" // #nosec G101 -- a kind name, not a credential (CWE-798)
	footprintCertificate = "certificate"
	footprintDecoy       = "decoy_user"
	footprintOldKey      = "retired_access_key"

	removalDelete  = "delete"
	removalBlocked = "blocked"
	removalQueued  = "queued"
)

// cloudCertificateConnectors write certificates into a cloud account.
var cloudCertificateConnectors = []string{"aws-acm", "azure-keyvault", "gcp-certificate-manager"}

var secretCopyRemovalNamespace = googleuuid.MustParse("5a1d2b7e-94c3-4b52-8b1f-6d0a3c9e4f21")

type cloudFootprintItem struct {
	Kind           string     `json:"kind"`
	System         string     `json:"system"`
	Name           string     `json:"name"`
	Source         string     `json:"source,omitempty"`
	FirstWrittenAt *time.Time `json:"first_written_at,omitempty"`
	LastWrittenAt  *time.Time `json:"last_written_at,omitempty"`
	Removable      bool       `json:"removable"`
	// HowToRemove says what takes it out, for what trstctl does not remove itself.
	HowToRemove string `json:"how_to_remove"`
	State       string `json:"state,omitempty"`
}

type cloudFootprintResponse struct {
	Items []cloudFootprintItem `json:"items"`
}

type cloudRemovalRequest struct {
	Target     string `json:"target"`
	Name       string `json:"name"`
	PlanDigest string `json:"plan_digest,omitempty"`
}

type cloudRemovalPlan struct {
	Target           string `json:"target"`
	Name             string `json:"name"`
	Source           string `json:"source"`
	Action           string `json:"action"`
	AtTarget         string `json:"at_target"`
	Reason           string `json:"reason"`
	ApprovalRequired bool   `json:"approval_required"`
	PlanDigest       string `json:"plan_digest"`
	// held is the target's digest of the value that the preview read; empty is none there.
	held string
}

type cloudRemovalReceipt struct {
	Target    string `json:"target"`
	Name      string `json:"name"`
	RemovalID string `json:"removal_id"`
}

func (a *API) cloudFootprintRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/cloud-footprint", opID: "listCloudFootprint",
			summary: "List what trstctl wrote into cloud accounts and other targets: secrets, certificates, decoy users and retired access keys",
			handler: a.listCloudFootprint, resSchema: "CloudFootprint", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/cloud-footprint/removals/preview", opID: "previewCloudRemoval",
			summary: "Preview removing one copy of a secret from its target: it reads the target and changes nothing",
			handler: a.previewCloudRemoval, reqSchema: "CloudRemovalRequest", resSchema: "CloudRemovalPlan", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/cloud-footprint/removals", opID: "removeCloudCopy",
			summary: "Remove one copy of a secret from its target by the digest of its preview",
			handler: a.removeCloudCopy, reqSchema: "CloudRemovalRequest", resSchema: "CloudRemovalReceipt",
			successCode: "202", mutation: true, perm: authz.SecretsWrite},
	}
}

func cloudFootprintSchemas() map[string]*Schema {
	return map[string]*Schema{
		"CloudFootprint": object(map[string]*Schema{"items": {Type: "array", Items: object(map[string]*Schema{
			"kind":   {Type: "string", Enum: []string{footprintSecret, footprintCertificate, footprintDecoy, footprintOldKey}},
			"system": str(), "name": str(), "source": str(), "first_written_at": timestamp(), "last_written_at": timestamp(),
			"removable": {Type: "boolean"}, "how_to_remove": str(), "state": str(),
		}, "kind", "system", "name", "removable", "how_to_remove")}}, "items"),
		"CloudRemovalRequest": object(map[string]*Schema{
			"target": str(), "name": str(),
			"plan_digest": {Type: "string", Description: "The digest of the preview, required to remove."},
		}, "target", "name"),
		"CloudRemovalPlan": object(map[string]*Schema{
			"target": str(), "name": str(), "source": str(),
			"action":    {Type: "string", Enum: []string{removalDelete, removalBlocked, removalQueued}},
			"at_target": {Type: "string", Enum: []string{"holds_delivered", "changed", "missing", "unreadable"}},
			"reason":    str(), "approval_required": {Type: "boolean"}, "plan_digest": str(),
		}, "target", "name", "source", "action", "at_target", "reason", "approval_required", "plan_digest"),
		"CloudRemovalReceipt": object(map[string]*Schema{"target": str(), "name": str(), "removal_id": str()},
			"target", "name", "removal_id"),
	}
}

func (a *API) listCloudFootprint(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil || a.store == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	items, err := a.cloudFootprint(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, cloudFootprintResponse{Items: items})
}

// cloudFootprint gathers each kind that the caller may read.
func (a *API) cloudFootprint(ctx context.Context, tenantID string) ([]cloudFootprintItem, error) {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	may := func(p authz.Permission) bool { return principal.Can(p, authz.Scope{TenantID: tenantID}) }
	items, err := a.footprintSecrets(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if may(authz.CertsRead) {
		certificates, err := a.store.ListDeliveredCertificates(ctx, tenantID, cloudCertificateConnectors)
		if err != nil {
			return nil, err
		}
		for _, c := range certificates {
			first, last := c.FirstAt, c.LastAt
			items = append(items, cloudFootprintItem{Kind: footprintCertificate, System: c.Connector, Name: c.Target,
				Source: c.Fingerprint, FirstWrittenAt: &first, LastWrittenAt: &last,
				HowToRemove: "Delete the deployment target so that trstctl writes there no more. The certificate stays in the account " +
					"until you replace or delete it with the provider's tools."})
		}
	}
	if may(authz.DecoysRead) {
		decoys, err := a.store.ListAWSHoneyTokensPage(ctx, tenantID, "00000000-0000-0000-0000-000000000000", 500)
		if err != nil {
			return nil, err
		}
		for _, d := range decoys {
			// A retired decoy reads revoked once its user and key are gone.
			if d.RevokedAt != nil || d.State == "revoked" {
				continue
			}
			created := d.CreatedAt
			items = append(items, cloudFootprintItem{Kind: footprintDecoy, System: "aws account " + d.AWSAccountID,
				Name: d.AWSAccessKeyID, Source: d.Name, FirstWrittenAt: &created, State: d.State,
				HowToRemove: "Retire the decoy " + d.ID + " under Decoys; that removes its user and key."})
		}
	}
	if may(authz.DiscoveryRead) {
		keys, err := a.store.ListDeactivatedCloudKeys(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			at := k.At
			system, name, _ := strings.Cut(k.Ref, ":")
			items = append(items, cloudFootprintItem{Kind: footprintOldKey, System: system, Name: name, LastWrittenAt: &at,
				State: "inactive", HowToRemove: "trstctl set this key of yours inactive. Activate or delete it in the account."})
		}
	}
	return items, nil
}

func (a *API) footprintSecrets(ctx context.Context, tenantID string) ([]cloudFootprintItem, error) {
	copies, err := a.store.ListSyncedCopies(ctx, tenantID, "", "")
	if err != nil {
		return nil, err
	}
	hidden, err := a.hiddenSecretPrefixes(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	items := []cloudFootprintItem{}
	for _, c := range copies {
		if hiddenByAnyPrefix(c.SecretName, hidden) {
			continue
		}
		first, last := c.FirstAt, c.LastAt
		item := cloudFootprintItem{Kind: footprintSecret, System: c.Target, Name: c.RemoteKey, Source: c.SecretName,
			FirstWrittenAt: &first, LastWrittenAt: &last}
		item.Removable, item.HowToRemove = a.copyRemovable(tenantID, c)
		if c.Removal != "" {
			item.State = "removal " + c.Removal
		}
		items = append(items, item)
	}
	return items, nil
}

// copyRemovable reports whether trstctl can delete a copy, and what to do when it can't.
func (a *API) copyRemovable(tenantID string, c store.SyncedCopy) (bool, string) {
	if c.ManagedBy != "" {
		return false, "The scoped sync " + c.ManagedBy + " writes it again. Remove that sync first."
	}
	target := a.secrets.syncTargets(tenantID)[c.Target]
	if target == nil {
		return false, "The target is no longer configured. Delete the value with the provider's tools."
	}
	scoped, ok := target.Scoped()
	if !ok || !secretsync.ScopedListsKeys(scoped) || !secretsync.ScopedReadsBack(scoped) {
		return false, "The target cannot be read back. Delete the value there."
	}
	return true, "Preview, then remove."
}

func (a *API) previewCloudRemoval(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil || a.store == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req cloudRemovalRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	plan, err := a.planCloudRemoval(r.Context(), tenantID, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, plan)
}

// planCloudRemoval reads the target and says what a removal would do. A value that is not
// the one trstctl delivered is somebody else's and is not deleted.
func (a *API) planCloudRemoval(ctx context.Context, tenantID string, req cloudRemovalRequest) (cloudRemovalPlan, error) {
	missing := errStatus(http.StatusNotFound, "trstctl wrote no such copy, or it is already removed")
	copies, err := a.store.ListSyncedCopies(ctx, tenantID, req.Target, req.Name)
	if err != nil {
		return cloudRemovalPlan{}, err
	}
	if len(copies) != 1 || req.Target == "" || a.requireSecretRead(ctx, tenantID, copies[0].SecretName) != nil {
		return cloudRemovalPlan{}, missing
	}
	c := copies[0]
	plan := cloudRemovalPlan{Target: c.Target, Name: c.RemoteKey, Source: c.SecretName, Action: removalBlocked,
		AtTarget: "unreadable", ApprovalRequired: a.gate.RequireApproval}
	removable, how := a.copyRemovable(tenantID, c)
	switch {
	case c.Removal == removalQueued:
		plan.Action, plan.Reason = removalQueued, "A removal is queued."
	case !removable:
		plan.Reason = how
	default:
		scoped, _ := a.secrets.syncTargets(tenantID)[c.Target].Scoped()
		exists, held, err := scoped.ReadDigest(ctx, c.RemoteKey)
		if err != nil {
			return plan, scopedSyncTargetError("the target's key "+c.RemoteKey+" could not be read", err)
		}
		foreign := false
		if exists {
			if foreign, _, err = a.writtenByAnother(ctx, tenantID, scoped, c.Target, c.RemoteKey, held); err != nil {
				return plan, err
			}
		}
		switch {
		case !exists:
			plan.Action, plan.AtTarget, plan.Reason = removalDelete, "missing", "The target no longer has it; this records it as removed."
		case foreign:
			plan.AtTarget, plan.Reason = "changed", "The value there is not the one trstctl delivered. Look at it in the account."
		default:
			plan.Action, plan.AtTarget = removalDelete, "holds_delivered"
			plan.held = held
			plan.Reason = "The value trstctl delivered is deleted from the target. If the key existed there before trstctl, it is gone too. " +
				"The secret stored in trstctl stays."
		}
	}
	material, err := json.Marshal(struct {
		Domain string
		Plan   cloudRemovalPlan
		Last   time.Time
	}{"trstctl.cloud-removal-plan.v1", plan, c.LastAt})
	if err != nil {
		return plan, err
	}
	plan.PlanDigest = crypto.SHA256Hex(material)
	return plan, nil
}

//trstctl:mutation
func (a *API) removeCloudCopy(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil || a.store == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	var req cloudRemovalRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	key := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		plan, err := a.planCloudRemoval(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		if err := a.requireSecretWrite(ctx, tenantID, plan.Source); err != nil {
			return 0, nil, err
		}
		if req.PlanDigest == "" || req.PlanDigest != plan.PlanDigest {
			return 0, nil, errStatus(http.StatusConflict, "the target or the list changed since the preview; preview the removal again")
		}
		if plan.Action != removalDelete {
			return 0, nil, errStatus(http.StatusConflict, plan.Reason)
		}
		subject, err := requestPrincipalSubject(ctx)
		if err != nil {
			return 0, nil, err
		}
		epoch, err := a.secrets.be.Store.ApplicationSecretTenantEpoch(ctx, tenantID)
		if err != nil {
			return 0, nil, err
		}
		id := googleuuid.NewSHA1(secretCopyRemovalNamespace, []byte(tenantID+"\x00"+epoch+"\x00"+key)).String()
		requested := projections.SecretCopyRemovalRequested{TenantEpoch: epoch, ID: id, Target: plan.Target,
			RemoteKey: plan.Name, SecretName: plan.Source, RequestedBy: subject, Seen: store.RemovalSawNothing}
		if plan.held != "" {
			evidence, err := secretsync.ValueDigest(a.secrets.be.CommandMAC, tenantID, id, []byte(plan.held))
			if err != nil {
				return 0, nil, err
			}
			requested.Seen = store.RemovalSawPrefix + evidence
		}
		if a.gate.RequireApproval {
			if requested.Approval, err = a.authorizeCloudRemoval(ctx, tenantID, subject, plan); err != nil {
				return 0, nil, err
			}
		}
		if err := a.orch.RequestSecretCopyRemoval(ctx, tenantID, "secret-copy-removal-"+id, requested); err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, cloudRemovalReceipt{Target: plan.Target, Name: plan.Name, RemovalID: id}, nil
	})
}

// authorizeCloudRemoval asks for one approval of exactly this removal, of the same kind as
// an approval-gated sync's plan: it changes what a target holds of a secret.
func (a *API) authorizeCloudRemoval(ctx context.Context, tenantID, requester string, plan cloudRemovalPlan) (*store.OperationApprovalUse, error) {
	exact, ok := a.gate.Checker.(ExactApprovalChecker)
	if !ok {
		return nil, errStatus(http.StatusForbidden, "removing a copy needs an approval, and no approval store is configured")
	}
	resource := googleuuid.NewSHA1(secretCopyRemovalNamespace, []byte(tenantID+"\x00"+plan.Target+"\x00"+plan.Name)).String()
	authority, approved, reason := exact.AuthorizeApproval(ctx, ApprovalIntent{
		TenantID: tenantID, ResourceKind: scopedSyncApprovalKind, ResourceID: resource,
		ResourceName: "remove " + plan.Name + " from " + plan.Target, Action: "apply", Requester: requester,
		FromState: "plan:" + plan.PlanDigest, ToState: plan.Target, TargetVersion: 1,
		Reason:       "remove the copy of " + plan.Source + " at " + plan.Target,
		EvidenceRefs: []string{"plan_digest:" + plan.PlanDigest, scopedSyncSourceEvidence + plan.Source},
		Facts:        []string{"delete " + plan.Name + " at " + plan.Target},
	})
	if authority.Failure != nil {
		return nil, authority.Failure
	}
	if authority.RequestID == "" || authority.IntentDigest == "" {
		return nil, approvalAPIError(store.ErrApprovalDrifted)
	}
	if !approved {
		if reason == "" {
			reason = "this removal awaits its approver"
		}
		return nil, errStatus(http.StatusForbidden, "dual control: approval_required request_id="+authority.RequestID+
			" intent_digest="+authority.IntentDigest+": "+reason)
	}
	if authority.RequiredApprovals <= 0 {
		return nil, errors.New("api: an approved removal names no approvals")
	}
	return &store.OperationApprovalUse{
		RequestID: authority.RequestID, IntentDigest: authority.IntentDigest, Requester: authority.Requester,
		ResourceKind: authority.ResourceKind, ResourceID: authority.ResourceID, Action: authority.Action,
		FromState: authority.FromState, ToState: authority.ToState, TargetVersion: authority.TargetVersion,
		RequiredApprovals: authority.RequiredApprovals, Reason: authority.Reason, EvidenceRefs: authority.EvidenceRefs,
	}, nil
}
