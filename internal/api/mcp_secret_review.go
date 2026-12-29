// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// These markers exist only during a reviewed dispatch. Neither a request
// header nor a native REST call can supply an approved snapshot.
type reviewedLeaseKey struct{}
type reviewedRotationKey struct{}
type reviewedRotation struct {
	target  string
	version int
}

func (a *API) bindSecretReview(ctx context.Context, r *http.Request, body []byte, tenant, operation string, intent *orchestrator.OperationApprovalIntent) (context.Context, error) {
	if a.secrets == nil {
		return ctx, errStatus(http.StatusServiceUnavailable, "The secrets service is disabled.")
	}
	review := r.WithContext(ctx)
	review.Body = io.NopCloser(bytes.NewReader(body))
	switch operation {
	case "rotateStaticSecret":
		return a.bindRotationReview(review, body, tenant, intent)
	case "renewDynamicSecretLease", "revokeDynamicSecretLease":
		return a.bindLeaseReview(review, tenant, operation == "renewDynamicSecretLease", intent)
	default:
		return ctx, errStatus(http.StatusBadRequest, "Unknown secret review operation.")
	}
}

// A lease has no sequence number. Bind the exact expiry and lifecycle state
// including provider removal retries. The provider, role and backend handle
// never appear in the approval or the in-process marker.
func leaseReviewDigest(lease dynsecret.Lease) string {
	return crypto.SHA256Hex([]byte(strings.Join([]string{
		"trstctl.mcp.lease.v1", lease.TenantID, lease.ID, string(lease.State),
		lease.IssuedAt.UTC().Format(time.RFC3339Nano), lease.ExpiresAt.UTC().Format(time.RFC3339Nano),
		lease.HardExpiresAt.UTC().Format(time.RFC3339Nano), lease.RevocationStatus,
	}, "\x00")))
}

func (a *API) bindLeaseReview(r *http.Request, tenant string, renew bool, intent *orchestrator.OperationApprovalIntent) (context.Context, error) {
	ctx := r.Context()
	id := r.PathValue("lease_id")
	if !validMCPLeaseID(id) {
		return ctx, errStatus(http.StatusBadRequest, "Choose an existing lease ID.")
	}
	engine, err := a.secrets.dynamicLeaseEngine(tenant)
	if err != nil {
		return ctx, err
	}
	lease, err := getDynamicLeaseContext(ctx, engine, id)
	if err != nil {
		return ctx, dynamicLeaseError(err)
	}
	if lease.TenantID != tenant || lease.ID != id || a.secrets.isHoneyOnlyProvider(tenant, lease.Provider) || lease.Role == dynsecret.DecoyRole {
		return ctx, dynamicLeaseError(dynsecret.ErrLeaseNotFound)
	}
	if err := a.requireDynamicLeaseProvider(ctx, tenant, lease.Provider, true); err != nil {
		return ctx, err
	}
	expiry := lease.ExpiresAt.UTC().Format(time.RFC3339Nano)
	label := "Revoke " + id + " · current expiry " + expiry
	if renew {
		var req dynamicLeaseRenewRequest
		if decodeJSON(r, &req) != nil || req.ExtendSeconds <= 0 || int64(req.ExtendSeconds) > math.MaxInt64/int64(time.Second) {
			return ctx, errStatus(http.StatusBadRequest, "Supply a positive extension in whole seconds.")
		}
		if lease.State != dynsecret.LeaseActive || !time.Now().Before(lease.ExpiresAt) {
			return ctx, dynamicLeaseError(dynsecret.ErrLeaseNotActive)
		}
		next := lease.ExpiresAt.Add(time.Duration(req.ExtendSeconds) * time.Second)
		if !lease.HardExpiresAt.IsZero() && next.After(lease.HardExpiresAt) {
			return ctx, dynamicLeaseError(dynsecret.ErrLeaseHardExpiry)
		}
		action := "Extend"
		if provider, ok := a.secrets.configuredDynamicSecretProvider(tenant, lease.Provider); ok {
			switch provider.Type {
			case "kubernetes", "aws-iam", "aws-sts":
				action = "Replace and extend"
			case "totp":
				return ctx, dynamicLeaseError(dynsecret.ErrLeaseNotRenewable)
			case "ssh-certificate":
				return ctx, dynamicLeaseError(dynsecret.ErrCertificateNotExtendable)
			case "oauth-client-credentials", "github-app":
				return ctx, dynamicLeaseError(dynsecret.ErrLeaseNotExtendable)
			}
		}
		label = fmt.Sprintf("%s %s by %d seconds · %s to %s", action, id, req.ExtendSeconds, expiry, next.UTC().Format(time.RFC3339Nano))
		intent.ExpiresAtNotAfter = lease.ExpiresAt
	} else if lease.State == dynsecret.LeaseRevoked && lease.RevocationStatus == string(store.DynamicSecretRevocationFailed) {
		label = "Retry provider removal for " + id + " · original expiry " + expiry
	} else if lease.State != dynsecret.LeaseActive {
		return ctx, dynamicLeaseError(dynsecret.ErrLeaseNotActive)
	}
	digest := leaseReviewDigest(lease)
	intent.ResourceName = label
	intent.EvidenceRefs = append(intent.EvidenceRefs, "lease:"+id, "lease-state:sha256:"+digest)
	return context.WithValue(ctx, reviewedLeaseKey{}, digest), nil
}

// CheckReviewedLease compares the actual lease used by the lifecycle worker
// against the approved snapshot. Repeat the API check at the durable lookup
// so a competing renewal cannot silently change the basis of an extension.
func CheckReviewedLease(ctx context.Context, current dynsecret.Lease) error {
	if approved, ok := ctx.Value(reviewedLeaseKey{}).(string); ok && approved != leaseReviewDigest(current) {
		return errStatus(http.StatusConflict, "The lease changed after review. Check its current expiry and request a new approval.")
	}
	return nil
}

func reviewedRotationTarget(tenant, id string) string {
	return crypto.SHA256Hex([]byte("trstctl.mcp.rotation.v1\x00" + tenant + "\x00" + id))
}

func (a *API) bindRotationReview(r *http.Request, body []byte, tenant string, intent *orchestrator.OperationApprovalIntent) (context.Context, error) {
	ctx := r.Context()
	var req secretRotationRequest
	if decodeJSON(r, &req) != nil || normalizeSecretRotationRequest(&req) != nil {
		return ctx, errStatus(http.StatusBadRequest, "Provide a valid secret rotation request.")
	}
	// Use the same effect-free native admission and fingerprint as the reviewer.
	// The response also contains private labels. Decode only the permitted fields
	// and wipe the buffer on both refusal and success.
	r.Body = io.NopCloser(bytes.NewReader(body))
	rec := newMCPRESTRecorder()
	defer func() { secret.Wipe(rec.body.Bytes()) }()
	a.previewStaticSecretRotation(rec, r)
	if rec.status() != http.StatusOK {
		return ctx, errStatus(rec.status(), "Check this rotation in the native preview before requesting approval.")
	}
	var plan struct {
		Ready          bool   `json:"ready"`
		EffectFree     bool   `json:"effect_free"`
		CurrentVersion int    `json:"current_version"`
		NextVersion    int    `json:"next_version"`
		Fingerprint    string `json:"request_fingerprint"`
		Phase          string `json:"rotation_phase"`
	}
	if json.Unmarshal(rec.body.Bytes(), &plan) != nil || !plan.EffectFree || !plan.Ready || plan.CurrentVersion < 1 || plan.NextVersion <= plan.CurrentVersion || plan.NextVersion != plan.CurrentVersion+1 || !strings.HasPrefix(plan.Fingerprint, "sha256:") || !mcpPublicFingerprint(strings.TrimPrefix(plan.Fingerprint, "sha256:")) {
		return ctx, errStatus(http.StatusConflict, "Resolve what blocks this rotation before requesting approval. A person can see it by previewing the rotation in the console or with trstctl-cli.")
	}
	// The database generates this UUID independently of the secret name.
	// Deleting and replacing a secret cannot inherit approval of its predecessor.
	current, err := a.secrets.be.Store.GetSecret(ctx, tenant, req.Key)
	if err != nil {
		return ctx, err
	}
	id, ok := mcpPublicUUID(current.ID)
	if !ok || current.TenantID != tenant || current.Version != plan.CurrentVersion {
		return ctx, errStatus(http.StatusConflict, "The secret changed during preview. Preview it again.")
	}
	target := reviewedRotationTarget(tenant, id)
	intent.ResourceID = "mcp:" + target
	intent.FromState = "target:" + target
	intent.EvidenceRefs = []string{"operation:rotateStaticSecret", intent.FromState, intent.ToState, "secret-record:" + id, "preview:" + plan.Fingerprint}
	intent.TargetVersion = uint64(plan.CurrentVersion)
	intent.ResourceName = fmt.Sprintf("Rotate secret %s · version %d to %d", id, plan.CurrentVersion, plan.NextVersion)
	if req.TTLSeconds != nil {
		intent.ResourceName += fmt.Sprintf(" · lease for %d seconds", *req.TTLSeconds)
	}
	if plan.Phase == dynsecret.RotationSinglePhase {
		intent.ResourceName += " · immediately invalidates the current credential"
	}
	if len(req.Consumers) > 0 {
		intent.ResourceName += fmt.Sprintf(" · %d consumers", len(req.Consumers))
	}
	if req.RetireAfterSeconds > 0 {
		intent.ResourceName += fmt.Sprintf(" · retirement deadline %d seconds after verification", req.RetireAfterSeconds)
	}
	intent.Reason = "Have someone independent of the requester with secrets:write and write access to the target environment preview the exact change using POST /api/v1/secrets/rotations/preview. Compare request_fingerprint with the preview reference and verify both versions. Do not approve if this evidence is missing or differs."
	return context.WithValue(ctx, reviewedRotationKey{}, reviewedRotation{target: target, version: plan.CurrentVersion}), nil
}

// Check the same current record used to construct the durable command.
func checkReviewedRotation(ctx context.Context, tenant, id string, version int) error {
	if approved, ok := ctx.Value(reviewedRotationKey{}).(reviewedRotation); ok && (approved.version != version || approved.target != reviewedRotationTarget(tenant, id)) {
		return errStatus(http.StatusConflict, "The secret changed after review. Preview the current version and request a new approval.")
	}
	return nil
}
