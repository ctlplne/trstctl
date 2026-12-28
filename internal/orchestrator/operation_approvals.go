// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const defaultOperationApprovalTTL = time.Hour

// ApprovalAlreadyGrantedError says that the requester already holds an approved,
// unused and unexpired request for the same change. A new request would replace
// it, so the command has to be repeated with the key of the first attempt.
type ApprovalAlreadyGrantedError struct {
	RequestID string
}

// ApprovalAlreadyGrantedCode is the problem code of that refusal.
const ApprovalAlreadyGrantedCode = "approval_already_granted"

func (e *ApprovalAlreadyGrantedError) Error() string {
	return ApprovalAlreadyGrantedCode + ": request " + e.RequestID +
		" is already approved and has not been used. Repeat the command with the Idempotency-Key of the first attempt; a new key would ask for a second approval. If you no longer have that key, withdraw the request (trstctl-cli approval-requests withdraw " + e.RequestID + ") and ask again"
}

// grantedApprovalBlocksReplacement finds an approved, unused, unexpired request for the very
// same command under another Idempotency-Key. Whatever else differs, such as the target's
// version, the profile's version or the reason, makes another command, which the granted
// approval cannot authorize and which therefore replaces it.
func grantedApprovalBlocksReplacement(active []store.OperationApprovalRequest, requestID string, intent OperationApprovalIntent, now time.Time) (string, bool) {
	wanted := evidenceWithoutKey(intent.EvidenceRefs)
	for _, current := range active {
		if current.ID != requestID && approvalGranted(current, now) &&
			current.TargetVersion == intent.TargetVersion && current.FromState == intent.FromState &&
			current.ToState == intent.ToState && current.ResourceName == intent.ResourceName && current.Reason == intent.Reason &&
			slices.Equal(evidenceWithoutKey(current.EvidenceRefs), wanted) {
			return current.ID, true
		}
	}
	return "", false
}

// approvalGranted reports that reviewers have given an approval which is not used and not
// over. Such a request ends when it is used, withdrawn, refused or over its time: another
// proposal stands beside it and never takes it away from the people who decided it.
func approvalGranted(request store.OperationApprovalRequest, now time.Time) bool {
	return request.Status == store.ApprovalStatusApproved && request.ApprovalCount >= request.RequiredApprovals &&
		now.Before(request.ExpiresAt)
}

// approvalCommandSurface is the surface a command came in on ("native", "vault",
// "rotation", "static-rotation"), or empty for a request that names none. A
// newer request supersedes an older one only for the same kind of command: a
// person's change to a secret and a rotation of it are different commands, each
// with its own request, and one does not end the other.
func approvalCommandSurface(refs []string) string {
	for _, ref := range refs {
		if surface, ok := strings.CutPrefix(ref, "surface:"); ok {
			return surface
		}
	}
	return ""
}

// evidenceWithoutKey is the sorted evidence of a command without the digest of its key.
func evidenceWithoutKey(refs []string) []string {
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if !strings.HasPrefix(ref, "idempotency-key-sha256:") {
			out = append(out, ref)
		}
	}
	slices.Sort(out)
	return out
}

// OperationApprovalIntent is the exact immutable command reviewers see. A
// caller must supply the current target state/version; otherwise an approval
// could silently slide onto a later version of the same resource.
type OperationApprovalIntent struct {
	ResourceKind  string
	ResourceID    string
	ResourceName  string
	Action        string
	Requester     string
	FromState     string
	ToState       string
	TargetVersion uint64
	Reason        string
	EvidenceRefs  []string
	// Facts is what a reviewer reads beside the request; no part of its digest.
	Facts             []string
	RequiredApprovals int
	TTL               time.Duration
	// ExpiresAtNotAfter keeps a durable prior policy decision from gaining time on recovery.
	// Zero preserves the existing request identity and lifetime behavior.
	ExpiresAtNotAfter time.Time
	// Admit is asked before a request that does not exist yet is recorded; its error
	// refuses the request.
	Admit func(context.Context) error
}

type OperationApprovalDecision struct {
	RequestID            string
	IntentDigest         string
	Approver             string
	Decision             string
	Reason               string
	ExpectedResourceKind string
	ExpectedResourceID   string
	ExpectedAction       string
	// SoleOperator asks to record the requester's own approval under the
	// tenant's single-operator mode.
	SoleOperator bool
	// SignedIn says that the decision comes from the approver's browser session.
	SignedIn bool
}

// EnsureOperationApprovalRequest returns the one event-sourced request for an
// exact intent. It never creates authority from a reviewer decision. An earlier
// live request over the same requester/resource/action and kind of command is
// superseded before the replacement becomes visible, so two digests cannot
// authorize concurrently. Requests of different kinds of command wait side by side.
func (o *Orchestrator) EnsureOperationApprovalRequest(ctx context.Context, tenantID string, intent OperationApprovalIntent) (store.OperationApprovalRequest, error) {
	intent = canonicalApprovalIntent(intent)
	if strings.TrimSpace(tenantID) == "" || intent.ResourceKind == "" || intent.ResourceID == "" ||
		intent.Action == "" || strings.TrimSpace(intent.Requester) == "" {
		return store.OperationApprovalRequest{}, fmt.Errorf("orchestrator: approval tenant, resource kind/id, action, and requester are required")
	}
	if intent.RequiredApprovals <= 0 {
		intent.RequiredApprovals = 2
	}
	if intent.TTL <= 0 {
		intent.TTL = defaultOperationApprovalTTL
	}
	requestID, err := operationApprovalRequestID(tenantID, intent)
	if err != nil {
		return store.OperationApprovalRequest{}, err
	}
	retainedRequest, retainedRequestFound, err := operationApprovalEventByID(ctx, o.log, requestID)
	if err != nil {
		return store.OperationApprovalRequest{}, err
	}
	var canonicalRequest projections.ApprovalRequested
	if retainedRequestFound {
		canonicalRequest, err = validateCanonicalOperationApprovalRequestEvent(
			retainedRequest, tenantID, intent, requestID,
		)
		if err != nil {
			return store.OperationApprovalRequest{}, err
		}
	}

	if intent.Admit != nil && !retainedRequestFound {
		_, err := o.store.GetOperationApproval(ctx, tenantID, requestID)
		if errors.Is(err, store.ErrApprovalRequestNotFound) {
			err = intent.Admit(ctx)
		}
		if err != nil {
			return store.OperationApprovalRequest{}, err
		}
	}

	// The request row does not exist on the first attempt, so a row lock cannot
	// serialize the read-before-create sequence. Hold one PostgreSQL advisory lock
	// for the complete scope while old authority is superseded and the replacement
	// request is appended/projected. Because every status event is appended before
	// its replacement request, a cold rebuild observes the same single-live-request
	// invariant as the warm projection.
	var result store.OperationApprovalRequest
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.store.LockOperationApprovalScopeTx(ctx, tx, tenantID, intent.ResourceKind,
			intent.ResourceID, intent.Action, intent.Requester); err != nil {
			return err
		}
		existing, getErr := o.store.GetOperationApprovalTx(ctx, tx, tenantID, requestID)
		if getErr == nil {
			result = existing
			return nil
		}
		if !errors.Is(getErr, store.ErrApprovalRequestNotFound) {
			return getErr
		}

		now := canonicalOperationApprovalTime(time.Now())
		if retainedRequestFound {
			now = canonicalRequest.CreatedAt
		}
		expiresAt := now.Add(intent.TTL)
		if !intent.ExpiresAtNotAfter.IsZero() && intent.ExpiresAtNotAfter.Before(expiresAt) {
			expiresAt = intent.ExpiresAtNotAfter
		}
		if !expiresAt.After(now) && !retainedRequestFound {
			return store.ErrApprovalExpired
		}
		active, err := o.store.ActiveOperationApprovalsForScopeTx(ctx, tx, tenantID,
			intent.ResourceKind, intent.ResourceID, intent.Action, intent.Requester)
		if err != nil {
			return err
		}
		if !retainedRequestFound {
			if grantedID, blocked := grantedApprovalBlocksReplacement(active, requestID, intent, now); blocked {
				return &ApprovalAlreadyGrantedError{RequestID: grantedID}
			}
		}
		for _, current := range active {
			if current.ID == requestID || approvalGranted(current, now) || approvalCommandSurface(current.EvidenceRefs) != approvalCommandSurface(intent.EvidenceRefs) {
				continue
			}
			if err := o.changeOperationApprovalStatusTx(ctx, tx, tenantID, current,
				store.ApprovalStatusSuperseded, requestID, now); err != nil {
				return err
			}
		}

		ev := retainedRequest
		canonical := canonicalRequest
		if !retainedRequestFound {
			payload := projections.ApprovalRequested{
				ID: requestID, ResourceKind: intent.ResourceKind, ResourceID: intent.ResourceID,
				ResourceName: intent.ResourceName, Action: intent.Action, Requester: intent.Requester,
				FromState: intent.FromState, ToState: intent.ToState, TargetVersion: intent.TargetVersion,
				Reason: intent.Reason, EvidenceRefs: append([]string(nil), intent.EvidenceRefs...),
				RequiredApprovals: intent.RequiredApprovals, CreatedAt: now, ExpiresAt: expiresAt,
				Facts: intent.Facts,
			}
			payload.IntentDigest, err = operationApprovalIntentDigest(tenantID, payload)
			if err != nil {
				return err
			}
			payload.IntakeStanding, err = o.store.SigningIntakeStandingTx(ctx, tx, store.OperationApprovalRequest{
				TenantID: tenantID, ResourceKind: payload.ResourceKind, ResourceID: payload.ResourceID, Action: payload.Action,
				Requester: payload.Requester, FromState: payload.FromState, EvidenceRefs: payload.EvidenceRefs,
				RequiredApprovals: payload.RequiredApprovals,
			})
			if err != nil {
				return err
			}
			if intent.ResourceKind == "pam_command" {
				if err := projections.ValidatePAMCommandApprovalRequested(payload); err != nil {
					return err
				}
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				return err
			}
			ev, err = o.log.Append(ctx, events.Event{
				ID: requestID, Type: operationApprovalRequestedEventType(intent.ResourceKind),
				TenantID: tenantID, Data: raw,
			})
			if err != nil {
				return err
			}
			canonical, err = validateCanonicalOperationApprovalRequestEvent(
				ev, tenantID, intent, requestID,
			)
			if err != nil {
				return err
			}
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		if o.outbox != nil {
			entry, err := approvalRequestOutboxEntry(tenantID, canonical)
			if err != nil {
				return err
			}
			if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry); err != nil {
				return err
			}
		}
		result, err = o.store.GetOperationApprovalTx(ctx, tx, tenantID, requestID)
		return err
	})
	return result, err
}

// RecordOperationApprovalDecision appends exactly one principal decision. The
// target and request row stay locked through final validation, canonical append,
// and projection, so a concurrent expiry, supersession, or consumption cannot put
// a decision into the log that the warm projector refuses. One request/digest/
// principal has one event ID regardless of the proposed decision: an opposite or
// changed command resolves to the first canonical bytes and fails before projection
// instead of appending a second event that would poison cold rebuild.
func (o *Orchestrator) RecordOperationApprovalDecision(ctx context.Context, tenantID string, decision OperationApprovalDecision) (store.OperationApprovalRequest, error) {
	decision.RequestID = strings.TrimSpace(decision.RequestID)
	decision.IntentDigest = strings.TrimSpace(decision.IntentDigest)
	decision.Approver = strings.TrimSpace(decision.Approver)
	decision.Decision = strings.TrimSpace(decision.Decision)
	if decision.RequestID == "" || decision.IntentDigest == "" {
		return store.OperationApprovalRequest{}, store.ErrApprovalRequestNotFound
	}
	if decision.Approver == "" {
		return store.OperationApprovalRequest{}, store.ErrAnonymousIssuanceApproval
	}
	if decision.Decision == "" {
		decision.Decision = store.ApprovalDecisionApprove
	}
	decision.Reason = strings.TrimSpace(decision.Reason)
	decision.ExpectedResourceKind = strings.TrimSpace(decision.ExpectedResourceKind)
	decision.ExpectedResourceID = strings.TrimSpace(decision.ExpectedResourceID)
	decision.ExpectedAction = strings.TrimSpace(decision.ExpectedAction)
	if err := authz.MayDecide(ctx, tenantID); err != nil {
		return store.OperationApprovalRequest{}, err
	}

	// This first read is only a lock-order hint. Identity execution locks the target
	// before the approval row, so the decision path does the same. Every field is read
	// and validated again under the transaction's row locks below.
	preview, err := o.store.GetOperationApproval(ctx, tenantID, decision.RequestID)
	if err != nil {
		return store.OperationApprovalRequest{}, err
	}
	eventID := projections.OperationApprovalDecisionEventID(tenantID,
		decision.RequestID, decision.IntentDigest, decision.Approver)
	retainedDecision, retainedDecisionFound, err := operationApprovalEventByID(ctx, o.log, eventID)
	if err != nil {
		return store.OperationApprovalRequest{}, err
	}
	var canonicalDecision projections.ApprovalDecisionRecorded
	if retainedDecisionFound {
		canonicalDecision, err = validateCanonicalOperationApprovalDecision(
			retainedDecision, tenantID, decision, eventID,
		)
		if err != nil {
			return store.OperationApprovalRequest{}, err
		}
	}

	var (
		result      store.OperationApprovalRequest
		terminalErr error
	)
	applyDecision := func(ctx context.Context) error {
		return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			var (
				identity          store.Identity
				identityVersion   uint64
				secretVersion     int
				secretExists      bool
				deletedVersion    int
				deletedExists     bool
				secretShapeValid  = true
				varCommandAction  store.PAMCommandAction
				commandShapeValid = true
			)
			switch preview.ResourceKind {
			case "pam_command":
				id, ok := strings.CutPrefix(preview.ResourceID, "pam-command:")
				commandShapeValid = ok && id != ""
				if commandShapeValid {
					var lockErr error
					varCommandAction, lockErr = o.store.GetPAMCommandActionForUpdateTx(ctx, tx, tenantID, id)
					if errors.Is(lockErr, pgx.ErrNoRows) {
						commandShapeValid = false
					} else if lockErr != nil {
						return lockErr
					}
				}
			case "identity":
				var lockErr error
				identity, identityVersion, lockErr = o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, preview.ResourceID, true)
				if lockErr != nil {
					return lockErr
				}
			case "secret":
				name, ok := approvalresource.DecodeSecretID(preview.ResourceID)
				secretShapeValid = ok && preview.ResourceName == approvalresource.SecretDisplayName(name)
				if secretShapeValid {
					var lockErr error
					secretVersion, secretExists, lockErr = o.store.ApplicationSecretApprovalTargetTx(
						ctx, tx, tenantID, name,
					)
					if lockErr != nil {
						return lockErr
					}
					// A236-L4: a restore decides on the deleted secret's tombstone.
					deletedVersion, deletedExists, lockErr = o.store.ApplicationSecretTombstoneApprovalTargetTx(
						ctx, tx, tenantID, name,
					)
					if lockErr != nil {
						return lockErr
					}
				}
			}

			request, lockErr := o.store.GetOperationApprovalForUpdateTx(ctx, tx, tenantID, decision.RequestID)
			if lockErr != nil {
				return lockErr
			}
			if request.ResourceKind != preview.ResourceKind || request.ResourceID != preview.ResourceID {
				return fmt.Errorf("%w: approval request identity changed", store.ErrIdempotencyConflict)
			}
			own, err := o.store.OwnRequestTx(ctx, tx, tenantID, request.Requester, decision.Approver)
			if err != nil {
				return err
			}
			if err := validateOperationApprovalDecisionTarget(request, decision, own); err != nil {
				return err
			}
			if !decision.SoleOperator && decision.Decision == store.ApprovalDecisionApprove {
				why, err := o.store.GainsByChangeTx(ctx, tx, tenantID, store.ApprovalSubject{ResourceKind: request.ResourceKind,
					ResourceID: request.ResourceID, ResourceName: request.ResourceName}, decision.Approver)
				if err != nil {
					return err
				}
				if why != "" {
					return fmt.Errorf("%w: %s", store.ErrApprovalGains, why)
				}
			}
			if decision.SoleOperator {
				standing, err := o.store.RequestSingleOperatorStandingTx(ctx, tx, decision.Approver, request)
				if err != nil {
					return err
				}
				if !standing {
					return store.ErrApprovalSoleOperatorUnavailable
				}
			} else {
				if err := o.store.CheckSigningReviewerTx(ctx, tx, request, decision.Approver); err != nil {
					return err
				}
				conflict, err := o.store.PAMAutoRuleReviewerConflictTx(ctx, tx, tenantID, request.EvidenceRefs, decision.Approver)
				if err != nil {
					return err
				}
				if conflict {
					return store.ErrApprovalReviewerNotIndependent
				}
			}
			var (
				managedKey        store.ManagedKey
				managedKeyExists  = true
				managedShapeValid = true
				managedProvider   string
				managedAlgorithm  string
			)
			if request.ResourceKind == "managed_key" {
				var providerOK, algorithmOK bool
				managedProvider, providerOK = operationApprovalEvidenceValue(
					request.EvidenceRefs, "managed-key-provider:",
				)
				managedAlgorithm, algorithmOK = operationApprovalEvidenceValue(
					request.EvidenceRefs, "managed-key-algorithm:",
				)
				managedShapeValid = providerOK && algorithmOK && request.ResourceName == request.ResourceID
				if managedShapeValid {
					managedKey, lockErr = o.store.ManagedKeyApprovalTargetTx(
						ctx, tx, tenantID, managedProvider, request.ResourceID, true,
					)
					if errors.Is(lockErr, pgx.ErrNoRows) {
						managedKeyExists = false
					} else if lockErr != nil {
						return lockErr
					}
				}
			}
			projectedDecision := store.OperationApprovalDecision{
				TenantID: tenantID, RequestID: decision.RequestID, IntentDigest: decision.IntentDigest,
				Approver: decision.Approver, Decision: decision.Decision, Reason: decision.Reason,
				EventID: eventID, ExpectedResourceKind: decision.ExpectedResourceKind,
				ExpectedResourceID: decision.ExpectedResourceID, ExpectedAction: decision.ExpectedAction,
				SoleOperator: decision.SoleOperator, SignedIn: decision.SignedIn,
			}
			if replay, replayErr := o.store.MatchOperationApprovalDecisionCommandTx(ctx, tx, projectedDecision); replayErr != nil {
				return replayErr
			} else if replay {
				result = request
				return nil
			}
			if retainedDecisionFound {
				if !canonicalDecision.DecidedAt.Before(request.ExpiresAt) {
					return store.ErrApprovalExpired
				}
				if err := o.proj.ApplyTx(ctx, tx, retainedDecision); err != nil {
					return err
				}
				result, lockErr = o.store.GetOperationApprovalTx(ctx, tx, tenantID, decision.RequestID)
				return lockErr
			}

			now := canonicalOperationApprovalTime(time.Now())
			if request.ResourceKind == "identity" &&
				(request.Status == store.ApprovalStatusPending || request.Status == store.ApprovalStatusApproved) {
				use, useErr := store.OperationApprovalUseFromRequest(request)
				if useErr != nil {
					return fmt.Errorf("%w: approval issuance evidence is invalid", store.ErrApprovalDrifted)
				}
				if use.Issuance != nil && use.Issuance.BindsDestinationOrIssuer() {
					// A244: a changed destination or issuer supersedes the approval.
					if destinationErr := o.store.ValidateIdentityDestinationApprovalBindingTx(ctx, tx, tenantID, request.ResourceID, *use.Issuance); destinationErr != nil {
						if errors.Is(destinationErr, store.ErrApprovalDrifted) {
							if statusErr := o.changeOperationApprovalStatusTx(ctx, tx, tenantID, request,
								store.ApprovalStatusSuperseded, "", now); statusErr != nil {
								return statusErr
							}
							terminalErr = store.ErrApprovalDrifted
							return nil
						}
						return destinationErr
					}
				}
				if use.Issuance != nil && use.Issuance.ProfileID != "" {
					if profileErr := o.store.ValidateActiveProfileApprovalBindingTx(ctx, tx, tenantID, *use.Issuance); profileErr != nil {
						if errors.Is(profileErr, store.ErrApprovalDrifted) {
							if statusErr := o.changeOperationApprovalStatusTx(ctx, tx, tenantID, request,
								store.ApprovalStatusSuperseded, "", now); statusErr != nil {
								return statusErr
							}
							terminalErr = store.ErrApprovalDrifted
							return nil
						}
						return profileErr
					}
				}
			}

			switch request.Status {
			case store.ApprovalStatusPending, store.ApprovalStatusApproved:
			case store.ApprovalStatusExpired:
				terminalErr = store.ErrApprovalExpired
				return nil
			case store.ApprovalStatusSuperseded:
				terminalErr = store.ErrApprovalSuperseded
				if request.EndedReason == store.EndedReasonWithdrawn {
					terminalErr = store.ErrApprovalWithdrawn
				}
				return nil
			case store.ApprovalStatusConsumed:
				terminalErr = store.ErrApprovalConsumed
				return nil
			default:
				terminalErr = store.ErrApprovalNotReady
				return nil
			}

			if !now.Before(request.ExpiresAt) {
				if err := o.changeOperationApprovalStatusTx(ctx, tx, tenantID, request,
					store.ApprovalStatusExpired, "", now); err != nil {
					return err
				}
				terminalErr = store.ErrApprovalExpired
				return nil
			}
			targetDrifted := false
			switch request.ResourceKind {
			case "pam_command":
				targetDrifted = !commandShapeValid || varCommandAction.Status != "pending" || varCommandAction.ReviewExpiresAt == nil || !now.Before(*varCommandAction.ReviewExpiresAt) || request.Action != "execute" || !slices.Contains(request.EvidenceRefs, "pam-action:"+varCommandAction.ID) || !slices.Contains(request.EvidenceRefs, "pam-message-sha256:"+varCommandAction.MessageDigest)
			case "identity":
				targetDrifted = identity.Status != request.FromState || identityVersion != request.TargetVersion
			case "secret":
				switch request.Action {
				case "create":
					targetDrifted = !secretShapeValid || secretExists || request.TargetVersion != 0 || request.FromState != "absent"
				case "rotate", "recover", "delete":
					targetDrifted = !secretShapeValid || !secretExists || uint64(secretVersion) != request.TargetVersion ||
						request.FromState != fmt.Sprintf("version:%d", request.TargetVersion)
				case "undelete":
					// A live secret under the name, a purge or a newer deletion
					// drifts a restore's approval.
					targetDrifted = !secretShapeValid || secretExists || !deletedExists ||
						uint64(deletedVersion) != request.TargetVersion || // #nosec G115 -- a tombstone version is positive (CHECK version > 0) (CWE-190).
						request.FromState != fmt.Sprintf("deleted:version:%d", request.TargetVersion)
				default:
					targetDrifted = true
				}
			case "managed_key":
				managedAction := strings.TrimPrefix(request.Action, "managedkey:")
				managedToState, actionOK := projections.ManagedKeyCommandTargetState(managedAction, managedKey.Provider)
				targetDrifted = !managedShapeValid || !managedKeyExists || !actionOK || managedKey.Version < 0 ||
					managedKey.State != request.FromState || managedKey.Algorithm != managedAlgorithm ||
					uint64(managedKey.Version) != request.TargetVersion || request.ToState != managedToState // #nosec G115 -- a negative stored version is classified as drift before conversion (CWE-190).
			}
			if targetDrifted {
				if err := o.changeOperationApprovalStatusTx(ctx, tx, tenantID, request,
					store.ApprovalStatusSuperseded, "", now); err != nil {
					return err
				}
				terminalErr = store.ErrApprovalDrifted
				return nil
			}

			payload := projections.ApprovalDecisionRecorded{
				RequestID: decision.RequestID, IntentDigest: decision.IntentDigest,
				Approver: decision.Approver, Decision: decision.Decision,
				Reason: decision.Reason, DecidedAt: now,
				ExpectedResourceKind: decision.ExpectedResourceKind,
				ExpectedResourceID:   decision.ExpectedResourceID,
				ExpectedAction:       decision.ExpectedAction,
				SoleOperator:         decision.SoleOperator,
			}
			raw, marshalErr := json.Marshal(payload)
			if marshalErr != nil {
				return marshalErr
			}
			event, appendErr := o.log.Append(ctx, events.Event{
				ID: eventID, Type: projections.EventApprovalDecisionRecorded,
				TenantID: tenantID, Data: raw,
			})
			if appendErr != nil {
				return appendErr
			}
			if _, err := validateCanonicalOperationApprovalDecision(event, tenantID, decision, eventID); err != nil {
				return err
			}
			if err := o.proj.ApplyTx(ctx, tx, event); err != nil {
				return err
			}
			result, lockErr = o.store.GetOperationApprovalTx(ctx, tx, tenantID, decision.RequestID)
			return lockErr
		})
	}
	previewUse, useErr := store.OperationApprovalUseFromRequest(preview)
	if useErr != nil {
		return store.OperationApprovalRequest{}, useErr
	}
	if preview.ResourceKind == "identity" && previewUse.Issuance != nil && previewUse.Issuance.ProfileID != "" {
		err = o.store.WithProjectionLock(ctx, applyDecision)
	} else {
		err = applyDecision(ctx)
	}
	if err != nil {
		return store.OperationApprovalRequest{}, err
	}
	if terminalErr != nil {
		return store.OperationApprovalRequest{}, terminalErr
	}
	return result, nil
}

// canonicalOperationApprovalTime removes precision PostgreSQL cannot retain.
// Request and decision timestamps cross the append-only event log and SQL read
// model; both sides must compare the same bytes after crash recovery.
func canonicalOperationApprovalTime(now time.Time) time.Time {
	return now.UTC().Truncate(time.Microsecond)
}

// own: see store.OwnRequestTx.
func validateOperationApprovalDecisionTarget(request store.OperationApprovalRequest, decision OperationApprovalDecision, own bool) error {
	if request.IntentDigest != decision.IntentDigest {
		return store.ErrApprovalDigestMismatch
	}
	if decision.SoleOperator && !decision.SignedIn && request.RequiresSignedInPerson() {
		return store.ErrApprovalNeedsSignedInPerson
	}
	if own && !decision.SoleOperator {
		return store.ErrApprovalSelfDecision
	} else if !own && decision.SoleOperator {
		return store.ErrApprovalSoleOperatorNotRequester
	}
	if decision.SoleOperator && decision.Decision != store.ApprovalDecisionApprove {
		return fmt.Errorf("%w: a single-operator decision is an approval; withdraw the request instead", store.ErrApprovalSoleOperatorUnavailable)
	}
	if decision.ExpectedResourceKind != "" && decision.ExpectedResourceKind != request.ResourceKind ||
		decision.ExpectedResourceID != "" && decision.ExpectedResourceID != request.ResourceID ||
		decision.ExpectedAction != "" && decision.ExpectedAction != request.Action {
		return store.ErrApprovalDigestMismatch
	}
	return nil
}

func operationApprovalEvidenceValue(refs []string, prefix string) (string, bool) {
	value := ""
	found := false
	for _, ref := range refs {
		if !strings.HasPrefix(ref, prefix) {
			continue
		}
		candidate := strings.TrimPrefix(ref, prefix)
		if candidate == "" || found {
			return "", false
		}
		value = candidate
		found = true
	}
	return value, found
}

func validateCanonicalOperationApprovalDecision(event events.Event, tenantID string, decision OperationApprovalDecision, eventID string) (projections.ApprovalDecisionRecorded, error) {
	if err := validateOperationApprovalEventEnvelope(event, tenantID, eventID,
		projections.EventApprovalDecisionRecorded); err != nil {
		return projections.ApprovalDecisionRecorded{}, fmt.Errorf("%w: canonical operation approval decision envelope differs", err)
	}
	if err := validateOperationApprovalBoundActor(event.Actor, tenantID, decision.Approver); err != nil {
		return projections.ApprovalDecisionRecorded{}, fmt.Errorf("%w: canonical operation approval decision actor differs", err)
	}
	var canonical projections.ApprovalDecisionRecorded
	if err := json.Unmarshal(event.Data, &canonical); err != nil {
		return projections.ApprovalDecisionRecorded{}, fmt.Errorf("orchestrator: decode canonical approval decision: %w", err)
	}
	if canonical.DecidedAt.IsZero() {
		return projections.ApprovalDecisionRecorded{}, fmt.Errorf("%w: canonical operation approval decision has no time", store.ErrIdempotencyConflict)
	}
	expected := projections.ApprovalDecisionRecorded{
		RequestID: decision.RequestID, IntentDigest: decision.IntentDigest,
		Approver: decision.Approver, Decision: decision.Decision,
		Reason: decision.Reason, DecidedAt: canonical.DecidedAt,
		ExpectedResourceKind: decision.ExpectedResourceKind,
		ExpectedResourceID:   decision.ExpectedResourceID,
		ExpectedAction:       decision.ExpectedAction,
		SoleOperator:         decision.SoleOperator,
	}
	raw, err := json.Marshal(expected)
	if err != nil {
		return projections.ApprovalDecisionRecorded{}, err
	}
	matches, err := operationApprovalEventDataMatches(event, raw, tenantID, decision.Approver)
	if err != nil {
		return projections.ApprovalDecisionRecorded{}, fmt.Errorf("orchestrator: validate privacy-rewritten approval decision: %w", err)
	}
	if !matches {
		return projections.ApprovalDecisionRecorded{}, fmt.Errorf("%w: canonical operation approval decision differs", store.ErrIdempotencyConflict)
	}
	return canonical, nil
}

func (o *Orchestrator) changeOperationApprovalStatusTx(ctx context.Context, tx pgx.Tx, tenantID string, request store.OperationApprovalRequest, status, replacementID string, at time.Time) error {
	return o.endOperationApprovalTx(ctx, tx, tenantID, request, status, replacementID, "", at)
}

// endOperationApprovalTx records a terminal status; endedReason says why when the
// status alone does not.
func (o *Orchestrator) endOperationApprovalTx(ctx context.Context, tx pgx.Tx, tenantID string, request store.OperationApprovalRequest, status, replacementID, endedReason string, at time.Time) error {
	eventID := projections.OperationApprovalStatusEventID(tenantID,
		request.ID, request.IntentDigest, status, replacementID)
	retained, found, err := operationApprovalEventByID(ctx, o.log, eventID)
	if err != nil {
		return err
	}
	event := retained
	if found {
		if _, err := validateCanonicalOperationApprovalStatus(event, tenantID, request, status, replacementID, endedReason, eventID); err != nil {
			return err
		}
	} else {
		next, err := operationApprovalStatusEvent(tenantID, request, status, replacementID, endedReason, at)
		if err != nil {
			return err
		}
		event, err = o.log.Append(ctx, next)
		if err != nil {
			return err
		}
		if _, err := validateCanonicalOperationApprovalStatus(event, tenantID, request, status, replacementID, endedReason, eventID); err != nil {
			return err
		}
	}
	return o.proj.ApplyTx(ctx, tx, event)
}

func operationApprovalStatusEvent(tenantID string, request store.OperationApprovalRequest, status, replacementID, endedReason string, at time.Time) (events.Event, error) {
	payload, err := json.Marshal(projections.ApprovalStatusChanged{
		RequestID: request.ID, IntentDigest: request.IntentDigest,
		Status: status, ChangedAt: at, ReplacementID: replacementID, EndedReason: endedReason,
	})
	if err != nil {
		return events.Event{}, err
	}
	return events.Event{
		ID: projections.OperationApprovalStatusEventID(tenantID, request.ID,
			request.IntentDigest, status, replacementID), Type: projections.EventApprovalStatusChanged,
		TenantID: tenantID, Data: payload,
	}, nil
}

func validateCanonicalOperationApprovalRequestEvent(
	event events.Event,
	tenantID string,
	intent OperationApprovalIntent,
	requestID string,
) (projections.ApprovalRequested, error) {
	if err := validateOperationApprovalEventEnvelope(event, tenantID, requestID,
		operationApprovalRequestedEventType(intent.ResourceKind)); err != nil {
		return projections.ApprovalRequested{}, fmt.Errorf("%w: canonical operation approval request envelope differs", err)
	}
	if err := validateOperationApprovalBoundActor(event.Actor, tenantID, intent.Requester); err != nil {
		return projections.ApprovalRequested{}, fmt.Errorf("%w: canonical operation approval request actor differs", err)
	}
	var canonical projections.ApprovalRequested
	if err := json.Unmarshal(event.Data, &canonical); err != nil {
		return projections.ApprovalRequested{}, fmt.Errorf("orchestrator: decode canonical approval request: %w", err)
	}
	expectedExpiry := canonical.CreatedAt.Add(intent.TTL)
	if !intent.ExpiresAtNotAfter.IsZero() && intent.ExpiresAtNotAfter.Before(expectedExpiry) {
		expectedExpiry = intent.ExpiresAtNotAfter
	}
	if canonical.CreatedAt.IsZero() || !expectedExpiry.After(canonical.CreatedAt) || !canonical.ExpiresAt.Equal(expectedExpiry) {
		return projections.ApprovalRequested{}, fmt.Errorf("%w: canonical operation approval request lifetime differs", store.ErrIdempotencyConflict)
	}
	expected := projections.ApprovalRequested{
		ID: requestID, ResourceKind: intent.ResourceKind, ResourceID: intent.ResourceID,
		ResourceName: intent.ResourceName, Action: intent.Action, Requester: intent.Requester,
		FromState: intent.FromState, ToState: intent.ToState, TargetVersion: intent.TargetVersion,
		Reason: intent.Reason, EvidenceRefs: append([]string(nil), intent.EvidenceRefs...),
		RequiredApprovals: intent.RequiredApprovals,
		CreatedAt:         canonical.CreatedAt, ExpiresAt: canonical.ExpiresAt,
		IntakeStanding: canonical.IntakeStanding, Facts: canonical.Facts,
	}
	digest, err := operationApprovalIntentDigest(tenantID, expected)
	if err != nil {
		return projections.ApprovalRequested{}, err
	}
	expected.IntentDigest = digest
	raw, err := json.Marshal(expected)
	if err != nil {
		return projections.ApprovalRequested{}, err
	}
	matches, err := operationApprovalEventDataMatches(event, raw, tenantID, intent.Requester)
	if err != nil {
		return projections.ApprovalRequested{}, fmt.Errorf("orchestrator: validate privacy-rewritten approval request: %w", err)
	}
	if !matches {
		return projections.ApprovalRequested{}, fmt.Errorf("%w: canonical operation approval request differs", store.ErrIdempotencyConflict)
	}
	return canonical, nil
}

func validateCanonicalOperationApprovalStatus(
	event events.Event,
	tenantID string,
	request store.OperationApprovalRequest,
	status, replacementID, endedReason, eventID string,
) (projections.ApprovalStatusChanged, error) {
	if err := validateOperationApprovalEventEnvelope(event, tenantID, eventID,
		projections.EventApprovalStatusChanged); err != nil {
		return projections.ApprovalStatusChanged{}, fmt.Errorf("%w: canonical operation approval status envelope differs", err)
	}
	var canonical projections.ApprovalStatusChanged
	if err := json.Unmarshal(event.Data, &canonical); err != nil {
		return projections.ApprovalStatusChanged{}, fmt.Errorf("orchestrator: decode canonical approval status: %w", err)
	}
	if canonical.ChangedAt.IsZero() {
		return projections.ApprovalStatusChanged{}, fmt.Errorf("%w: canonical operation approval status has no time", store.ErrIdempotencyConflict)
	}
	expected, err := json.Marshal(projections.ApprovalStatusChanged{
		RequestID: request.ID, IntentDigest: request.IntentDigest, Status: status,
		ChangedAt: canonical.ChangedAt, ReplacementID: replacementID, EndedReason: endedReason,
	})
	if err != nil {
		return projections.ApprovalStatusChanged{}, err
	}
	if !bytes.Equal(event.Data, expected) {
		return projections.ApprovalStatusChanged{}, fmt.Errorf("%w: canonical operation approval status differs", store.ErrIdempotencyConflict)
	}
	return canonical, nil
}

func validateOperationApprovalEventEnvelope(event events.Event, tenantID, eventID, eventType string) error {
	if event.ID != eventID || event.Type != eventType || event.TenantID != tenantID ||
		event.SchemaVersion != events.DefaultSchemaVersion || event.Time.IsZero() {
		return store.ErrIdempotencyConflict
	}
	return nil
}

// validateOperationApprovalBoundActor keeps audit attribution tied to the
// principal named by request and decision commands. System/background producers
// legitimately have no actor. An attributed producer must name that exact
// principal, or the deterministic tenant-bound placeholder produced by the
// authorized privacy rewrite. Roles are retained audit metadata from the first
// canonical event; they are not part of the command identity and may differ from
// the caller's current roles on a later idempotent retry.
func validateOperationApprovalBoundActor(actor *events.Actor, tenantID, subject string) error {
	if actor == nil {
		return nil
	}
	if actor.Subject == subject ||
		actor.Subject == privacy.Placeholder(privacy.SubjectRef(tenantID, subject)) {
		return nil
	}
	return store.ErrIdempotencyConflict
}

func operationApprovalEventDataMatches(event events.Event, expected []byte, tenantID, privacySubject string) (bool, error) {
	if bytes.Equal(event.Data, expected) {
		return true, nil
	}
	rewritten, changed, err := events.PseudonymizeEventDataForSubject(
		expected, tenantID, privacySubject, event.Type, event.SchemaVersion,
	)
	if err != nil {
		return false, err
	}
	return changed && bytes.Equal(event.Data, rewritten), nil
}

func operationApprovalEventByID(ctx context.Context, log *events.Log, eventID string) (events.Event, bool, error) {
	event, found, err := log.EventByID(ctx, eventID)
	if errors.Is(err, events.ErrConflictingEventIdentity) {
		return events.Event{}, false, fmt.Errorf("%w: %v", store.ErrIdempotencyConflict, err)
	}
	return event, found, err
}

func approvalRequestOutboxEntry(tenantID string, request projections.ApprovalRequested) (Entry, error) {
	alert, err := json.Marshal(notify.Alert{
		Kind: notify.KindApprovalRequest, TenantID: tenantID,
		OperationID: "approval-" + request.ID, RequestBinding: request.IntentDigest,
		Subject:  request.ResourceID,
		Detail:   approvalNoticeDetail(request),
		Severity: notify.AlertSeverityWarning,
	})
	if err != nil {
		return Entry{}, err
	}
	return Entry{
		TenantID: tenantID, Destination: notify.DestinationApproval,
		IdempotencyKey: notify.ApprovalRequestPrefix + request.ID,
		EffectLane:     notify.DestinationApproval + ":request:" + request.ID,
		Payload:        alert,
	}, nil
}

// operationApprovalRequestFromEvent validates the self-contained source event
// used by boot reconciliation. A normal event must still hash to its immutable
// intent digest. A privacy-shaped event keeps that original digest while its
// requester/text is replaced by the authorized tenant-bound placeholder, so it
// remains replayable without recreating erased personal data.
func operationApprovalRequestFromEvent(event events.Event) (projections.ApprovalRequested, error) {
	if err := validateOperationApprovalEventEnvelope(event, event.TenantID, event.ID,
		projections.EventApprovalRequested); err != nil {
		return projections.ApprovalRequested{}, fmt.Errorf("%w: approval request event envelope differs", err)
	}
	var request projections.ApprovalRequested
	if err := json.Unmarshal(event.Data, &request); err != nil {
		return projections.ApprovalRequested{}, fmt.Errorf("orchestrator: decode approval request event: %w", err)
	}
	if request.ID != event.ID || request.IntentDigest == "" || request.ResourceKind == "" ||
		request.ResourceID == "" || request.Action == "" || request.Requester == "" ||
		request.RequiredApprovals <= 0 || request.CreatedAt.IsZero() || !request.ExpiresAt.After(request.CreatedAt) {
		return projections.ApprovalRequested{}, fmt.Errorf("%w: approval request event is incomplete", store.ErrIdempotencyConflict)
	}
	if err := validateOperationApprovalBoundActor(event.Actor, event.TenantID, request.Requester); err != nil {
		return projections.ApprovalRequested{}, fmt.Errorf("%w: approval request event actor differs", err)
	}
	privacyShaped := privacy.IsPlaceholder(request.Requester) || strings.HasPrefix(request.Requester, "retained:") ||
		namesSomebodyErased(request)
	if !privacyShaped {
		digest, err := operationApprovalIntentDigest(event.TenantID, request)
		if err != nil {
			return projections.ApprovalRequested{}, err
		}
		if request.IntentDigest != digest {
			return projections.ApprovalRequested{}, fmt.Errorf("%w: approval request event digest differs", store.ErrIdempotencyConflict)
		}
	}
	return request, nil
}

// erasedName is the placeholder an erasure writes in place of a name.
var erasedName = regexp.MustCompile(`erased:[0-9a-f]{12}`)

// namesSomebodyErased reports whether an erasure has rewritten what the request is about: a
// request to give somebody a role, or to erase them, names a person who is not its requester.
func namesSomebodyErased(request projections.ApprovalRequested) bool {
	for _, text := range append([]string{request.ResourceID, request.ResourceName, request.Reason, request.FromState, request.ToState}, request.EvidenceRefs...) {
		if erasedName.MatchString(text) {
			return true
		}
	}
	return false
}

func canonicalApprovalIntent(in OperationApprovalIntent) OperationApprovalIntent {
	in.ResourceKind = strings.TrimSpace(in.ResourceKind)
	in.ResourceID = strings.TrimSpace(in.ResourceID)
	in.ResourceName = strings.TrimSpace(in.ResourceName)
	in.Action = strings.TrimSpace(in.Action)
	// A secret's requester is the exact authenticated actor sealed in its
	// command fence. Trimming it would strand that fence. Preserve existing
	// canonicalization for other approval domains.
	if in.ResourceKind != "secret" {
		in.Requester = strings.TrimSpace(in.Requester)
	}
	in.FromState = strings.TrimSpace(in.FromState)
	in.ToState = strings.TrimSpace(in.ToState)
	in.Reason = strings.TrimSpace(in.Reason)
	if !in.ExpiresAtNotAfter.IsZero() {
		in.ExpiresAtNotAfter = canonicalOperationApprovalTime(in.ExpiresAtNotAfter)
	}
	seen := make(map[string]struct{}, len(in.EvidenceRefs))
	evidence := make([]string, 0, len(in.EvidenceRefs))
	for _, ref := range in.EvidenceRefs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		if _, ok := seen[ref]; ok {
			continue
		}
		seen[ref] = struct{}{}
		evidence = append(evidence, ref)
	}
	sort.Strings(evidence)
	in.EvidenceRefs = evidence
	in.Facts = boundedApprovalFacts(in.Facts)
	return in
}

// The most one request carries for its reader.
const (
	maxApprovalFactLines = 200
	maxApprovalFactBytes = 64 << 10
)

// boundedApprovalFacts keeps the lines that fit and says, in a last line, how many more there
// are. A request may name a great many members.
func boundedApprovalFacts(facts []string) []string {
	size := 0
	for i, line := range facts {
		size += len(line)
		if i < maxApprovalFactLines && size <= maxApprovalFactBytes {
			continue
		}
		// One line and its few bytes make room for the count.
		kept := min(i, maxApprovalFactLines-1)
		for kept > 0 && factBytes(facts[:kept]) > maxApprovalFactBytes-128 {
			kept--
		}
		return append(slices.Clone(facts[:kept]), fmt.Sprintf("asks:more: %d more lines are not shown", len(facts)-kept))
	}
	return facts
}

func factBytes(lines []string) int {
	size := 0
	for _, line := range lines {
		size += len(line)
	}
	return size
}

func operationApprovalRequestID(tenantID string, intent OperationApprovalIntent) (string, error) {
	var ceiling *time.Time
	if !intent.ExpiresAtNotAfter.IsZero() {
		ceiling = &intent.ExpiresAtNotAfter
	}
	basis := struct {
		TenantID          string     `json:"tenant_id"`
		ResourceKind      string     `json:"resource_kind"`
		ResourceID        string     `json:"resource_id"`
		ResourceName      string     `json:"resource_name"`
		Action            string     `json:"action"`
		Requester         string     `json:"requester"`
		FromState         string     `json:"from_state"`
		ToState           string     `json:"to_state"`
		TargetVersion     uint64     `json:"target_version"`
		Reason            string     `json:"reason"`
		EvidenceRefs      []string   `json:"evidence_refs"`
		RequiredApprovals int        `json:"required_approvals"`
		ExpiresAtNotAfter *time.Time `json:"expires_at_not_after,omitempty"`
	}{tenantID, intent.ResourceKind, intent.ResourceID, intent.ResourceName, intent.Action,
		intent.Requester, intent.FromState, intent.ToState, intent.TargetVersion,
		intent.Reason, intent.EvidenceRefs, intent.RequiredApprovals, ceiling}
	raw, err := json.Marshal(basis)
	if err != nil {
		return "", err
	}
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("operation-approval\x00"+crypto.SHA256Hex(raw))).String(), nil
}

func operationApprovalIntentDigest(tenantID string, request projections.ApprovalRequested) (string, error) {
	bound := struct {
		TenantID string `json:"tenant_id"`
		projections.ApprovalRequested
	}{TenantID: tenantID, ApprovalRequested: request}
	bound.IntentDigest = ""
	// The standing of an only operator is a fact about the moment, not part of what is approved.
	bound.IntakeStanding = ""
	// The facts are for the reader. A release that does not know the field must arrive at the
	// same digest.
	bound.Facts = nil
	raw, err := json.Marshal(bound)
	if err != nil {
		return "", err
	}
	return "sha256:" + crypto.SHA256Hex(raw), nil
}

func operationApprovalRequestedEventType(kind string) string {
	if kind == "pam_command" {
		return projections.EventPAMCommandApprovalRequested
	}
	return projections.EventApprovalRequested
}

// AttachApprovalCSR keeps the certificate request that an approval request was made for.
// Repeating it appends nothing new.
func (o *Orchestrator) AttachApprovalCSR(ctx context.Context, tenantID, requestID, csrPEM string) error {
	payload, err := json.Marshal(projections.ApprovalCSRAttached{RequestID: requestID, CSRPEM: strings.TrimSpace(csrPEM)})
	if err != nil {
		return err
	}
	_, err = o.emitPrepared(ctx, events.Event{
		ID:   uuid.NewSHA1(uuid.NameSpaceOID, []byte("approval-csr\x00"+tenantID+"\x00"+requestID)).String(),
		Type: projections.EventApprovalCSRAttached, TenantID: tenantID, Data: payload,
	})
	return err
}

// RecordRefusedSelfApproval puts on record that a requester tried to approve their own
// request at the gate of this path.
func (o *Orchestrator) RecordRefusedSelfApproval(ctx context.Context, tenantID, approver, gate string, names []string) error {
	payload, err := json.Marshal(projections.ApprovalSelfRefused{Approver: approver, Gate: gate, Names: names})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventApprovalSelfRefused, tenantID, payload)
	return err
}
