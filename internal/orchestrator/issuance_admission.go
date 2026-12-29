// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// ErrIssuanceProfileRefused marks an issuance the effective certificate
// profile refuses. At a first issuance it is raised before anything is
// recorded; for work already queued it is a definite no-effect refusal at the
// mint, before any signature.
var ErrIssuanceProfileRefused = errors.New("the certificate profile refuses this issuance")

// ErrSignedBeforeRestore marks a request that the signer already signed, in a
// run that a restore from backup has since undone: the signer keeps its record
// of the signature, the restored control plane has neither the certificate nor
// the exact bytes. Signing again would give one request two certificates, so
// the request ends and is made again.
var ErrSignedBeforeRestore = errors.New("the signer signed this request before a restore; the certificate was lost with it")

// SignedBeforeRestore is the definite no-effect end of such a request: the
// signer refused it without signing.
func SignedBeforeRestore() error {
	return DefiniteNoEffect(ErrSignedBeforeRestore)
}

// IssuanceProfileRefused wraps the profile's own reason.
func IssuanceProfileRefused(reason error) error {
	return fmt.Errorf("%w: %w", ErrIssuanceProfileRefused, reason)
}

// ErrBuiltInCANamesRefused marks an issuance the built-in issuing CA must not sign because
// of its names. Tenants share that CA, so with more than one of them it signs only DNS names
// the deployment operator assigned to the tenant. Like a profile refusal it is raised before
// anything is recorded, and for queued work before any signature.
var ErrBuiltInCANamesRefused = errors.New("the built-in issuing CA refuses this issuance")

// BuiltInCANamesRefused wraps the reason. Repeating the command cannot change it.
func BuiltInCANamesRefused(reason string) error {
	return DefiniteNoEffect(profile.RefusedNames(fmt.Errorf("%w: %s", ErrBuiltInCANamesRefused, reason)))
}

// IssuanceAdmissionGuard decides, before a first issuance is recorded,
// whether the certificate profile the mint will apply admits it, using only
// the checks that need no key: the enrollment protocol and the validity; and
// whether the built-in issuing CA may sign the identity's name. The
// composition root supplies it, because only the server knows which profile
// the mint resolves. subjectCSRPEM is the request that came with the transition, or empty;
// binding is the issuance binding the mint will use, or nil.
type IssuanceAdmissionGuard func(ctx context.Context, tenantID string, identity store.Identity, subjectCSRPEM string, binding *store.OperationApprovalIssuanceBinding) error

// WithIssuanceAdmissionGuard refuses a requested -> issued transition the
// guard rejects, before any event or outbox intent. Without it a refused
// issuance was accepted, then failed at the mint on every retry.
func WithIssuanceAdmissionGuard(guard IssuanceAdmissionGuard) OrchestratorOption {
	return func(o *Orchestrator) {
		o.issuanceAdmissionGuard = guard
	}
}

// IssuanceAdmissionRefusal runs the first-issuance admission check without
// recording anything, so a preview can say what execution would refuse.
func (o *Orchestrator) IssuanceAdmissionRefusal(ctx context.Context, tenantID string, identity store.Identity, subjectCSRPEM string, binding *store.OperationApprovalIssuanceBinding) error {
	if o == nil || o.issuanceAdmissionGuard == nil || State(identity.Status) != StateRequested {
		return nil
	}
	return o.issuanceAdmissionGuard(ctx, tenantID, identity, subjectCSRPEM, binding)
}
