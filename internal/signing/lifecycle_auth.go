// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// Key-lifecycle authorization (C0518).
//
// DestroyKey, ZeroizeKey and RevokeKey take a bare handle, so transport identity
// alone must not be enough to end a key that Sign protects with a dual-control
// token. For a key sealed requireAuth, and for a reserved CA-hierarchy handle,
// the signer demands an authorization token bound to (handle, operation,
// operation id), minted by the same approval authority that authorizes Sign.
// Plain destroy and zeroize of a reserved hierarchy handle without any
// authorizer stay refused: use GatedDestroy. Unconstrained and ephemeral
// handles keep the free path. The token travels as binary gRPC metadata so the
// wire contract is untouched.

const (
	mdLifecycleAuth = "trstctl-lifecycle-auth-bin"

	lifecycleDestroy = "destroy"
	lifecycleZeroize = "zeroize"
	lifecycleRevoke  = "revoke"

	// lifecyclePurpose is outside the KeyPurpose enum so a Sign token can never
	// be replayed as a lifecycle token, or the reverse.
	lifecyclePurpose int32 = 0x4c43_0001
)

// lifecycleIntent is the single canonicalization used by the minting client and
// the verifying signer.
func lifecycleIntent(handle, operation, operationID string) crypto.SignIntent {
	msg := []byte("trstctl-key-lifecycle-v1\n" + operation + "\n" + handle + "\n" + operationID)
	return crypto.SignIntent{
		KeyHandle: handle, Purpose: lifecyclePurpose, Hash: crypto.SHA256,
		Digest: crypto.SHA256Sum(msg),
	}.WithMessage(msg)
}

// SetLifecycleTokenProvider has the client attach a lifecycle authorization to
// every destroy, zeroize and revoke call. Nil stops it.
func (c *Client) SetLifecycleTokenProvider(p SignTokenProvider) {
	if p == nil {
		c.lifecycle.Store(nil)
		return
	}
	c.lifecycle.Store(&p)
}

func (c *Client) withLifecycleToken(ctx context.Context, handle, operation, operationID string) (context.Context, error) {
	p := c.lifecycle.Load()
	if p == nil {
		return ctx, nil
	}
	proof, err := (*p).Authorize(lifecycleIntent(handle, operation, operationID))
	if err != nil {
		return ctx, err
	}
	defer secret.Wipe(proof)
	// gRPC metadata values are strings; the proof is a MAC over public fields
	// (handle, operation, operation id), not key material.
	return metadata.AppendToOutgoingContext(ctx, mdLifecycleAuth, string(proof)), nil
}

// authorizeLifecycle refuses destroy, zeroize or revoke of a dual-control key
// or reserved hierarchy handle without a valid bound token.
func (s *Server) authorizeLifecycle(ctx context.Context, handle, operation, operationID string) error {
	hierarchy, _ := hierarchyCustodySlot(handle)
	dual := false
	if !hierarchy { // a hierarchy handle needs the token regardless; never unseal it here
		if held, err := s.lookup(&signerpb.KeyHandle{Id: handle}); err == nil {
			dual = held.constraints.requireAuth
		}
	}
	if !hierarchy && !dual {
		return nil
	}
	if s.authorizer == nil {
		switch {
		case dual:
			return status.Error(codes.FailedPrecondition,
				"key requires dual-control authorization but this signer has no authorizer configured")
		case operation == lifecycleRevoke:
			// No approval authority exists here; the control plane's ceremony is
			// the only check on a hierarchy revoke.
			return nil
		default:
			return status.Error(codes.PermissionDenied,
				"a reserved CA-hierarchy key can only be destroyed through GatedDestroy")
		}
	}
	var token []byte
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if v := md.Get(mdLifecycleAuth); len(v) > 0 {
			token = []byte(v[0])
		}
	}
	defer secret.Wipe(token)
	if len(token) == 0 {
		return status.Errorf(codes.PermissionDenied,
			"%s of this key requires a dual-control lifecycle authorization; none was presented", operation)
	}
	if !s.authorizer.Verify(lifecycleIntent(handle, operation, operationID), token) {
		return status.Errorf(codes.PermissionDenied,
			"dual-control lifecycle authorization is invalid for %s of this key", operation)
	}
	return nil
}

// managedLifecycleHandle names a provider-held key in a lifecycle token: the
// tenant, the provider and the provider's key id, which is what ManageKey
// addresses in place of a signer handle.
func managedLifecycleHandle(tenantID, provider, keyID string) string {
	return "managed-key\x00" + tenantID + "\x00" + normalizeManagedKeyProvider(provider) + "\x00" + keyID
}

// managedLifecycleOperation maps the two ManageKey actions that end a
// provider-held key to their lifecycle operation. Every other action returns
// "": generate, rotate and the custody check end nothing.
func managedLifecycleOperation(action signerpb.ManagedKeyAction) string {
	switch action {
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_REVOKE:
		return lifecycleRevoke
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE:
		return lifecycleZeroize
	}
	return ""
}

// authorizeManagedLifecycle refuses a ManageKey revoke or zeroize without a
// token bound to that key, action and operation id (C0518). A provider-held
// key signs only with a content authorization, so it ends only with one too:
// a signer with no authorizer refuses, exactly as SignManagedKey does.
func (s *Server) authorizeManagedLifecycle(ctx context.Context, req *signerpb.ManageKeyRequest) error {
	operation := managedLifecycleOperation(req.GetAction())
	if operation == "" {
		return nil
	}
	if s.authorizer == nil {
		return status.Errorf(codes.FailedPrecondition,
			"managed-key %s has no independent authorizer configured in the signer", operation)
	}
	var token []byte
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if v := md.Get(mdLifecycleAuth); len(v) > 0 {
			token = []byte(v[0])
		}
	}
	defer secret.Wipe(token)
	intent := lifecycleIntent(managedLifecycleHandle(req.GetTenantId(), req.GetProvider(), req.GetKeyId()), operation, req.GetOperationId())
	if len(token) == 0 || !s.authorizer.Verify(intent, token) {
		return status.Errorf(codes.PermissionDenied,
			"managed-key %s requires a lifecycle authorization bound to this key and operation", operation)
	}
	return nil
}
