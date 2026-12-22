// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"

	"google.golang.org/grpc/metadata"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// SuperviseWithLiveness is Supervise with its own liveness timing, so a test does
// not wait a minute for a hung child. Test-only.
var SuperviseWithLiveness = supervise

// RawGenerateKeyForTest drives a GenerateKey RPC with a raw algorithm and
// returns the raw gRPC error, so saturation tests can inspect the status code
// (e.g. codes.ResourceExhausted) without the higher-level helpers swallowing it.
// Test-only: it is compiled solely into the package's test binary.
func (c *Client) RawGenerateKeyForTest(ctx context.Context, alg signerpb.Algorithm) (*signerpb.GenerateKeyResponse, error) {
	return c.svc.GenerateKey(ctx, &signerpb.GenerateKeyRequest{Algorithm: alg})
}

// RawSignForTest drives a Sign RPC with a fully-specified request and returns the
// raw gRPC error, so saturation tests can observe codes.ResourceExhausted from
// the served path. Test-only.
func (c *Client) RawSignForTest(ctx context.Context, req *signerpb.SignRequest) (*signerpb.SignResponse, error) {
	return c.svc.Sign(ctx, req)
}

// SetSignGateForTest installs a hook called inside Sign while it holds its
// in-flight bulkhead slot, so a served saturation test can deterministically
// fill the pool. Test-only seam; nil in production.
func (s *Server) SetSignGateForTest(gate func()) { s.signGate = gate }

// InsertPlainKeyForTest holds a key with no custody flags at handle, the shape a
// key that did not come from a succession custody path would have.
func (s *Server) InsertPlainKeyForTest(handle string, alg crypto.Algorithm) (crypto.PublicKey, error) {
	ls, err := s.keyspec.GenerateSigningKeyFromProto(s.keyspec.ProtoFromAlgorithm(alg))
	if err != nil {
		return crypto.PublicKey{}, err
	}
	s.mu.Lock()
	s.keys[handle] = &heldKey{signer: ls}
	s.mu.Unlock()
	return ls.Public(), nil
}

type replayProvider struct {
	inner SignTokenProvider
	tuple crypto.SignIntent
}

func (r replayProvider) Authorize(crypto.SignIntent) ([]byte, error) {
	return r.inner.Authorize(r.tuple)
}

// LifecycleReplayForTest returns a provider that always mints the token for one fixed
// (handle, operation, operation id), whatever the call asks for (C0518).
func LifecycleReplayForTest(inner SignTokenProvider, handle, operation, operationID string) SignTokenProvider {
	return replayProvider{inner: inner, tuple: lifecycleIntent(handle, operation, operationID)}
}

// ManagedLifecycleContextForTest returns a context carrying the lifecycle
// authorization a client attaches to a ManageKey revoke or zeroize (C0518),
// for tests that call the server in process.
func ManagedLifecycleContextForTest(ctx context.Context, authorizer SignTokenProvider, req *signerpb.ManageKeyRequest) (context.Context, error) {
	operation := managedLifecycleOperation(req.GetAction())
	if operation == "" {
		return ctx, nil
	}
	token, err := authorizer.Authorize(lifecycleIntent(managedLifecycleHandle(req.GetTenantId(), req.GetProvider(), req.GetKeyId()), operation, req.GetOperationId()))
	if err != nil {
		return ctx, err
	}
	return metadata.NewIncomingContext(ctx, metadata.Pairs(mdLifecycleAuth, string(token))), nil
}
