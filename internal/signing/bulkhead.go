// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// AN-7 backpressure for the signing service.
//
// The signer is the single most sensitive process (AN-4: "if it is compromised,
// the company is over"), and issuance fails closed when it is unhealthy — so a
// flood of expensive Sign/GenerateKey calls from the (assumed-compromisable)
// control plane must shed load fast rather than drive the signer to CPU/memory
// exhaustion and take issuance platform-wide offline. The design promises a
// bounded in-flight cap and RESOURCE_EXHAUSTED (docs/design/signing-service.md
// §5.4/§5.5); this implements it with a fixed-size semaphore over the expensive
// RPCs, plus a per-RPC deadline. Cheap, non-key-bound RPCs (Health,
// GetPublicKey, DestroyKey) are deliberately NOT gated, so a saturating flood of
// Sign/GenerateKey can never starve a liveness probe.

const (
	// defaultMaxInflight bounds concurrent expensive (key-using) RPCs. Sized for
	// a single signer process: signing and especially RSA-4096 keygen are
	// CPU-bound, so a small bound protects the host while leaving ample headroom
	// for a healthy control plane (which issues serially per request).
	defaultMaxInflight = 32

	// defaultRPCTimeout caps how long any single RPC may run if the caller did
	// not set a shorter deadline. Work past the deadline is abandoned (design
	// §5.4), so a wedged operation cannot hold an in-flight slot forever.
	defaultRPCTimeout = 30 * time.Second
)

// expensiveMethods are the key-using RPCs subject to the in-flight bound. They
// are the only ones that consume real CPU (a signature, or a keygen) and the
// only DoS lever worth gating. Liveness/metadata RPCs stay unbounded. The keys
// come from the generated gRPC stub's FullMethodName constants, which are the
// authoritative dispatch paths the server matches at runtime (so this can never
// silently drift from the registered service name).
var expensiveMethods = map[string]bool{
	signerpb.SignerService_Sign_FullMethodName:         true,
	signerpb.SignerService_SignArtifact_FullMethodName: true,
	signerpb.SignerService_GenerateKey_FullMethodName:  true,
	signerpb.SignerService_GatedIssue_FullMethodName:   true,
	signerpb.SignerService_GatedDestroy_FullMethodName: true,
	// A key import generates or opens a hybrid KEM key and parses a private key.
	signerpb.SignerService_PrepareKeyImportV2_FullMethodName: true,
	signerpb.SignerService_ImportWrappedKeyV2_FullMethodName: true,
	// Hierarchy terminal calls take the shared storage guard and fsync.
	signerpb.SignerService_RevokeKey_FullMethodName:  true,
	signerpb.SignerService_DestroyKey_FullMethodName: true,
	// A successor attestation is one signature with the signer's attestation key.
	signerpb.SignerService_AttestPCASSuccessorKey_FullMethodName: true,
	// A workload-held successor possession proof is one verification and one signature.
	signerpb.SignerService_SignPCASWorkloadHeldSuccessor_FullMethodName: true,
}

// custodyMethods are the tenant KEK custody RPCs. Each is at least one HSM or
// KMS operation and tenant-driven (an ordinary API read can reach them), so
// they get their own bounded pool and a per-binding share inside it; sharing
// the pool above would let one tenant starve Sign/GenerateKey/GatedIssue for
// every tenant.
var custodyMethods = map[string]bool{
	signerpb.SignerService_CreateTenantDomainKEK_FullMethodName: true,
	signerpb.SignerService_OpenTenantDomainKEK_FullMethodName:   true,
	signerpb.SignerService_WrapTenantDataKey_FullMethodName:     true,
	signerpb.SignerService_UnwrapTenantDataKey_FullMethodName:   true,
}

const (
	// defaultMaxCustodyInflight bounds concurrent custody RPCs, separately
	// from defaultMaxInflight.
	defaultMaxCustodyInflight = 16
	// custodyBindingShareDivisor sets one binding's share of the custody pool
	// (a quarter), so at least four tenants must be active to fill it. The
	// binding names the tenant and key domain, and is set by the control plane.
	custodyBindingShareDivisor = 4
)

// custodyLimiter is the custody pool plus a per-binding cap inside it. Like
// limiter it never blocks: a refused call fails fast and the caller retries.
type custodyLimiter struct {
	pool      *limiter
	perBindMx int

	mu    sync.Mutex
	inUse map[string]int
}

func newCustodyLimiter(capacity int) *custodyLimiter {
	pool := newLimiter(capacity)
	share := pool.capacity() / custodyBindingShareDivisor
	if share < 1 {
		share = 1
	}
	return &custodyLimiter{pool: pool, perBindMx: share, inUse: map[string]int{}}
}

// tryAcquire takes a pool slot and one of the binding's shares, or neither.
func (c *custodyLimiter) tryAcquire(binding string) (release func(), ok bool) {
	c.mu.Lock()
	if c.inUse[binding] >= c.perBindMx {
		c.mu.Unlock()
		return nil, false
	}
	if !c.pool.tryAcquire() {
		c.mu.Unlock()
		return nil, false
	}
	c.inUse[binding]++
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		if c.inUse[binding]--; c.inUse[binding] <= 0 {
			delete(c.inUse, binding)
		}
		c.mu.Unlock()
		c.pool.release()
	}, true
}

// limiter is a fixed-capacity, non-blocking concurrency gate. A failed Acquire
// means the signer is at capacity and the caller must back off; it never blocks.
type limiter struct {
	slots chan struct{}
}

func newLimiter(capacity int) *limiter {
	if capacity < 1 {
		capacity = 1
	}
	return &limiter{slots: make(chan struct{}, capacity)}
}

// tryAcquire takes a slot without blocking. It returns false (reject fast) when
// the pool is saturated — this is the AN-7 "full pool rejects fast" contract.
func (l *limiter) tryAcquire() bool {
	select {
	case l.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l *limiter) release() { <-l.slots }

func (l *limiter) capacity() int { return cap(l.slots) }

// inflight reports how many slots are currently held (for tests/metrics).
func (l *limiter) inflight() int { return len(l.slots) }

// bulkheadInterceptor returns a unary server interceptor that bounds concurrent
// expensive RPCs to lim.capacity(); excess calls are rejected immediately with
// codes.ResourceExhausted (never blocking, never queuing unboundedly), and every
// RPC is given a deadline if the caller did not set one.
func bulkheadInterceptor(lim *limiter) grpc.UnaryServerInterceptor {
	return bulkheadInterceptorWithCustody(lim, newCustodyLimiter(defaultMaxCustodyInflight))
}

// bulkheadInterceptorWithCustody is bulkheadInterceptor with an explicit
// custody pool for the tenant KEK RPCs.
func bulkheadInterceptorWithCustody(lim *limiter, custody *custodyLimiter) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		// Bound the RPC's lifetime so an abandoned/wedged call cannot pin a slot.
		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, defaultRPCTimeout)
			defer cancel()
		}

		if custodyMethods[info.FullMethod] {
			var binding string
			if b, ok := req.(interface{ GetBinding() []byte }); ok {
				binding = string(b.GetBinding())
			}
			release, ok := custody.tryAcquire(binding)
			if !ok {
				return nil, status.Errorf(codes.ResourceExhausted,
					"tenant key custody at capacity (%d concurrent, %d per tenant key domain); retry later",
					custody.pool.capacity(), custody.perBindMx)
			}
			defer release()
			return handler(ctx, req)
		}
		if !expensiveMethods[info.FullMethod] {
			return handler(ctx, req)
		}
		if !lim.tryAcquire() {
			method := info.FullMethod
			if i := strings.LastIndex(method, "/"); i >= 0 {
				method = method[i+1:]
			}
			return nil, status.Errorf(codes.ResourceExhausted,
				"signer at capacity (%d concurrent %s in flight); retry later", lim.capacity(), method)
		}
		defer lim.release()
		return handler(ctx, req)
	}
}
