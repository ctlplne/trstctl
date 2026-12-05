// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// Tenant sign approval (zero-trust operator mode).
//
// A tenant whose control plane is run by someone else can keep the last word
// on what its CA signs. The tenant holds an approver private key on its own
// side. This signer pins the matching public key from a file on the signer
// host, and from then on a key sealed to that tenant signs only when the
// request carries a fresh, single-use approval made by that key over the exact
// object. The control plane and its dual-control authorizer can ask; they
// cannot approve.

// mdTenantApproval carries the approval beside the Sign request (the wire
// proto stays frozen). The "-bin" suffix makes gRPC carry raw bytes.
const mdTenantApproval = "trstctl-tenant-approval-bin"

// mdApprovalTenant is the GetPublicKey response header that names the tenant
// whose approval a key needs. Absent for every other key.
const mdApprovalTenant = "trstctl-approval-tenant"

// approvalTenantRecheck is how long the client trusts "this key needs no
// tenant approval" before asking the signer again. An approver pinned after
// the control plane started is picked up within this time.
const approvalTenantRecheck = time.Minute

// tenantApprovalNonceCap bounds the single-use memory. An approval lives at
// most crypto.TenantSignApprovalMaxLifetime, so this is the number of approved
// signatures one signer serves inside that window. When it is full the signer
// refuses instead of forgetting a nonce it has already honored.
const tenantApprovalNonceCap = 1 << 16

// TenantApprovers maps a tenant ID to the approver public keys pinned for it.
type TenantApprovers map[string][]crypto.PublicKey

// LoadTenantApprovers reads a signer-local directory of "<tenant-id>.pem"
// files, each holding the ECDSA public keys that may approve signatures for
// that tenant. Any other entry is an error: a mistyped file name would
// otherwise leave a tenant unprotected with no sign of it.
func LoadTenantApprovers(dir string) (TenantApprovers, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("signing: read tenant approver directory: %w", err)
	}
	out := TenantApprovers{}
	for _, entry := range entries {
		name := entry.Name()
		tenantID, isPEM := strings.CutSuffix(name, ".pem")
		if entry.IsDir() || !isPEM || !canonicalKeyOwnerTenant(tenantID) {
			return nil, fmt.Errorf("signing: tenant approver directory entry %q is not a \"<tenant-id>.pem\" file", name)
		}
		pemBytes, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- operator-configured signer-local directory (CWE-22)
		if err != nil {
			return nil, fmt.Errorf("signing: read tenant approver file %q: %w", name, err)
		}
		keys, err := crypto.ParseTenantSignApprovers(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("signing: tenant approver file %q: %w", name, err)
		}
		out[tenantID] = keys
	}
	return out, nil
}

// WithTenantApprovers pins the approver keys. A key sealed to a tenant in the
// set refuses every signature that does not carry that tenant's approval.
func WithTenantApprovers(approvers TenantApprovers) ServerOption {
	return func(s *Server) {
		if len(approvers) == 0 {
			return
		}
		s.tenantApprovers = approvers
		s.tenantApprovalSeen = &tenantApprovalNonces{seen: map[[16]byte]int64{}, limit: tenantApprovalNonceCap}
	}
}

// tenantApprovalNonces remembers each honored approval until it expires.
type tenantApprovalNonces struct {
	mu    sync.Mutex
	seen  map[[16]byte]int64
	limit int
}

var errTenantApprovalMemoryFull = errors.New("signing: too many tenant approvals are outstanding")

// use records nonce, valid until notAfter. It reports false for a nonce that
// was already used.
func (n *tenantApprovalNonces) use(nonce []byte, notAfter, now time.Time) (bool, error) {
	var key [16]byte
	if len(nonce) != len(key) {
		return false, nil
	}
	copy(key[:], nonce)
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, used := n.seen[key]; used {
		return false, nil
	}
	if len(n.seen) >= n.limit {
		for k, expiry := range n.seen {
			if expiry <= now.Unix() {
				delete(n.seen, k)
			}
		}
		if len(n.seen) >= n.limit {
			return false, errTenantApprovalMemoryFull
		}
	}
	n.seen[key] = notAfter.Unix()
	return true, nil
}

// tenantApprovalBound reports whether a key signs only with its tenant's
// approval: it is sealed to a tenant this signer holds approver keys for.
func (s *Server) tenantApprovalBound(kc keyConstraints) bool {
	return kc.ownerTenantID != "" && len(s.tenantApprovers[kc.ownerTenantID]) != 0
}

// enforceTenantApproval is called by Sign for a tenant-approval-bound key,
// after the dual-control check. Both must pass. It returns the approval it
// honored, which becomes the signature's receipt.
func (s *Server) enforceTenantApproval(ctx context.Context, tenantID string, req *signerpb.SignRequest) ([]byte, error) {
	var approval []byte
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		values := md.Get(mdTenantApproval)
		if len(values) > 1 {
			return nil, status.Error(codes.InvalidArgument, "more than one tenant approval was presented")
		}
		if len(values) == 1 {
			approval = []byte(values[0])
		}
	}
	if len(approval) == 0 {
		return nil, status.Error(codes.PermissionDenied,
			"this key signs only with its tenant's approval; none was presented")
	}
	now := time.Now()
	nonce, notAfter, err := crypto.VerifyTenantSignApproval(s.tenantApprovers[tenantID], tenantID, intentFor(req), approval, now)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied,
			"the tenant approval is not valid for this signing request")
	}
	fresh, err := s.tenantApprovalSeen.use(nonce, notAfter, now)
	if err != nil {
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	}
	if !fresh {
		return nil, status.Error(codes.PermissionDenied, "the tenant approval was already used")
	}
	return approval, nil
}

// lookupSigningInside is lookupSigning for a signature the signer makes
// outside the Sign RPC (an attached extension, a succession step). Those
// paths carry no tenant approval, so a tenant-approval-bound key refuses them.
func (s *Server) lookupSigningInside(h *signerpb.KeyHandle) (*heldKey, error) {
	held, err := s.lookupSigning(h)
	if err != nil {
		return nil, err
	}
	if s.tenantApprovalBound(held.constraints) {
		return nil, status.Error(codes.PermissionDenied,
			"this key signs only with its tenant's approval, through the Sign RPC")
	}
	return held, nil
}

// TenantApprovalProvider obtains the tenant's approval for one signature. In
// production it relays the request to an approver the tenant runs; the
// control plane never holds the approver key. A nil approval with a nil error
// means the tenant has no approver, and the request goes out without one.
type TenantApprovalProvider interface {
	ApproveTenantSign(tenantID string, intent crypto.SignIntent) ([]byte, error)
}

// SetTenantApprovalProvider installs the provider used for every signature by
// a tenant-owned CA key reached through this client.
func (c *Client) SetTenantApprovalProvider(p TenantApprovalProvider) {
	if p == nil {
		c.tenantApproval.Store(nil)
		return
	}
	c.tenantApproval.Store(&p)
}

// approvalTenant asks the signer which tenant's approval handle needs, if any.
func (c *Client) approvalTenant(ctx context.Context, handle string) (string, error) {
	if cached, ok := c.approvalTenants.Load(handle); ok {
		entry := cached.(approvalTenantEntry)
		if entry.tenantID != "" || time.Since(entry.checked) < approvalTenantRecheck {
			return entry.tenantID, nil
		}
	}
	var header metadata.MD
	if _, err := c.svc.GetPublicKey(ctx, &signerpb.GetPublicKeyRequest{Handle: &signerpb.KeyHandle{Id: handle}}, grpc.Header(&header)); err != nil {
		return "", err
	}
	tenantID := ""
	if values := header.Get(mdApprovalTenant); len(values) == 1 && canonicalKeyOwnerTenant(values[0]) {
		tenantID = values[0]
	}
	c.approvalTenants.Store(handle, approvalTenantEntry{tenantID: tenantID, checked: time.Now()})
	return tenantID, nil
}

type approvalTenantEntry struct {
	tenantID string
	checked  time.Time
}

// withTenantApproval attaches the tenant's approval for intent to ctx, when
// the key behind handle needs one and a provider is installed.
func (c *Client) withTenantApproval(ctx context.Context, handle string, intent crypto.SignIntent) (context.Context, error) {
	p := c.tenantApproval.Load()
	if p == nil {
		return ctx, nil
	}
	tenantID, err := c.approvalTenant(ctx, handle)
	if err != nil {
		return ctx, fmt.Errorf("tenant sign approval: %w", err)
	}
	if tenantID == "" {
		return ctx, nil
	}
	approval, err := (*p).ApproveTenantSign(tenantID, intent)
	if err != nil {
		return ctx, fmt.Errorf("tenant sign approval: %w", err)
	}
	if len(approval) == 0 {
		return ctx, nil
	}
	return metadata.AppendToOutgoingContext(ctx, mdTenantApproval, string(approval)), nil
}
