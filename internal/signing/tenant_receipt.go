// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/fsatomic"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// Tenant sign receipts (zero-trust operator mode).
//
// When a tenant's approval lets a signature through, the signer keeps the
// approval and the signing tuple as a receipt. The receipt is public. A host
// that pins the tenant's approver key asks for it with the certificate and
// installs the certificate only if the receipt is that tenant's approval of
// that exact certificate. A certificate signed with the tenant's CA key by
// some other route (a signer whose approver pin was removed, a copied key)
// has no receipt, and such a host refuses it.

// tenantReceiptMemoryCap bounds receipts held by a signer with no keystore.
const tenantReceiptMemoryCap = 1 << 16

// tenantReceipts keeps receipts: in the keystore directory when the signer
// has one, otherwise in bounded memory.
type tenantReceipts struct {
	dir string // "" = memory only

	mu     sync.Mutex
	memory map[string][]byte
}

func newTenantReceipts(store *KeyStore) *tenantReceipts {
	r := &tenantReceipts{memory: map[string][]byte{}}
	if store != nil {
		r.dir = filepath.Join(store.dir, "tenant-receipts")
	}
	return r
}

func (r *tenantReceipts) path(tenantID, key string) string {
	return filepath.Join(r.dir, tenantID, key+".json")
}

// keep stores the receipt for a digest about to be signed for tenantID.
func (r *tenantReceipts) keep(tenantID string, digest, encoded []byte) error {
	key, err := crypto.TenantSignReceiptKey(digest)
	if err != nil {
		return err
	}
	if r.dir == "" {
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.memory) >= tenantReceiptMemoryCap {
			for old := range r.memory {
				delete(r.memory, old)
				break
			}
		}
		r.memory[tenantID+"/"+key] = append([]byte(nil), encoded...)
		return nil
	}
	target := r.path(tenantID, key)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(target), ".receipt-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer func() { _ = os.Remove(tempName) }()
	if _, err := temp.Write(encoded); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempName, target); err != nil {
		return err
	}
	return fsatomic.SyncDirectory(filepath.Dir(target))
}

func (r *tenantReceipts) read(tenantID string, digest []byte) ([]byte, error) {
	key, err := crypto.TenantSignReceiptKey(digest)
	if err != nil {
		return nil, err
	}
	if r.dir == "" {
		r.mu.Lock()
		defer r.mu.Unlock()
		if encoded, ok := r.memory[tenantID+"/"+key]; ok {
			return append([]byte(nil), encoded...), nil
		}
		return nil, os.ErrNotExist
	}
	return os.ReadFile(r.path(tenantID, key)) // #nosec G304 -- tenant is a checked UUID and key is a hex digest (CWE-22)
}

// keepTenantSignReceipt files the receipt before the key signs, so no
// approved signature exists without one.
func (s *Server) keepTenantSignReceipt(tenantID string, req *signerpb.SignRequest, approval []byte) error {
	encoded, err := crypto.NewTenantSignReceipt(intentFor(req), approval).Marshal()
	if err != nil {
		return status.Errorf(codes.Internal, "tenant sign receipt: %v", err)
	}
	if err := s.tenantReceipts().keep(tenantID, req.GetDigest(), encoded); err != nil {
		return status.Errorf(codes.Internal, "keep tenant sign receipt: %v", err)
	}
	return nil
}

func (s *Server) tenantReceipts() *tenantReceipts {
	s.tenantReceiptOnce.Do(func() { s.tenantReceiptStore = newTenantReceipts(s.store) })
	return s.tenantReceiptStore
}

// GetTenantSignReceipt returns the receipt for a digest the signer signed with
// tenant_id's approval.
func (s *Server) GetTenantSignReceipt(_ context.Context, req *signerpb.GetTenantSignReceiptRequest) (*signerpb.GetTenantSignReceiptResponse, error) {
	if !canonicalKeyOwnerTenant(req.GetTenantId()) || len(req.GetDigest()) == 0 || len(req.GetDigest()) > 64 {
		return nil, status.Error(codes.InvalidArgument, "a tenant sign receipt is named by a tenant ID and a digest")
	}
	encoded, err := s.tenantReceipts().read(req.GetTenantId(), req.GetDigest())
	if errors.Is(err, os.ErrNotExist) {
		return nil, status.Error(codes.NotFound, "no tenant sign receipt for this digest")
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read tenant sign receipt: %v", err)
	}
	return &signerpb.GetTenantSignReceiptResponse{Receipt: encoded}, nil
}

// TenantSignReceipt asks the signer for the receipt of the signature it made
// over digest with tenantID's approval. found is false when there is none.
func (c *Client) TenantSignReceipt(ctx context.Context, tenantID string, digest []byte) (receipt []byte, found bool, err error) {
	resp, err := c.svc.GetTenantSignReceipt(ctx, &signerpb.GetTenantSignReceiptRequest{TenantId: tenantID, Digest: digest})
	if status.Code(err) == codes.NotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("tenant sign receipt: %w", err)
	}
	return resp.GetReceipt(), true, nil
}
