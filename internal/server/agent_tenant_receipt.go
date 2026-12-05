// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
)

// maxTenantReceiptCertificatePEM bounds the leaf an agent may send.
const maxTenantReceiptCertificatePEM = 64 << 10

// FetchTenantSignReceipt implements transport.AgentTenantReceiptServiceServer.
// It relays the signer's receipt for a certificate signed with the calling
// agent's tenant's approval. The control plane adds nothing to it: the agent
// verifies the receipt against the approver key its own host pins, so a
// control plane that made one up would only be refused.
func (a *agentService) FetchTenantSignReceipt(ctx context.Context, req *transport.TenantSignReceiptRequest) (*transport.TenantSignReceiptResponse, error) {
	ctx, info, release, err := a.beginPeerWork(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if len(req.CertificatePEM) == 0 || len(req.CertificatePEM) > maxTenantReceiptCertificatePEM {
		return nil, status.Error(codes.InvalidArgument, "one PEM certificate of at most 64 KiB is required")
	}
	if a.tenantSignReceipt == nil {
		return &transport.TenantSignReceiptResponse{}, nil
	}
	digest, err := crypto.CertificateSignedDigest(req.CertificatePEM)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "the certificate does not parse or uses a signature no receipt covers")
	}
	receipt, found, err := a.tenantSignReceipt(ctx, info.TenantID, digest)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "the signer could not be asked for the receipt")
	}
	if !found {
		return &transport.TenantSignReceiptResponse{}, nil
	}
	return &transport.TenantSignReceiptResponse{Receipt: receipt}, nil
}

// FetchTenantSignReceipt shares the agent bulkhead.
func (b *bulkheadedAgentService) FetchTenantSignReceipt(ctx context.Context, req *transport.TenantSignReceiptRequest) (*transport.TenantSignReceiptResponse, error) {
	receipts, ok := b.next.(transport.AgentTenantReceiptServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve tenant sign receipts over the agent channel")
	}
	return runAgentBulkhead(ctx, b.pool, "fetch_tenant_sign_receipt", b.metrics, func(ctx context.Context) (*transport.TenantSignReceiptResponse, error) {
		return receipts.FetchTenantSignReceipt(ctx, req)
	})
}

// tenantSignReceiptLookup asks the signer for a tenant's receipt by digest.
func (s *Server) tenantSignReceiptLookup() func(ctx context.Context, tenantID string, digest []byte) ([]byte, bool, error) {
	if s.signer == nil {
		return nil
	}
	return func(ctx context.Context, tenantID string, digest []byte) ([]byte, bool, error) {
		client := s.signer.Client()
		if client == nil {
			return nil, false, status.Error(codes.Unavailable, "signer unavailable")
		}
		return client.TenantSignReceipt(ctx, tenantID, digest)
	}
}
