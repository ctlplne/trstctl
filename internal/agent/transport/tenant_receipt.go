// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TenantSignReceiptRequest asks for the receipt of the tenant's approval of
// one certificate (zero-trust operator mode). The certificate is public.
type TenantSignReceiptRequest struct {
	// CertificatePEM is the leaf the agent was handed and is about to install.
	CertificatePEM []byte `json:"certificate_pem"`
}

// TenantSignReceiptResponse carries the receipt. The agent trusts nothing in
// it: it verifies the receipt against the approver key its host pins.
type TenantSignReceiptResponse struct {
	// Receipt is empty when the signer kept none for this certificate.
	Receipt []byte `json:"receipt,omitempty"`
}

// AgentTenantReceiptServiceServer is the optional receipt extension of
// AgentService, separate so an older service implementation stays
// source-compatible.
type AgentTenantReceiptServiceServer interface {
	FetchTenantSignReceipt(ctx context.Context, req *TenantSignReceiptRequest) (*TenantSignReceiptResponse, error)
}

const (
	methodFetchTenantSignReceipt     = "FetchTenantSignReceipt"
	fullMethodFetchTenantSignReceipt = "/" + agentServiceName + "/" + methodFetchTenantSignReceipt
)

func fetchTenantSignReceiptHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(TenantSignReceiptRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	receipts, ok := srv.(AgentTenantReceiptServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve tenant sign receipts over the agent channel")
	}
	if interceptor == nil {
		return receipts.FetchTenantSignReceipt(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodFetchTenantSignReceipt}
	handler := func(ctx context.Context, req any) (any, error) {
		return receipts.FetchTenantSignReceipt(ctx, req.(*TenantSignReceiptRequest))
	}
	return interceptor(ctx, in, info, handler)
}

// FetchTenantSignReceipt asks the control plane for the receipt of the
// tenant's approval of certificatePEM.
func (c *AgentClient) FetchTenantSignReceipt(ctx context.Context, certificatePEM []byte) ([]byte, error) {
	out := new(TenantSignReceiptResponse)
	req := &TenantSignReceiptRequest{CertificatePEM: certificatePEM}
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodFetchTenantSignReceipt, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out.Receipt, nil
}
