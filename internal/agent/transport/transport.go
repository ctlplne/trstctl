// SPDX-License-Identifier: BUSL-1.1

// Package transport provides the agent gRPC channel: the control-plane server
// that agents connect to, and the agent-side dialer, both over mutual TLS.
//
// All TLS material — the server and client certificates, the TLS 1.3 / AEAD-only
// configuration, and server-certificate pinning — comes from
// internal/crypto/mtls as opaque gRPC credentials, so this package holds no
// crypto/* imports (AN-3) and there is no plaintext code path.
package transport

import (
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// NewServer builds the agent-facing gRPC server secured by the given mutual-TLS
// credentials. It registers the standard health service — the agent's liveness
// check — and, when svc is non-nil, the agent steady-state service (heartbeat,
// renewal, inventory, and the optional Kubernetes posture report). The server has
// no insecure listener; a nil svc serves only
// health (used by the transport-level tests).
func NewServer(creds credentials.TransportCredentials, svc AgentServiceServer, opts ...grpc.ServerOption) *grpc.Server {
	serverOpts := []grpc.ServerOption{grpc.Creds(creds), grpc.UnaryInterceptor(agentProtocolInterceptor)}
	serverOpts = append(serverOpts, opts...)
	s := grpc.NewServer(serverOpts...)
	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(s, hs)
	if svc != nil {
		RegisterAgentService(s, svc)
	}
	return s
}

// ReconnectBackoff is how soon an agent's connection asks again for a control
// plane that went away. gRPC's own schedule doubles the wait up to two minutes,
// and calls fail until the next try, so an agent stayed away for minutes after
// the control plane was back. The wide jitter keeps a large fleet from asking in
// the same second.
var ReconnectBackoff = backoff.Config{
	BaseDelay:  time.Second,
	Multiplier: 1.6,
	Jitter:     0.5,
	MaxDelay:   30 * time.Second,
}

// Dial connects an agent to the control plane at target over mutual TLS. The
// credentials carry the agent's (rotating) client certificate and the server
// trust/pinning policy.
func Dial(target string, creds credentials.TransportCredentials) (*grpc.ClientConn, error) {
	return grpc.NewClient(target, grpc.WithTransportCredentials(creds),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: ReconnectBackoff, MinConnectTimeout: 10 * time.Second}))
}
