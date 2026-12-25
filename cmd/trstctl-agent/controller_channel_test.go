// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/wallclock"
)

// shortLivedChannel is a control plane whose agent certificates end after a few seconds.
type shortLivedChannel struct {
	*blockedJobChannel
	ca   *mtls.CA
	life time.Duration

	mu         sync.Mutex
	heartbeats int
	reporters  map[string]time.Time // certificates that reported posture, and when last
}

func (s *shortLivedChannel) sign(csrDER []byte) ([]byte, error) {
	return s.ca.SignClientCSRWithTenant(csrDER, "tenant-a", []string{mtls.AgentRoleHost}, s.life)
}

func (s *shortLivedChannel) EnrollBootstrap(_ context.Context, _, csrDER []byte) ([]byte, error) {
	return s.sign(csrDER)
}

func (s *shortLivedChannel) EnrollRenewal(_ context.Context, csrDER []byte) ([]byte, error) {
	return s.sign(csrDER)
}

func (s *shortLivedChannel) Heartbeat(context.Context, *transport.HeartbeatRequest) (*transport.HeartbeatResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.heartbeats++
	return &transport.HeartbeatResponse{TenantID: "tenant-a", NextHeartbeatSeconds: 1}, nil
}

func (s *shortLivedChannel) Renew(_ context.Context, req *transport.RenewRequest) (*transport.RenewResponse, error) {
	chain, err := s.sign(req.CSRDER)
	return &transport.RenewResponse{CertChainPEM: chain}, err
}

func (s *shortLivedChannel) ReportKubernetesPosture(ctx context.Context, req *transport.KubernetesPostureRequest) (*transport.KubernetesPostureResponse, error) {
	caller, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no peer")
	}
	info, err := mtls.PeerCertInfoFromAuthInfo(caller.AuthInfo)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reporters[info.Serial] = time.Now()
	return &transport.KubernetesPostureResponse{TenantID: "tenant-a", ReportID: req.ReportID}, nil
}

// connectedController is a controller that enrolled at a control plane whose agent
// certificates last for life.
func connectedController(t *testing.T, life time.Duration) (*shortLivedChannel, *controllerChannel) {
	t.Helper()
	ca, err := mtls.NewCA("controller-channel-ca")
	if err != nil {
		t.Fatal(err)
	}
	creds, err := ca.ServerCredentials([]string{"agent.trstctl.local"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	service := &shortLivedChannel{blockedJobChannel: &blockedJobChannel{}, ca: ca, life: life, reporters: map[string]time.Time{}}
	server := transport.NewServer(creds, service)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	dir := t.TempDir()
	a := agent.New(agent.Config{CommonName: "trstctl-issuer-controller", BootstrapToken: []byte("token"),
		KeyPath: filepath.Join(dir, "agent.key"), CertPath: filepath.Join(dir, "agent.crt"),
		ServerName: "agent.trstctl.local", ServerCAPEM: ca.BundlePEM()}, service)
	if err := a.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	channel := &controllerChannel{agent: a, server: listener.Addr().String()}
	if err := channel.connect(); err != nil {
		t.Fatal(err)
	}
	return service, channel
}

// A suspended node or a laptop with a local cluster: the certificate gets older while the
// timers of the controller stand still.
func TestKubernetesControllerRenewsAfterItsMachineSlept(t *testing.T) {
	_, channel := connectedController(t, 24*time.Hour)
	var slept atomic.Int64
	channel.clock = wallclock.Clock{Look: time.Millisecond, Now: func() time.Time { return time.Now().Add(time.Duration(slept.Load())) }}
	first := channel.agent.CertificateSerial()
	stop := channel.keep(t.Context(), 12*time.Hour)
	defer stop()
	time.Sleep(50 * time.Millisecond)
	if channel.agent.CertificateSerial() != first {
		t.Fatal("the controller renewed a new certificate at once")
	}
	slept.Store(int64(14 * time.Hour))
	for deadline := time.Now().Add(20 * time.Second); channel.agent.CertificateSerial() == first; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the controller did not renew after the machine woke up")
		}
	}
}

// The Kubernetes controller never renewed its one-day certificate. A day after its
// installation the next restart of the control plane ended its cluster's posture reports
// and trust rollouts for good.
func TestKubernetesControllerOutlivesItsCertificate(t *testing.T) {
	service, channel := connectedController(t, 4*time.Second)
	a := channel.agent
	first, ends := a.CertificateSerial(), a.CertificateNotAfter()
	stop := channel.keep(t.Context(), 12*time.Hour)
	defer stop()
	report := func() {
		t.Helper()
		if _, err := channel.client.Load().ReportKubernetesPosture(t.Context(), &transport.KubernetesPostureRequest{ReportID: "report"}); err != nil {
			t.Fatalf("posture report %s after the first certificate's end: %v", time.Since(ends), err)
		}
	}
	report()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(ends.Add(time.Second)) || a.CertificateSerial() == first; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the controller did not renew its certificate")
		}
	}
	report()

	service.mu.Lock()
	defer service.mu.Unlock()
	if last, ok := service.reporters[first]; !ok || last.After(ends) {
		t.Errorf("the first certificate reported last at %s and ended %s", last, ends)
	}
	if len(service.reporters) != 2 {
		t.Errorf("%d certificates reported posture, want the first and its successor", len(service.reporters))
	}
	if service.heartbeats == 0 {
		t.Error("the controller sent no heartbeat, so Agents shows it as never connected")
	}
}
