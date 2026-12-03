// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/tenantseal"
)

// KMIPRuntime is the core-owned lifecycle contract for the licensed KMIP server.
type KMIPRuntime interface {
	Addr() string
	Serve(context.Context, net.Listener) error
	Close()
}

// KMIPFactory is supplied by the tagged EE attach seam. Nil means the raw KMIP
// listener is not mounted, even if config carries a protocols.kmip block.
type KMIPFactory func(KMIPFactoryDeps) (KMIPRuntime, error)

// KMIPClientDirectory is the core's registry of tenant self-service KMIP
// clients (A197): which tenant bound a certificate, and enrollment of a
// certificate with a registration's one-time secret.
type KMIPClientDirectory interface {
	// KMIPClientTenant also returns the registration's ID, which names the
	// client as the owner of the objects it creates (C0136).
	KMIPClientTenant(ctx context.Context, certDER []byte) (tenantID, registrationID string, found bool, err error)
	EnrollKMIPClient(ctx context.Context, clientID string, enrollmentSecret, certDER []byte) (tenantID string, err error)
}

// KMIPFactoryDeps are the core spine dependencies the licensed KMIP runtime
// consumes without importing server internals.
type KMIPFactoryDeps struct {
	StartupContext     context.Context
	TenantServiceCheck tenancy.ServiceCheck
	Protocols          config.Protocols
	ProtocolTenant     string
	Bulkhead           *bulkhead.Set
	Log                *slog.Logger
	EventLog           *events.Log
	// KeyWrapper envelope-seals KMIP object material before immutable state
	// events are appended. The licensed factory fails closed when it is absent.
	KeyWrapper seal.KeyWrapper
	// TenantCrypto gates the complete protocol request and resolves migrated
	// managed-object state through the tenant's independent custody domain.
	TenantCrypto tenantseal.Access
	// Clients resolves and enrolls tenants' registered KMIP clients; the
	// runtime uses it when protocols.kmip.client_registrations is on.
	Clients KMIPClientDirectory
	// ClientCertificateStanding checks platform-issued client leaves against
	// the issuing CA's tenant-scoped revocation ledger before any KMIP use.
	ClientCertificateStanding func(context.Context, string, []byte) error
}

// kmipClientDirectory is the orchestrator as the KMIP runtime's client
// directory, or none.
func kmipClientDirectory(orch *orchestrator.Orchestrator) KMIPClientDirectory {
	if orch == nil {
		return nil
	}
	return orch
}

func (s *Server) configureKMIPSurface(ctx context.Context, d Deps, clients KMIPClientDirectory) error {
	if d.KMIPFactory == nil {
		s.kmip = nil
		return nil
	}
	runtime, err := d.KMIPFactory(KMIPFactoryDeps{
		StartupContext:            ctx,
		TenantServiceCheck:        d.TenantServiceCheck,
		Protocols:                 d.Protocols,
		ProtocolTenant:            d.ProtocolTenant,
		Bulkhead:                  s.bulk,
		Log:                       s.logger,
		EventLog:                  d.Log,
		KeyWrapper:                d.KEK,
		TenantCrypto:              d.TenantCrypto,
		Clients:                   clients,
		ClientCertificateStanding: s.kmipClientCertificateStanding(d),
	})
	if err != nil {
		return fmt.Errorf("server: configure KMIP: %w", err)
	}
	s.kmip = runtime
	return nil
}

func (s *Server) kmipClientCertificateStanding(d Deps) func(context.Context, string, []byte) error {
	issuer := append([]byte(nil), s.caCertDER...)
	return func(ctx context.Context, tenantID string, leafDER []byte) error {
		if len(issuer) == 0 || crypto.VerifyLeafSignedByCA(leafDER, issuer) != nil {
			// An external client CA's revocation status is not in our issuer
			// ledger. The TLS client-CA chain and leaf lifetime still apply.
			return nil
		}
		if d.Store == nil || tenantID == "" {
			return errors.New("server: KMIP platform client certificate has no tenant-scoped standing reader")
		}
		info, err := certinfo.Inspect(leafDER)
		if err != nil {
			return fmt.Errorf("server: inspect KMIP client certificate: %w", err)
		}
		standing, _, err := issuedCertStatus(ctx, d.Store, tenantID, IssuingCAID(), info.SerialNumber)
		if err != nil {
			return fmt.Errorf("server: read KMIP client certificate standing: %w", err)
		}
		if standing != issuedCertGood {
			return errors.New("server: KMIP client certificate is not in good standing at the issuing CA")
		}
		row, err := d.Store.GetCertificateByFingerprint(ctx, tenantID, info.SHA256Fingerprint)
		if err != nil {
			return fmt.Errorf("server: KMIP client certificate is not in the tenant's inventory: %w", err)
		}
		if !strings.EqualFold(row.Serial, info.SerialNumber) || row.Status == "revoked" {
			return errors.New("server: KMIP client certificate inventory does not match the issuer's good serial")
		}
		return nil
	}
}

// KMIPServed reports whether the running server has the KMS-02 KMIP listener
// configured. It is a served-path wiring assertion for tests and startup logs.
func (s *Server) KMIPServed() bool { return s.kmip != nil }

// KMIPAddr returns the configured KMIP listener address, or empty when KMIP is off.
func (s *Server) KMIPAddr() string {
	if s.kmip == nil {
		return ""
	}
	return s.kmip.Addr()
}

// RunKMIP binds and serves the configured KMIP listener until ctx is canceled.
func (s *Server) RunKMIP(ctx context.Context) {
	if s.kmip == nil {
		return
	}
	addr := s.kmip.Addr()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.setKMIPListening(false)
		if s.logger != nil {
			s.logger.Error("KMIP listener failed to bind", slog.String("addr", addr), slog.String("error", err.Error()))
		}
		return
	}
	if err := s.ServeKMIP(ctx, ln); err != nil && s.logger != nil {
		s.logger.Error("KMIP listener stopped with error", slog.String("addr", addr), slog.String("error", err.Error()))
	}
}

// ServeKMIP serves the licensed KMIP runtime on an already-open listener. Tests
// pass an ephemeral listener; production calls RunKMIP so the configured address is
// used.
func (s *Server) ServeKMIP(ctx context.Context, ln net.Listener) error {
	if s.kmip == nil {
		_ = ln.Close()
		return errors.New("server: KMIP is not configured")
	}
	s.setKMIPListening(true)
	defer s.setKMIPListening(false)
	return s.kmip.Serve(ctx, ln)
}

func (s *Server) setKMIPListening(listening bool) {
	s.kmipStateMu.Lock()
	s.kmipListening = listening
	s.kmipStateMu.Unlock()
}
