// SPDX-License-Identifier: BUSL-1.1

// Package agent is the trstctl in-network agent core (F3 base, F15, sprint S5.1):
// it registers with the control plane (one-time bootstrap token or, later,
// attestation), generates its key locally and submits only a CSR so the private
// key never leaves the host, talks mutual TLS with a short-lived client
// certificate that it rotates before expiry, and persists its identity so it
// survives a control-plane restart without re-bootstrapping.
//
// All cryptography routes through the internal/crypto/mtls boundary (AN-3); this
// package orchestrates and holds only opaque identities and credentials.
package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc/credentials"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Enroller is the control-plane enrollment transport: it signs an agent's CSR
// into a client-certificate chain (PEM), either against a one-time bootstrap
// token or — for rotation — against the agent's existing mTLS identity.
type Enroller interface {
	EnrollBootstrap(ctx context.Context, token []byte, csrDER []byte) (certChainPEM []byte, err error)
	EnrollRenewal(ctx context.Context, csrDER []byte) (certChainPEM []byte, err error)
}

// Config configures an agent.
type Config struct {
	CommonName     string // the agent's identity (client-cert subject)
	BootstrapToken []byte // one-time token for initial registration; wiped after bootstrap
	KeyPath        string // where the local private key is persisted (0600)
	CertPath       string // where the issued certificate chain is persisted
	ServerName     string // expected control-plane server name (TLS)
	ServerCAPEM    []byte // CA bundle (PEM) trusted to verify the control plane
	RefreshBefore  time.Duration
	Version        string // agent build version reported on the steady-state heartbeat
}

// Agent is the in-network agent.
type Agent struct {
	cfg      Config
	enroller Enroller

	mu             sync.Mutex
	identity       *mtls.AgentIdentity
	source         *mtls.SwappableSource
	renewMu        sync.Mutex
	pendingRenewal *mtls.AgentIdentity
	pendingCSR     []byte
}

// New constructs an agent with the given config and enrollment transport.
func New(cfg Config, enroller Enroller) *Agent {
	return &Agent{cfg: cfg, enroller: enroller}
}

// Bootstrap brings the agent online: if a persisted identity exists it is
// reloaded (the agent resumes after a restart without re-bootstrapping);
// otherwise the agent generates a local key, submits a CSR with its bootstrap
// token, adopts the issued certificate, and persists it. A persisted identity whose
// certificate has ended gives way to a bootstrap token, if there is one.
func (a *Agent) Bootstrap(ctx context.Context) error {
	if a.cfg.KeyPath != "" && a.cfg.CertPath != "" {
		// What cannot be finished is left alone: the identity below may still load, and
		// if it does not, that error names the files.
		_ = mtls.FinishAgentIdentitySave(a.cfg.CommonName, a.cfg.KeyPath, a.cfg.CertPath)
	}
	if a.persistedIdentityExists() {
		identity, err := mtls.LoadAgentIdentity(a.cfg.CommonName, a.cfg.KeyPath, a.cfg.CertPath)
		if err != nil {
			return fmt.Errorf("agent: reload identity: %w", err)
		}
		usable := time.Now().Before(identity.NotAfter()) && (len(a.cfg.ServerCAPEM) == 0 || identity.IssuedUnder(a.cfg.ServerCAPEM))
		if len(a.cfg.BootstrapToken) == 0 || usable {
			a.setIdentity(identity)
			return nil
		}
	}

	identity, csr, err := a.newRequest()
	if err != nil {
		return err
	}
	defer func() {
		secret.Wipe(a.cfg.BootstrapToken)
		a.cfg.BootstrapToken = nil
	}()
	chain, err := a.enroller.EnrollBootstrap(ctx, a.cfg.BootstrapToken, csr)
	if err != nil {
		return fmt.Errorf("agent: bootstrap enrollment: %w", err)
	}
	if err := identity.UseCertificate(chain); err != nil {
		return err
	}
	// Not before the token was accepted: a renewal may still be open.
	if err := errors.Join(a.persistRequest(identity, csr), a.persist(identity)); err != nil {
		return err
	}
	a.setIdentity(identity)
	return nil
}

// Rotate replaces the agent's certificate with a freshly-keyed one via the
// renewal endpoint and presents it on subsequent handshakes. The new private key
// is again generated locally; only its CSR is transmitted.
func (a *Agent) Rotate(ctx context.Context) error {
	a.renewMu.Lock()
	defer a.renewMu.Unlock()
	identity, csr, err := a.pendingRenewalRequest()
	if err != nil {
		return err
	}
	chain, err := a.enroller.EnrollRenewal(ctx, csr)
	if err != nil {
		return fmt.Errorf("agent: renewal enrollment: %w", err)
	}
	if err := identity.UseCertificate(chain); err != nil {
		return err
	}
	if err := a.persist(identity); err != nil {
		return err
	}
	a.setIdentity(identity)
	a.pendingRenewal = nil
	a.pendingCSR = nil
	return nil
}

// Credentials returns gRPC transport credentials presenting the agent's current
// (and transparently rotated) client certificate and trusting the control plane.
func (a *Agent) Credentials() (credentials.TransportCredentials, error) {
	a.mu.Lock()
	src, identity := a.source, a.identity
	a.mu.Unlock()
	if src == nil {
		return nil, errors.New("agent: not bootstrapped")
	}
	trusted := a.cfg.ServerCAPEM
	if identity != nil {
		trusted = mtls.WithRenewedCAs(trusted, identity.CertificatePEM())
	}
	return mtls.AgentClientCredentials(src, trusted, a.cfg.ServerName, nil)
}

// Roles is what this agent's certificate says it may be asked to do (epic A2):
// host, network relay, or both. The agent reads its own capability off the
// certificate an operator caused to be issued rather than from a startup flag, so
// what it asks the control plane for and what the control plane will hand it come
// from the same place.
// Identity returns the agent's current identity, or nil before enrollment.
//
// It is read under the lock and returned live rather than copied, because the
// caller that needs it — receipt signing (epic A1) — must sign with whatever
// certificate the channel is presenting RIGHT NOW. A renewal swaps the identity
// mid-flight; a caller holding a stale one would sign with a key the server no
// longer verifies against, and the receipt would be refused for what looks like
// a forgery.
func (a *Agent) Identity() *mtls.AgentIdentity {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.identity
}

func (a *Agent) Roles() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.identity == nil {
		return nil
	}
	return a.identity.Roles()
}

// CertificateSerial is the current certificate's serial (hex), for observability.
func (a *Agent) CertificateSerial() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.identity == nil {
		return ""
	}
	return a.identity.Serial()
}

// CertificatePEM is the current certificate chain (PEM), for observability and the
// channel acceptance test (it inspects the renewed leaf).
func (a *Agent) CertificatePEM() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.identity == nil {
		return nil
	}
	return a.identity.CertificatePEM()
}

// CertificateNotAfter is the current certificate's expiry.
func (a *Agent) CertificateNotAfter() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.identity == nil {
		return time.Time{}
	}
	return a.identity.NotAfter()
}

// ChannelClient is the subset of the agent steady-state gRPC channel the agent uses:
// heartbeat its status and renew its certificate. *transport.AgentClient satisfies it;
// it is an interface here so the agent core has no hard dependency on the transport
// package and tests can drive it directly.
type ChannelClient interface {
	Heartbeat(ctx context.Context, req *HeartbeatRequest) (*HeartbeatResponse, error)
	Renew(ctx context.Context, req *RenewRequest) (*RenewResponse, error)
	ReportInventory(ctx context.Context, req *InventoryRequest) (*InventoryResponse, error)
}

// HeartbeatRequest / Response and RenewRequest / Response mirror the transport
// contract so the agent core does not import the transport message types directly. The
// cmd wiring adapts *transport.AgentClient to ChannelClient over these.
type (
	// HeartbeatRequest is the agent's status report.
	HeartbeatRequest struct {
		AgentID    string
		Version    string
		Status     string
		CertSerial string
		Inventory  map[string]int64
	}
	// HeartbeatResponse is the control plane's acknowledgment. RenewCertificate
	// asks for a renewal now: an operator changed the agent's roles (A191).
	// ServerTimeUnixMilli is the control plane's clock, and ClockSkewWarning
	// says this agent's clock is further from it than the warning threshold
	// (A194).
	HeartbeatResponse struct {
		TenantID             string
		NextHeartbeatSeconds int64
		RenewCertificate     bool
		ServerTimeUnixMilli  int64
		ClockSkewWarning     bool
	}
	// RenewRequest carries the agent's rotation CSR (DER).
	RenewRequest struct{ CSRDER []byte }
	// RenewResponse returns the freshly minted chain (PEM).
	RenewResponse struct {
		CertChainPEM []byte
		NotAfterUnix int64
	}
	// InventoryFinding is one metadata-only local credential reference. Values and
	// private key material do not belong here.
	InventoryFinding struct {
		Kind        string
		Ref         string
		Provenance  string
		Fingerprint string
		RiskScore   int
		Metadata    map[string]string
	}
	// InventoryRequest carries one local discovery batch to the control plane.
	InventoryRequest struct {
		FilesystemScope      string
		FilesystemIncomplete bool
		SourceKind           string
		Findings             []InventoryFinding
	}
	// InventoryResponse summarizes the evented discovery run created by the server.
	InventoryResponse struct {
		TenantID string
		RunID    string
		Recorded int
		Rejected int
	}
)

// Heartbeat sends one steady-state beat over the agent channel, reporting the agent's
// version and current certificate serial under its (certificate-derived) tenant. The
// control plane records the agent and returns the next-beat hint.
func (a *Agent) Heartbeat(ctx context.Context, ch ChannelClient, inventory map[string]int64) (*HeartbeatResponse, error) {
	return ch.Heartbeat(ctx, &HeartbeatRequest{
		AgentID:    a.cfg.CommonName,
		Version:    a.cfg.Version,
		Status:     "active",
		CertSerial: a.CertificateSerial(),
		Inventory:  inventory,
	})
}

// ReportInventory sends metadata-only host discovery findings over the steady-state
// channel. The control plane derives tenant scope from the agent certificate; this
// call carries no tenant field.
func (a *Agent) ReportInventory(ctx context.Context, ch ChannelClient, sourceKind string, findings []InventoryFinding) (*InventoryResponse, error) {
	return ch.ReportInventory(ctx, &InventoryRequest{SourceKind: sourceKind, Findings: findings})
}

// RenewOverChannel rotates the agent's certificate over the steady-state gRPC channel
// (rather than the HTTP bootstrap/renewal endpoint): it generates a fresh local key,
// submits only its CSR, adopts the issued chain, and persists it. The new private key
// never leaves the host. It is the steady-state analog of Rotate.
func (a *Agent) RenewOverChannel(ctx context.Context, ch ChannelClient) error {
	a.renewMu.Lock()
	defer a.renewMu.Unlock()
	identity, csr, err := a.pendingRenewalRequest()
	if err != nil {
		return err
	}
	resp, err := ch.Renew(ctx, &RenewRequest{CSRDER: csr})
	if err != nil {
		return fmt.Errorf("agent: channel renewal: %w", err)
	}
	if err := identity.UseCertificate(resp.CertChainPEM); err != nil {
		return err
	}
	if err := a.persist(identity); err != nil {
		return err
	}
	a.setIdentity(identity)
	a.pendingRenewal = nil
	a.pendingCSR = nil
	return nil
}

// pendingRenewalRequest returns one locally generated key and one exact CSR for
// the whole logical renewal, including retries after an ambiguous transport
// failure. CSR signatures can contain randomness even when the underlying key
// and subject are unchanged, so regenerating only the CSR is still a different
// idempotency-bound request. The server's
// idempotency cache is allowed to return the first committed certificate on a
// retry, so changing the CSR between attempts would pair that certificate with
// the wrong private key. The pending key remains local and is discarded only
// after its matching certificate has been verified, persisted, and adopted. It is on
// the disk before the CSR is sent, so a restart changes none of this.
// Caller holds renewMu.
func (a *Agent) pendingRenewalRequest() (*mtls.AgentIdentity, []byte, error) {
	if a.pendingRenewal != nil {
		return a.pendingRenewal, a.pendingCSR, nil
	}
	var identity *mtls.AgentIdentity
	var csr []byte
	if a.cfg.KeyPath != "" && a.cfg.CertPath != "" {
		// One that cannot be read is of no use; a new one replaces it.
		identity, csr, _ = mtls.LoadNextAgentIdentity(a.cfg.CommonName, a.cfg.KeyPath)
	}
	if identity == nil {
		var err error
		if identity, csr, err = a.newRequest(); err != nil {
			return nil, nil, err
		}
		if err := a.persistRequest(identity, csr); err != nil {
			return nil, nil, err
		}
	}
	a.pendingRenewal = identity
	a.pendingCSR = csr
	return identity, csr, nil
}

func (a *Agent) newRequest() (*mtls.AgentIdentity, []byte, error) {
	identity, err := mtls.GenerateAgentKey(a.cfg.CommonName)
	if err != nil {
		return nil, nil, err
	}
	csr, err := identity.CSR()
	return identity, csr, err
}

// persistRequest keeps a key and its CSR on the disk, if the agent has one, until persist
// has put the key and its certificate in place.
func (a *Agent) persistRequest(identity *mtls.AgentIdentity, csr []byte) error {
	if a.cfg.KeyPath == "" || a.cfg.CertPath == "" {
		return nil // in-memory only
	}
	if err := identity.SaveNext(a.cfg.KeyPath, csr); err != nil {
		return fmt.Errorf("agent: %w", err)
	}
	return nil
}

func (a *Agent) setIdentity(identity *mtls.AgentIdentity) {
	a.mu.Lock()
	a.identity = identity
	if a.source == nil {
		a.source = mtls.NewSwappableSource(identity)
	} else {
		a.source.Set(identity)
	}
	a.mu.Unlock()
}

func (a *Agent) persist(identity *mtls.AgentIdentity) error {
	if a.cfg.KeyPath == "" || a.cfg.CertPath == "" {
		return nil // in-memory only
	}
	if err := identity.Save(a.cfg.KeyPath, a.cfg.CertPath); err != nil {
		return fmt.Errorf("agent: persist identity: %w", err)
	}
	return nil
}

func (a *Agent) persistedIdentityExists() bool {
	if a.cfg.KeyPath == "" || a.cfg.CertPath == "" {
		return false
	}
	if _, err := os.Stat(a.cfg.KeyPath); err != nil {
		return false
	}
	if _, err := os.Stat(a.cfg.CertPath); err != nil {
		return false
	}
	return true
}
