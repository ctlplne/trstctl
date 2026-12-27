// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
	"trstctl.com/trstctl/internal/succession"
)

// Client is a control-plane client of the signing service over a Unix domain
// socket. UDS is a local channel, so transport security is the socket's
// filesystem permissions plus SO_PEERCRED peer authentication (see peer.go),
// not TLS.
//
// A Client outlives its connection. The control plane binds each signing key
// once (the issuing CA, every private CA, OCSP, SSH, SPIFFE, audit evidence)
// and holds that RemoteSigner for the life of the process, while a supervised
// signer is a new process and connection after every restart. The supervisor
// therefore replaces the connection under one Client, and every key, hook and
// provider bound to it works again as soon as the new signer is ready.
type Client struct {
	conn      atomic.Pointer[grpc.ClientConn] // nil while no signer runs
	svc       signerpb.SignerServiceClient
	admission atomic.Value // admissionHook; scoped to this client
	// rpcObserver, when set, hears each RPC's method and wall time — the
	// signer's own work, its journal fsyncs included (measurement only: the
	// perf harness's per-request breakdown, CI-L37).
	rpcObserver atomic.Pointer[func(method string, d time.Duration)]
	// lifecycle mints the destroy/zeroize/revoke authorization (C0518).
	lifecycle atomic.Pointer[SignTokenProvider]
	// tenantApproval relays a tenant-owned CA key's signatures to the tenant's
	// own approver (zero-trust operator mode).
	tenantApproval atomic.Pointer[TenantApprovalProvider]
	// approvalTenants caches, per key handle, the tenant whose approval the
	// signer says the key needs.
	approvalTenants sync.Map
}

// ObserveRPCs has every later RPC on this connection report its method and wall
// time to observe (nil stops it). It measures and changes nothing.
func (c *Client) ObserveRPCs(observe func(method string, d time.Duration)) {
	if observe == nil {
		c.rpcObserver.Store(nil)
		return
	}
	c.rpcObserver.Store(&observe)
}

// rpcTimer is the innermost interceptor: it times the RPC itself, after
// admission, for an installed observer.
func (c *Client) rpcTimer(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	observe := c.rpcObserver.Load()
	if observe == nil {
		return invoker(ctx, method, req, reply, cc, opts...)
	}
	start := time.Now()
	err := invoker(ctx, method, req, reply, cc, opts...)
	(*observe)(method, time.Since(start))
	return err
}

// signerCallTimeoutNanos bounds every signer RPC that arrives without a
// tighter caller deadline, so a hung or partitioned signer yields a bounded
// structured failure instead of a stuck issuance (OPS-TIMEOUTS-001). The
// server assembly may override it once from validated configuration.
var signerCallTimeoutNanos atomic.Int64

const (
	defaultSignerCallTimeout = 10 * time.Second
	minSignerCallTimeout     = 50 * time.Millisecond
	maxSignerCallTimeout     = 2 * time.Minute
)

// SignerCallTimeout returns the active per-call signer deadline.
func SignerCallTimeout() time.Duration {
	if v := signerCallTimeoutNanos.Load(); v != 0 {
		return time.Duration(v)
	}
	return defaultSignerCallTimeout
}

// SetSignerCallTimeout configures the per-call signer deadline from validated
// operator configuration; out-of-bounds values fail closed to the previous.
func SetSignerCallTimeout(d time.Duration) error {
	if d < minSignerCallTimeout || d > maxSignerCallTimeout {
		return fmt.Errorf("signing: per-call timeout %v outside [%v, %v]", d, minSignerCallTimeout, maxSignerCallTimeout)
	}
	signerCallTimeoutNanos.Store(int64(d))
	return nil
}

// perCallDeadline is a unary interceptor that guarantees every signer RPC has
// a deadline no looser than SignerCallTimeout.
func perCallDeadline(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	limit := SignerCallTimeout()
	call := ctx
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > limit {
		bounded, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		call = bounded
	}
	err := invoker(call, method, req, reply, cc, opts...)
	if status.Code(err) == codes.DeadlineExceeded && ctx.Err() == nil {
		// The limit is this client's, not the caller's: the signer is running
		// but did not answer, which is as unavailable as one that is stopped.
		return fmt.Errorf("%w: no answer within %s: %w", crypto.ErrSignerUnavailable, limit, err)
	}
	return markSignerUnavailable(err)
}

// markSignerUnavailable adds crypto.ErrSignerUnavailable to a call that could
// not reach the signer (gRPC Unavailable: refused, closed or restarting), so a
// handler answers a retryable 503 naming the signer instead of an internal
// error. The gRPC status stays reachable through the wrapped error.
func markSignerUnavailable(err error) error {
	if err != nil && status.Code(err) == codes.Unavailable {
		return fmt.Errorf("%w: %w", crypto.ErrSignerUnavailable, err)
	}
	return err
}

// SetAdmission installs the admission hook every RPC on this signer connection
// passes through. It is deliberately per-client: a process-global hook lets one
// assembled server overwrite another and leaves unrelated clients bound to a
// closed pool after shutdown. Passing nil restores direct admission.
func (c *Client) SetAdmission(admit func(call func() error) error) {
	if c != nil {
		c.admission.Store(admissionHook{admit: admit})
	}
}

// AdmissionInstalled reports whether this connection is bound to an admission
// hook. Assembly tests use it to prove bulkheads.signing binds real RPC work
// without relying on process-global state (AUD-6).
func (c *Client) AdmissionInstalled() bool {
	if c == nil {
		return false
	}
	hook, _ := c.admission.Load().(admissionHook)
	return hook.admit != nil
}

// admissionHook wraps the hook so atomic.Value tolerates a nil function (a bare
// nil func cannot be Stored and a typed nil would not round-trip cleanly).
type admissionHook struct {
	admit func(call func() error) error
}

// readinessProbe marks the supervisor's own check of a signer child it just
// started. It must not wait behind, or be refused by, a pool full of the
// requests that child is being started to serve.
type readinessProbe struct{}

// admissionGate is a unary interceptor that routes this client's signer RPCs
// through its installed admission hook. A saturated pool rejects fast with a
// structured error before the RPC is attempted — backpressure, not queue-and-hope.
func (c *Client) admissionGate(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	hook, _ := c.admission.Load().(admissionHook)
	if hook.admit == nil || ctx.Value(readinessProbe{}) != nil {
		return invoker(ctx, method, req, reply, cc, opts...)
	}
	return hook.admit(func() error {
		return invoker(ctx, method, req, reply, cc, opts...)
	})
}

// newClient returns a client with no connection yet: until one is attached,
// every call answers that the signer is unavailable.
func newClient() *Client {
	client := &Client{}
	client.svc = signerpb.NewSignerServiceClient(channel{client})
	return client
}

// signerReconnect is how soon a connection asks for a signer that went away. gRPC's own
// schedule doubles the wait up to two minutes, which suits a crowded service on another
// network: after an outage of some minutes, requests and readiness then stayed down for
// about a minute although the signer had come back.
var signerReconnect = grpc.ConnectParams{
	Backoff:           backoff.Config{BaseDelay: 200 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 2 * time.Second},
	MinConnectTimeout: 5 * time.Second,
}

// newConn builds a connection whose calls pass through this client's deadline,
// admission and timing. gRPC connects on the first call. The caller attaches
// or closes it.
func (c *Client) newConn(target string, creds credentials.TransportCredentials) (*grpc.ClientConn, error) {
	return grpc.NewClient(target, grpc.WithTransportCredentials(creds), grpc.WithConnectParams(signerReconnect),
		grpc.WithChainUnaryInterceptor(perCallDeadline, c.admissionGate, c.rpcTimer))
}

// attach makes conn the client's connection, or leaves it without one when conn
// is nil, and closes the connection it replaces.
func (c *Client) attach(conn *grpc.ClientConn) error {
	old := c.conn.Swap(conn)
	if old == nil || old == conn {
		return nil
	}
	return old.Close()
}

// channel sends a Client's calls over whichever connection is attached when
// each call starts.
type channel struct{ c *Client }

func (ch channel) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	conn := ch.c.conn.Load()
	if conn == nil {
		return errSignerNotRunning()
	}
	return connectionReplaced(ctx, conn.Invoke(ctx, method, args, reply, opts...))
}

func (ch channel) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	conn := ch.c.conn.Load()
	if conn == nil {
		return nil, errSignerNotRunning()
	}
	stream, err := conn.NewStream(ctx, desc, method, opts...)
	return stream, connectionReplaced(ctx, err)
}

func errSignerNotRunning() error {
	return markSignerUnavailable(status.Error(codes.Unavailable, "the signer is not running"))
}

// connectionReplaced reports a call the client itself canceled as an
// unavailable signer. gRPC cancels a call when its connection is closed, which
// the supervisor does once the signer process has exited; the caller did not
// cancel anything and may retry.
func connectionReplaced(ctx context.Context, err error) error {
	if status.Code(err) == codes.Canceled && ctx.Err() == nil {
		return markSignerUnavailable(status.Error(codes.Unavailable, "the signer stopped before it answered"))
	}
	return err
}

// Dial connects to the signing service listening at socketPath.
func Dial(socketPath string) (*Client, error) {
	return dial("unix://"+socketPath, insecure.NewCredentials())
}

func dial(target string, creds credentials.TransportCredentials) (*Client, error) {
	client := newClient()
	conn, err := client.newConn(target, creds)
	if err != nil {
		return nil, fmt.Errorf("dial signer: %w", err)
	}
	return client, client.attach(conn)
}

// DialMTLS connects to an isolated signer over the cross-node mTLS channel
// (SIGNER-005 / design §3, §5.2): the control plane presents its own client
// certificate (tlsCfg.Cert), verifies the signer against tlsCfg.PeerCA, and PINS
// the signer's key (tlsCfg.PeerPin) — a signer that does not present exactly that
// key, or whose certificate does not chain to PeerCA, is rejected at the TLS
// handshake. serverName is the signer certificate's expected SAN. The channel is
// TLS 1.3, AEAD-only; this is the cross-host alternative to the local UDS Dial.
// addr is host:port. Fails closed on any missing/invalid material.
func DialMTLS(addr string, tlsCfg mtls.SignerPeerConfig, serverName string) (*Client, error) {
	creds, err := mtls.SignerClientCredentials(tlsCfg, serverName)
	if err != nil {
		return nil, fmt.Errorf("signer mTLS credentials: %w", err)
	}
	client, err := dial(addr, creds)
	if err != nil {
		return nil, fmt.Errorf("signer mTLS: %w", err)
	}
	return client, nil
}

// Close closes the underlying connection. Later calls answer that the signer is
// unavailable.
func (c *Client) Close() error { return c.attach(nil) }

// MintSuccessor asks the isolated signer to mint a dual-signed PCAS succession
// record over the authenticated transport (INT-01). The request carries no private
// key material (the predecessor is a handle); the response carries only the
// successor public key and the opaque encoded record. This method makes *Client a
// remote succession minter: it satisfies the control-plane orchestrator's Minter
// interface, so the control-plane process requests successions without ever
// constructing a key backend or holding key material (claims 1/12/49).
func (c *Client) MintSuccessor(ctx context.Context, req MintRequest) (MintResult, error) {
	resp, err := c.svc.MintSuccessor(ctx, mintRequestToProto(req))
	if err != nil {
		return MintResult{}, err
	}
	return mintResultFromProto(resp), nil
}

// MintPairedKEM requests the fixed, signer-local PCAS KEM ceremony. The wire
// carries no digest or private key; the result is a public paired record.
func (c *Client) MintPairedKEM(ctx context.Context, req PairedKEMMintRequest) ([]byte, error) {
	alg := algorithmToProto(req.SigningAlgorithm)
	if alg == signerpb.Algorithm_ALGORITHM_UNSPECIFIED {
		return nil, fmt.Errorf("signing: unsupported paired signer algorithm %q", req.SigningAlgorithm)
	}
	resp, err := c.svc.MintPairedKEM(ctx, &signerpb.MintPairedKEMRequest{
		TenantId: req.TenantID, IdentityId: req.IdentityID, RequestId: req.RequestID,
		PredecessorEpoch: req.PredecessorEpoch, SigningAlgorithm: alg, KemAlgorithm: req.KEMAlgorithm,
		Authorization: req.Authorization,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetEncodedRecord(), nil
}

func (c *Client) PrepareRecoverySuccessor(ctx context.Context, req RecoveryPrepareRequest) ([]byte, error) {
	alg := algorithmToProto(req.Algorithm)
	if alg == signerpb.Algorithm_ALGORITHM_UNSPECIFIED {
		return nil, fmt.Errorf("signing: unsupported recovery successor algorithm %q", req.Algorithm)
	}
	resp, err := c.svc.PrepareRecoverySuccessor(ctx, &signerpb.PrepareRecoverySuccessorRequest{
		TenantId: req.TenantID, IdentityId: req.IdentityID, DeploymentScope: req.DeploymentScope,
		RequestId: req.RequestID, Epoch: req.Epoch, Algorithm: alg,
		EpochHandle: req.EpochHandle,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetEncodedReceipt(), nil
}

func (c *Client) MintRecovery(ctx context.Context, req RecoveryMintRequest) ([]byte, error) {
	resp, err := c.svc.MintRecovery(ctx, &signerpb.MintRecoveryRequest{
		CommitmentFieldsJson: req.CommitmentFieldsJSON, AuthorizationJson: req.AuthorizationJSON,
		TrustRootPublicDer: req.TrustRootPublicDER, HighWaterEpoch: req.HighWaterEpoch,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetEncodedRecord(), nil
}

// SuccessorAttestation is the signer's attestation of one successor key.
type SuccessorAttestation struct {
	Algorithm    crypto.Algorithm
	PublicKeyDER []byte
	Signature    []byte
}

// AttestPCASSuccessorKey asks the isolated signer to attest the successor key it
// holds at succession.TenantKeyHandle(tenantID, identityID, epoch). With an
// algorithm, and no key yet bound at that handle, it attests the workload-held
// successor pending under succession.TenantPendingKeyHandle for that algorithm
// (N0273).
func (c *Client) AttestPCASSuccessorKey(ctx context.Context, tenantID, identityID string, epoch uint64, algorithm crypto.Algorithm) (SuccessorAttestation, error) {
	req := &signerpb.AttestPCASSuccessorKeyRequest{TenantId: tenantID, IdentityId: identityID, SuccessorEpoch: epoch}
	if algorithm != "" {
		req.SuccessorAlgorithm = algorithmToProto(algorithm)
		if req.SuccessorAlgorithm == signerpb.Algorithm_ALGORITHM_UNSPECIFIED {
			return SuccessorAttestation{}, fmt.Errorf("signing: unsupported successor algorithm %q", algorithm)
		}
	}
	resp, err := c.svc.AttestPCASSuccessorKey(ctx, req)
	if err != nil {
		return SuccessorAttestation{}, err
	}
	alg, err := algorithmFromProto(resp.GetAlgorithm())
	if err != nil {
		return SuccessorAttestation{}, err
	}
	return SuccessorAttestation{Algorithm: alg, PublicKeyDER: resp.GetPublicKeyDer(), Signature: resp.GetSignature()}, nil
}

// SignPCASWorkloadHeldSuccessor asks the isolated signer for the successor key's
// possession signature over the workload-held succession commitment built from
// fields. The signer derives the successor handle itself, rebuilds the commitment
// and verifies the predecessor co-signature before it signs; only the signature
// returns.
func (c *Client) SignPCASWorkloadHeldSuccessor(ctx context.Context, fields succession.CommitmentFields, predecessorCoSignature []byte) ([]byte, error) {
	resp, err := c.svc.SignPCASWorkloadHeldSuccessor(ctx, &signerpb.SignPCASWorkloadHeldSuccessorRequest{
		Fields: &signerpb.PCASWorkloadHeldFields{
			DeploymentScope: fields.DeploymentScope, IdentityId: fields.IdentityID, TenantId: fields.TenantID,
			PredecessorEpoch: fields.PredecessorEpoch, Epoch: fields.Epoch,
			PredecessorAlgorithm: string(fields.PredecessorAlg), PredecessorPublicKey: fields.PredecessorPub,
			SuccessorAlgorithm: string(fields.SuccessorAlg), SuccessorPublicKey: fields.SuccessorPub,
			PolicyRef: fields.PolicyRef, HashAlg: fields.HashAlg,
			NotBefore: fields.NotBefore, NotAfter: fields.NotAfter, CommitmentVersion: fields.CommitmentVersion,
		},
		PredecessorCosignature: predecessorCoSignature,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetSignature(), nil
}

// GatedIssue asks the isolated signer to drive a gated agent-credential issuance over the
// authenticated transport (AGID-INT-WIRE). The request carries no private key material --
// the delegation chain / attestation / agent-stack representation are opaque bytes the
// signer's attached issuance gate re-verifies BEFORE any key op (INV-A1); alg is the
// agent-key algorithm to generate INSIDE the signer on approval. The response carries only
// public material: the approval flag, the signed refusal on a refusal, and, on approval,
// the opaque binding material + the issued credential public key + the opaque encoded
// record. This method makes *Client a remote issuance driver: the control-plane process
// requests a chain-bound issuance without ever obtaining private key material -- it can
// request, but cannot forge.
func (c *Client) GatedIssue(ctx context.Context, req IssuancePreconditions, alg crypto.Algorithm) (IssuanceDecision, error) {
	resp, err := c.svc.GatedIssue(ctx, gatedIssueRequestToProto(req, alg))
	if err != nil {
		return IssuanceDecision{}, err
	}
	return issuanceDecisionFromProto(resp), nil
}

// SignArtifact asks the isolated signer to sign an opaque artifact through its
// attached artifact signer. The request carries no private key material; the
// response carries only the public key, algorithm, and signature.
func (c *Client) SignArtifact(ctx context.Context, req ArtifactSignRequest) (ArtifactSignature, error) {
	// A compact signature repeats its body, so a body over half the message
	// limit would not fit in the answer. Send it in frames instead.
	if len(req.Payload) > maxMessageBytes/2 {
		return c.signArtifactStream(ctx, req)
	}
	resp, err := c.svc.SignArtifact(ctx, artifactSignRequestToProto(req))
	if err != nil {
		return ArtifactSignature{}, err
	}
	return artifactSignatureFromProto(resp)
}

// VerifyOperation asks the isolated signer to verify an opaque public operation
// through its attached operation gate. No private key material crosses the
// transport.
func (c *Client) VerifyOperation(ctx context.Context, req OperationRequest) (OperationDecision, error) {
	resp, err := c.svc.VerifyOperation(ctx, operationRequestToProto(req))
	if err != nil {
		return OperationDecision{}, err
	}
	return operationDecisionFromProto(resp), nil
}

// GatedDestroy asks the isolated signer to verify generic public destruction
// evidence inside the signer and destroy the signer-held handle only after the
// attached gate approves. No private key material crosses the transport.
func (c *Client) GatedDestroy(ctx context.Context, req GatedDestroyRequest) (GatedDestroyDecision, error) {
	if len(req.SatisfactionEvidence) > maxMessageBytes/2 {
		return c.gatedDestroyStream(ctx, req)
	}
	resp, err := c.svc.GatedDestroy(ctx, gatedDestroyRequestToProto(req))
	if err != nil {
		return GatedDestroyDecision{}, err
	}
	return gatedDestroyDecisionFromProto(resp), nil
}

// DialReady connects to a signer at socketPath and waits up to timeout for it to
// report SERVING. The control plane uses it to attach to an externally deployed
// signer (R3.2 external mode), rather than supervising a child.
func DialReady(ctx context.Context, socketPath string, timeout time.Duration) (*Client, error) {
	return dialReady(ctx, socketPath, timeout)
}

// DialReadyMTLS dials an isolated signer over mTLS (DialMTLS) and waits up to
// timeout for it to report SERVING. It is the cross-node analog of DialReady:
// the control plane attaches to a separately-hosted signer pod over the
// authenticated, mutually-pinned network channel (SIGNER-005). On timeout (or a
// rejected handshake surfaced by a failing Health) it closes the connection and
// returns an error, so the served binary fails closed when the signer is absent
// or untrusted.
func DialReadyMTLS(ctx context.Context, addr string, tlsCfg mtls.SignerPeerConfig, serverName string, timeout time.Duration) (*Client, error) {
	client, err := DialMTLS(addr, tlsCfg, serverName)
	if err != nil {
		return nil, err
	}
	return waitReady(ctx, client, timeout)
}

// StaticProvider adapts a fixed Client to the control plane's signer-provider
// interface (external-signer mode: the signer is a separately deployed service,
// not a supervised child).
type StaticProvider struct{ C *Client }

// Client returns the wrapped client.
func (p StaticProvider) Client() *Client { return p.C }

// SetAdmission binds this provider's fixed connection to one control-plane
// bulkhead. It mirrors Supervisor.SetAdmission for external-signer mode.
func (p StaticProvider) SetAdmission(admit func(call func() error) error) {
	if p.C != nil {
		p.C.SetAdmission(admit)
	}
}

// Healthy reports whether the signer answers Health with SERVING.
func (c *Client) Healthy(ctx context.Context) bool {
	resp, err := c.svc.Health(ctx, &signerpb.HealthRequest{})
	return err == nil && resp.GetStatus() == signerpb.HealthResponse_STATUS_SERVING
}

// ManagedKeyProviderReadiness reports each workload-identity managed-key
// provider's token exchange state from the signer's Health (A169-L2).
func (c *Client) ManagedKeyProviderReadiness(ctx context.Context) ([]ManagedKeyProviderReadiness, error) {
	resp, err := c.svc.Health(ctx, &signerpb.HealthRequest{})
	if err != nil {
		return nil, err
	}
	out := make([]ManagedKeyProviderReadiness, 0, len(resp.GetManagedKeyProviders()))
	for _, p := range resp.GetManagedKeyProviders() {
		item := ManagedKeyProviderReadiness{Provider: p.GetProvider(), Ready: p.GetReady(), Reason: p.GetReason()}
		if p.GetCheckedUnix() > 0 {
			item.Checked = time.Unix(p.GetCheckedUnix(), 0).UTC()
		}
		out = append(out, item)
	}
	return out, nil
}

// KeyPurpose is the signer-enforceable usage class for a key (SIGNER-002/003),
// re-exported so the control plane can constrain a key at creation and assert a
// purpose when signing without importing the generated proto package.
type KeyPurpose = signerpb.KeyPurpose

// Re-exported KeyPurpose values.
const (
	PurposeUnspecified   = signerpb.KeyPurpose_KEY_PURPOSE_UNSPECIFIED
	PurposeCASign        = signerpb.KeyPurpose_KEY_PURPOSE_CA_SIGN
	PurposeLeafTLS       = signerpb.KeyPurpose_KEY_PURPOSE_LEAF_TLS
	PurposeSSHCert       = signerpb.KeyPurpose_KEY_PURPOSE_SSH_CERT
	PurposeCodeSign      = signerpb.KeyPurpose_KEY_PURPOSE_CODE_SIGN
	PurposeGeneric       = signerpb.KeyPurpose_KEY_PURPOSE_GENERIC
	PurposeACMEAccount   = signerpb.KeyPurpose_KEY_PURPOSE_ACME_ACCOUNT
	PurposeAuditEvidence = signerpb.KeyPurpose_KEY_PURPOSE_AUDIT_EVIDENCE
)

// SignTokenProvider mints the per-request authorization token for a
// dual-control signer handle. In production this should be backed by an
// independent approval authority; tests may use *crypto.SignAuthorizer directly.
type SignTokenProvider interface {
	Authorize(crypto.SignIntent) ([]byte, error)
}

// GenerateKey asks the signer to create an unconstrained key and returns a
// RemoteSigner that signs through it. The private key never leaves the signer.
// Used for ephemeral/test keys; for a purpose-bound key (e.g. the issuing CA)
// use GenerateConstrainedKeyHandle.
func (c *Client) GenerateKey(ctx context.Context, algorithm crypto.Algorithm) (*RemoteSigner, error) {
	return c.GenerateConstrainedKeyHandle(ctx, algorithm, "", nil, PurposeGeneric)
}

// GenerateKeyHandle is GenerateKey with a caller-chosen handle and no usage
// constraints. A stable handle lets a persistent signer hand the same key back
// after a restart, so the issuing CA is not silently rotated (R3.2).
func (c *Client) GenerateKeyHandle(ctx context.Context, algorithm crypto.Algorithm, handle string) (*RemoteSigner, error) {
	return c.GenerateConstrainedKeyHandle(ctx, algorithm, handle, nil, PurposeGeneric)
}

// GenerateConstrainedKeyHandle creates a key bound to an allowed-purpose set
// (SIGNER-002/003) under a caller-chosen handle. When allowedPurposes is
// non-empty the signer refuses any Sign whose asserted purpose is outside the
// set; declaredPurpose is the purpose the returned RemoteSigner asserts on every
// Sign (it must be a member of allowedPurposes when the set is non-empty). An
// empty allowedPurposes creates an unconstrained key (back-compat).
func (c *Client) GenerateConstrainedKeyHandle(ctx context.Context, algorithm crypto.Algorithm, handle string, allowedPurposes []KeyPurpose, declaredPurpose KeyPurpose) (*RemoteSigner, error) {
	resp, err := c.svc.GenerateKey(ctx, &signerpb.GenerateKeyRequest{
		Algorithm:       algorithmToProto(algorithm),
		RequestedId:     handle,
		AllowedPurposes: allowedPurposes,
	})
	if err != nil {
		return nil, err
	}
	return &RemoteSigner{
		client:    c,
		handle:    resp.GetHandle(),
		algorithm: algorithm,
		public:    crypto.PublicKey{Algorithm: algorithm, DER: resp.GetPublicKey()},
		purpose:   declaredPurpose,
	}, nil
}

// GenerateLicensedKeyHandle creates a key for an algorithm whose
// concrete name is owned by another package, such as PQC. The caller supplies the neutral
// signer-protocol slot and the algorithm label to bind onto the returned remote
// signer; core callers should use GenerateConstrainedKeyHandle instead.
func (c *Client) GenerateLicensedKeyHandle(ctx context.Context, protoAlg signerpb.Algorithm, algorithm crypto.Algorithm, handle string, allowedPurposes []KeyPurpose, declaredPurpose KeyPurpose) (*RemoteSigner, error) {
	resp, err := c.svc.GenerateKey(ctx, &signerpb.GenerateKeyRequest{
		Algorithm:       protoAlg,
		RequestedId:     handle,
		AllowedPurposes: allowedPurposes,
	})
	if err != nil {
		return nil, err
	}
	return &RemoteSigner{
		client:    c,
		handle:    resp.GetHandle(),
		algorithm: algorithm,
		public:    crypto.PublicKey{Algorithm: algorithm, DER: resp.GetPublicKey()},
		purpose:   declaredPurpose,
	}, nil
}

// GenerateDualControlKeyHandle creates a DUAL-CONTROL key (RED-003): a key the
// signer refuses to use unless every Sign carries a valid authorization token over
// the exact signing tuple. It is the strongest signer-side bound for crown-jewel
// classes (CA/code-signing) — socket access plus the handle plus the right purpose
// is no longer sufficient to forge, because the on-socket caller also needs the
// out-of-band approver secret. The returned RemoteSigner carries `authorizer` (the
// Authorize side) so it can mint the per-Sign token; in a true dual-control
// deployment the Authorize secret is held by an approval authority and the
// returned signer is bound only after approval. The dual-control opt-in travels as
// GenerateKey metadata; per-Sign authorization tokens travel as SignRequest bytes.
// The signer must have been built with the matching verify-only authorizer or this
// call is refused.
func (c *Client) GenerateDualControlKeyHandle(ctx context.Context, algorithm crypto.Algorithm, handle string, allowedPurposes []KeyPurpose, declaredPurpose KeyPurpose, authorizer SignTokenProvider) (*RemoteSigner, error) {
	mdCtx := metadata.AppendToOutgoingContext(ctx, mdRequireAuth, "1")
	resp, err := c.svc.GenerateKey(mdCtx, &signerpb.GenerateKeyRequest{
		Algorithm:       algorithmToProto(algorithm),
		RequestedId:     handle,
		AllowedPurposes: allowedPurposes,
	})
	if err != nil {
		return nil, err
	}
	return &RemoteSigner{
		client:                c,
		handle:                resp.GetHandle(),
		algorithm:             algorithm,
		public:                crypto.PublicKey{Algorithm: algorithm, DER: resp.GetPublicKey()},
		purpose:               declaredPurpose,
		requiresAuthorization: true,
		authorizer:            authorizer,
	}, nil
}

// GenerateOwnedDualControlCAKeyHandle seals the tenant and CA key class at
// creation. The owner is immutable: a different tenant cannot later import
// this handle through the checked GetPublicKey path, even after a restart.
func (c *Client) GenerateOwnedDualControlCAKeyHandle(ctx context.Context, tenantID string, algorithm crypto.Algorithm, handle string, authorizer SignTokenProvider) (*RemoteSigner, error) {
	if !canonicalKeyOwnerTenant(tenantID) {
		return nil, errInvalidKeyOwnership
	}
	ctx = metadata.AppendToOutgoingContext(ctx, mdKeyOwnerTenant, tenantID, mdKeyClass, KeyClassTenantCA)
	return c.GenerateDualControlKeyHandle(ctx, algorithm, handle, []KeyPurpose{PurposeCASign}, PurposeCASign, authorizer)
}

// SignerForOwnedDualControlCAHandle asks the signer to check its sealed owner
// and key class before returning the public half used by an import ceremony.
func (c *Client) SignerForOwnedDualControlCAHandle(ctx context.Context, tenantID, handle string, authorizer SignTokenProvider) (*RemoteSigner, error) {
	if !canonicalKeyOwnerTenant(tenantID) {
		return nil, errInvalidKeyOwnership
	}
	ctx = metadata.AppendToOutgoingContext(ctx, mdKeyOwnerTenant, tenantID, mdKeyClass, KeyClassTenantCA)
	return c.SignerForDualControlHandle(ctx, handle, PurposeCASign, authorizer)
}

// SignerForDualControlHandle binds a RemoteSigner to an already-held dual-control
// key and supplies the authorizer that mints the per-Sign token. It is the restart
// / multi-replica analog of GenerateDualControlKeyHandle: the key already exists
// (persisted, requireAuth sealed in), and the approval authority supplies the
// Authorize secret so the bound signer can produce valid tokens.
func (c *Client) SignerForDualControlHandle(ctx context.Context, handle string, declaredPurpose KeyPurpose, authorizer SignTokenProvider) (*RemoteSigner, error) {
	rs, err := c.SignerForHandleWithPurpose(ctx, handle, declaredPurpose)
	if err != nil {
		return nil, err
	}
	rs.authorizer = authorizer
	return rs, nil
}

// SignerForHandle binds a RemoteSigner to a key the signer already holds (e.g. a
// persisted CA key after a restart). It does not create a key; it errors if the
// handle is unknown. The signer asserts PurposeGeneric; use
// SignerForHandleWithPurpose for a purpose-bound persisted key.
func (c *Client) SignerForHandle(ctx context.Context, handle string) (*RemoteSigner, error) {
	return c.SignerForHandleWithPurpose(ctx, handle, PurposeGeneric)
}

// SignerForHandleWithPurpose binds a RemoteSigner to a persisted key and sets the
// purpose it asserts on every Sign. The caller knows the key's role (e.g. a
// reloaded issuing-CA key signs with PurposeCASign), so the signer's persisted
// constraint is satisfied across a restart.
func (c *Client) SignerForHandleWithPurpose(ctx context.Context, handle string, declaredPurpose KeyPurpose) (*RemoteSigner, error) {
	resp, err := c.svc.GetPublicKey(ctx, &signerpb.GetPublicKeyRequest{Handle: &signerpb.KeyHandle{Id: handle}})
	if err != nil {
		return nil, err
	}
	alg, err := algorithmFromProto(resp.GetAlgorithm())
	if err != nil {
		return nil, err
	}
	return &RemoteSigner{
		client:                c,
		handle:                &signerpb.KeyHandle{Id: handle},
		algorithm:             alg,
		public:                crypto.PublicKey{Algorithm: alg, DER: resp.GetPublicKey()},
		purpose:               declaredPurpose,
		requiresAuthorization: resp.GetRequiresAuthorization(),
	}, nil
}

// RevokeKey asks the signer to revoke handle administratively (A128). It returns
// the revocation that holds, which is the first one for the handle, and the
// revoked key's PKIX public key.
func (c *Client) RevokeKey(ctx context.Context, handle, operationID, reason string) (KeyRevocation, []byte, error) {
	ctx, err := c.withLifecycleToken(ctx, handle, lifecycleRevoke, operationID)
	if err != nil {
		return KeyRevocation{}, nil, err
	}
	resp, err := c.svc.RevokeKey(ctx, &signerpb.RevokeKeyRequest{
		Handle: &signerpb.KeyHandle{Id: handle}, OperationId: operationID, Reason: reason,
	})
	if err != nil {
		return KeyRevocation{}, nil, err
	}
	return KeyRevocation{OperationID: resp.GetOperationId(), Reason: resp.GetReason(), RevokedAt: resp.GetRevokedAtUnix()},
		resp.GetPublicKey(), nil
}

// KeyRevoked reads whether the signer holds handle as revoked: the signer's own
// answer, independent of any control-plane record.
func (c *Client) KeyRevoked(ctx context.Context, handle string) (bool, error) {
	resp, err := c.svc.GetPublicKey(ctx, &signerpb.GetPublicKeyRequest{Handle: &signerpb.KeyHandle{Id: handle}})
	if err != nil {
		return false, err
	}
	return resp.GetRevoked(), nil
}

// KeyImport is one sealed private key for the signer to take into custody
// (A128): sealed on the operator's machine to the operation's import key.
type KeyImport struct {
	Policy    crypto.KeyImportPolicy
	SealedKey []byte
}

// PrepareKeyImport asks the signer for an operation's one-time import key and
// returns the signed offer for verification on the operator's machine.
func (c *Client) PrepareKeyImport(ctx context.Context, policy crypto.KeyImportPolicy) (crypto.AuthenticatedKeyImportOffer, error) {
	if err := policy.Validate(); err != nil {
		return crypto.AuthenticatedKeyImportOffer{}, err
	}
	resp, err := c.svc.PrepareKeyImportV2(ctx, &signerpb.PrepareKeyImportV2Request{
		Version: crypto.KeyImportOfferVersion, Policy: keyImportPolicyProto(policy),
	})
	if err != nil {
		return crypto.AuthenticatedKeyImportOffer{}, err
	}
	offer := crypto.AuthenticatedKeyImportOffer{
		KeyImportPolicy: keyImportPolicyFromProto(resp.GetPolicy()), Version: resp.GetVersion(), Suite: resp.GetSuite(),
		PublicKey: resp.GetPublicKey(), IssuedAt: resp.GetIssuedAtUnix(), ExpiresAt: resp.GetExpiresAtUnix(),
		SignerPublicKey: resp.GetSignerPublicKey(), Signature: resp.GetSignature(),
	}
	if !offer.Equal(policy) || len(offer.Signature) == 0 {
		return crypto.AuthenticatedKeyImportOffer{}, errors.New("signing: signer returned an incomplete or mismatched CA import offer")
	}
	if _, err := offer.HPKEInfo(); err != nil {
		return crypto.AuthenticatedKeyImportOffer{}, err
	}
	return offer, nil
}

// ImportDualControlKey has the signer open a sealed private key and keep it as
// a dual-control key bound to its allowed purposes, and returns a RemoteSigner
// for it that asserts declaredPurpose and signs through authorizer.
func (c *Client) ImportDualControlKey(ctx context.Context, in KeyImport, declaredPurpose KeyPurpose, authorizer SignTokenProvider) (*RemoteSigner, error) {
	if err := in.Policy.Validate(); err != nil {
		return nil, err
	}
	resp, err := c.svc.ImportWrappedKeyV2(ctx, &signerpb.ImportWrappedKeyV2Request{
		Version: crypto.KeyImportOfferVersion, Policy: keyImportPolicyProto(in.Policy), SealedKey: in.SealedKey,
	})
	if err != nil {
		return nil, err
	}
	if resp.GetHandle().GetId() != in.Policy.Handle || !bytes.Equal(resp.GetPublicKey(), in.Policy.ExpectedPublicKey) {
		return nil, errors.New("signing: installed CA key does not match the authenticated import policy")
	}
	alg, err := algorithmFromProto(resp.GetAlgorithm())
	if err != nil {
		return nil, err
	}
	return &RemoteSigner{
		client:                c,
		handle:                resp.GetHandle(),
		algorithm:             alg,
		public:                crypto.PublicKey{Algorithm: alg, DER: resp.GetPublicKey()},
		purpose:               declaredPurpose,
		requiresAuthorization: true,
		authorizer:            authorizer,
	}, nil
}

// RemoteSigner is a crypto.DigestSigner backed by a key held inside the signer.
// It carries the usage purpose it asserts on every Sign (SIGNER-002/003); the
// signer enforces that purpose against the key's allowed set.
type RemoteSigner struct {
	client    *Client
	handle    *signerpb.KeyHandle
	algorithm crypto.Algorithm
	public    crypto.PublicKey
	purpose   KeyPurpose
	// The signer reports this from the sealed key constraint on readback. It is
	// informational only: Sign still enforces authorization independently.
	requiresAuthorization bool
	// authorizer, when non-nil, mints the dual-control authorization token attached
	// to every Sign (RED-003). It is set only for a dual-control key; production
	// must source it from an independent approval authority, not from the digest
	// choosing control-plane process.
	authorizer SignTokenProvider
}

// Public returns the key's public key.
func (r *RemoteSigner) Public() crypto.PublicKey { return r.public }

// Algorithm reports the key's algorithm.
func (r *RemoteSigner) Algorithm() crypto.Algorithm { return r.algorithm }

// Purpose reports the usage class this signer asserts on every Sign.
func (r *RemoteSigner) Purpose() KeyPurpose { return r.purpose }

// RequiresAuthorization reports whether the held key needs an approval token
// for each Sign. A direct-sign workflow can refuse it before accepting work.
func (r *RemoteSigner) RequiresAuthorization() bool { return r.requiresAuthorization }

// SignDigest signs digest by calling the signer's Sign RPC over the UDS. It
// asserts the signer's bound purpose; if the key is purpose-constrained and the
// purpose is not permitted, the signer refuses with FailedPrecondition.
func (r *RemoteSigner) SignDigest(digest []byte, opts crypto.SignOptions) ([]byte, error) {
	return r.signDigest(crypto.SignApproval{}, nil, digest, opts)
}

// SignDigestOfMessage signs digest and shows message, the content the digest
// was taken over, to the key's approval authority (crypto.MessageDigestSigner).
func (r *RemoteSigner) SignDigestOfMessage(message, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	return r.signDigest(crypto.SignApproval{}, message, digest, opts)
}

// SignDigestOfMessageWithApproval also names the tenant, principal and
// operation for the key's approval authority (crypto.ApprovalDigestSigner). A
// non-empty OperationID makes the signature durable, as SignDigestForOperation.
func (r *RemoteSigner) SignDigestOfMessageWithApproval(approval crypto.SignApproval, message, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	return r.signDigest(approval, message, digest, opts)
}

// SignDigestOfMessageForOperation is SignDigestForOperation with the content
// the digest was taken over, for the key's approval authority.
func (r *RemoteSigner) SignDigestOfMessageForOperation(operationID string, message, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	if operationID == "" {
		return nil, fmt.Errorf("signing: operation id is required for durable signing")
	}
	return r.signDigest(crypto.SignApproval{OperationID: operationID}, message, digest, opts)
}

// SignDigestForOperation asks the persistent signer to journal the exact result
// under operationID before returning it. A redelivered durable outbox command
// therefore receives byte-identical ECDSA/RSA output; reusing operationID for a
// different tuple is rejected inside the isolated signer.
func (r *RemoteSigner) SignDigestForOperation(operationID string, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	if operationID == "" {
		return nil, fmt.Errorf("signing: operation id is required for durable signing")
	}
	return r.signDigest(crypto.SignApproval{OperationID: operationID}, nil, digest, opts)
}

func (r *RemoteSigner) signDigest(approval crypto.SignApproval, message, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	operationID := approval.OperationID
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req := &signerpb.SignRequest{
		Handle:      r.handle,
		Digest:      digest,
		Hash:        hashToProto(opts.Hash),
		RsaPadding:  paddingToProto(opts.RSAPadding),
		Purpose:     r.purpose,
		OperationId: operationID,
	}
	// For a dual-control key, mint and attach the authorization token over the exact
	// signing tuple as byte-native request material (RED-003). The token commits to
	// this digest, so the signer will only sign this specific object. The tuple is
	// derived from the SAME wire values the request carries (round-tripped through
	// the proto mapping) so the client's minted intent and the server's verified
	// intent are byte-equal even when opts left a field at its zero value (e.g.
	// empty RSAPadding -> PKCS1v15).
	if r.authorizer != nil {
		// The approver also gets the content the digest covers, when the caller
		// had it, so it can decide on what is being signed (M0012).
		intent := intentFor(req).WithMessage(message)
		intent.Approval = approval
		token, err := r.authorizer.Authorize(intent)
		if err != nil {
			return nil, fmt.Errorf("mint sign authorization: %w", err)
		}
		defer secret.Wipe(token)
		req.AuthorizationToken = token
	}
	// A tenant-owned CA key may also need the tenant's own approval of this
	// exact object (zero-trust operator mode). Only dual-control keys can be
	// tenant-owned, so other keys skip the lookup.
	if r.requiresAuthorization {
		intent := intentFor(req).WithMessage(message)
		intent.Approval = approval
		var err error
		if ctx, err = r.client.withTenantApproval(ctx, r.handle.GetId(), intent); err != nil {
			return nil, err
		}
	}
	resp, err := r.client.svc.Sign(ctx, req)
	if err != nil {
		return nil, err
	}
	return resp.GetSignature(), nil
}

// Destroy asks the signer to zeroize and forget the key.
func (r *RemoteSigner) Destroy(ctx context.Context) error {
	ctx, err := r.client.withLifecycleToken(ctx, r.handle.GetId(), lifecycleDestroy, "")
	if err != nil {
		return err
	}
	_, err = r.client.svc.DestroyKey(ctx, &signerpb.DestroyKeyRequest{Handle: r.handle})
	return err
}
