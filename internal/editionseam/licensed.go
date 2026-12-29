// SPDX-License-Identifier: BUSL-1.1

package editionseam

import (
	"context"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/spiffe"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/tenantseal"
	"trstctl.com/trstctl/internal/transit"
)

type LicensedLeafSigner func(caCertDER []byte, caSigner crypto.DigestSigner, csrDER []byte, ttl time.Duration, prof crypto.LeafProfile) ([]byte, error)

// PreparedSubjectLeafSigner verifies the requested subject proofs and signs
// the retained public template through the supplied CA signer. Core runtime
// attachment supplies this for PQC; it grants no private-key custody capability.
type PreparedSubjectLeafSigner func(caCertDER []byte, caSigner crypto.DigestSigner, csrDER []byte, ttl time.Duration, prof crypto.LeafProfile, prepared crypto.LeafPreparation) (crypto.IssuedLeaf, error)

type LicensedCSRInspector func(csrDER []byte, classical crypto.CSRInfo) (useLicensedSigner bool, err error)

// LicensedCSRParser verifies and describes a subject algorithm the core Go
// toolchain cannot inspect yet. recognized=false means the request is not owned
// by this parser; recognized=true with an error is a fail-closed malformed
// request. The attach seam supplies the parser.
type LicensedCSRParser func(csrDER []byte) (info crypto.CSRInfo, recognized bool, err error)

// LicensedSPIFFESVIDFactory attaches an additional X509-SVID key/certificate
// issuer after the server provisions its signer-backed CA. Nil keeps the core
// Workload API's single-key response.
type LicensedSPIFFESVIDFactory func(caCertDER []byte, caSigner crypto.DigestSigner, status crypto.RevocationPointers) (spiffe.AdditionalX509SVIDIssuer, error)

// The Licensed* seams carry licensed features, and free ones such as PCAS, AGID,
// XREC, VDEC and PQC that attach in every build.
type LicensedAPIOptionsFactory func(LicensedAPIOptionsDeps) ([]api.Option, error)

type LicensedOutboxFactory func(LicensedOutboxDeps) (LicensedOutboxHandler, error)

type LicensedAPIOptionsDeps struct {
	Store          *store.Store
	Log            *events.Log
	Outbox         *orchestrator.Outbox
	Projector      *projections.Projector
	DefaultProfile string
	// RequiredApprovals is how many people the installation asks for beside the requester.
	RequiredApprovals   int
	TLSPostureDeployer  connector.TLSPostureDeployer
	OutboxIntegrityKey  seal.KeyWrapper
	TenantCrypto        tenantseal.Access
	SignerKeyStoreDir   string
	AGIDEvidenceCustody *signing.Client
	AGIDRootAnchors     AgentRootAnchorProvisioner
	AGIDAttestors       AgentAttestorProvisioner
	AGIDIssuingCA       AgentIssuingCAReader
	KEMCustody          KEMCustody
	PCASLeafIssuer      PCASLeafIssuer
	// ArtifactSigner signs a document with the audit evidence key; nil when the
	// deployment has none. PrivateEgressCeiling is the operator's bound on the
	// private addresses a tenant may ask the control plane to reach.
	ArtifactSigner       api.PQCCampaignClosureSigner
	PrivateEgressCeiling []string
	// PAMRecordings reads and holds the broker's session recordings.
	// RegulatedGovernance refuses every act by one person alone.
	PAMRecordings       PAMCaseRecordings
	RegulatedGovernance bool
}

// AgentRootAnchorProvisioner writes and reads only public tenant-bound trust
// material through the authenticated signer channel. The control plane cannot
// infer signer state from its own filesystem, which may be a different volume.
type AgentRootAnchorProvisioner interface {
	ProvisionAgentRootAnchor(context.Context, string, string, []byte, string) error
	ReadAgentRootAnchor(context.Context, string, string) ([]byte, string, error)
}

// AgentAttestorProvisioner writes and reads a tenant's public attestor keys, each
// bound to one attestation method, through the authenticated signer channel.
type AgentAttestorProvisioner interface {
	ProvisionAgentAttestor(context.Context, string, string, []byte, string) error
	ReadAgentAttestor(context.Context, string, string) ([]byte, string, error)
}

// AgentIssuingCAReader reads a tenant's agent issuing CA certificate through the
// authenticated signer channel, so relying services can pin it. Public material only.
type AgentIssuingCAReader interface {
	AgentIssuingCA(ctx context.Context, tenantID string) ([]byte, error)
}

// AgentReachabilityKeyProvisioner binds the control plane's public verdict key
// inside the isolated signer and reads it back. Private key material never crosses.
type AgentReachabilityKeyProvisioner interface {
	ProvisionAgentReachabilityKey(context.Context, string, []byte) error
	ReadAgentReachabilityKey(context.Context, string) ([]byte, error)
}

// PCASLeafIssuer is the existing managed-CA issuance path, narrowed to one
// exact tenant-owned signer handle and public CA certificate. The implementation
// enforces the CA profile and signer authorization, then records the issued
// certificate in the event-sourced inventory before returning it.
type PCASLeafIssuer interface {
	IssuePCASLeaf(ctx context.Context, tenantID, caHandle string, expectedCACertDER, csrDER []byte,
		ttl time.Duration, extension crypto.CertificateExtension) ([]byte, error)
}

// ProtocolLeafIssuer signs csrDER through the protocol issuance path. origin
// is what the caller knows about who generated the CSR's key; it is recorded as
// the certificate's custody, so a caller that cannot say passes
// custody.OriginUnrecorded rather than guessing.
type ProtocolLeafIssuer func(ctx context.Context, tenantID, protocol, idempotencyKey string, csrDER []byte, origin custody.KeyOrigin) ([]byte, error)

// SuccessionMinter mints a PCAS successor inside the out-of-process signer over the
// signer transport (satisfied by *signing.Client). It is optional in
// LicensedOutboxDeps: nil when no out-of-process signer is configured, in which case
// a PCAS outbox handler mints nothing and fails closed.
type SuccessionMinter interface {
	MintSuccessor(ctx context.Context, req signing.MintRequest) (signing.MintResult, error)
}

// IssuanceGate drives a gated agent-credential issuance inside the out-of-process signer
// over the signer transport (AGID-INT-WIRE), satisfied by *signing.Client. It carries the
// opaque issuance preconditions across the boundary and receives only public material back
// (the issued credential public key + opaque records); no private key crosses. It is
// optional in LicensedOutboxDeps: nil when no out-of-process signer is configured, in which
// case the AGID chain-bound issuance path fails closed (brokerstore.ErrNoSignerGate) rather
// than minting an unverified credential. The algorithm argument names the agent-credential
// key algorithm the signer generates inside the boundary on approval.
type IssuanceGate interface {
	GatedIssue(ctx context.Context, req signing.IssuancePreconditions, alg crypto.Algorithm) (signing.IssuanceDecision, error)
}

type KEMCustody interface {
	MintPairedKEM(ctx context.Context, req signing.PairedKEMMintRequest) ([]byte, error)
	PrepareRecoverySuccessor(ctx context.Context, req signing.RecoveryPrepareRequest) ([]byte, error)
	MintRecovery(ctx context.Context, req signing.RecoveryMintRequest) ([]byte, error)
	SignerForHandle(ctx context.Context, handle string) (*signing.RemoteSigner, error)
	SignerForHandleWithPurpose(ctx context.Context, handle string, purpose signing.KeyPurpose) (*signing.RemoteSigner, error)
	GenerateKeyHandle(ctx context.Context, algorithm crypto.Algorithm, handle string) (*signing.RemoteSigner, error)
	// AttestPCASSuccessorKey has the isolated signer attest the successor key it holds
	// at the tenant-bound handle for an epoch (N0071), or with an algorithm the
	// workload-held successor still pending approval for it (N0273).
	AttestPCASSuccessorKey(ctx context.Context, tenantID, identityID string, epoch uint64, algorithm crypto.Algorithm) (signing.SuccessorAttestation, error)
	// SignPCASWorkloadHeldSuccessor has the isolated signer sign the successor
	// possession proof of a workload-held succession after it verifies the
	// predecessor co-signature over the commitment it rebuilds.
	SignPCASWorkloadHeldSuccessor(ctx context.Context, fields succession.CommitmentFields, predecessorCoSignature []byte) ([]byte, error)
	GenerateSuccessorKEM(ctx context.Context, handle string, alg signing.KEMAlgorithm) (signing.KEMPublicKey, error)
	RewrapDataKey(ctx context.Context, predecessorHandle, successorHandle string, kemCiphertext, wrappedDEK, predecessorAAD, successorAAD []byte) (successorCiphertext, successorWrappedDEK, dekSHA256 []byte, err error)
	VerifyDataKey(ctx context.Context, handle string, kemCiphertext, wrappedDEK, aad []byte) ([]byte, error)
	ZeroizeKey(ctx context.Context, handle string) error
}

// ManagedKeyCustody is the isolated signer command surface for cloud/HSM key
// lifecycle operations. The control plane's outbox handler uses it; no API
// handler or provider constructor receives private-key capability directly.
type ManagedKeyCustody interface {
	ManageKey(context.Context, signing.ManagedKeyCommand) (signing.ManagedKeyResult, error)
}

// GatedDestruction is the isolated signer's narrow irreversible-operation
// surface. It is supplied only to outbox workers: API handlers receive
// no signer destruction capability, so every external custody effect must first
// exist as a recoverable outbox command (AN-6).
type GatedDestruction interface {
	GatedDestroy(context.Context, signing.GatedDestroyRequest) (signing.GatedDestroyDecision, error)
}

// Compile-time proof the out-of-process signer client satisfies both outbox
// signer seams, so internal/server can wire *signing.Client into LicensedOutboxDeps.Minter
// and LicensedOutboxDeps.IssuanceGate directly (a signature drift is a build error).
var (
	_ SuccessionMinter  = (*signing.Client)(nil)
	_ IssuanceGate      = (*signing.Client)(nil)
	_ KEMCustody        = (*signing.Client)(nil)
	_ ManagedKeyCustody = (*signing.Client)(nil)
	_ GatedDestruction  = (*signing.Client)(nil)
)

// LicensedPolicyEngine is the lifecycle policy gate the outbox workers
// evaluate (the served policy.LiveEngine satisfies it, so tenant-activated
// policy versions apply). It is a narrow interface so attached code never gets
// module-management capability.
type LicensedPolicyEngine interface {
	Evaluate(context.Context, policy.Input) (policy.Decision, error)
}

type LicensedOutboxDeps struct {
	// PolicyEngine is the lifecycle policy gate consulted by chain-bound agent
	// issuance (C0052). nil keeps the conservative built-in base engine, which
	// the lifecycle policy cannot narrow; the server should populate it with the
	// served policy engine when the policy gate is enabled.
	PolicyEngine       LicensedPolicyEngine
	Store              *store.Store
	Log                *events.Log
	DefaultProfile     string
	Idempotency        *orchestrator.Idempotency
	IssueProtocolLeaf  ProtocolLeafIssuer
	TLSPostureDeployer connector.TLSPostureDeployer
	OutboxIntegrityKey seal.KeyWrapper
	TenantCrypto       tenantseal.Access
	// FeatureObserver records low-cardinality feature/action/outcome/duration signals
	// on served outbox hot paths. Labels must be closed, non-tenant, and
	// non-secret so the shared metrics endpoint never leaks AN-1/AN-8 material.
	FeatureObserver func(feature, action, outcome string, seconds float64)
	// SignerKeyStoreDir is this process's durable key directory. It need not share
	// a volume with the isolated signer; public AGID trust crosses its RPC instead.
	SignerKeyStoreDir    string
	AGIDEvidenceCustody  *signing.Client
	AGIDReachabilityKeys AgentReachabilityKeyProvisioner
	// Minter is the out-of-process signer as a succession minter (INT-04); nil when no
	// signer is configured. A PCAS outbox handler uses it to mint on a
	// pcas.succession-request message.
	Minter SuccessionMinter
	// IssuanceGate is the out-of-process signer as an AGID chain-bound issuance gate
	// (AGID-INT-WIRE); nil when no signer is configured. The AGID outbox handler
	// uses it to drive a REAL gated issuance over the signer transport on an
	// agentid.issue-chain-bound message, so the control plane requests but cannot forge.
	IssuanceGate IssuanceGate
	// KEMCustody is the out-of-process signer as PCAS encapsulation-key custody: it
	// generates the private key inside the signer, decapsulates only through the
	// signer RPC, and zeroizes on retirement. nil means KEM re-wrap fails closed.
	KEMCustody KEMCustody
	// ManagedKeyCustody is the same out-of-process signer client narrowed to the
	// managed-key lifecycle RPC. nil makes managedkey.command fail closed.
	ManagedKeyCustody ManagedKeyCustody
	// GatedDestruction is the out-of-process signer narrowed to the generic
	// verify-then-destroy RPC. nil makes VDEC retirement fail closed.
	GatedDestruction GatedDestruction
	// DestructionAuthorizer obtains independent approval for the exact frozen
	// VDEC evidence and handle before the isolated signer may destroy custody.
	DestructionAuthorizer signing.SignTokenProvider
	// Transit is the core envelope/transit service. Outbox handlers may use
	// it for public ciphertext re-wrap operations; nil means those operations fail
	// closed instead of inventing a non-durable substitute.
	Transit *transit.Service
	// Orchestrator is the served command spine, for handlers that record the
	// outcome of a delivery as Core's own commands do.
	Orchestrator *orchestrator.Orchestrator
	// OutboundHTTPClient is the egress client of one configured endpoint, under
	// the installation's outbound rules.
	OutboundHTTPClient func(endpoint string, allowPrivate, allowInsecureLoopback bool, privateCIDRs []string) (*http.Client, error)
	// AgentEnrollment mints one-time agent enrollment tokens; AgentServer and
	// AgentServerName are where an agent enrolls. Nil and empty when the agent
	// channel has no public address.
	AgentEnrollment AgentEnrollment
	AgentServer     string
	AgentServerName string
}

// AgentEnrollment mints a one-time enrollment token pinned to one identity of one
// tenant. The caller wipes the token.
type AgentEnrollment interface {
	IssueBootstrapTokenWithRoles(ctx context.Context, tenantID, allowedIdentity string, roles []string) ([]byte, error)
}

type LicensedOutboxHandler interface {
	DeliverLicensed(context.Context, orchestrator.Message) (handled bool, err error)
}

// LicensedOutboxTerminalFailureHandler is an optional seam for feature-owned
// destinations whose event-sourced read model needs a terminal failure fact.
// Keeping it separate preserves compatibility for handlers with no domain state.
type LicensedOutboxTerminalFailureHandler interface {
	DeliverLicensedTerminalFailure(context.Context, orchestrator.Message, error) (handled bool, err error)
}
