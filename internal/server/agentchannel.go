// SPDX-License-Identifier: BUSL-1.1

package server

// Served agent ↔ control-plane steady-state channel (WIRE-004 / OPS-005).
//
// This is the served half of the agent mTLS gRPC channel the audit found
// library-only: a real gRPC listener on the control plane (default :9443) that an
// enrolled agent connects to over mutual TLS to (a) heartbeat its inventory/status
// and (b) renew its own client certificate before expiry. It complements the
// bootstrap path (POST /enroll/bootstrap mints the agent's first cert): bootstrap
// gets the agent online; this channel keeps it online.
//
// Every non-negotiable is honored here, not by deployment topology:
//
//   - AN-1 (tenancy): the tenant is derived from the agent's VERIFIED client
//     certificate SPIFFE SAN (mtls.PeerCertInfoFromTLS), never a request field. The
//     heartbeat upserts the agent under that tenant's RLS; the renewal binds the new
//     certificate to the SAME tenant the presented certificate carries.
//   - AN-2 (event-sourced): a heartbeat emits agent.heartbeat and a renewal emits
//     agent.cert.renewed, so both are recorded on the append-only log; the agents read
//     model is projected from those events.
//   - AN-3/AN-4 (crypto boundary / isolated signer): the renewal CSR is signed by the
//     AGENT CA key held INSIDE the out-of-process signer, through internal/crypto. The
//     control plane never holds the agent CA private key.
//   - AN-5 (idempotency): a renewal runs under the orchestrator idempotency cache keyed
//     by the agent + presented serial, so a retried renewal returns the original chain
//     rather than minting a second certificate.
//
// The agent CA is custodied in the signer under a stable handle, so an agent's
// pinned CA survives a control-plane restart (the AN-4 deviation the audit called
// out — "agent CA regenerated per boot" — is closed).

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/grpcdrain"
	"trstctl.com/trstctl/internal/sshtrustrollout"
	"unicode"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/enroll"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/dependencyobs"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/keyposture"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/plugincensus"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/revcacheposture"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/sshkrlreceipt"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/usage"
)

// agentCAHandle is the stable signer handle for the AGENT CA key (distinct from the
// issuing CA). A fixed handle lets a restarted, persistent signer hand back the same
// agent CA key — so an agent's pinned CA does not change across a control-plane
// restart (WIRE-004; the AN-4 deviation the audit flagged).
const agentCAHandle = "agent-ca"

// agentClientCertTTL bounds a renewed agent client certificate. It matches the
// bootstrap path's ClientCertTTL (24h) so the agent rotates on the same short cadence
// whether it (re)bootstrapped or renewed over the channel.
const agentClientCertTTL = mtls.ClientCertTTL

// agentServerCertTTL bounds the control plane's own agent-channel server certificate.
// It is reissued before expiry and on each boot from the stable agent CA, so the
// agent keeps trusting the channel across renewals and restarts.
const agentServerCertTTL = 24 * time.Hour

// agentMaxConcurrentStreams bounds in-flight RPCs on a single agent-channel
// connection. The subsystem pool below is the primary AN-7 control; this transport
// cap prevents one TCP connection from becoming an unbounded stream fan-out.
const agentMaxConcurrentStreams uint32 = 256

const agentMaxInventoryFindings = 1000

const (
	agentMaxHeartbeatEventBytes = 128 << 10
	agentHeartbeatBurst         = 8
	agentHeartbeatDailyBytes    = 128 << 20
	// agentHeartbeatBudgetPercent sets one agent's sustained heartbeat budget:
	// one beat per this percentage of the hinted interval. Agents wait between
	// transport.HeartbeatJitterFloorPercent and 100 percent of the hint, so the
	// budget sits below that floor to absorb timer and network delay. A budget
	// of exactly one beat per hint drained a healthy agent's burst in about half
	// an hour and then refused its heartbeats every few minutes.
	agentHeartbeatBudgetPercent = transport.HeartbeatJitterFloorPercent - 5
)

// agentHeartbeatRefillPerSecond is the sustained heartbeat rate one agent may
// keep at the given hinted interval. Faster agents are refused once their burst
// is spent.
func agentHeartbeatRefillPerSecond(beatInterval time.Duration) float64 {
	return 100 / (beatInterval.Seconds() * agentHeartbeatBudgetPercent)
}

// agentTrustStoreFindingKind is the stable on-wire kind for a certificate that
// was observed as an installed trust anchor. Agents before AUD-43 sent the source
// kind correctly but left each finding as x509_certificate, so the receiver keeps
// a narrow compatibility translation for that one historical shape.
const agentTrustStoreFindingKind = "trust-store"

// agentObserverSourceKind is the inventory source passive observers report
// under (X1), and agentObservationKinds the finding kinds only it may report.
const agentObserverSourceKind = "network-observer"

var agentObservationKinds = map[string]bool{"tls_handshake": true, "ssh_kex": true, "plaintext_protocol": true}

// agentSessionObserverSourceKind is the inventory source host session
// observers report under (X5), and agentSessionObservationKind the one finding
// kind only it may report: a TLS session read from the TLS library on the
// agent's own host.
const (
	agentSessionObserverSourceKind = "tls-session-observer"
	agentSessionObservationKind    = "tls_session"
	// agentSessionObserverStatusKind is the one other finding that source
	// sends: its own loss counters for an interval that completed no session,
	// under a fixed reference, so a blackout shows on the control plane and
	// not only in the agent's log (C0271).
	agentSessionObserverStatusKind = "tls_session_observer_status"
	agentSessionObserverStatusRef  = "tls-session-observer|status"
)

// agentServiceDependencyFindingKind is a metadata-only network observation:
// one exact owner-model workload relies on one exact resource. It travels over
// the already tenant-bound agent mTLS channel and becomes an immutable
// discovery.finding.recorded event before graph.Build consumes it.
const agentServiceDependencyFindingKind = dependencyobs.Kind

type agentChannelService interface {
	transport.AgentServiceServer
	transport.AgentJobServiceServer
	transport.AgentGatewayServiceServer
}

// provisionAgentCA establishes the AGENT CA whose key lives inside the signer (AN-4),
// stable across restarts (WIRE-004). A persisted certificate is paired only with
// the exact signer-held key. An old container that lost only its public certificate
// is recovered by self-signing the retained key; the key is never silently rotated.
func (s *Server) provisionAgentCA(ctx context.Context, c *signing.Client, certFile string) error {
	if c == nil {
		return nil
	}
	// A present but malformed public trust anchor is never overwritten. It may be
	// recoverable operator state; replacing it would hide damage and could strand
	// already-enrolled agents.
	var persistedDER []byte
	if certFile != "" {
		pemBytes, err := os.ReadFile(certFile) // #nosec G304 -- operator-configured agent CA certificate path from this server's own config (CWE-22)
		if err == nil {
			blk, rest := pem.Decode(pemBytes)
			if blk == nil || blk.Type != "CERTIFICATE" || len(rest) != 0 {
				return fmt.Errorf("agent CA certificate %q is invalid; refusing to overwrite it: restore the certificate that matches signer handle %q", certFile, agentCAHandle)
			}
			persistedDER = blk.Bytes
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read agent CA certificate %q: %w", certFile, err)
		}
	}

	// Inspect before generating. This recovers the AUD-100 state where the signer
	// volume retained agent-ca.key but the old container layer lost its certificate.
	remote, handleErr := s.signerForPrivilegedHandle(ctx, c, agentCAHandle, signing.PurposeCASign)
	if handleErr == nil && len(persistedDER) > 0 {
		if err := validateAgentCACertificateIdentity(persistedDER); err != nil {
			return fmt.Errorf("agent CA certificate %q has an invalid trust role: %w", certFile, err)
		}
		if err := checkStartupKeyBinding(fmt.Sprintf("agent CA (signer handle %q)", agentCAHandle), remote.Public(), remote); err != nil {
			return err
		}
		persistedDER, err := s.ownCACertificate(ctx, "agent CA", agentCAHandle, certFile, remote, persistedDER)
		if err != nil {
			return err
		}
		s.agentCASigner = remote
		s.agentCACertDER = persistedDER
		return nil
	}
	if handleErr != nil && status.Code(handleErr) != codes.NotFound {
		return fmt.Errorf("inspect signer-held agent CA handle %q: %w", agentCAHandle, handleErr)
	}
	if handleErr != nil && len(persistedDER) > 0 {
		return fmt.Errorf("agent CA certificate %q exists but signer handle %q is missing; refusing to generate a replacement key: restore signer custody or perform an explicit trust rotation", certFile, agentCAHandle)
	}
	if handleErr != nil {
		remote, handleErr = s.generatePrivilegedKeyHandle(ctx, c, crypto.ECDSAP256, agentCAHandle,
			[]signing.KeyPurpose{signing.PurposeCASign}, signing.PurposeCASign)
		if handleErr != nil {
			return handleErr
		}
	} else if s.logger != nil {
		s.logger.Warn("recovering missing agent CA certificate from retained signer handle",
			"certificate_file", certFile, "signer_handle", agentCAHandle)
	}

	if err := checkStartupKeyBinding(fmt.Sprintf("agent CA (signer handle %q)", agentCAHandle), remote.Public(), remote); err != nil {
		return err
	}
	caDER, err := s.newOwnCACertificate(ctx, "agent CA", agentCAHandle, mtls.AgentCACommonName, remote)
	if err != nil {
		return err
	}
	s.agentCASigner = remote
	s.agentCACertDER = caDER
	if certFile != "" {
		if err := writeCertPEM(certFile, caDER); err != nil {
			return fmt.Errorf("persist agent CA cert: %w", err)
		}
	}
	return nil
}

func validateAgentCACertificateIdentity(der []byte) error {
	info, err := certinfo.Inspect(der)
	if err != nil {
		return err
	}
	if !info.IsCA || !info.KeyUsageCertSign || info.CommonName != mtls.AgentCACommonName {
		return fmt.Errorf("expected a signing CA named %q", mtls.AgentCACommonName)
	}
	return nil
}

// agentCAIssuer adapts the signer-custodied agent CA to enroll.CAIssuer, so the served
// bootstrap-enrollment path signs agents' CSRs through the SAME agent CA the
// steady-state channel trusts (WIRE-004) — through the signer (AN-3/AN-4), tenant-
// attributed via the SPIFFE SAN (WIRE-003/AN-1). The CA private key never enters the
// control plane; only digests cross to the signer. This is what makes an agent's
// bootstrap certificate accepted on the channel and stable across a control-plane
// restart (the in-process per-boot CA the audit flagged is replaced when the channel
// is enabled).
type agentCAIssuer struct {
	caSigner  crypto.DigestSigner
	caCertDER []byte
}

func (i agentCAIssuer) SignClientCSRWithTenant(
	csrDER []byte,
	tenantID string,
	roles []string,
	ttl time.Duration,
	authorityURIs ...string,
) ([]byte, error) {
	cn, err := mtls.CSRCommonName(csrDER)
	if err != nil {
		return nil, err
	}
	if err := mtls.ValidateAgentCommonName(cn); err != nil {
		return nil, err
	}
	spiffeURI := mtls.AgentSPIFFEID(tenantID, cn)
	// The capability SANs (epic A2) are built from the roles the CALLER was
	// granted — the redeemed bootstrap token, or the certificate being renewed —
	// so the CSR has no say in what the resulting certificate is allowed to do.
	roleURIs := make([]string, 0, len(roles))
	for _, role := range mtls.NormalizeAgentRoles(roles) {
		roleURIs = append(roleURIs, mtls.AgentRoleSPIFFEID(tenantID, cn, role))
	}
	roleURIs = append(roleURIs, authorityURIs...)
	return crypto.SignAgentClientCSR(i.caCertDER, i.caSigner, csrDER, spiffeURI, roleURIs, ttl)
}

func (i agentCAIssuer) BundlePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.caCertDER})
}

// AgentCACertPEM returns the agent CA certificate (PEM) an agent pins/trusts to
// verify the control-plane agent channel and that anchors issued agent client certs,
// or nil when the agent channel is not provisioned.
func (s *Server) AgentCACertPEM() []byte {
	if s.agentCACertDER == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.agentCACertDER})
}

// AgentChannelServed reports whether the agent steady-state gRPC channel is built and
// ready to serve (an agent CA is custodied in the signer). RunAgentChannel is a no-op
// otherwise. Exposed for the acceptance test + the ops-surface wiring assertion.
func (s *Server) AgentChannelServed() bool {
	return s.agentCASigner != nil && len(s.agentCACertDER) > 0 && s.agentSvc != nil
}

// OutOfProcessAgentCA reports whether the agent CA key is held by the out-of-process
// signer (a *signing.RemoteSigner) rather than in-process — the AN-4 assertion for the
// agent CA, mirroring OutOfProcessSigning for the issuing CA.
func (s *Server) OutOfProcessAgentCA() bool {
	_, remote := s.agentCASigner.(*signing.RemoteSigner)
	return s.agentCASigner != nil && remote
}

// agentService implements the served agent steady-state RPCs
// (transport.AgentServiceServer). It holds no private key; the renewal signs through
// the signer-held agent CA. All access is tenant-scoped by the agent's verified
// certificate (AN-1).
type agentService struct {
	// applianceHSM plans and records jobs with keys made in an appliance's HSM.
	applianceHSM ApplianceHSM
	// roleRefusals records an identical role refusal once per window, so an
	// agent that asks for the same work outside its role on every poll is
	// audited once an hour rather than on every poll.
	roleRefusals refusalWindow
	// refusals remembers the reports that could not be recorded, and recordGrace how long
	// one of them is refused before its job ends (resultNotRecorded).
	refusals refusedReports
	// scansRecording holds the scan jobs whose reports are being recorded now.
	scansRecording sync.Map
	recordGrace    time.Duration
	// workloadSVIDLimit rate-limits workload SVID fetches per agent (C0276).
	workloadSVIDLimit workloadSVIDLimiter
	// gatewayBoundHosts lists the host names of the targets bound to one
	// gateway-role agent, and signGatewayServerCSR signs its listener's CSR
	// with the agent CA (A254); nil when access gateways are not served.
	gatewayBoundHosts      func(ctx context.Context, tenantID, agentID string) ([]string, error)
	controlPlaneServerName string
	// withholdGatewayUpgrade (A278) keeps a pooled gateway's agent.upgrade
	// job from it while it owns live sessions; nil when PAM is not served.
	withholdGatewayUpgrade func(ctx context.Context, tenantID, agentID string) bool
	signGatewayServerCSR   func(csr []byte, hosts, uris []string, ttl time.Duration) ([]byte, error)
	// tenantSignReceipt asks the signer for the receipt of a signature made
	// with a tenant's approval (zero-trust operator mode); nil with no signer.
	tenantSignReceipt func(ctx context.Context, tenantID string, digest []byte) ([]byte, bool, error)
	// signGatewaySSHKey certifies a gateway's per-session SSH key for a
	// session job it holds (A254 part 2).
	signGatewaySSHKey func(ctx context.Context, tenantID, agentID string, payload, publicKey []byte) ([]byte, time.Time, error)
	// storeRecordingChunk takes one chunk of a held session's recording
	// (A255) and reports whether the recording is closed.
	storeRecordingChunk func(ctx context.Context, tenantID, agentID string, payload []byte, attempt, seq int, chunk []byte, final bool) (bool, error)
	evaluatePAMCommand  func(context.Context, string, string, []byte, int64, int, string, accessrules.Observation, bool) (accessrules.Decision, error)
	// recordGatewaySessionEnded records a gateway's report that it ended a
	// session (A255).
	recordGatewaySessionEnded func(ctx context.Context, tenantID string, payload []byte, detail string, attempt int) error
	tenantServiceCheck        tenancy.ServiceCheck
	// logger receives operator-facing refusals with routing metadata only.
	logger *slog.Logger
	store  *store.Store
	log    *events.Log
	// appendAuditEvent is the audit append (A65); nil means log.Append. Tests
	// substitute a failing one to prove the outbox retry.
	appendAuditEvent func(context.Context, events.Event) (events.Event, error)
	orch             *orchestrator.Orchestrator
	idem             idempotentRunner
	caSigner         crypto.DigestSigner
	caCertDER        []byte
	beatInterval     time.Duration
	// renewExpiredFor is how long after its end a certificate may still be renewed.
	renewExpiredFor time.Duration
	// clockSkewWarning is the clock drift past which a heartbeat's response
	// tells the agent its clock is off (A194).
	clockSkewWarning time.Duration
	metrics          *agentChannelMetrics
	// claimableJobKinds is the operator-enabled set of estate-touching job kinds
	// agents may claim (A1). Empty means the fabric is served but hands out
	// nothing — the honest default until an executor for a kind exists.
	claimableJobKinds map[string]bool
	// maxLiveClaims is the per-agent lease quota (A66); zero means none.
	maxLiveClaims int
	// outbox completes a job's delivery through the orchestrator so the dispatch
	// lease predicate and the destination's circuit accounting both run (AN-6).
	outbox *orchestrator.Outbox
	// relayCredentials resolves a claimed job's credential references at
	// redemption time (epic A3). Nil means the channel serves everything except
	// RedeemJobCredential, which fails closed as unconfigured.
	relayCredentials *relayCredentialResolver
	// platformCADER is the built-in issuing CA, one of the authorities a reported
	// certificate is checked against before a host may replace it.
	platformCADER []byte
	// signSubjectCSR signs a CSR an agent generated for a job it holds (epic
	// B2). Nil means host-generated renewal is not served and SignJobCSR fails
	// closed — the same shape as relayCredentials, for the same reason: a
	// control plane that cannot issue must say so rather than appear to.
	//
	// The permitted set is passed in already derived from the job payload, so
	// the signing side cannot be handed names the caller did not authorize.
	// keyAttestation is the TPM's proof of the CSR's key for a job that asks
	// for a TPM-held key (TPM-O1), nil otherwise.
	signSubjectCSR func(ctx context.Context, tenantID, agentName string, job store.AgentJobForRedemption, jobID int64, csrDER, keyAttestation []byte, permitted []string, attempt int) (*transport.SignJobCSRResponse, error)
	// recoverJobCertificate hands a reclaimed job back the certificate the
	// control plane already signed for it when its appliance holds exactly
	// that certificate and no request to sign again (PANOS-O1). Nil refuses.
	recoverJobCertificate func(ctx context.Context, tenantID, agentName string, job store.AgentJobForRedemption, jobID int64, installedDER []byte, attempt int) (*transport.SignJobCSRResponse, error)
	// reconcileEdgeJournal reconciles a host's edge issuance journal sent over
	// the channel (A219). Nil means edge delegation is not served and
	// ReportEdgeJournal fails closed.
	reconcileEdgeJournal func(ctx context.Context, tenantID, host string, certificatesPEM []string) (*transport.EdgeJournalResponse, error)
	// renewEdgeDelegation renews a host's delegated edge CA with fresh
	// attestation (A220). Nil fails RenewEdgeDelegation closed.
	renewEdgeDelegation func(ctx context.Context, tenantID, host string, req *transport.EdgeRenewalRequest) (*transport.EdgeRenewalResponse, error)
	// completeHostRenewal moves an identity out of StateRenewing once a host
	// agent reports its renewal finished (epic B2). Nil means the transition is
	// not completed and the identity would stay in renewing forever, so this is
	// wired unconditionally in the served assembly rather than being optional.
	completeHostRenewal func(ctx context.Context, tenantID string, payload []byte, outcome string, attempt *store.RenewalAttempt) error
	// The receivers of ordered rollouts: the certificate signed for a key home,
	// the answers of the rollout jobs, and a key home job that failed.
	keyHomeSigned    func(context.Context, string, []byte, []transport.SealedKeyCopy, *transport.SignJobCSRResponse) error
	rolloutJobReport func(context.Context, string, string, []byte, string, bool) error
	parkKeyHomeJob   func(context.Context, string, string, []byte)
	keyHomeFailed    func(context.Context, string, []byte, string) error
	// handOutSealedCopy adds the copy of a key to a step as it is claimed.
	handOutSealedCopy func(context.Context, string, []byte) ([]byte, error)
	// claimedRolloutJob says whether a job of an ordered rollout still goes out.
	claimedRolloutJob func(context.Context, string, string, []byte) (orderedRolloutJob, error)
	// issueWorkloadSVID mints SVIDs for a workload a host agent attested (epic
	// B3). Nil means the control plane serves no workload-identity surface and
	// FetchWorkloadSVID fails closed, which is the honest answer for a
	// deployment that has not configured a trust domain.
	issueWorkloadSVID func(ctx context.Context, tenantID, nodeID string, req *transport.FetchWorkloadSVIDRequest) (*transport.FetchWorkloadSVIDResponse, error)
	// syncWorkloadEntries tells a host agent which identities it may still serve.
	syncWorkloadEntries func(ctx context.Context, info mtls.PeerCertInfo, applied string) (*transport.WorkloadEntries, error)
	// recordDryRun turns a relay's reported plan into a delivery receipt (epic
	// D5). Nil means dry-run receipts are not recorded and the plan lives only
	// in the event log.
	recordDryRun func(ctx context.Context, tenantID, agent, idempotencyKey, plan string) error
	// recordCMDBSync turns a relay's CMDB observation into ownership
	// reconciliation (I2). The control plane has no CMDB fetch path.
	recordCMDBSync func(ctx context.Context, tenantID, agent, idempotencyKey string, payload []byte, report string) error
	// recordCMDBSyncFailure preserves the exact page cursor and makes a closed
	// relay failure visible without calling it terminal coverage (AUD-46).
	recordCMDBSyncFailure func(ctx context.Context, tenantID, idempotencyKey string, payload []byte, attempt int, failedAt time.Time, detail string) error
	// recordMDMSync turns a relay's MDM observation into device correlation
	// (I5). The control plane has no MDM poll path.
	recordMDMSync func(ctx context.Context, tenantID, agent, idempotencyKey string, payload []byte, report string) error
	// recordADCSDatabase records a relay's CA database counts (A162). The
	// control plane never reads a CA database itself.
	recordADCSDatabase func(ctx context.Context, tenantID, agent, idempotencyKey string, payload []byte, report string) error
	// adcsForestPages is nil without the licensed forest migration.
	adcsForestPages ADCSForestPageRecorder
	// recordTicketSync turns mapped ServiceNow/Jira fields into issuance requests;
	// it runs before the job is closed so a projection failure remains retryable.
	recordTicketSync func(ctx context.Context, tenantID, agent, idempotencyKey string, payload []byte, report string) error
	// recordTicketSyncFailure retains the exact provider cursor; failure is an
	// attempt observation, never terminal coverage (AUD-47).
	recordTicketSyncFailure func(ctx context.Context, tenantID, idempotencyKey string, payload []byte, attempt int, failedAt time.Time, detail string) error
	// recordDiscoveryScan validates and projects a network relay's signed scan
	// report before the exact job claim is closed (AUD-28/C2).
	recordInspectionDiscovery func(ctx context.Context, tenantID, agent, idempotencyKey string, payload []byte, report, digest string) error
	recordSSHCollection       func(ctx context.Context, tenantID, agent, idempotencyKey string, payload []byte, report, digest string) error
	recordDiscoveryScan       func(ctx context.Context, tenantID, agent, idempotencyKey string, payload []byte, report string) error
	// recordADCSInventory validates and projects a signed AD CS result before
	// the exact job claim closes (AUD-35/F1).
	recordADCSInventory func(ctx context.Context, tenantID, agent, idempotencyKey string, payload []byte, report string) error
	// recordRevocationHealth validates a signed CRL/OCSP relay report and
	// projects endpoint health before the exact claim closes (AUD-38/R1).
	recordRevocationHealth func(ctx context.Context, tenantID, agent, idempotencyKey string, payload []byte, report, evidenceDigest string) error
	// recordMigrationResult converts an exact-agent, lease-bound signed result
	// into the trust/successor/rollback gate before the job claim is closed
	// (AUD-40/H2).
	recordMigrationResult                   func(ctx context.Context, tenantID, agentID, destination, idempotencyKey string, attempt int, payload []byte, outcome, report, evidenceDigest, credentialFingerprint string) (bool, error)
	openPQCPostureJob                       func(context.Context, string, string, string, []byte) ([]byte, error)
	recordPQCPostureResult                  func(context.Context, string, string, store.AgentJobResultClaim, *transport.ReportJobResultRequest, string, string) error
	recordPQCCertificateResult              func(context.Context, string, string, store.AgentJobResultClaim, *transport.ReportJobResultRequest, string, string) error
	recordPQCCertificateRenewalResult       func(context.Context, string, string, store.AgentJobResultClaim, *transport.ReportJobResultRequest, string, string) error
	recordPQCCertificateRollbackResult      func(context.Context, string, string, store.AgentJobResultClaim, *transport.ReportJobResultRequest, string, string) error
	completePQCCertificateRollbackLifecycle func(context.Context, string, []byte) error

	// recordEndpointVerification turns a relay's verification sweep into
	// observed endpoint state (epic D2). Without it the sweep's report would
	// live only in the job row, which is where R1's revocation findings still
	// sit — an observation nobody reads changes nothing.
	recordEndpointVerification func(ctx context.Context, tenantID, agent, idempotencyKey string, jobPayload []byte, report, evidenceDigest string) error

	// recordDeployVerification handles the LOCAL vantage: a deploy that
	// verified, or failed to. It writes both the current endpoint state and the
	// historical delivery receipt (D3), which is why it needs the job payload —
	// the connector and target come from what the control plane queued, never
	// from the agent's report.
	recordDeployVerification func(ctx context.Context, tenantID, agent string, claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest) error
	// recordRollback turns a relay's re-bind report into a delivery receipt
	// (epic D4). Nil means rollback results live only in the event log.
	recordRollback func(ctx context.Context, tenantID, agent string, jobID int64, attempt int, idempotencyKey, payload, outcome, reason string) error
	// recordRightSize turns a relay's verified right-size report, or its
	// closed failure phrase, into the operation's terminal receipt (A64).
	recordRightSize func(ctx context.Context, tenantID string, jobID int64, attempt int, payload []byte, result *relay.RightSizeReport, failure string) error
}

// bulkheadedAgentService is the served AN-7 guard for the agent steady-state gRPC
// channel. The wrapped service does the tenant-scoped database, event-log, projection,
// idempotency, and signer work; this wrapper is the fire door in front of that work so
// a fleet heartbeat or renewal wave cannot consume unrelated API/protocol/outbox
// capacity.
type bulkheadedAgentService struct {
	commandPool *bulkhead.Pool
	next        agentChannelService
	pool        *bulkhead.Pool
	metrics     *agentChannelMetrics
}

func newBulkheadedAgentService(next agentChannelService, pool *bulkhead.Pool, metrics *agentChannelMetrics, commandPools ...*bulkhead.Pool) (agentChannelService, error) {
	if next == nil {
		return nil, errors.New("server: agent channel service is nil")
	}
	if pool == nil {
		return nil, errors.New("server: agent channel enabled but agent bulkhead is not configured")
	}
	var commandPool *bulkhead.Pool
	if len(commandPools) > 0 {
		commandPool = commandPools[0]
	}
	return &bulkheadedAgentService{next: next, pool: pool, commandPool: commandPool, metrics: metrics}, nil
}

func (b *bulkheadedAgentService) Heartbeat(ctx context.Context, req *transport.HeartbeatRequest) (*transport.HeartbeatResponse, error) {
	return runAgentBulkhead(ctx, b.pool, "heartbeat", b.metrics, func(ctx context.Context) (*transport.HeartbeatResponse, error) {
		return b.next.Heartbeat(ctx, req)
	})
}

func (b *bulkheadedAgentService) Renew(ctx context.Context, req *transport.RenewRequest) (*transport.RenewResponse, error) {
	return runAgentBulkhead(ctx, b.pool, "renew", b.metrics, func(ctx context.Context) (*transport.RenewResponse, error) {
		return b.next.Renew(ctx, req)
	})
}

func (b *bulkheadedAgentService) ReportInventory(ctx context.Context, req *transport.InventoryRequest) (*transport.InventoryResponse, error) {
	return runAgentBulkhead(ctx, b.pool, "inventory", b.metrics, func(ctx context.Context) (*transport.InventoryResponse, error) {
		return b.next.ReportInventory(ctx, req)
	})
}

// The job RPCs run behind the same fire door as everything else on this channel
// (AN-7). A fleet that wakes up together and all asks for work at once is the
// expected case, not the exceptional one, and it must shed rather than consume
// the capacity the API and protocols depend on.
func (b *bulkheadedAgentService) ClaimJobs(ctx context.Context, req *transport.ClaimJobsRequest) (*transport.ClaimJobsResponse, error) {
	return runAgentBulkhead(ctx, b.pool, "claim_jobs", b.metrics, func(ctx context.Context) (*transport.ClaimJobsResponse, error) {
		return b.next.ClaimJobs(ctx, req)
	})
}

// RedeemJobCredential shares the job bulkhead: a fleet redeeming in lockstep is
// bounded by the same pool that bounds its claims, so a redemption storm cannot
// starve the channel's heartbeats (AN-7).
func (b *bulkheadedAgentService) RedeemJobCredential(ctx context.Context, req *transport.RedeemJobCredentialRequest) (*transport.RedeemJobCredentialResponse, error) {
	return runAgentBulkhead(ctx, b.pool, "redeem_job_credential", b.metrics, func(ctx context.Context) (*transport.RedeemJobCredentialResponse, error) {
		return b.next.RedeemJobCredential(ctx, req)
	})
}

// ReportEdgeJournal (A219) shares the fire door: a fleet of edge hosts that
// reconnects together uploads its journals through the same bounded pool.
func (b *bulkheadedAgentService) ReportEdgeJournal(ctx context.Context, req *transport.EdgeJournalRequest) (*transport.EdgeJournalResponse, error) {
	edge, ok := b.next.(transport.AgentEdgeServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not accept edge journals over the agent channel")
	}
	return runAgentBulkhead(ctx, b.pool, "report_edge_journal", b.metrics, func(ctx context.Context) (*transport.EdgeJournalResponse, error) {
		return edge.ReportEdgeJournal(ctx, req)
	})
}

// ReportDecoys (Q6-O1) shares the fire door: a fleet whose decoys are opened
// together reports through the same bounded pool.
func (b *bulkheadedAgentService) ReportDecoys(ctx context.Context, req *transport.DecoyReportRequest) (*transport.DecoyReportResponse, error) {
	decoys, ok := b.next.(transport.AgentDecoyServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not accept decoy reports over the agent channel")
	}
	return runAgentBulkhead(ctx, b.pool, "report_decoys", b.metrics, func(ctx context.Context) (*transport.DecoyReportResponse, error) {
		return decoys.ReportDecoys(ctx, req)
	})
}

// RenewEdgeDelegation (A220) shares the same fire door.
func (b *bulkheadedAgentService) RenewEdgeDelegation(ctx context.Context, req *transport.EdgeRenewalRequest) (*transport.EdgeRenewalResponse, error) {
	edge, ok := b.next.(transport.AgentEdgeRenewalServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not renew edge delegations over the agent channel")
	}
	return runAgentBulkhead(ctx, b.pool, "renew_edge_delegation", b.metrics, func(ctx context.Context) (*transport.EdgeRenewalResponse, error) {
		return edge.RenewEdgeDelegation(ctx, req)
	})
}

func (b *bulkheadedAgentService) ReportJobResult(ctx context.Context, req *transport.ReportJobResultRequest) (*transport.ReportJobResultResponse, error) {
	return runAgentBulkhead(ctx, b.pool, "report_job_result", b.metrics, func(ctx context.Context) (*transport.ReportJobResultResponse, error) {
		return b.next.ReportJobResult(ctx, req)
	})
}

func runAgentBulkhead[T any](ctx context.Context, pool *bulkhead.Pool, method string, metrics *agentChannelMetrics, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if pool == nil {
		return zero, status.Error(codes.Unavailable, "agent subsystem bulkhead is not configured")
	}
	done := make(chan struct{})
	var out T
	var err error
	submitErr := pool.Submit(func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				err = status.Errorf(codes.Internal, "agent %s panicked: %v", method, r)
			}
		}()
		out, err = fn(ctx)
	})
	if submitErr != nil {
		metrics.observeBulkheadRejection(method)
		return zero, agentBulkheadError(ctx, method, submitErr)
	}
	select {
	case <-done:
		return out, err
	case <-ctx.Done():
		return zero, status.FromContextError(ctx.Err()).Err()
	}
}

func agentBulkheadError(ctx context.Context, method string, err error) error {
	var rej *bulkhead.Rejected
	if errors.As(err, &rej) {
		if rej.Retryable() {
			_ = grpc.SetHeader(ctx, metadata.Pairs("retry-after", "1"))
			return status.Errorf(codes.ResourceExhausted,
				"agent %s overloaded: %s; retry after 1s", method, rej.Reason)
		}
		return status.Errorf(codes.Unavailable, "agent %s unavailable: %s", method, rej.Reason)
	}
	return status.Errorf(codes.Unavailable, "agent %s unavailable: %v", method, err)
}

// idempotentRunner is the subset of *orchestrator.Idempotency the agent renewal uses
// (a retry of the same renewal returns the original result — AN-5). Declared as an
// interface so the channel test can drive it without the full orchestrator when it
// wants, while the served path passes the real *orchestrator.Idempotency.
type idempotentRunner interface {
	DoSuccessor(ctx context.Context, tenantID, slot, binding string, fn func(context.Context) ([]byte, error)) ([]byte, error)
}

func (a *agentService) lineage() agentLineage {
	return agentLineage{store: a.store, log: a.log, orch: a.orch, outbox: a.outbox, logger: a.logger}
}

// peerInfo extracts the agent's verified certificate identity from the gRPC peer in
// ctx. It fails closed (Unauthenticated) when there is no verified mTLS peer or it
// carries no tenant SPIFFE SAN — so neither RPC can run without a tenant-attributed
// agent identity (AN-1). The tenant is the certificate's, never a request field.
func peerInfo(ctx context.Context) (mtls.PeerCertInfo, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return mtls.PeerCertInfo{}, status.Error(codes.Unauthenticated, "agent channel requires mutual TLS")
	}
	info, err := mtls.PeerCertInfoFromAuthInfo(p.AuthInfo)
	if err != nil {
		return mtls.PeerCertInfo{}, status.Errorf(codes.Unauthenticated, "agent certificate not tenant-attributed: %v", err)
	}
	return info, nil
}

// peerInfo extracts the verified mTLS identity and rejects certificates whose
// public serial/fingerprint has been revoked for this tenant + agent. This check
// runs per RPC, so a certificate revoked after a connection is established stops
// subsequent heartbeat, renewal, and inventory work on that same connection.
func (a *agentService) beginPeerWork(ctx context.Context) (context.Context, mtls.PeerCertInfo, func(), error) {
	return a.beginPeerOperation(ctx, a.peerInfo)
}

// agentRPCBurst and agentRPCPerSecond are one agent certificate's budget on the
// agent channel. The bound keeps one enrolled agent from flooding the event log
// and the tenant session pool; it is sized so an agent executing a sealed
// rotation manifest of a few thousand dependents (a claim and a report each)
// finishes in about a minute rather than a quarter of an hour.
const (
	agentRPCBurst     = 256
	agentRPCPerSecond = 64
)

// beginPeerOperation holds the tenant lifetime through authentication and all
// result writes. Receipt-only recovery supplies an identity check that preserves
// certificate authority while leaving service admission to its terminal handler.
func (a *agentService) beginPeerOperation(ctx context.Context, check func(context.Context) (mtls.PeerCertInfo, error)) (context.Context, mtls.PeerCertInfo, func(), error) {
	// Derive the tenant from verified mTLS before acquiring a lifetime. Then
	// repeat live revocation and service admission under that lifetime so a
	// lifecycle change cannot cross the admitted RPC's effects/result writes.
	info, err := peerInfo(ctx)
	if err != nil {
		return ctx, mtls.PeerCertInfo{}, nil, err
	}
	if a.store == nil {
		return ctx, mtls.PeerCertInfo{}, nil, status.Error(codes.FailedPrecondition, "agent revocation store is not configured")
	}
	work, release, err := a.store.BeginTenantService(ctx, info.TenantID)
	if err != nil {
		return ctx, mtls.PeerCertInfo{}, nil, status.Error(codes.Unavailable, "tenant work is in progress; retry later")
	}
	info, err = check(work)
	if err != nil {
		release()
		return ctx, mtls.PeerCertInfo{}, nil, err
	}
	allowed, retry, err := a.store.RateLimitTake(work, info.TenantID,
		"agent:rpc:"+info.FingerprintSHA256, agentRPCBurst, agentRPCPerSecond)
	if err != nil {
		release()
		return ctx, mtls.PeerCertInfo{}, nil, status.Error(codes.Unavailable, "agent channel rate limit is unavailable; retry later")
	}
	if !allowed {
		release()
		wait := retry.Truncate(time.Second) + time.Second
		setAgentRetryAfter(ctx, wait)
		return ctx, mtls.PeerCertInfo{}, nil, status.Errorf(codes.ResourceExhausted, "agent channel rate limit reached; retry after %s", wait)
	}
	return work, info, release, nil
}

func (a *agentService) peerInfo(ctx context.Context) (mtls.PeerCertInfo, error) {
	info, err := peerInfo(ctx)
	if err != nil {
		return mtls.PeerCertInfo{}, err
	}
	if a.store == nil {
		return mtls.PeerCertInfo{}, status.Error(codes.FailedPrecondition, "agent revocation store is not configured")
	}
	if err := a.tenantServiceCheck.Check(ctx, info.TenantID); err != nil {
		var stopped *tenancy.Stopped
		if errors.As(err, &stopped) {
			// The agent keeps trying, and its log says what the operator has to do.
			return mtls.PeerCertInfo{}, status.Error(codes.Unavailable, stopped.Error())
		}
		if errors.Is(err, tenancy.ErrServiceUnavailable) {
			// The agent hears the same refusal for every tenant condition,
			// whatever an inner error adds to the text.
			return mtls.PeerCertInfo{}, status.Error(codes.PermissionDenied, tenancy.ErrServiceUnavailable.Error())
		}
		return mtls.PeerCertInfo{}, status.Error(codes.Unavailable, "tenant service authority is unavailable")
	}
	return a.checkedPeerIdentity(ctx, info)
}

// checkedPeerIdentity is common to ordinary work and receipt-only recovery.
// Tenant restriction can stop work without revoking the identity's authority to
// report completion; certificate revocation/offboarding and registration reuse
// still invalidate that authority in both paths.
func (a *agentService) checkedPeerIdentity(ctx context.Context, info mtls.PeerCertInfo) (mtls.PeerCertInfo, error) {
	if _, err := agentCertificateAuthorityURIs(ctx, a.store, a.log, info.TenantID, info.LeafDER); err != nil {
		if errors.Is(err, enroll.ErrUnauthenticatedRenewal) || errors.Is(err, store.ErrApplicationSecretTenantEpochMismatch) {
			return mtls.PeerCertInfo{}, status.Error(codes.PermissionDenied, "agent certificate does not match the current tenant registration; enroll again")
		}
		return mtls.PeerCertInfo{}, status.Error(codes.Unavailable, "agent tenant registration authority is unavailable")
	}
	agentID := agentRowID(info.TenantID, info.CommonName)
	revoked, err := a.store.AgentCertRevoked(ctx, info.TenantID, agentID, info.Serial, info.FingerprintSHA256)
	if err != nil {
		return mtls.PeerCertInfo{}, status.Errorf(codes.Internal, "check agent certificate revocation: %v", err)
	}
	if revoked {
		a.lineage().presentedRevoked(ctx, info)
		return mtls.PeerCertInfo{}, status.Error(codes.PermissionDenied, "agent certificate has been revoked")
	}
	offboarded, err := a.store.AgentOffboarded(ctx, info.TenantID, agentID)
	if err != nil {
		return mtls.PeerCertInfo{}, status.Errorf(codes.Internal, "check agent offboarding: %v", err)
	}
	if offboarded {
		return mtls.PeerCertInfo{}, status.Error(codes.PermissionDenied, "agent has been offboarded")
	}
	if a.renewExpiredFor > 0 && !time.Now().Before(info.NotAfter) {
		return info, a.expiredCertificateIsLatest(ctx, info, agentID)
	}
	if err := ensureAgentCertificateBinding(ctx, a.store, a.log, info); err != nil {
		if errors.Is(err, errAgentCertificateNotEnrolled) {
			return mtls.PeerCertInfo{}, status.Error(codes.PermissionDenied, "agent certificate is not enrolled for this name")
		}
		return mtls.PeerCertInfo{}, status.Error(codes.Unavailable, "agent certificate binding is unavailable")
	}
	return info, nil
}

// expiredCertificateIsLatest lets an expired certificate be renewed only if the control
// plane has given its agent no later one. A copy of an agent's old key is worth nothing
// while the agent itself keeps renewing.
func (a *agentService) expiredCertificateIsLatest(ctx context.Context, info mtls.PeerCertInfo, agentID string) error {
	latest, err := a.store.AgentCertificateLatest(ctx, info.TenantID, agentID, info.Serial, info.FingerprintSHA256, time.Now().Add(-a.renewExpiredFor))
	if err != nil {
		return status.Error(codes.Unavailable, "agent certificate binding is unavailable")
	}
	if !latest {
		return status.Error(codes.PermissionDenied, "this expired agent certificate is not the latest one of its agent; enroll the agent again")
	}
	if a.logger != nil {
		a.logger.Info("renewing an agent certificate that has expired", slog.String("tenant_id", info.TenantID),
			slog.String("agent", info.CommonName), slog.Time("expired_at", info.NotAfter))
	}
	return nil
}

// expiredPeerGuard refuses a peer whose certificate has ended everything but its renewal.
// Only a listener with agent_channel.renew_expired_for admits one.
func expiredPeerGuard(ctx context.Context, method string) error {
	if info, err := peerInfo(ctx); err == nil && !time.Now().Before(info.NotAfter) && method != transport.FullMethodRenew {
		return status.Error(codes.PermissionDenied, "agent certificate has expired; it can only be renewed")
	}
	return nil
}

// Heartbeat records the agent's inventory/status under its certificate-derived tenant
// (AN-1), emits an agent.heartbeat event (AN-2), projects that event into the agents
// read model, and returns the next-beat hint.
func (a *agentService) Heartbeat(ctx context.Context, req *transport.HeartbeatRequest) (*transport.HeartbeatResponse, error) {
	resp, err := a.heartbeat(ctx, req)
	if err != nil {
		a.metrics.observeHeartbeat("failed")
		return nil, err
	}
	a.metrics.observeHeartbeat("success")
	return resp, nil
}

func (a *agentService) heartbeat(ctx context.Context, req *transport.HeartbeatRequest) (*transport.HeartbeatResponse, error) {
	ctx, info, release, err := a.beginPeerWork(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	beatInterval := a.beatInterval
	if beatInterval <= 0 {
		beatInterval = 30 * time.Second
	}
	if beatInterval < 250*time.Millisecond {
		beatInterval = 250 * time.Millisecond // The general channel budget is four RPCs/second.
	}
	allowed, retry, err := a.store.RateLimitTake(ctx, info.TenantID,
		"agent:heartbeat:"+info.FingerprintSHA256, agentHeartbeatBurst, agentHeartbeatRefillPerSecond(beatInterval))
	if err != nil {
		return nil, status.Error(codes.Unavailable, "agent heartbeat rate limit is unavailable; retry later")
	}
	if !allowed {
		setAgentRetryAfter(ctx, retry)
		return nil, status.Errorf(codes.ResourceExhausted, "agent heartbeat rate limit reached; retry after %s", retry.Round(time.Second))
	}
	if known, err := a.admittedAgent(ctx, info); err == nil {
		// A lowered quota must never strand an already enrolled host. This is a
		// heartbeat, not a new fleet slot.
		return a.recordHeartbeat(ctx, req, info, known)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, status.Error(codes.Unavailable, "agent registration state is unavailable; retry later")
	}
	var response *transport.HeartbeatResponse
	err = usage.WithCreationFence(ctx, info.TenantID, usage.MeterAgents, func(fenced context.Context) error {
		// Another replica may have committed this same stable agent ID while we
		// waited for admission. Re-read under the cross-replica fence.
		if known, readErr := a.admittedAgent(fenced, info); readErr == nil {
			response, readErr = a.recordHeartbeat(fenced, req, info, known)
			return readErr
		} else if !errors.Is(readErr, pgx.ErrNoRows) {
			return status.Error(codes.Unavailable, "agent registration state is unavailable; retry later")
		}
		if quotaErr := usage.AllowCreate(fenced, info.TenantID, usage.MeterAgents); quotaErr != nil {
			if errors.Is(quotaErr, usage.ErrQuotaExhausted) {
				return status.Error(codes.ResourceExhausted, quotaErr.Error())
			}
			return status.Error(codes.Unavailable, "agent quota authority is unavailable; retry later")
		}
		var recordErr error
		response, recordErr = a.recordHeartbeat(fenced, req, info, store.Agent{})
		return recordErr
	})
	if errors.Is(err, store.ErrResourceAdmissionBusy) {
		return nil, status.Error(codes.Unavailable, "agent registration is in progress; retry the heartbeat")
	}
	return response, err
}

// admittedAgent returns the row of an agent that has a slot in the fleet. An agent is listed from
// its enrollment, and takes its slot, under the tenant's quota, with its first heartbeat: until
// then this answers pgx.ErrNoRows, and nothing that it sends becomes a record of the tenant.
func (a *agentService) admittedAgent(ctx context.Context, info mtls.PeerCertInfo) (store.Agent, error) {
	row, err := a.store.GetAgent(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName))
	if err == nil && row.Status == store.AgentStatusEnrolled {
		return store.Agent{}, pgx.ErrNoRows
	}
	return row, err
}

// recordHeartbeat records a heartbeat and what it says about installed files.
func (a *agentService) recordHeartbeat(ctx context.Context, req *transport.HeartbeatRequest, info mtls.PeerCertInfo, known store.Agent) (*transport.HeartbeatResponse, error) {
	response, err := a.recordBeat(ctx, req, info, known)
	if err == nil && req.Executors != nil && req.Executors.Upgrade != nil {
		if err := a.recordUpgradeReport(ctx, info, req.Executors.Upgrade); err != nil {
			return nil, err
		}
	}
	if err != nil || req.ManagedFiles == nil {
		return response, err
	}
	if response.ReleaseFiles, err = a.recordManagedFiles(ctx, info, req.ManagedFiles); err != nil {
		return nil, err
	}
	return response, nil
}

// recordBeat validates a heartbeat and records it, or, when it says nothing that
// the agent's recorded one did not, only moves the agent's row to it. known is that row,
// empty for an agent whose first heartbeat this is.
func (a *agentService) recordBeat(ctx context.Context, req *transport.HeartbeatRequest, info mtls.PeerCertInfo, known store.Agent) (*transport.HeartbeatResponse, error) {
	if req == nil || !validAgentHeartbeatText(req.Version, 128) || !validAgentHeartbeatText(req.Status, 64) {
		return nil, status.Error(codes.InvalidArgument, "heartbeat version and status must be bounded printable UTF-8")
	}
	// The agent id/name is the certificate's common name — the attacker-proof
	// identity — not the request's AgentID (which is advisory/observability only).
	name := info.CommonName
	status_ := req.Status
	if status_ == "" {
		status_ = "active"
	}
	if a.log == nil {
		return nil, status.Error(codes.FailedPrecondition, "agent event log is not configured")
	}
	beatPayload := projections.AgentHeartbeat{
		ID: agentRowID(info.TenantID, name), Agent: name, Version: req.Version, Status: status_, CertSerial: info.Serial,
		// The roles come off the certificate this heartbeat authenticated with
		// (epic A2), never off the request — the same source the claim path reads,
		// so the console cannot show a capability the fabric would refuse.
		Roles: info.Roles,
	}
	// B3: the host's Workload API posture. Unlike roles this IS taken from the
	// request, and legitimately so — it is a report about what this agent is
	// doing on its own machine, not a claim about what it is permitted to do.
	// Nothing is authorized by it; it is read by the console and nothing else.
	if served, svids, reported := workloadAPIPosture(req.Inventory); reported {
		beatPayload.WorkloadAPIServed = &served
		beatPayload.WorkloadAPISVIDs = &svids
	}
	if req.EnrollmentProxy != nil {
		if req.EnrollmentProxy.Serving && !agentHasRole(info.Roles, "network") {
			return nil, status.Error(codes.PermissionDenied, "only a certificate-bound network relay may report a serving enrollment proxy")
		}
		report, err := validatedEnrollmentProxyReport(req.EnrollmentProxy)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid enrollment proxy report: %v", err)
		}
		beatPayload.EnrollmentProxy = report
	}
	eventSchemaVersion := events.DefaultSchemaVersion
	if req.RelayPlugins != nil {
		if !agentHasRole(info.Roles, mtls.AgentRoleNetwork) {
			return nil, status.Error(codes.PermissionDenied, "only a certificate-bound network relay may report loaded connector plugins")
		}
		report, err := a.validatedRelayPluginCensus(ctx, info, req.RelayPlugins)
		if err != nil {
			return nil, err
		}
		beatPayload.RelayPlugins = report
		eventSchemaVersion = projections.AgentHeartbeatPluginCensusSchemaVersion
	}
	if req.RevocationCaches != nil {
		if !agentHasRole(info.Roles, mtls.AgentRoleNetwork) {
			return nil, status.Error(codes.PermissionDenied, "only a certificate-bound network relay may report serving revocation caches")
		}
		report, err := a.validatedRevocationCachePosture(ctx, info, req.RevocationCaches)
		if err != nil {
			return nil, err
		}
		beatPayload.RevocationCaches = report
		eventSchemaVersion = projections.AgentHeartbeatRevocationCacheSchemaVersion
	}
	if req.Executors != nil {
		a.endSetAsideReport(ctx, info, agentRowID(info.TenantID, info.CommonName), req.Executors.SetAsideReport)
		// A62: the binary's own executor census. A self-report over the
		// authenticated channel that authorizes nothing; bounded here and in
		// the projector so a heartbeat cannot carry arbitrary bulk.
		census := &projections.AgentExecutorCensus{Version: strings.TrimSpace(req.Executors.Version), Kinds: []projections.AgentExecutorKind{}, HostTLSProbe: req.Executors.HostTLSProbe, HostProfileError: strings.TrimSpace(req.Executors.HostProfileError),
			PendingReportError: strings.TrimSpace(req.Executors.PendingReportError)}
		for _, root := range req.Executors.HostRoots {
			// Bounded like every other self-reported field; a list cut short stays a list of facts.
			if root = strings.TrimSpace(root); root != "" && len(root) <= projections.AgentHostRootMaxBytes && len(census.HostRoots) < projections.AgentHostRootsMax {
				census.HostRoots = append(census.HostRoots, root)
			}
		}
		if len(census.PendingReportError) > 512 {
			// B13-R1: bounded like the relay CA bundle's reload error below.
			census.PendingReportError = census.PendingReportError[:512]
		}
		if req.Executors.SSHTrust != nil {
			readiness := *req.Executors.SSHTrust
			if err := readiness.Validate(); err != nil {
				return nil, status.Error(codes.InvalidArgument, "invalid SSH trust readiness")
			}
			census.SSHTrust = &readiness
		}
		if census.Version == "" {
			census.Version = strings.TrimSpace(req.Version)
		}
		if bundle := req.Executors.RelayCABundle; bundle != nil {
			// A86: bounded like every other self-reported field.
			reported := projections.AgentRelayCABundle{SHA256: strings.TrimSpace(bundle.SHA256), LoadedAt: bundle.LoadedAt.UTC(), Error: strings.TrimSpace(bundle.Error)}
			if len(reported.SHA256) > 64 {
				reported.SHA256 = reported.SHA256[:64]
			}
			if len(reported.Error) > 512 {
				reported.Error = reported.Error[:512]
			}
			census.RelayCABundle = &reported
		}
		if egress := req.Executors.RelayEgress; egress != nil {
			// A190-L1: bounded like every other self-reported field. Whether
			// the relay has an allowlist comes from its whole report, so a
			// list cut short never reads as no allowlist; Truncated says the
			// recorded list is shorter than the relay's.
			reported := projections.AgentRelayEgress{Allow: []string{}}
			for _, entry := range egress.Allow {
				entry = strings.TrimSpace(entry)
				if entry == "" {
					continue
				}
				reported.Restricted = true
				if !projections.ValidRelayEgressEntry(entry) || len(reported.Allow) == projections.AgentRelayEgressMaxEntries {
					reported.Truncated = true
					continue
				}
				reported.Allow = append(reported.Allow, entry)
			}
			census.RelayEgress = &reported
		}
		for _, kind := range req.Executors.Kinds {
			census.Kinds = append(census.Kinds, projections.AgentExecutorKind{
				Kind: strings.TrimSpace(kind.Kind), Connectors: append([]string(nil), kind.Connectors...),
				MissingFlags: append([]string(nil), kind.MissingFlags...),
			})
		}
		beatPayload.Executors = census
		eventSchemaVersion = projections.AgentHeartbeatExecutorCensusSchemaVersion
	}
	if req.SSHKRL != nil {
		// A109: the host's signed receipt for the OpenSSH KRL its sshd
		// enforces. A report about this host, verified against the exact
		// certificate behind this call; it authorizes nothing.
		if !agentHasRole(info.Roles, mtls.AgentRoleHost) {
			return nil, status.Error(codes.PermissionDenied, "only a certificate-bound host agent may report an SSH KRL receipt")
		}
		report, err := a.validatedSSHKRLReceipt(ctx, info, req.SSHKRL)
		if err != nil {
			return nil, err
		}
		beatPayload.SSHKRL = report
		eventSchemaVersion = projections.AgentHeartbeatSSHKRLSchemaVersion
	}
	if req.AgentTimeUnixMilli > 0 {
		// A194: the agent's clock reading. The projection compares it with
		// the event's time; nothing here trusts it for anything else.
		beatPayload.AgentTimeUnixMilli = req.AgentTimeUnixMilli
		eventSchemaVersion = projections.AgentHeartbeatClockSchemaVersion
	}
	if beatPayload.Executors != nil && beatPayload.Executors.SSHTrust != nil {
		eventSchemaVersion = projections.AgentHeartbeatSSHTrustSchemaVersion
	}
	if beatPayload.Executors != nil && beatPayload.Executors.RelayEgress != nil {
		eventSchemaVersion = projections.AgentHeartbeatRelayEgressSchemaVersion
	}
	payload, err := json.Marshal(beatPayload)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "encode agent heartbeat event: %v", err)
	}
	if len(payload) > agentMaxHeartbeatEventBytes {
		return nil, status.Errorf(codes.InvalidArgument, "heartbeat event exceeds %d bytes", agentMaxHeartbeatEventBytes)
	}
	if err := inputtext.ValidateJSONStrings(payload); err != nil {
		return nil, status.Error(codes.InvalidArgument, "heartbeat report contains unsafe text")
	}
	if err := projections.ValidateAgentHeartbeat(eventSchemaVersion, info.TenantID, beatPayload); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid heartbeat report: %v", err)
	}
	digest, err := projections.AgentHeartbeatDigest(payload)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "digest agent heartbeat: %v", err)
	}
	if now := time.Now().UTC(); a.heartbeatSaysNothingNew(known, digest, beatPayload.AgentTimeUnixMilli, now) {
		row, err := projections.AgentHeartbeatRow(info.TenantID, beatPayload, now)
		if err == nil {
			err = a.store.RefreshAgentHeartbeat(ctx, row)
		}
		if err != nil {
			return nil, status.Errorf(codes.Internal, "refresh agent heartbeat: %v", err)
		}
		return a.heartbeatResponse(ctx, info, req, now), nil
	}
	allowed, retry, err := a.store.RateLimitTakeCost(ctx, info.TenantID,
		"agent:heartbeat-bytes:"+agentRowID(info.TenantID, info.CommonName),
		agentHeartbeatDailyBytes, float64(agentHeartbeatDailyBytes)/float64((24*time.Hour).Seconds()), float64(len(payload)))
	if err != nil {
		return nil, status.Error(codes.Unavailable, "agent heartbeat byte budget is unavailable; retry later")
	}
	if !allowed {
		return nil, status.Errorf(codes.ResourceExhausted, "agent heartbeat byte budget reached; retry after %s", retry.Round(time.Second))
	}
	ev, err := a.log.Append(ctx, events.Event{
		Type: projections.EventAgentHeartbeat, TenantID: info.TenantID,
		SchemaVersion: eventSchemaVersion, Data: payload,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "record agent heartbeat event: %v", err)
	}
	if err := projections.New(a.store).Apply(ctx, ev); err != nil {
		return nil, status.Errorf(codes.Internal, "project agent heartbeat: %v", err)
	}
	return a.heartbeatResponse(ctx, info, req, ev.Time), nil
}

// heartbeatSaysNothingNew reports whether the event log already holds what a heartbeat
// says: the agent's recorded one said the same within the last day, and the agent's clock
// has not crossed the warning threshold since the one before this.
func (a *agentService) heartbeatSaysNothingNew(known store.Agent, digest string, agentTimeUnixMilli int64, now time.Time) bool {
	if known.HeartbeatRecordedAt == nil || known.FirstHeartbeatAt == nil || known.HeartbeatDigest != digest {
		return false
	}
	if age := now.Sub(*known.HeartbeatRecordedAt); age < 0 || age >= projections.ReportRecordedAgainAfter {
		return false
	}
	wasPast := known.ClockSkewMillis != nil && a.clockPastWarning(*known.ClockSkewMillis)
	isPast := agentTimeUnixMilli > 0 && a.clockPastWarning(agentTimeUnixMilli-now.UnixMilli())
	return wasPast == isPast
}

// clockPastWarning reports whether an agent's clock is further from the control plane's
// than the warning threshold (A194).
func (a *agentService) clockPastWarning(skewMillis int64) bool {
	skew := time.Duration(skewMillis) * time.Millisecond
	return a.clockSkewWarning > 0 && (skew > a.clockSkewWarning || skew < -a.clockSkewWarning)
}

func validAgentHeartbeatText(value string, maxBytes int) bool {
	if len(value) > maxBytes || inputtext.ValidateString(value) != nil {
		return false
	}
	for _, r := range value {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// heartbeatResponse answers an accepted heartbeat: the next-beat hint, the control
// plane's clock when it accepted the heartbeat and whether the agent's is past the
// warning threshold (A194), and whether an operator's role grant awaits a renewal (A191).
func (a *agentService) heartbeatResponse(ctx context.Context, info mtls.PeerCertInfo, req *transport.HeartbeatRequest, at time.Time) *transport.HeartbeatResponse {
	beat := a.beatInterval
	if beat <= 0 {
		beat = 30 * time.Second
	}
	resp := &transport.HeartbeatResponse{
		TenantID:             info.TenantID,
		NextHeartbeatSeconds: int64(beat / time.Second),
		ServerTimeUnixMilli:  at.UnixMilli(),
	}
	if req.AgentTimeUnixMilli > 0 {
		resp.ClockSkewWarning = a.clockPastWarning(req.AgentTimeUnixMilli - at.UnixMilli())
	}
	if req.WorkloadEntries != nil && a.syncWorkloadEntries != nil {
		entries, err := a.syncWorkloadEntries(ctx, info, req.WorkloadEntries.Applied)
		if err != nil {
			// The agent keeps what it has and asks again at the next beat.
			slog.WarnContext(ctx, "agent heartbeat: could not sync workload entries",
				slog.String("tenant_id", info.TenantID), slog.String("agent", info.CommonName), slog.String("error", err.Error()))
		}
		resp.Workload = entries
	}
	// An operator changed the roles this agent's next certificate carries. Ask
	// it to renew now rather than at its scheduled rotation; a failed lookup
	// only leaves the agent on its schedule.
	if grant, found, gerr := a.store.AgentRoleGrant(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName)); gerr == nil && found && grant.Pending() {
		resp.RenewCertificate = true
	}
	return resp
}

func (a *agentService) validatedSSHKRLReceipt(ctx context.Context, info mtls.PeerCertInfo,
	report *sshkrlreceipt.Report) (*projections.AgentSSHKRLReceipt, error) {
	if report.IssuedAtUnix <= 0 {
		return nil, status.Error(codes.PermissionDenied, "SSH KRL receipt has no issued-at")
	}
	issued := time.Unix(report.IssuedAtUnix, 0).UTC()
	if delta := time.Now().UTC().Sub(issued); delta > receiptSkew || delta < -receiptSkew {
		return nil, status.Error(codes.PermissionDenied, "SSH KRL receipt issued-at is outside the accepted window")
	}
	canonical, err := (sshkrlreceipt.Statement{
		TenantID: info.TenantID, AgentCommonName: info.CommonName,
		Receipt: report.Receipt, IssuedAtUnix: report.IssuedAtUnix,
	}).Canonical()
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "SSH KRL receipt is invalid: %v", err)
	}
	if err := mtls.VerifyStatement(info.LeafDER, canonical, report.Signature); err != nil {
		return nil, status.Error(codes.PermissionDenied, "SSH KRL receipt signature does not verify against the presented certificate")
	}
	if a.store != nil {
		prior, err := a.store.AgentSSHKRLReportedAt(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName))
		switch {
		case err == nil && prior != nil && !issued.After(*prior):
			return nil, status.Error(codes.FailedPrecondition, "SSH KRL receipt is not newer than the accepted receipt")
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return nil, status.Errorf(codes.Internal, "read prior SSH KRL receipt: %v", err)
		}
	}
	return &projections.AgentSSHKRLReceipt{
		Receipt: report.Receipt, IssuedAtUnix: report.IssuedAtUnix,
		Signature: append([]byte(nil), report.Signature...), Statement: string(canonical),
		SignerFingerprint: strings.ToLower(strings.TrimSpace(info.FingerprintSHA256)),
	}, nil
}

func (a *agentService) validatedRelayPluginCensus(ctx context.Context, info mtls.PeerCertInfo,
	report *plugincensus.Report) (*projections.AgentRelayPluginCensus, error) {
	if report == nil {
		return nil, nil
	}
	now := time.Now().UTC()
	if report.IssuedAtUnix <= 0 {
		return nil, status.Error(codes.PermissionDenied, "relay plugin census has no issued-at")
	}
	issued := time.Unix(report.IssuedAtUnix, 0).UTC()
	if delta := now.Sub(issued); delta > receiptSkew || delta < -receiptSkew {
		return nil, status.Error(codes.PermissionDenied, "relay plugin census issued-at is outside the accepted window")
	}
	statement := plugincensus.Statement{
		TenantID: info.TenantID, AgentCommonName: info.CommonName,
		Plugins: report.Plugins, IssuedAtUnix: report.IssuedAtUnix,
	}
	canonical, err := statement.Canonical()
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "relay plugin census is not normalized: %v", err)
	}
	if err := mtls.VerifyStatement(info.LeafDER, canonical, report.Signature); err != nil {
		return nil, status.Error(codes.PermissionDenied, "relay plugin census signature does not verify against the presented certificate")
	}
	if a.store != nil {
		prior, err := a.store.GetAgent(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName))
		switch {
		case err == nil && prior.RelayPluginsReportedAt != nil && !issued.After(*prior.RelayPluginsReportedAt):
			return nil, transport.ErrStalePluginCensus
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return nil, status.Errorf(codes.Internal, "read prior relay plugin census: %v", err)
		}
	}
	return &projections.AgentRelayPluginCensus{
		Plugins: report.Plugins, IssuedAtUnix: report.IssuedAtUnix,
		Signature: append([]byte(nil), report.Signature...), Statement: string(canonical),
		SignerFingerprint: strings.ToLower(strings.TrimSpace(info.FingerprintSHA256)),
	}, nil
}

func (a *agentService) validatedRevocationCachePosture(ctx context.Context, info mtls.PeerCertInfo,
	report *revcacheposture.Report) (*projections.AgentRevocationCachePosture, error) {
	if report == nil {
		return nil, nil
	}
	now := time.Now().UTC()
	if report.IssuedAtUnix <= 0 {
		return nil, status.Error(codes.PermissionDenied, "revocation cache posture has no issued-at")
	}
	issued := time.Unix(report.IssuedAtUnix, 0).UTC()
	if delta := now.Sub(issued); delta > receiptSkew || delta < -receiptSkew {
		return nil, status.Error(codes.PermissionDenied, "revocation cache posture issued-at is outside the accepted window")
	}
	statement := revcacheposture.Statement{
		TenantID: info.TenantID, AgentCommonName: info.CommonName,
		Entries: report.Entries, IssuedAtUnix: report.IssuedAtUnix,
	}
	canonical, err := statement.Canonical()
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "revocation cache posture is not normalized: %v", err)
	}
	if err := mtls.VerifyStatement(info.LeafDER, canonical, report.Signature); err != nil {
		return nil, status.Error(codes.PermissionDenied, "revocation cache posture signature does not verify against the presented certificate")
	}
	if a.store != nil {
		prior, err := a.store.GetAgent(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName))
		switch {
		case err == nil && prior.RevocationCachesReportedAt != nil && !issued.After(*prior.RevocationCachesReportedAt):
			return nil, status.Error(codes.FailedPrecondition, "revocation cache posture is not newer than the accepted posture")
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return nil, status.Errorf(codes.Internal, "read prior revocation cache posture: %v", err)
		}
	}
	return &projections.AgentRevocationCachePosture{
		Entries: report.Entries, IssuedAtUnix: report.IssuedAtUnix,
		Signature: append([]byte(nil), report.Signature...), Statement: string(canonical),
		SignerFingerprint: strings.ToLower(strings.TrimSpace(info.FingerprintSHA256)),
	}, nil
}

func agentHasRole(roles []string, want string) bool {
	for _, role := range roles {
		if role == want {
			return true
		}
	}
	return false
}

func validatedEnrollmentProxyReport(report *transport.EnrollmentProxyReport) (*projections.EnrollmentProxyReport, error) {
	if report == nil {
		return nil, nil
	}
	segment := strings.TrimSpace(report.Segment)
	publicURL := strings.TrimSpace(report.PublicURL)
	if len(segment) > 128 {
		return nil, errors.New("segment exceeds 128 bytes")
	}
	if len(publicURL) > 2048 {
		return nil, errors.New("public_url exceeds 2048 bytes")
	}
	if report.HealthyUpstreams < 0 || report.UnhealthyUpstreams < 0 || report.UnknownUpstreams < 0 ||
		report.UpstreamFailures < 0 || report.ForwardedRequests < 0 || report.RefusedRequests < 0 {
		return nil, errors.New("health and request counters must be non-negative")
	}
	if report.Serving {
		if segment == "" || publicURL == "" {
			return nil, errors.New("a serving relay requires segment and public_url")
		}
		if report.HealthyUpstreams+report.UnhealthyUpstreams+report.UnknownUpstreams == 0 {
			return nil, errors.New("a serving relay requires at least one configured upstream")
		}
		u, err := url.Parse(publicURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("public_url must be one HTTPS authority with no credentials, path, query, or fragment")
		}
		publicURL = "https://" + u.Host
	}
	return &projections.EnrollmentProxyReport{
		Serving: report.Serving, Segment: segment, PublicURL: publicURL,
		HealthyUpstreams: report.HealthyUpstreams, UnhealthyUpstreams: report.UnhealthyUpstreams,
		UnknownUpstreams: report.UnknownUpstreams,
		UpstreamFailures: report.UpstreamFailures, ForwardedRequests: report.ForwardedRequests,
		RefusedRequests: report.RefusedRequests, LastForwardedAt: report.LastForwardedAt,
		LastFailoverAt: report.LastFailoverAt,
	}, nil
}

// Renew signs the agent's rotation CSR into a fresh client certificate bound to the
// SAME tenant the presented certificate carries (AN-1) — through the AGENT CA key in
// the isolated signer (AN-3/AN-4). It is idempotent on (agent, presented serial,
// exact CSR): a byte-identical retry returns the original chain, while changing
// the key inside the same renewal slot fails closed instead of returning a
// certificate for the wrong key (AN-5). It emits agent.cert.renewed
// (AN-2). The agent's private key never reaches the control plane; only its CSR does.
func (a *agentService) Renew(ctx context.Context, req *transport.RenewRequest) (*transport.RenewResponse, error) {
	ctx, info, release, err := a.beginPeerWork(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if len(req.CSRDER) == 0 {
		return nil, status.Error(codes.InvalidArgument, "renewal requires a CSR")
	}
	// Renewal rotates the key of the agent that authenticated; it never changes
	// which agent the certificate names (F271). The served channel identifies an
	// agent by its certificate's common name, so a CSR naming another agent would
	// let this one report as, and claim the work of, that agent.
	if csrName, err := mtls.CSRCommonName(req.CSRDER); err != nil {
		return nil, status.Error(codes.InvalidArgument, "renewal CSR is not a valid certificate request")
	} else if csrName != info.CommonName {
		return nil, status.Errorf(codes.PermissionDenied, "renewal keeps the agent's name: the CSR names %q but this certificate belongs to %q", csrName, info.CommonName)
	}
	if a.caSigner == nil || len(a.caCertDER) == 0 {
		return nil, status.Error(codes.FailedPrecondition, "agent CA is not provisioned")
	}
	if a.log == nil {
		return nil, status.Error(codes.FailedPrecondition, "agent event log is not configured")
	}
	// The renewed certificate is attributed to the certificate's tenant via the
	// SPIFFE SAN — built from info.TenantID (the verified cert), never the CSR.
	spiffeURI := mtls.AgentSPIFFEID(info.TenantID, info.CommonName)
	// Roles ride across the rotation unchanged (epic A2): they are read off the
	// certificate the agent just authenticated with, so a renewal neither grants
	// a capability nor — the likelier accident — strips one. The one exception is
	// an operator's grant (A191): a pending agent.roles.granted names the complete
	// role set this renewal signs instead, and the renewal event marks it applied.
	roles := mtls.NormalizeAgentRoles(info.Roles)
	grantEventID := ""
	grant, granted, err := a.store.AgentRoleGrant(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName))
	if err != nil {
		return nil, status.Error(codes.Unavailable, "agent role grants are unavailable; retry later")
	}
	if granted && grant.Pending() {
		roles, grantEventID = mtls.NormalizeAgentRoles(grant.Roles), grant.EventID
	}
	// Roles never come from the CSR. One that asks for a role this renewal is
	// not signing is refused by name rather than quietly signed without it.
	asked, err := mtls.AgentRolesFromCSR(req.CSRDER)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "renewal CSR is not a valid certificate request")
	}
	if beyond := mtls.AgentRolesBeyond(asked, roles); len(beyond) > 0 {
		return nil, status.Errorf(codes.PermissionDenied, "the renewal CSR asks for role %s, which this agent was not granted; roles come from an operator's grant (agents:relay.grant), never the CSR", strings.Join(beyond, ", "))
	}
	roleURIs := make([]string, 0, len(roles))
	for _, role := range roles {
		roleURIs = append(roleURIs, mtls.AgentRoleSPIFFEID(info.TenantID, info.CommonName, role))
	}
	bindings, err := agentCertificateAuthorityURIs(ctx, a.store, a.log, info.TenantID, info.LeafDER)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "agent tenant registration authority is unavailable")
	}
	roleURIs = append(roleURIs, bindings...)
	if err := refuseCompromisedCSRKey(ctx, a.store, info.TenantID, req.CSRDER); err != nil {
		if detail := crypto.SubjectKeyRefusalDetail(err); detail != "" {
			return nil, status.Error(codes.InvalidArgument, detail)
		}
		return nil, status.Error(codes.Unavailable, "agent key check is unavailable")
	}
	// AN-5: the raw slot is the agent + serial it presented, while the immutable
	// binding is the exact CSR digest. A byte-identical retry returns the original
	// chain; a different CSR is a second renewal, which the lineage rule decides.
	key := "agent-renew:" + info.CommonName + ":" + info.Serial
	binding := crypto.SHA256Hex(req.CSRDER)
	sign := func(ctx context.Context) ([]byte, error) {
		chainPEM, serr := crypto.SignAgentClientCSR(a.caCertDER, a.caSigner, req.CSRDER, spiffeURI, roleURIs, agentClientCertTTL)
		if serr != nil {
			return nil, serr
		}
		// AN-2: record the renewal as an event (no key material — only the public
		// identity + serial). The read model can project agent cert state from it.
		if a.log != nil {
			leafDER, derr := mtls.FirstCertDER(chainPEM)
			if derr != nil {
				return nil, derr
			}
			issued, derr := certinfo.Inspect(leafDER)
			if derr != nil {
				return nil, derr
			}
			previous, derr := certinfo.Inspect(info.LeafDER)
			if derr != nil {
				return nil, derr
			}
			payload, perr := json.Marshal(projections.AgentCertRenewed{
				ID: agentRowID(info.TenantID, info.CommonName), Agent: info.CommonName, OldSerial: info.Serial,
				OldFingerprint: info.FingerprintSHA256, OldNotAfter: &previous.NotAfter,
				NewSerial: issued.SerialNumber, NewFingerprint: issued.SHA256Fingerprint, NotAfter: &issued.NotAfter,
				Roles: roles, RoleGrantEventID: grantEventID,
			})
			if perr != nil {
				return nil, perr
			}
			ev, aerr := a.log.Append(ctx, events.Event{
				Type: projections.EventAgentCertRenewed, TenantID: info.TenantID,
				SchemaVersion: projections.AgentCertRenewedBindingSchemaVersion, Data: payload,
			})
			if aerr != nil {
				return nil, aerr
			}
			if perr := projections.New(a.store).Apply(ctx, ev); perr != nil {
				return nil, perr
			}
		}
		return chainPEM, nil
	}
	out, err := a.idem.DoSuccessor(ctx, info.TenantID, key, binding, func(ctx context.Context) ([]byte, error) {
		return a.lineage().renew(ctx, info, sign)
	})
	if err != nil {
		switch {
		case errors.Is(err, errAgentKeyReused):
			return nil, status.Error(codes.PermissionDenied, errAgentKeyReused.Error())
		case errors.Is(err, orchestrator.ErrRenewalLimit):
			return nil, status.Error(codes.AlreadyExists, err.Error())
		case errors.Is(err, store.ErrIdentityIssuanceBusy):
			return nil, status.Error(codes.Unavailable, "another renewal of this agent is in progress; retry later")
		}
		return nil, status.Errorf(codes.Internal, "renew agent certificate: %v", err)
	}
	naUnix, _ := mtls.CertNotAfterUnix(out)
	return &transport.RenewResponse{CertChainPEM: out, NotAfterUnix: naUnix}, nil
}

// ReportInventory records a metadata-only host inventory batch under the
// certificate-derived tenant (AN-1). The server creates a discovery source/run and
// records every valid finding through orchestrator discovery events (AN-2); no
// read-model table is mutated directly.
func (a *agentService) ReportInventory(ctx context.Context, req *transport.InventoryRequest) (*transport.InventoryResponse, error) {
	ctx, info, release, err := a.beginPeerWork(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if a.orch == nil {
		return nil, status.Error(codes.FailedPrecondition, "agent inventory orchestrator is not configured")
	}
	// The completed discovery event names an enrolled agent row. Requiring the
	// first heartbeat makes that foreign-key binding explicit and keeps a report
	// from becoming authoritative before fleet admission and quota checks.
	if _, err := a.admittedAgent(ctx, info); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, status.Error(codes.FailedPrecondition, "send an authenticated heartbeat before inventory")
		}
		return nil, status.Error(codes.Unavailable, "agent registration state is unavailable; retry later")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "inventory report requires at least one finding")
	}
	// P7-L2: an MCP client configuration report is the host's whole
	// inventory, so an empty one says every configured server is gone.
	// An explicit scope lets an agent report an empty filesystem after
	// removing its last certificate. Never infer absence from a legacy batch.
	if k := strings.TrimSpace(req.SourceKind); len(req.Findings) == 0 && k != agentdiscovery.SourceMCPClientConfig && k != agentdiscovery.SourceTrustStore && req.FilesystemScope == "" {
		return nil, status.Error(codes.InvalidArgument, "inventory report requires at least one finding")
	}
	if len(req.Findings) > agentMaxInventoryFindings {
		return nil, status.Errorf(codes.InvalidArgument, "inventory report has %d findings; maximum is %d", len(req.Findings), agentMaxInventoryFindings)
	}
	if inputtext.ValidateString(req.SourceKind) != nil {
		return nil, status.Error(codes.InvalidArgument, "inventory source kind must be valid UTF-8 without NUL")
	}
	sourceKind := strings.TrimSpace(req.SourceKind)
	// An address is read by a scan of the network, whose results arrive as job results.
	// A report of what is on a host cannot speak for one.
	if claimsNetworkRead(sourceKind + ":") {
		return nil, status.Error(codes.InvalidArgument, "an inventory report cannot use a network source kind: a scan of the network reads addresses")
	}
	managedKeys, err := a.managedPrivateKeyFindings(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName), req)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "match managed host keys: %v", err)
	}
	managedCertificates, err := a.managedCertificateFindings(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName), req)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "match managed certificate files: %v", err)
	}
	// X1: what an observer saw on the wire is accepted only from an agent whose
	// certificate carries the observer role, and only as observation kinds.
	if sourceKind == agentObserverSourceKind && !agentHasRole(info.Roles, mtls.AgentRoleObserver) {
		return nil, status.Error(codes.PermissionDenied, "observation reports need the observer role; this agent's certificate does not carry it")
	}
	// X5: what a session observer read from its host's TLS libraries is
	// accepted only from a certificate carrying the session-observer role, and
	// only as TLS sessions.
	if sourceKind == agentSessionObserverSourceKind && !agentHasRole(info.Roles, mtls.AgentRoleSessionObserver) {
		return nil, status.Error(codes.PermissionDenied, "TLS session reports need the session-observer role; this agent's certificate does not carry it")
	}
	// C0258: one bad finding is refused and counted; the good ones in the same
	// report are still recorded. A report with nothing valid keeps its error.
	var firstRefusal error
	refused := 0
	refuse := func(err error) {
		if firstRefusal == nil {
			firstRefusal = err
		}
		refused++
	}
	findings := make([]store.DiscoveryFinding, 0, len(req.Findings))
findingLoop:
	for _, f := range req.Findings {
		for _, value := range []string{f.Kind, f.Ref, f.Provenance, f.Fingerprint} {
			if inputtext.ValidateString(value) != nil {
				refuse(status.Error(codes.InvalidArgument, "inventory finding text must be valid UTF-8 without NUL"))
				continue findingLoop
			}
		}
		for key, value := range f.Metadata {
			if inputtext.ValidateString(key) != nil || inputtext.ValidateString(value) != nil {
				refuse(status.Error(codes.InvalidArgument, "inventory metadata must be valid UTF-8 without NUL"))
				continue findingLoop
			}
		}
		// A path goes into commands that a person is asked to run; no file that
		// trstctl has to know about has a line break or an escape in its name.
		if strings.ContainsFunc(f.Ref, unicode.IsControl) || strings.ContainsFunc(f.Provenance, unicode.IsControl) {
			refuse(status.Error(codes.InvalidArgument, "inventory finding names must not have control characters"))
			continue findingLoop
		}
		if claimsNetworkRead(f.Provenance) {
			refuse(status.Errorf(codes.InvalidArgument, "inventory finding %q: a host's report cannot say that it read a network address", f.Ref))
			continue findingLoop
		}
		kind := strings.TrimSpace(f.Kind)
		if agentObservationKinds[kind] != (sourceKind == agentObserverSourceKind) {
			refuse(status.Errorf(codes.InvalidArgument, "inventory finding %q: observation kinds come only from the %s source, and that source reports only them", f.Ref, agentObserverSourceKind))
			continue findingLoop
		}
		if kind == agentSessionObserverStatusKind && strings.TrimSpace(f.Ref) != agentSessionObserverStatusRef {
			refuse(status.Errorf(codes.InvalidArgument, "session observer status finding must use the reference %q", agentSessionObserverStatusRef))
			continue findingLoop
		}
		if (kind == agentSessionObservationKind || kind == agentSessionObserverStatusKind) != (sourceKind == agentSessionObserverSourceKind) {
			refuse(status.Errorf(codes.InvalidArgument, "inventory finding %q: TLS sessions come only from the %s source, and that source reports only them", f.Ref, agentSessionObserverSourceKind))
			continue findingLoop
		}
		if sourceKind == agentTrustStoreFindingKind {
			switch kind {
			case agentTrustStoreFindingKind:
				// Current agents already send the canonical kind.
			case "x509_certificate":
				// Backward compatibility for already deployed agents. This changes
				// classification only; the exact certificate/SPKI identity still
				// decides whether an authoritative Graph edge may exist.
				kind = agentTrustStoreFindingKind
			default:
				refuse(status.Errorf(codes.InvalidArgument, "trust-store inventory finding %q has unsupported kind %q", f.Ref, f.Kind))
				continue findingLoop
			}
		} else if kind == agentTrustStoreFindingKind {
			refuse(status.Errorf(codes.InvalidArgument, "trust-store inventory finding %q requires source kind %q", f.Ref, agentTrustStoreFindingKind))
			continue findingLoop
		}
		if kind == store.SSHTrustFindingKind {
			for _, reserved := range []string{"collection_mode", "target_address", "command_digest", "command_event_id"} {
				if _, supplied := f.Metadata[reserved]; supplied {
					refuse(status.Error(codes.InvalidArgument, "host SSH inventory cannot declare agentless collector provenance; use a bound SSH collection job"))
					continue findingLoop
				}
			}
			if err := validateSSHTrustHostCertificates(f.Metadata); err != nil {
				refuse(status.Errorf(codes.InvalidArgument, "SSH trust inventory finding %q: %v", f.Ref, err))
				continue findingLoop
			}
		}
		if err := validateAgentServiceDependencyFinding(sourceKind, f); err != nil {
			refuse(status.Errorf(codes.InvalidArgument, "service dependency inventory finding %q: %v", f.Ref, err))
			continue findingLoop
		}
		if err := validateAgentMCPServerFinding(sourceKind, f); err != nil {
			refuse(status.Errorf(codes.InvalidArgument, "MCP server inventory finding %q: %v", f.Ref, err))
			continue findingLoop
		}
		findingMetadata := f.Metadata
		if kind == agentTrustStoreFindingKind || kind == agentServiceDependencyFindingKind || kind == store.SSHTrustFindingKind || kind == "private_key" ||
			kind == agentdiscovery.FindingKindMCPServer {
			// The peer certificate, not client-provided metadata or a certificate
			// path, names the observing machine (A115: the SSH fleet view names a
			// host's sshd posture by it). Clone before stamping so request
			// objects remain immutable to interceptors and tests.
			findingMetadata = make(map[string]string, len(f.Metadata)+2)
			for key, value := range f.Metadata {
				findingMetadata[key] = value
			}
			findingMetadata["host"] = info.CommonName
			findingMetadata["agent_id"] = agentRowID(info.TenantID, info.CommonName)
		}
		risk := f.RiskScore
		if risk < 0 {
			risk = 0
		}
		if risk > 100 {
			risk = 100
		}
		if managedKeys[f.Ref+"\x00"+f.Fingerprint] != "" && risk == 85 &&
			findingMetadata["key_strength"] != "weak" && findingMetadata["file_mode_restricted"] == "true" {
			// The agent's blanket 85 means "key file found", not "foreign
			// key proven". Keep genuine weaknesses and unsafe file modes at
			// their reported severity even when this key is managed.
			risk = 0
		}
		if kind == "private_key" && findingMetadata["encrypted"] == "true" {
			// The control plane decides here too: an older agent rated an encrypted
			// file like a plain one. The finding says why it rates lower.
			risk = min(risk, agentdiscovery.PrivateKeyRisk(findingMetadata["key_strength"] == "weak", true))
			findingMetadata["risk_reason"] = agentdiscovery.LockedKeyRiskReason
		}
		if kind == agentTrustStoreFindingKind || kind == "x509_certificate" {
			// Part 4: the control plane's distrust list decides, not the report.
			// The agent's own rating may predate an operator entry or come from an
			// older agent, so the reported key and certificate hashes, authority
			// key identifier and issuer are matched again and any distrust claim in
			// the report is replaced; the agent's weak-key reasons stand, since only
			// it held the bytes.
			server := keyposture.RateReportedIdentity(findingMetadata["spki_sha256"], f.Fingerprint, findingMetadata["authority_key_id"], findingMetadata["issuer"])
			// A reported RSA key is rated again with the control plane's own
			// checks, which include the operator's blocklists, and kept for the
			// batch-GCD audit only when it is the certificate's own key.
			rsaKey, rsaReported := keyposture.ReportedRSAKey(findingMetadata[keyposture.MetaRSASPKI], findingMetadata["spki_sha256"])
			if rsaReported {
				server = server.Merge(keyposture.RateReportedRSAKey(rsaKey))
			}
			findingMetadata, risk = keyposture.MergeReported(findingMetadata, server, risk)
			if !rsaReported {
				delete(findingMetadata, keyposture.MetaRSASPKI)
			}
		}
		meta, err := metadataJSON(findingMetadata)
		if err != nil {
			refuse(status.Errorf(codes.InvalidArgument, "inventory finding %q metadata: %v", f.Ref, err))
			continue findingLoop
		}
		findings = append(findings, store.DiscoveryFinding{
			Kind: kind, Ref: f.Ref, Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: risk, Metadata: meta,
		})
	}
	if len(findings) == 0 && firstRefusal != nil {
		return nil, firstRefusal
	}
	run, recorded, rejected, err := a.orch.RecordAgentInventoryWithCoverage(ctx, info.TenantID, info.CommonName,
		agentRowID(info.TenantID, info.CommonName), sourceKind, findings, orchestrator.InventoryCoverage{
			FilesystemScope: req.FilesystemScope, FilesystemIncomplete: req.FilesystemIncomplete, Refused: refused,
		})
	if err != nil {
		if errors.Is(err, orchestrator.ErrDiscoveryFindingInvalid) {
			return nil, status.Error(codes.InvalidArgument, "inventory contains an oversized, invalid, or repeated finding")
		}
		if errors.Is(err, store.ErrResourceAdmissionBusy) {
			// Another report from this tenant is creating the same source; the
			// same report succeeds once that finishes.
			return nil, status.Error(codes.Unavailable, "inventory is being recorded; retry the same report")
		}
		return nil, status.Errorf(codes.Internal, "record agent inventory: %v", err)
	}
	if err := a.claimManagedPrivateKeyFindings(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName), run.ID, managedKeys); err != nil {
		return nil, status.Errorf(codes.Unavailable, "reconcile managed host keys: %v", err)
	}
	if err := a.claimManagedCertificateFindings(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName), run.ID, managedCertificates); err != nil {
		return nil, status.Errorf(codes.Unavailable, "reconcile managed certificate files: %v", err)
	}
	// X2-L5R: libraries and keystore keys are CBOM assets too. The report
	// is recorded either way; a failed CBOM write asks the agent to send it
	// again, which records it again idempotently.
	if err := a.recordAgentCBOM(ctx, info.TenantID, info.CommonName, sourceKind, findings); err != nil {
		return nil, status.Errorf(codes.Unavailable, "record agent inventory in the CBOM: %v", err)
	}
	return &transport.InventoryResponse{TenantID: info.TenantID, RunID: run.ID, Recorded: recorded, Rejected: rejected}, nil
}

// claimsNetworkRead reports whether a provenance says that a scan of the network made
// the finding.
func claimsNetworkRead(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.HasPrefix(value, "network:") || strings.HasPrefix(value, "network-relay:")
}

func validateAgentServiceDependencyFinding(sourceKind string, finding transport.InventoryFinding) error {
	sourceIsDependency := strings.TrimSpace(sourceKind) == agentServiceDependencyFindingKind
	kindIsDependency := strings.TrimSpace(finding.Kind) == agentServiceDependencyFindingKind
	if sourceIsDependency != kindIsDependency {
		return fmt.Errorf("source kind and finding kind must both be %q", agentServiceDependencyFindingKind)
	}
	if !sourceIsDependency {
		return nil
	}
	_, err := dependencyobs.ParseMap(finding.Metadata, finding.Ref)
	return err
}

// agentMCPServerMetadata is everything an MCP server finding (P7) may carry:
// where its configuration is and what it names, never a credential's value,
// and (P14-L2) the verdict of each static credential the agent checked.
var agentMCPServerMetadata = map[string]bool{"config_path": true, "format": true, "server_name": true, "transport": true,
	"command": true, "args": true, "url_host": true, "static_credential": true, "credential_fields": true, "credential_values": true,
	"credential_validity": true, "credential_validity_detail": true}

var agentMCPCredentialField = regexp.MustCompile(`^(command:env|command:arg|env|header|arg|url):[A-Za-z0-9_.:#-]{1,80}$`)

// agentMCPCommand is the closed shape of a reported server command: a program
// name only, never a command line that could carry a credential.
var agentMCPCommand = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,128}$`)

// agentMCPCredentialVerdict is one checked field's verdict (P14-L2):
// field=provider:state.
var agentMCPCredentialVerdict = regexp.MustCompile(`^((?:command:env|command:arg|env|header|arg|url):[A-Za-z0-9_.:#-]{1,80})=(github|gitlab|slack):(valid|invalid|unknown|unchecked)$`)

// validateAgentMCPServerFinding holds MCP client configuration reports to
// their closed shape: MCP server findings come only from that source and it
// reports only them, every metadata key is a known one, a credential is named
// by field and never carried, and a server's host carries no path, query or
// user information.
func validateAgentMCPServerFinding(sourceKind string, f transport.InventoryFinding) error {
	sourceIsMCP := strings.TrimSpace(sourceKind) == agentdiscovery.SourceMCPClientConfig
	kindIsMCP := strings.TrimSpace(f.Kind) == agentdiscovery.FindingKindMCPServer
	if sourceIsMCP != kindIsMCP {
		return fmt.Errorf("source kind %q and finding kind %q must both be MCP client configuration", sourceKind, f.Kind)
	}
	if !sourceIsMCP {
		return nil
	}
	for key, value := range f.Metadata {
		if !agentMCPServerMetadata[key] {
			return fmt.Errorf("metadata %q is not part of an MCP server finding", key)
		}
		if len(value) > 512 {
			return fmt.Errorf("metadata %q is longer than 512 characters", key)
		}
	}
	if v, ok := f.Metadata["command"]; ok && !agentMCPCommand.MatchString(v) {
		return errors.New("command must be a program name, not a command line")
	}
	if v := f.Metadata["credential_values"]; v != "" && v != "not_collected" {
		return errors.New("credential values are never collected")
	}
	reported := map[string]bool{}
	if fields := f.Metadata["credential_fields"]; fields != "" {
		for _, field := range strings.Split(fields, ",") {
			if !agentMCPCredentialField.MatchString(field) {
				return fmt.Errorf("credential field %q is not a field name", field)
			}
			reported[field] = true
		}
	}
	if verdicts := f.Metadata["credential_validity"]; verdicts != "" {
		for _, verdict := range strings.Split(verdicts, ",") {
			m := agentMCPCredentialVerdict.FindStringSubmatch(verdict)
			if m == nil || !reported[m[1]] {
				return fmt.Errorf("credential verdict %q must be a reported field's provider:state", verdict)
			}
		}
	} else if f.Metadata["credential_validity_detail"] != "" {
		return errors.New("credential_validity_detail needs credential_validity")
	}
	if host := f.Metadata["url_host"]; host != "" {
		scheme, rest, ok := strings.Cut(host, "://")
		if !ok || scheme == "" || rest == "" || strings.ContainsAny(rest, "/?#@") {
			return errors.New("url_host is scheme://host[:port] only")
		}
	}
	return nil
}

func metadataJSON(meta map[string]string) (json.RawMessage, error) {
	if len(meta) == 0 {
		return json.RawMessage(`{}`), nil
	}
	for k := range meta {
		if inlineAgentInventorySecretKey(k) {
			return nil, fmt.Errorf("field %q may contain credential material; use a reference or non-secret metadata", k)
		}
	}
	data, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

func inlineAgentInventorySecretKey(key string) bool {
	k := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	if strings.Contains(k, "ref") || strings.Contains(k, "name") || strings.Contains(k, "id") || strings.Contains(k, "fingerprint") {
		return false
	}
	switch k {
	case "password", "passphrase", "secret", "token", "private_key", "privatekey", "credential", "value":
		return true
	default:
		return strings.HasSuffix(k, "_secret") || strings.HasSuffix(k, "_token")
	}
}

// agentChannelServerCertificate uses the isolated agent CA to renew the listener's
// public certificate. The transport key and TLS verification stay in the crypto
// boundary; the agent CA private key stays in the signer process.
func (s *Server) agentChannelServerCertificate(hosts []string, lifetime time.Duration) (*mtls.RenewingServerCertificate, error) {
	return mtls.NewRenewingServerCertificate(s.AgentCACertPEM(), hosts, func(csr []byte) ([]byte, error) {
		return crypto.SignServerCertFromCSRWithURIs(s.agentCACertDER, s.agentCASigner, csr, hosts,
			[]string{mtls.AgentControlPlaneServerURI}, lifetime)
	})
}

// startAgentServerRenewal owns one bounded renewal worker for one listener. A
// stopped listener cancels the worker and destroys its locked transport key.
func (s *Server) startAgentServerRenewal(ctx context.Context, cert *mtls.RenewingServerCertificate, listener string) func() {
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	observe := func(expiry time.Time, err error) {
		s.agentMetrics.observeServerCertificate(listener, expiry, err)
		if err != nil {
			s.logger.Warn("agent listener server certificate renewal failed", "listener", listener, "expires_at", expiry, "error", err.Error())
		} else {
			s.logger.Info("agent listener server certificate ready", "listener", listener, "expires_at", expiry)
		}
	}
	observe(cert.NotAfter(), nil)
	go func() { defer close(done); cert.Run(workerCtx, observe) }()
	return func() { cancel(); <-done; cert.Close() }
}

// agentChannelHosts are the SANs the agent-channel server certificate covers. They are
// the service DNS names the agent uses for --server-name, plus loopback so the
// acceptance test (and a co-located agent) can verify a localhost connection.
func (s *Server) agentChannelHosts() []string {
	hosts := []string{"localhost", "127.0.0.1"}
	if h := s.agentChannelServerName; h != "" {
		hosts = append([]string{h}, hosts...)
	}
	return hosts
}

// RunAgentChannel serves the agent steady-state gRPC channel (heartbeat + renewal)
// over mutual TLS on the configured address (default :9443) until ctx is canceled
// (WIRE-004 / OPS-005). It is a no-op when the agent channel is not provisioned (the
// channel was disabled or no signer is available), so it is always safe to start in
// its own goroutine alongside the other Run workers — mirroring RunSPIFFE. The agent
// CA, server cert, and client verification all route through the crypto boundary
// (AN-3) and the signer (AN-4).
func (s *Server) RunAgentChannel(ctx context.Context) {
	if !s.AgentChannelServed() {
		return
	}
	ln, err := net.Listen("tcp", s.agentChannelAddr)
	if err != nil {
		s.logger.Error("agent channel listen failed", "addr", s.agentChannelAddr, "error", err.Error())
		return
	}
	s.serveAgentChannel(ctx, ln)
}

// serveAgentChannel builds the agent gRPC server (health + the heartbeat/renewal
// service) over freshly-minted mTLS credentials and serves it on ln until ctx is
// canceled. It is the seam the acceptance test drives with its own ephemeral
// listener; RunAgentChannel wraps it with the configured listener.
func (s *Server) serveAgentChannel(ctx context.Context, ln net.Listener) {
	s.serveAgentChannelWithLifetime(ctx, ln, agentServerCertTTL)
}

// The internal lifetime seam lets real short-lived certificate tests exercise the
// same served path. Production always supplies the 24-hour lifetime above.
func (s *Server) serveAgentChannelWithLifetime(ctx context.Context, ln net.Listener, lifetime time.Duration) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !s.AgentChannelServed() {
		_ = ln.Close()
		return
	}
	cert, err := s.agentChannelServerCertificate(s.agentChannelHosts(), lifetime)
	if err != nil {
		s.logger.Error("agent channel credentials failed", "error", err.Error())
		_ = ln.Close()
		return
	}
	stopRenewal := s.startAgentServerRenewal(ctx, cert, "grpc")
	defer stopRenewal()
	s.agentServing.Store(cert)
	defer s.agentServing.Store(nil)
	// Keep an explicit inbound frame ceiling as the agent protocol evolves.
	options := []grpc.ServerOption{grpc.MaxConcurrentStreams(agentMaxConcurrentStreams), grpc.MaxRecvMsgSize(4 << 20)}
	if s.agentRenewExpiredFor > 0 {
		options = append(options, grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
			if err := expiredPeerGuard(ctx, info.FullMethod); err != nil {
				return nil, err
			}
			return next(ctx, req)
		}), grpc.ChainStreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
			if err := expiredPeerGuard(stream.Context(), info.FullMethod); err != nil {
				return err
			}
			return next(srv, stream)
		}))
	}
	srv := transport.NewServer(cert.RenewalCredentials(s.agentRenewExpiredFor), s.agentSvc, options...)
	go func() {
		<-ctx.Done()
		grpcdrain.Stop(srv, grpcdrain.Grace)
	}()
	if serr := srv.Serve(ln); serr != nil && ctx.Err() == nil {
		s.logger.Warn("agent channel server stopped", "error", serr.Error())
	}
}

// AgentChannelAddr returns the address the agent gRPC channel listens on (default
// :9443), or "" when the channel is not served. Exposed for the ops-surface check.
func (s *Server) AgentChannelAddr() string {
	if !s.AgentChannelServed() {
		return ""
	}
	return s.agentChannelAddr
}

// agentNamespace is the fixed UUIDv5 namespace under which an agent's stable
// (tenant,name) identity is turned into its agents.id, so repeated heartbeats from the
// same agent upsert the same row (mirroring caNamespace for the CA id).

// agentRowID derives a STABLE agents.id for an agent identified by (tenant, name), so
// repeated heartbeats from the same agent upsert the same row rather than inserting
// duplicates. It is a deterministic UUIDv5 over the tenant + name under the agent
// namespace (the same approach IssuingCAID uses for the CA id).
func agentRowID(tenantID, name string) string {
	return sshtrustrollout.EnrolledAgentID(tenantID, name)
}

// setAgentRetryAfter tells a throttled agent, in whole seconds rounded up, how
// long to wait before its next call, in the same retry-after metadata the
// overload refusal uses. The agent waits at least that long instead of its own
// shorter backoff.
func setAgentRetryAfter(ctx context.Context, wait time.Duration) {
	seconds := int((wait + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	_ = grpc.SetHeader(ctx, metadata.Pairs("retry-after", strconv.Itoa(seconds)))
}
