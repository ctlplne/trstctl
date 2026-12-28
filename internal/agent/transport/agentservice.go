// SPDX-License-Identifier: BUSL-1.1

package transport

// This file defines the served agent steady-state RPC contract (WIRE-004): the
// steady-state methods an enrolled agent calls on the control plane over the mutual-TLS
// channel, plus a self-contained gRPC wire codec so the contract needs no protoc
// toolchain in the build. Its committed compatibility contract is
// agent_service_schema.json plus testdata/agent_service_wire.golden.json; tests fail
// if service names, method names, JSON tags, metadata keys, or encoded bytes drift.
//
// Wire format. The agent methods carry plain Go structs encoded as JSON under
// a registered gRPC codec named "agent.json" (content-subtype "agent.json"). gRPC
// selects a message codec by the request's content-subtype, so this codec applies
// ONLY to calls the agent client tags with it (see Dial wiring in agent.go); the
// standard health service the server also registers keeps using the default
// protobuf codec untouched. The codec is registered once at init, is stateless and
// concurrency-safe, and depends only on encoding/json + the grpc/mem types already
// in the module graph (no new dependency, AN-4 budget unchanged on the agent side).
//
// Security. Transport security (mTLS, TLS 1.3, AEAD-only, mutual pinning) and the
// tenant attribution (derived from the agent's client-certificate SPIFFE SAN, never
// a request field — AN-1/WIRE-003) live entirely in internal/crypto/mtls and the
// server handler; this file is the codec + message + service descriptor only and
// names no crypto symbol.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/sshtrustrollout"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/plugincensus"
	"trstctl.com/trstctl/internal/protocol"
	"trstctl.com/trstctl/internal/revcacheposture"
	"trstctl.com/trstctl/internal/sshkrlreceipt"
)

// AgentCodecName is the content-subtype under which the agent steady-state RPCs are
// encoded. It is distinct from "proto" so the server's standard health service is
// unaffected; the agent client requests it per-call.
const AgentCodecName = "agent.json"

// Agent steady-state capability tokens. These values are wire-visible in gRPC
// metadata, so changing one is a compatibility event even if the JSON messages stay
// unchanged.
const (
	AgentCapabilityHeartbeat         = "heartbeat"
	AgentCapabilityRenew             = "renew"
	AgentCapabilityInventory         = "inventory"
	AgentCapabilityKubernetesPosture = "kubernetes-posture"
	// AgentCapabilityJobs advertises that this side speaks the job claim protocol
	// (A1). An agent that does not advertise it is never handed estate-touching
	// work, which is how a fleet upgrades one host at a time.
	AgentCapabilityJobs = "jobs"
	// AgentCapabilityRelay advertises that this side speaks the just-in-time
	// credential redemption protocol (A3) — the agent can take a job that
	// carries only references and redeem the material for one attempt. An agent
	// that does not advertise it is never handed credential-bearing work.
	AgentCapabilityRelay = "relay"
)

const agentCapabilitiesValue = AgentCapabilityHeartbeat + "," + AgentCapabilityRenew + "," + AgentCapabilityInventory + "," + AgentCapabilityKubernetesPosture + "," + AgentCapabilityJobs + "," + AgentCapabilityRelay

// HeartbeatRequest is what an agent reports on each steady-state beat: its identity
// and the inventory/status snapshot the control plane records. The authorizing
// TENANT is NOT in this message — the server derives it from the agent's verified
// client-certificate SPIFFE SAN (AN-1), so an agent cannot claim another tenant's
// scope by setting a field.
type HeartbeatRequest struct {
	// WorkloadEntries is sent by an agent that serves the Workload API: the set
	// of entries it has taken. Nil means it serves none, or predates the field.
	WorkloadEntries *WorkloadEntriesReport `json:"workload_entries,omitempty"`
	// AgentID is the agent's stable identifier (its certificate common name today).
	AgentID string `json:"agent_id"`
	// Version is the agent build version, recorded for fleet/compat visibility.
	Version string `json:"version"`
	// Status is a coarse health/operational status the agent reports ("active", ...).
	Status string `json:"status"`
	// CertSerial is the serial of the client certificate the agent is currently
	// presenting (observability; the served value is the verified peer cert's).
	CertSerial string `json:"cert_serial,omitempty"`
	// Inventory is a small set of inventory counters the agent reports (e.g. number
	// of certificates/keys it manages). Kept coarse; the rich inventory flows over
	// the discovery path.
	Inventory map[string]int64 `json:"inventory,omitempty"`
	// EnrollmentProxy is the relay's measured dark-segment enrollment posture.
	// Nil means this agent build cannot report the feature; a non-nil report with
	// Serving=false means the current build explicitly says it is off.
	// Nothing is authorized from these values. The server derives tenant, agent
	// identity, and relay role from the verified client certificate.
	EnrollmentProxy *EnrollmentProxyReport `json:"enrollment_proxy,omitempty"`
	// RelayPlugins is the signed, metadata-only census of WASM connectors this
	// exact relay process verified and loaded. Nil means an older agent cannot
	// report it; non-nil with zero plugins is an explicit current empty census.
	RelayPlugins *plugincensus.Report `json:"relay_plugins,omitempty"`
	// RevocationCaches is signed metadata for every local CRL/OCSP cache this
	// relay serves. Cached protocol bytes and upstream URLs stay in the segment.
	RevocationCaches *revcacheposture.Report `json:"revocation_caches,omitempty"`
	// Executors is this exact binary's own executor census (A62): the job
	// kinds and connector families it ships, and which of their enabling
	// flags this process was started with. Nil means an older agent cannot
	// report it. Nothing is authorized from it: the certificate role still
	// gates every claim, and the server still applies its own kind census.
	// It exists so the console can show what the enrolled binary carries
	// rather than what this server build would carry.
	Executors *ExecutorReport `json:"executors,omitempty"`
	// SSHKRL is this host's signed receipt for the OpenSSH KRL its sshd
	// enforces (A109), read back from the RevokedKeys file after the KRL
	// watcher's latest attempt. Nil when this agent runs no KRL watcher.
	SSHKRL *sshkrlreceipt.Report `json:"ssh_krl,omitempty"`
	// AgentTimeUnixMilli is the agent's clock when it sent the heartbeat
	// (A194). The control plane records how far it is from its own clock and
	// warns past a threshold; the agent still times renewal by its own clock.
	AgentTimeUnixMilli int64 `json:"agent_time_unix_ms,omitempty"`
	// ManagedFiles is what this agent finds in the certificate and key files it
	// installed itself. Nil means an older agent, or one that manages none yet.
	ManagedFiles *ManagedFilesReport `json:"managed_files,omitempty"`
}

// ManagedFilesReport names the installed files that are no longer what the agent
// left there after its last delivery. It never carries any content of a file.
type ManagedFilesReport struct {
	Watched int                 `json:"watched"`
	Changed []ManagedFileChange `json:"changed,omitempty"`
}

// The ways a managed file differs from what the agent left there.
const (
	ManagedFileMissing    = "missing"
	ManagedFileContent    = "content"
	ManagedFileMode       = "mode"
	ManagedFileOwner      = "owner"
	ManagedFileType       = "not_a_file"
	ManagedFileUnreadable = "unreadable"
)

// ManagedFileChange is one installed file that differs.
type ManagedFileChange struct {
	Path        string    `json:"path"`
	TargetID    string    `json:"target_id"`
	Connector   string    `json:"connector"`
	DeliveredAt time.Time `json:"delivered_at"`
	// Fingerprint is that of the certificate the delivery installed.
	Fingerprint string   `json:"fingerprint"`
	PrivateKey  bool     `json:"private_key,omitempty"`
	Differences []string `json:"differences"`
	Mode        uint32   `json:"mode,omitempty"`
	WantMode    uint32   `json:"want_mode,omitempty"`
	// CanRestore says that this host still holds the delivered certificate and
	// key, so the same delivery can be written again.
	CanRestore bool `json:"can_restore,omitempty"`
}

// ManagedFileRelease names one delivery of one file that somebody else looks
// after from now on.
type ManagedFileRelease struct {
	Path        string    `json:"path"`
	DeliveredAt time.Time `json:"delivered_at"`
}

// UpgradeReport and UpgradeOutcome are an agent's account of its upgrades.
type (
	UpgradeReport  = agentupgrade.Report
	UpgradeOutcome = agentupgrade.Outcome
)

// ExecutorReport is one agent process's executor census.
type ExecutorReport struct {
	// Upgrade says whether this machine can be upgraded, and what became of the
	// latest upgrade. Nil means an older agent that cannot say.
	Upgrade  *UpgradeReport             `json:"upgrade,omitempty"`
	SSHTrust *sshtrustrollout.Readiness `json:"ssh_trust,omitempty"`
	// Version is the agent build version the census belongs to.
	Version string `json:"version"`
	// Kinds are the job kinds this binary ships, with the connectors it
	// carries for each and the enabling flags this process lacks.
	Kinds []ExecutorKind `json:"kinds"`
	// HostTLSProbe is true when this host's exec profile pins
	// tls_probe_openssl, the native probe an ML-DSA host migration needs to
	// verify the served leaf (B6-1). The control plane refuses such a
	// migration to a host that reports none instead of queuing attempts.
	HostTLSProbe bool `json:"host_tls_probe,omitempty"`
	// HostProfileError is the reason this host's exec profile could not be
	// loaded, when it could not (B7): the relay then claims no host work, and
	// the control plane refuses host deploys to it by name instead of letting
	// them wait on a claim that never comes. Empty when the profile loaded or
	// none was configured.
	HostProfileError string `json:"host_profile_error,omitempty"`
	// HostRoots are the folders this host's exec profile lets the agent write in. They are a fact
	// about the host that the control plane shows and checks a destination against; they grant
	// nothing, and the host's own profile still decides every write.
	HostRoots []string `json:"host_roots,omitempty"`
	// PendingReportError is why this agent has paused job claims (B13-R1): it
	// holds a pending job report it cannot send under its current registration
	// (sealed under another registration or server trust, without its sealing
	// key, damaged, or from another agent build). The control plane refuses
	// work bound to it by name instead of letting it wait on a claim that never
	// comes. Empty while claims run.
	PendingReportError string `json:"pending_report_error,omitempty"`
	// SetAsideReport tells that this agent set a job report aside because the
	// control plane kept refusing it. The agent goes on claiming work. Nil
	// while it has set none aside since it started.
	SetAsideReport *ReportSetAside `json:"set_aside_report,omitempty"`
	// RelayCABundle is the --relay-ca-bundle actually in force on this relay
	// (A86): its digest, when it was loaded, and the last reload error if the
	// operator's latest replacement was unusable. Nil when no bundle is set.
	RelayCABundle *RelayCABundleReport `json:"relay_ca_bundle,omitempty"`
	// RelayEgress is the --relay-egress-allow in force on a relay that claims
	// jobs (A190-L1): the allowlist its job connections may reach, empty when
	// none is set (then only the always-refused ranges are refused). Nil when
	// the agent claims no relay jobs.
	RelayEgress *RelayEgressReport `json:"relay_egress,omitempty"`
}

// ReportSetAside names a job report that an agent set aside, intact and unsent.
// It holds only numbers, a time and the name of the file in the agent's own
// report folder, never anything the report says.
type ReportSetAside struct {
	JobID   int64  `json:"job_id"`
	Attempt int    `json:"attempt"`
	AtUnix  int64  `json:"at_unix"`
	File    string `json:"file"`
}

// RelayEgressReport is a relay's own account of its job-connection egress
// policy (A190-L1). Link-local, cloud metadata, unspecified and multicast
// addresses are always refused, whatever the allowlist says.
type RelayEgressReport struct {
	Allow []string `json:"allow"`
}

// RelayCABundleReport is the relay's own account of its appliance CA bundle.
type RelayCABundleReport struct {
	SHA256   string    `json:"sha256"`
	LoadedAt time.Time `json:"loaded_at"`
	Error    string    `json:"error,omitempty"`
}

// ExecutorKind is one shipped job kind as the binary itself reports it.
type ExecutorKind struct {
	Kind       string   `json:"kind"`
	Connectors []string `json:"connectors,omitempty"`
	// MissingFlags are the enabling flags this process was NOT started with;
	// a kind with none is live on this process as far as the binary knows.
	MissingFlags []string `json:"missing_flags,omitempty"`
}

// EnrollmentProxyReport is metadata-only evidence from one relay process.
// Counters are process-lifetime values. Timestamps let the event-sourced control
// plane preserve which relay most recently carried traffic and when its own
// control-plane endpoint pool last failed over, even after that process exits.
type EnrollmentProxyReport struct {
	Serving            bool       `json:"serving"`
	Segment            string     `json:"segment,omitempty"`
	PublicURL          string     `json:"public_url,omitempty"`
	HealthyUpstreams   int        `json:"healthy_upstreams"`
	UnhealthyUpstreams int        `json:"unhealthy_upstreams"`
	UnknownUpstreams   int        `json:"unknown_upstreams"`
	UpstreamFailures   int64      `json:"upstream_failures"`
	ForwardedRequests  int64      `json:"forwarded_requests"`
	RefusedRequests    int64      `json:"refused_requests"`
	LastForwardedAt    *time.Time `json:"last_forwarded_at,omitempty"`
	LastFailoverAt     *time.Time `json:"last_failover_at,omitempty"`
}

// HeartbeatResponse acknowledges a beat and tells the agent when the control plane
// expects the next one and the tenant the server attributed it to (so the agent can
// log/verify its own scope).
type HeartbeatResponse struct {
	// TenantID is the tenant the server derived from the agent's certificate (echoed
	// for the agent's own observability; it is authoritative server-side regardless).
	TenantID string `json:"tenant_id"`
	// NextHeartbeatSeconds is the server's requested beat interval.
	NextHeartbeatSeconds int64 `json:"next_heartbeat_seconds"`
	// RenewCertificate asks the agent to renew its certificate now (A191): an
	// operator changed the roles its next certificate carries. An agent that
	// predates the field ignores it and renews on its schedule.
	RenewCertificate bool `json:"renew_certificate,omitempty"`
	// ServerTimeUnixMilli is the control plane's clock when it recorded the
	// heartbeat (A194), so the agent can tell how far its own clock is off.
	ServerTimeUnixMilli int64 `json:"server_time_unix_ms,omitempty"`
	// ClockSkewWarning says the agent's clock reading is further from the
	// control plane's than the configured warning threshold (A194).
	ClockSkewWarning bool `json:"clock_skew_warning,omitempty"`
	// Workload is the set of entries the agent may serve now, sent when it
	// differs from the one the agent reported. The agent stops serving every
	// identity that is not in it, or whose digest changed.
	Workload *WorkloadEntries `json:"workload,omitempty"`
	// ReleaseFiles are installed files an operator handed over: the agent stops
	// watching them until it delivers to them again.
	ReleaseFiles []ManagedFileRelease `json:"release_files,omitempty"`
}

// WorkloadEntriesReport is what an agent says about the entries it has taken.
type WorkloadEntriesReport struct {
	Applied string `json:"applied,omitempty"`
}

// WorkloadEntries is the set of entries a host agent may serve.
type WorkloadEntries struct {
	Digest  string          `json:"digest"`
	Entries []WorkloadEntry `json:"entries,omitempty"`
}

// WorkloadEntry is one identity and the digest of the terms it is served on.
type WorkloadEntry struct {
	SPIFFEID string `json:"spiffe_id"`
	Digest   string `json:"digest"`
}

// RenewRequest carries the agent's rotation CSR (DER) for its own client
// certificate. The agent generates a fresh key locally and submits only the CSR;
// the private key never leaves the host. The tenant is NOT carried here — the server
// binds the renewed certificate to the SAME tenant the presented (current)
// certificate carries (WIRE-003/AN-1), never the CSR subject.
type RenewRequest struct {
	// CSRDER is the PKCS#10 certificate request (DER) for the agent's new key.
	CSRDER []byte `json:"csr_der"`
}

// RenewResponse returns the freshly minted client-certificate chain (PEM, leaf||CA),
// signed by the agent CA whose key lives in the isolated signer (AN-3/AN-4).
type RenewResponse struct {
	// CertChainPEM is the issued chain (leaf || agent CA), PEM-encoded.
	CertChainPEM []byte `json:"cert_chain_pem"`
	// NotAfterUnix is the new leaf's expiry (unix seconds), for the agent's timer.
	NotAfterUnix int64 `json:"not_after_unix"`
}

// InventoryFinding is one metadata-only credential reference found by the agent on
// its host. It carries identifiers and public metadata only, never secret values or
// private key material.
type InventoryFinding struct {
	Kind        string            `json:"kind"`
	Ref         string            `json:"ref"`
	Provenance  string            `json:"provenance,omitempty"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	RiskScore   int               `json:"risk_score,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// InventoryRequest carries a bounded batch of local host inventory findings. The
// tenant is still derived from the verified mTLS peer certificate, not this request.
type InventoryRequest struct {
	// Only the filesystem certificate scanner asserts coverage. Older agents
	// omit both fields and their reports remain positive observations only.
	FilesystemScope      string             `json:"filesystem_scope,omitempty"`
	FilesystemIncomplete bool               `json:"filesystem_incomplete,omitempty"`
	SourceKind           string             `json:"source_kind"`
	Findings             []InventoryFinding `json:"findings"`
}

// InventoryResponse summarizes the evented discovery run the server created from an
// inventory batch.
type InventoryResponse struct {
	TenantID string `json:"tenant_id"`
	RunID    string `json:"run_id"`
	Recorded int    `json:"recorded"`
	Rejected int    `json:"rejected"`
}

// AgentServiceServer is the control-plane side of the agent steady-state channel.
// Implementations derive the tenant from the verified peer certificate in ctx
// (never a request field) and enforce AN-1/AN-2/AN-5 there.
type AgentServiceServer interface {
	// Heartbeat records the agent's inventory/status under its (certificate-derived)
	// tenant and returns the next-beat hint.
	Heartbeat(ctx context.Context, req *HeartbeatRequest) (*HeartbeatResponse, error)
	// Renew signs the agent's rotation CSR into a fresh client certificate bound to
	// the agent's existing tenant, through the signer-held agent CA.
	Renew(ctx context.Context, req *RenewRequest) (*RenewResponse, error)
	// ReportInventory records metadata-only host inventory findings under the
	// certificate-derived tenant.
	ReportInventory(ctx context.Context, req *InventoryRequest) (*InventoryResponse, error)
	// Kubernetes posture reporting is an optional extension described by
	// KubernetesPostureServiceServer so older service implementations remain
	// source-compatible while new servers expose the method on this same service.
}

// agentServiceName / method names are the gRPC routing identifiers. They are fixed
// strings the client and server both use; changing them is a wire-breaking change.
const (
	agentServiceName        = "trstctl.agent.v1.AgentService"
	methodHeartbeat         = "Heartbeat"
	methodRenew             = "Renew"
	methodInventory         = "ReportInventory"
	methodKubernetesPosture = "ReportKubernetesPosture"
	fullMethodHeartbeat     = "/" + agentServiceName + "/" + methodHeartbeat
	fullMethodRenew         = "/" + agentServiceName + "/" + methodRenew
	// FullMethodRenew is the one call an agent with an expired certificate may make.
	FullMethodRenew             = fullMethodRenew
	fullMethodInventory         = "/" + agentServiceName + "/" + methodInventory
	fullMethodKubernetesPosture = "/" + agentServiceName + "/" + methodKubernetesPosture
)

// RegisterAgentService registers srv on s under the agent service descriptor. The
// server must have been built with the mTLS credentials (NewServer); this adds the
// agent RPCs alongside the health service.
func RegisterAgentService(s *grpc.Server, srv AgentServiceServer) {
	s.RegisterService(&agentServiceDesc, srv)
}

var agentServiceDesc = grpc.ServiceDesc{
	ServiceName: agentServiceName,
	HandlerType: (*AgentServiceServer)(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: methodHeartbeat, Handler: heartbeatHandler},
		{MethodName: methodRenew, Handler: renewHandler},
		{MethodName: methodInventory, Handler: inventoryHandler},
		{MethodName: methodKubernetesPosture, Handler: kubernetesPostureHandler},
		{MethodName: methodClaimJobs, Handler: claimJobsHandler},
		{MethodName: methodReportJobResult, Handler: reportJobResultHandler},
		{MethodName: methodRedeemJobCredential, Handler: redeemJobCredentialHandler},
		{MethodName: methodSignJobCSR, Handler: signJobCSRHandler},
		{MethodName: methodSignGatewayServerCertificate, Handler: signGatewayServerCertificateHandler},
		{MethodName: methodSignJobSSHKey, Handler: signJobSSHKeyHandler},
		{MethodName: methodUploadSessionRecording, Handler: uploadSessionRecordingHandler},
		{MethodName: methodEvaluateGatewayAction, Handler: evaluateGatewayActionHandler},
		{MethodName: methodFetchWorkloadSVID, Handler: fetchWorkloadSVIDHandler},
		{MethodName: methodReportEdgeJournal, Handler: reportEdgeJournalHandler},
		{MethodName: methodRenewEdgeDelegation, Handler: renewEdgeDelegationHandler},
		{MethodName: methodReportDecoys, Handler: reportDecoysHandler},
		{MethodName: methodFetchTenantSignReceipt, Handler: fetchTenantSignReceiptHandler},
	},
	Streams:  []grpc.StreamDesc{},
	Metadata: "trstctl.agent.v1",
}

func heartbeatHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(HeartbeatRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return srv.(AgentServiceServer).Heartbeat(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodHeartbeat}
	handler := func(ctx context.Context, req any) (any, error) {
		return srv.(AgentServiceServer).Heartbeat(ctx, req.(*HeartbeatRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func renewHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(RenewRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return srv.(AgentServiceServer).Renew(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodRenew}
	handler := func(ctx context.Context, req any) (any, error) {
		return srv.(AgentServiceServer).Renew(ctx, req.(*RenewRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func inventoryHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(InventoryRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return srv.(AgentServiceServer).ReportInventory(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodInventory}
	handler := func(ctx context.Context, req any) (any, error) {
		return srv.(AgentServiceServer).ReportInventory(ctx, req.(*InventoryRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func agentProtocolInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	switch info.FullMethod {
	case fullMethodHeartbeat, fullMethodRenew, fullMethodInventory, fullMethodKubernetesPosture:
	default:
		return handler(ctx, req)
	}
	md, _ := metadata.FromIncomingContext(ctx)
	version := 0
	if vals := md.Get(protocol.MetadataAgentProtocol); len(vals) > 0 {
		version = protocol.ParseAgentProtocolValue(vals[0])
	}
	if !protocol.Supported(version) {
		return nil, status.Errorf(codes.FailedPrecondition,
			"unsupported agent protocol %d (server supports %d..%d)",
			version, protocol.MinSupportedVersion, protocol.MaxSupportedVersion)
	}
	if err := grpc.SetHeader(ctx, metadata.Pairs(
		protocol.MetadataServerProtocol, protocol.VersionString(),
		protocol.MetadataServerCapabilities, agentCapabilitiesValue,
	)); err != nil {
		return nil, status.Errorf(codes.Internal, "set agent protocol response header: %v", err)
	}
	return handler(ctx, req)
}

// jsonCodec is a stateless gRPC CodecV2 that JSON-encodes the agent messages. It is
// selected only for calls whose content-subtype is AgentCodecName, so it never
// touches the health service's protobuf traffic.
type jsonCodec struct{}

func (jsonCodec) Name() string { return AgentCodecName }

func (jsonCodec) Marshal(v any) (mem.BufferSlice, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("transport: marshal %T: %w", v, err)
	}
	return mem.BufferSlice{mem.SliceBuffer(data)}, nil
}

func (jsonCodec) Unmarshal(data mem.BufferSlice, v any) error {
	if err := json.Unmarshal(data.Materialize(), v); err != nil {
		return fmt.Errorf("transport: unmarshal %T: %w", v, err)
	}
	return nil
}

func init() {
	encoding.RegisterCodecV2(jsonCodec{})
}

// AgentClient is the agent-side stub for the steady-state channel. It pins the
// agent-JSON content-subtype on every call so the JSON codec (not protobuf) encodes
// the messages, while the same connection's health check still uses protobuf.
type AgentClient struct {
	cc                 *grpc.ClientConn
	agentVersion       string
	protocolVersion    int
	protocolVersionSet bool
}

// ClientOption adjusts the agent steady-state client handshake metadata.
type ClientOption func(*AgentClient)

// WithAgentVersion includes the human-readable agent build version in gRPC
// metadata. Compatibility decisions use the integer protocol version, not this
// display value.
func WithAgentVersion(version string) ClientOption {
	return func(c *AgentClient) { c.agentVersion = version }
}

// WithProtocolVersion overrides the announced protocol version. Production agents
// should use the default; compatibility tests use this to pin N-1/N+1 behavior.
func WithProtocolVersion(version int) ClientOption {
	return func(c *AgentClient) {
		c.protocolVersion = version
		c.protocolVersionSet = true
	}
}

// NewAgentClient wraps an established mTLS connection (from Dial) as the agent
// service client.
func NewAgentClient(cc *grpc.ClientConn, opts ...ClientOption) *AgentClient {
	c := &AgentClient{cc: cc}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func (c *AgentClient) withProtocol(ctx context.Context) context.Context {
	return c.withProtocolCapabilities(ctx, agentCapabilitiesValue)
}

func (c *AgentClient) withProtocolCapabilities(ctx context.Context, capabilities string) context.Context {
	version := protocol.Version
	if c.protocolVersionSet {
		version = c.protocolVersion
	}
	pairs := []string{
		protocol.MetadataAgentProtocol, strconv.Itoa(version),
		protocol.MetadataAgentCapabilities, capabilities,
	}
	if c.agentVersion != "" {
		pairs = append(pairs, protocol.MetadataAgentVersion, c.agentVersion)
	}
	return metadata.AppendToOutgoingContext(ctx, pairs...)
}

// Heartbeat sends one steady-state beat and returns the server's acknowledgment.
// A throttled beat returns a *ThrottledError carrying the delay the control
// plane asked for.
func (c *AgentClient) Heartbeat(ctx context.Context, req *HeartbeatRequest) (*HeartbeatResponse, error) {
	out := new(HeartbeatResponse)
	var header, trailer metadata.MD
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodHeartbeat, req, out, grpc.CallContentSubtype(AgentCodecName),
		grpc.Header(&header), grpc.Trailer(&trailer)); err != nil {
		if status.Code(err) == codes.ResourceExhausted {
			if wait := retryAfterFrom(header, trailer); wait > 0 {
				return nil, &ThrottledError{Err: err, Delay: wait}
			}
		}
		return nil, err
	}
	return out, nil
}

// maxRetryAfter bounds how long a server's retry-after can hold an agent back.
const maxRetryAfter = time.Hour

// ThrottledError is a refusal that names how long the control plane asked the
// agent to wait before its next call.
type ThrottledError struct {
	Err   error
	Delay time.Duration
}

func (e *ThrottledError) Error() string { return e.Err.Error() }
func (e *ThrottledError) Unwrap() error { return e.Err }

// RetryAfter is the delay a throttled call asked for, or zero.
func RetryAfter(err error) time.Duration {
	var throttled *ThrottledError
	if errors.As(err, &throttled) {
		return throttled.Delay
	}
	return 0
}

func retryAfterFrom(sets ...metadata.MD) time.Duration {
	for _, md := range sets {
		for _, value := range md.Get("retry-after") {
			seconds, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil || seconds <= 0 {
				continue
			}
			wait := time.Duration(seconds) * time.Second
			if wait > maxRetryAfter {
				wait = maxRetryAfter
			}
			return wait
		}
	}
	return 0
}

// Renew submits the agent's rotation CSR and returns the freshly minted chain.
func (c *AgentClient) Renew(ctx context.Context, req *RenewRequest) (*RenewResponse, error) {
	out := new(RenewResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodRenew, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// ReportInventory sends one metadata-only host inventory batch.
func (c *AgentClient) ReportInventory(ctx context.Context, req *InventoryRequest) (*InventoryResponse, error) {
	out := new(InventoryResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodInventory, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// The job claim protocol (epic A1).
//
// Estate-touching work is decided in the control plane and executed in the
// customer's environment. The control plane has no route into a host and never
// gets one, so the agent asks for work over the connection it already opened —
// the same mTLS channel it heartbeats on, the same certificate-derived tenant, no
// inbound port anywhere.
//
// ClaimJobs is a poll rather than a server-pushed stream. It is the same
// property — the agent initiates, the control plane answers — with far less
// machinery, and it degrades honestly: an agent that stops polling simply stops
// taking work, and its leases lapse.

// ClaimJobsRequest asks for up to Limit jobs of the given kinds. The tenant and
// the agent identity come from the client certificate, never from these fields.
type ClaimJobsRequest struct {
	// Kinds are the job kinds this agent is willing to execute. The server
	// intersects them with what the agent's certificate role permits; asking for
	// a kind outside that role is refused rather than quietly ignored.
	Kinds []string `json:"kinds,omitempty"`
	// Limit caps the batch. The server clamps it — an agent cannot ask for the
	// whole queue.
	Limit int `json:"limit,omitempty"`
	// LeaseSeconds is how long the agent expects to need. The server clamps this
	// too: a lease long enough to hide a dead agent for an hour is not a lease.
	LeaseSeconds int `json:"lease_seconds,omitempty"`
}

// ClaimedJob is one unit of work leased to this agent.
type ClaimedJob struct {
	JobID          int64  `json:"job_id"`
	Kind           string `json:"kind"`
	Payload        []byte `json:"payload,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	// LeaseExpiresUnix is when this claim lapses. Past it the job is claimable by
	// anyone, so an agent that has not finished must extend or expect to lose it.
	LeaseExpiresUnix int64 `json:"lease_expires_unix,omitempty"`
	// LeaseRemainingMillis is how long the lease has left by the server's own
	// clock when it answered (A227-L1). An agent adds it to its own monotonic
	// clock, so a host whose wall clock is skewed from the server's neither
	// gives up fresh authority early nor works past the lease.
	LeaseRemainingMillis int64 `json:"lease_remaining_ms,omitempty"`
	// Attempt counts how many times this job has been claimed, ever. An agent can
	// use it to back off from work it has already failed.
	Attempt int `json:"attempt,omitempty"`
	// ApplianceReference is the appliance's own reference for this job's key
	// request, recorded by an earlier attempt (A122): Cisco ISE's ID for the
	// CSR it generated. An attempt reuses the request instead of making a new
	// one, so a retry leaves no orphan behind. Empty when none was recorded.
	ApplianceReference string `json:"appliance_reference,omitempty"`
}

type ClaimJobsResponse struct {
	Jobs []ClaimedJob `json:"jobs,omitempty"`
	// NextPollSeconds is the server's hint for when to ask again, jittered by the
	// server so a fleet does not synchronize into a thundering herd.
	NextPollSeconds int `json:"next_poll_seconds,omitempty"`
}

// JobResultOutcome values an agent may report.
const (
	// JobOutcomeExecuted means the agent performed the work.
	JobOutcomeExecuted = "executed"
	// JobOutcomeFailed means the agent tried and could not. The job returns to
	// the queue: a failure on one host is not evidence the work is impossible.
	JobOutcomeFailed = "failed"
	// JobOutcomeVerified means the agent performed the work AND observed the
	// endpoint serving the expected identity afterward (epic D2). Distinct
	// from executed because "we applied it" and "it is live" are different
	// claims, and only the second one is what an operator actually wanted.
	JobOutcomeVerified = "verified"
	// JobOutcomeVerifyFailed means the work was applied and the endpoint is
	// NOT serving it. Terminal, not retryable: the job did what it was asked
	// to do, and re-running it against a listener that ignored the reload
	// would loop forever. It is the outcome that justifies a rollback, which
	// plain failure is not — rolling back a deploy that never applied would
	// undo something that was never done.
	JobOutcomeVerifyFailed = "verify_failed"
	// JobOutcomeExtend means the agent is still working and wants more lease.
	JobOutcomeExtend = "extend"
	// JobOutcomeAuthorizeRollback confirms the current attempt and revocation
	// state before restore, and extends its lease. It claims no target effect.
	JobOutcomeAuthorizeRollback = "rollback_authorize"
	// JobOutcomeRecordReference records an appliance's own reference for the
	// key request this attempt made (ApplianceReference), so every later
	// attempt of the job reuses that request (A122). Like extend it claims no
	// target effect and needs the current claim.
	JobOutcomeRecordReference = "record_reference"
)

// ReportJobResultRequest is the agent's report on a job it holds.
type ReportJobResultRequest struct {
	JobID   int64  `json:"job_id"`
	Outcome string `json:"outcome"`
	// Detail explains an attempt failure and must never carry credential material.
	// Its digest is signed. The server withholds free text after credential use;
	// only an exact known host-signing marker can become fixed public stage text.
	Detail string `json:"detail,omitempty"`
	// EvidenceDigest optionally binds agent-provided execution evidence. The
	// digest alone does not prove that a local transcript or downloadable
	// artifact exists; the report does not transfer such an artifact. The
	// signed statement admits at most 128 bytes here.
	EvidenceDigest string `json:"evidence_digest,omitempty"`
	// CredentialFingerprint and Custody are present only when an agent has
	// installed a certificate whose key it generated locally. Both are inside
	// the detached signature; omission or alteration makes the terminal report
	// unusable as B5 custody evidence.
	CredentialFingerprint string          `json:"credential_fingerprint,omitempty"`
	Custody               *custody.Record `json:"custody,omitempty"`
	// AdoptedPredecessorFingerprint and AdoptedPredecessorPEM are present only
	// when a host agent's first deploy to a target found a pair already
	// installed there and retained it as the rollback predecessor (A45). The
	// fingerprint is inside the detached signature; the PEM is the public leaf
	// the control plane records so the adopted predecessor is named in the
	// inventory and can be restored through the served rollback path.
	AdoptedPredecessorFingerprint string `json:"adopted_predecessor_fingerprint,omitempty"`
	AdoptedPredecessorPEM         []byte `json:"adopted_predecessor_pem,omitempty"`
	// LeaseSeconds is the lease requested by "extend" or "rollback_authorize".
	LeaseSeconds int `json:"lease_seconds,omitempty"`
	// ApplianceReference is the reference "record_reference" keeps for the job.
	ApplianceReference string `json:"appliance_reference,omitempty"`
	// Attempt echoes the claim generation this report belongs to. It is part of
	// the signed statement, so a receipt cannot be replayed against a later
	// attempt of the same job after a lease lapse requeued it.
	Attempt int `json:"attempt,omitempty"`
	// IssuedAtUnix is when the agent signed. The server bounds it against its
	// own clock: a receipt held and replayed hours later is refused even though
	// its signature is perfectly valid.
	IssuedAtUnix int64 `json:"issued_at_unix,omitempty"`
	// Signature is the agent's detached signature over the canonical receipt
	// statement (epic A1), made with the same key behind its channel
	// certificate. The server accepts at most 16 KiB of detached signature.
	//
	// mTLS already proved who is on the connection; this is what survives it.
	// Without it, "agent-7 executed this deploy" is a sentence the control plane
	// wrote about itself, and anyone who can write to the event store can write
	// that sentence. With it, the record is evidence the control plane could not
	// have produced.
	//
	// It is required for terminal outcomes. "extend" and "rollback_authorize"
	// request permission, make no claim about target effects, and may be unsigned: signing a
	// keepalive would put the agent's key on the hot path of every heartbeat for
	// no evidentiary gain.
	Signature []byte `json:"signature,omitempty"`

	// signedDetail is the digest of the detail that the agent signed, on a copy
	// whose detail the server changed. It does not travel.
	signedDetail string
}

// WithDetail is a copy of the request with another detail, for a part of it that the server
// took out to record on its own. The copy still commits to the detail that the agent signed.
func (r *ReportJobResultRequest) WithDetail(detail string) *ReportJobResultRequest {
	out := *r
	out.signedDetail, out.Detail = r.SignedDetailDigest(), detail
	return &out
}

// SignedDetailDigest is the digest of the detail as the agent signed it.
func (r *ReportJobResultRequest) SignedDetailDigest() string {
	if r.signedDetail != "" {
		return r.signedDetail
	}
	return DetailDigest(r.Detail)
}

// SignedReport builds a signed terminal report for a claimed job.
//
// Both sides construct the statement through JobReceiptStatement so the bytes
// cannot drift apart, and the agent's tenant and name come from its own
// identity rather than from anything it was told — the server independently
// rebuilds them from the certificate on the connection and will not match a
// statement that claims otherwise.
func SignedReport(id StatementSigner, tenantID, commonName string, jobID int64, attempt int,
	outcome, detail, evidenceDigest string, issuedAtUnix int64) (*ReportJobResultRequest, error) {
	return SignedReportWithCustody(id, tenantID, commonName, jobID, attempt, outcome, detail,
		evidenceDigest, "", custody.Record{}, issuedAtUnix)
}

// SignedReportWithCustody builds the v2 terminal statement for an installed
// certificate whose private key was generated by the reporting agent.
func SignedReportWithCustody(id StatementSigner, tenantID, commonName string, jobID int64, attempt int,
	outcome, detail, evidenceDigest, credentialFingerprint string, record custody.Record,
	issuedAtUnix int64) (*ReportJobResultRequest, error) {
	return SignedReportWithAdoption(id, tenantID, commonName, jobID, attempt, outcome, detail,
		evidenceDigest, credentialFingerprint, record, "", nil, issuedAtUnix)
}

// SignedReportWithAdoption is SignedReportWithCustody plus the pre-trstctl
// predecessor a host agent adopted on its first deploy to the target (A45).
// The adopted fingerprint is signed; the public leaf travels beside it.
func SignedReportWithAdoption(id StatementSigner, tenantID, commonName string, jobID int64, attempt int,
	outcome, detail, evidenceDigest, credentialFingerprint string, record custody.Record,
	adoptedFingerprint string, adoptedPEM []byte, issuedAtUnix int64) (*ReportJobResultRequest, error) {
	statement := JobReceiptStatement{
		TenantID: tenantID, AgentCommonName: commonName, JobID: jobID, Attempt: attempt,
		Outcome: outcome, EvidenceDigest: evidenceDigest,
		DetailDigest: DetailDigest(detail), CredentialFingerprint: credentialFingerprint,
		Custody: record, AdoptedPredecessorFingerprint: adoptedFingerprint, IssuedAtUnix: issuedAtUnix,
	}
	if err := statement.Validate(); err != nil {
		return nil, err
	}
	sig, err := id.SignStatement(statement.Canonical())
	if err != nil {
		return nil, err
	}
	var wireCustody *custody.Record
	if statement.hasCustody() {
		copy := record
		wireCustody = &copy
	}
	return &ReportJobResultRequest{
		JobID: jobID, Outcome: outcome, Detail: detail, EvidenceDigest: evidenceDigest,
		CredentialFingerprint: credentialFingerprint, Custody: wireCustody,
		AdoptedPredecessorFingerprint: adoptedFingerprint, AdoptedPredecessorPEM: append([]byte(nil), adoptedPEM...),
		Attempt: attempt, IssuedAtUnix: issuedAtUnix, Signature: sig,
	}, nil
}

// StatementSigner is the agent identity's signing capability, named as an
// interface so this package never touches a private key or imports a crypto
// package (AN-3).
type StatementSigner interface {
	SignStatement(statement []byte) ([]byte, error)
}

type ReportJobResultResponse struct {
	// Accepted is false when the agent no longer holds the job — its lease
	// lapsed and somebody else took the work. The agent must stop, not retry:
	// two agents finishing the same deploy is the failure this prevents.
	Accepted bool `json:"accepted"`
	// ReceiptRecorded acknowledges only a signed terminal observation for an
	// original claim. It grants no lease or permission to execute or roll back.
	// An agent may clear its persisted report when this is true, even when the
	// old claim can no longer apply observations to current target state.
	ReceiptRecorded bool `json:"receipt_recorded,omitempty"`
	// LeaseExpiresUnix is the new lease after an accepted extend.
	LeaseExpiresUnix int64 `json:"lease_expires_unix,omitempty"`
	// LeaseRemainingMillis is the extended lease's time left by the server's
	// clock (A227-L1), as on a claim.
	LeaseRemainingMillis int64 `json:"lease_remaining_ms,omitempty"`
}

// RedeemJobCredentialRequest asks for the credential material a claimed job
// references (epic A3). It carries ONLY the job id and the claim attempt: the
// tenant and the agent identity come from the certificate the caller
// authenticated with, exactly like every other call on this channel — a request
// field naming either would be a request field an attacker chooses.
type RedeemJobCredentialRequest struct {
	JobID int64 `json:"job_id"`
	// Attempt echoes the claim generation from ClaimedJob.Attempt. A redemption
	// is single-use per (job, agent, attempt): a stale generation — the lease
	// lapsed and someone else reclaimed — fails closed.
	Attempt int `json:"attempt"`
}

// RedeemedSecret is one named piece of credential material, alive for one
// attempt. Value is secret.JSONBytes so decoding never materializes a Go string
// (AN-8): the receiver moves it into a locked buffer and wipes it.
type RedeemedSecret struct {
	// Name says which reference this item satisfies: "credential.cert_pem",
	// "credential.key_pem", or the secret:// name from the target config.
	Name  string           `json:"name"`
	Value secret.JSONBytes `json:"value"`
}

// RedeemJobCredentialResponse hands over the material for exactly one attempt.
type RedeemJobCredentialResponse struct {
	// AuditRef is the public reference of the redemption row the control plane
	// recorded before answering. The console shows it; the agent includes it in
	// its evidence.
	AuditRef string `json:"audit_ref"`
	// ExpiresUnix is when this material's authorization lapses — bound to the
	// claim lease, never longer. The agent must wipe by then regardless of
	// where the attempt stands.
	ExpiresUnix int64            `json:"expires_unix"`
	Items       []RedeemedSecret `json:"items,omitempty"`
}

// AgentJobServiceServer is the optional job-claim extension of AgentService. It
// is a separate interface so an older service implementation stays
// source-compatible while a newer server exposes these methods on the same
// service.
type AgentJobServiceServer interface {
	ClaimJobs(ctx context.Context, req *ClaimJobsRequest) (*ClaimJobsResponse, error)
	ReportJobResult(ctx context.Context, req *ReportJobResultRequest) (*ReportJobResultResponse, error)
	RedeemJobCredential(ctx context.Context, req *RedeemJobCredentialRequest) (*RedeemJobCredentialResponse, error)
	// SignJobCSR signs a subject CSR the agent generated for a job it holds
	// (epic B2). It is the direction-reversal that makes host-generated keys
	// possible: everything else on this service sends material DOWN to an
	// agent, and this sends a public request UP.
	SignJobCSR(ctx context.Context, req *SignJobCSRRequest) (*SignJobCSRResponse, error)
	// FetchWorkloadSVID issues SVIDs for a workload this agent attested locally
	// (epic B3). It is the SPIRE node-API shape: the agent inspects the calling
	// process, reports what it observed, and the control plane decides which
	// identities that observation unlocks.
	FetchWorkloadSVID(ctx context.Context, req *FetchWorkloadSVIDRequest) (*FetchWorkloadSVIDResponse, error)
}

// AgentEdgeServiceServer is the optional edge-CA extension of AgentService
// (A219): a host holding a delegated edge CA sends its issuance journal when it
// reconnects, instead of an operator posting the file. It is a separate
// interface so an older service implementation stays source-compatible.
type AgentEdgeServiceServer interface {
	ReportEdgeJournal(ctx context.Context, req *EdgeJournalRequest) (*EdgeJournalResponse, error)
}

// AgentEdgeRenewalServer is the optional edge-renewal extension (A220): a host
// re-requests its delegated edge CA with a fresh TPM attestation over a new
// CSR for the same key. Separate from AgentEdgeServiceServer so a journal-only
// implementation stays source-compatible.
type AgentEdgeRenewalServer interface {
	RenewEdgeDelegation(ctx context.Context, req *EdgeRenewalRequest) (*EdgeRenewalResponse, error)
}

// EdgeRenewalRequest names the delegation by the serial of the certificate
// the host holds and carries a new CSR for the same key with a TPM credential
// over its challenge. Public material only: the key never travels.
type EdgeRenewalRequest struct {
	Serial                    string `json:"serial"`
	CSRDER                    []byte `json:"csr_der"`
	AttestationCredentialJSON []byte `json:"attestation_credential_json"`
}

// EdgeRenewalResponse is the renewed delegation: its id, serial and expiry,
// and the certificate chain the host installs in place of the old one.
type EdgeRenewalResponse struct {
	DelegationID   string    `json:"delegation_id"`
	Serial         string    `json:"serial"`
	CertificatePEM string    `json:"certificate_pem"`
	NotAfter       time.Time `json:"not_after"`
}

// Bounds on one journal upload; an agent sends a longer journal in parts.
const (
	EdgeJournalMaxCertificates     = 500
	EdgeJournalMaxCertificateBytes = 16 << 10
)

// EdgeJournalRequest carries certificates a host's delegated edge CA issued,
// public PEM only. The host is the channel certificate's name, never a field
// the agent fills in.
type EdgeJournalRequest struct {
	CertificatesPEM []string `json:"certificates_pem"`
}

// EdgeJournalResponse counts the outcome per certificate: newly reconciled,
// already recorded, recorded as a constraint violation, or rejected because no
// delegation of this host issued it.
type EdgeJournalResponse struct {
	Reconciled  int      `json:"reconciled"`
	Already     int      `json:"already"`
	Violations  int      `json:"violations"`
	Rejected    int      `json:"rejected"`
	Delegations []string `json:"delegations,omitempty"`
}

// FetchWorkloadSVIDRequest asks for the SVIDs a locally attested workload is
// entitled to (epic B3).
//
// The key is the workload's, generated on the host that runs it, and only its
// PUBLIC half travels — the same inversion B2 made for endpoint certificates.
// Before this, the Workload API lived on the control plane and minted SVID
// private keys there, which meant a workload's identity key existed on a machine
// the workload does not run on.
type FetchWorkloadSVIDRequest struct {
	// PublicKeyDER is the workload's public key, PKIX DER. There is no private
	// counterpart in this message and there must never be one.
	PublicKeyDER []byte `json:"public_key_der"`
	// Selectors are what the agent OBSERVED about the calling process — uid,
	// gid, binary path. They are a claim, and the control plane bounds what that
	// claim can unlock by scoping registration entries to this node: the agent
	// is authenticated by its channel certificate, and only entries whose
	// ParentID names that agent are considered. An agent asserting selectors it
	// did not observe can therefore reach the workloads on its own machine and
	// nothing else in the trust domain.
	Selectors []string `json:"selectors,omitempty"`
	// Audience requests JWT-SVIDs instead of X.509-SVIDs when non-empty.
	Audience []string `json:"audience,omitempty"`
	// JWTBundle asks for the trust domain's JWT signing keys and nothing else. They are public,
	// so the request carries no key and no selectors. An older control plane refuses it for the
	// missing key, which the agent reports to the workload as not served.
	JWTBundle bool `json:"jwt_bundle,omitempty"`
}

// FetchWorkloadSVIDResponse returns the issued SVIDs and the trust bundle.
type FetchWorkloadSVIDResponse struct {
	X509SVIDs []WorkloadX509SVID `json:"x509_svids,omitempty"`
	JWTSVIDs  []WorkloadJWTSVID  `json:"jwt_svids,omitempty"`
	// Bundle is the trust domain's X.509 authorities, DER-encoded.
	Bundle [][]byte `json:"bundle,omitempty"`
	// JWTBundle is the trust domain's JWT signing keys as a JWKS document, answering a
	// request that set JWTBundle.
	JWTBundle []byte `json:"jwt_bundle,omitempty"`
	// TrustDomain names the trust domain that JWTBundle belongs to.
	TrustDomain string `json:"trust_domain,omitempty"`
}

// WorkloadX509SVID is one issued X.509-SVID.
//
// Certificate material only. The workload already holds the private half —
// it never left the host — so there is nothing for this message to carry.
type WorkloadX509SVID struct {
	SPIFFEID      string   `json:"spiffe_id"`
	CertChainDER  [][]byte `json:"cert_chain_der"`
	ExpiresAtUnix int64    `json:"expires_at_unix,omitempty"`
	FederatesWith []string `json:"federates_with,omitempty"`
	Hint          string   `json:"hint,omitempty"`
}

// WorkloadJWTSVID is one issued JWT-SVID.
type WorkloadJWTSVID struct {
	SPIFFEID      string `json:"spiffe_id"`
	Token         string `json:"token"`
	ExpiresAtUnix int64  `json:"expires_at_unix,omitempty"`
}

// SignJobCSRRequest carries a PKCS#10 the agent built from a key it generated
// locally (epic B2).
//
// It carries no key and cannot: a CSR is the public half plus the requested
// names. That is the entire point — the previous flow shipped a private key
// down to the agent, and this replaces it with a public request coming up.
type SignJobCSRRequest struct {
	// JobID scopes the request to work this agent actually holds. The control
	// plane re-reads the job's own payload to decide what may be certified, so
	// an agent cannot widen its request by asking for extra names: the CSR's
	// subject is validated against the binding the job was queued for, not
	// taken on trust.
	JobID int64 `json:"job_id"`
	// Attempt is the claim generation, so a CSR from a lapsed lease cannot be
	// signed after the work has been reassigned.
	Attempt int `json:"attempt"`
	// CSRDER is the PKCS#10, DER-encoded.
	CSRDER []byte `json:"csr_der"`
	// InstalledCertificateDER replaces CSRDER for a reclaimed job whose
	// appliance already installed the certificate an earlier attempt of the
	// job was signed, and kept no request to sign again: PAN-OS replaces a
	// pending request with the certificate imported for it (PANOS-O1). The
	// control plane signs nothing for it. It hands back the job's own signed
	// result, and only when that result is exactly this certificate.
	InstalledCertificateDER []byte `json:"installed_certificate_der,omitempty"`
	// KeyAttestation is the TPM's proof that the CSR's key was created in this
	// host's TPM and cannot leave it (TPM-O1): a WebAuthn TPM credential whose
	// TPM2_Certify, by an attestation key chaining to the profile's roots, is
	// over SHA-256 of the job's host-key binding. Sent only for a renewal whose
	// intent asks for key_custody "tpm"; the control plane verifies it before
	// signing and keeps it as the certificate's custody evidence. It holds
	// public data only.
	KeyAttestation []byte `json:"key_attestation,omitempty"`
	// HeldKeyProof answers a job's held_key demand: the certificate the host reported
	// and a signature its key made. It holds public data only.
	HeldKeyProof *HeldKeyProof `json:"held_key_proof,omitempty"`
	// KeyCopies go with the CSR of a key home in an ordered rollout: the new
	// private key, sealed once for each recipient that the job names.
	KeyCopies []SealedKeyCopy `json:"key_copies,omitempty"`
}

// MaxKeyAttestationBytes bounds a SignJobCSR key attestation.
const MaxKeyAttestationBytes = 64 << 10

// SignJobCSRResponse returns the issued chain.
//
// Certificate material only. There is no key field and there must never be one:
// a response shape that could carry a key would make the security property of
// this epic a convention rather than a structure.
type SignJobCSRResponse struct {
	// CertificatePEM is the issued leaf, PEM-encoded.
	CertificatePEM []byte `json:"certificate_pem"`
	// ChainPEM is the issuer chain to serve alongside it.
	ChainPEM []byte `json:"chain_pem,omitempty"`
	// Fingerprint is the SHA-256 of the leaf, so the agent can verify against
	// exactly what was issued without re-deriving it.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// gRPC method names and their full paths. "RedeemJobCredential" names an RPC;
// it holds no credential and never has — the material it returns is byte-backed
// in RedeemedSecret.Value and wiped by the handler.
const (
	methodClaimJobs       = "ClaimJobs"
	methodReportJobResult = "ReportJobResult"
	// #nosec G101 -- an RPC method name, not a credential. The material this
	// call returns is byte-backed in RedeemedSecret.Value and wiped by the
	// handler; nothing here holds a secret (CWE-798).
	methodRedeemJobCredential     = "RedeemJobCredential"
	fullMethodClaimJobs           = "/" + agentServiceName + "/" + methodClaimJobs
	fullMethodReportJobResult     = "/" + agentServiceName + "/" + methodReportJobResult
	fullMethodRedeemJobCredential = "/" + agentServiceName + "/" + methodRedeemJobCredential
	// #nosec G101 -- an RPC method name. This call carries a CSR up and returns
	// certificates down; no key material crosses it in either direction, which
	// is the entire point of epic B2 (CWE-798).
	methodSignJobCSR     = "SignJobCSR"
	fullMethodSignJobCSR = "/" + agentServiceName + "/" + methodSignJobCSR
	// A254: an access gateway's listener CSR up, its serving certificate down;
	// no private key crosses it in either direction.
	methodSignGatewayServerCertificate     = "SignGatewayServerCertificate"
	fullMethodSignGatewayServerCertificate = "/" + agentServiceName + "/" + methodSignGatewayServerCertificate
	// A254: an access gateway's per-session SSH public key up, its user
	// certificate down; no private key crosses it in either direction.
	methodSignJobSSHKey     = "SignJobSSHKey"
	fullMethodSignJobSSHKey = "/" + agentServiceName + "/" + methodSignJobSSHKey
	// A255: a held session's recording, masked at the gateway, in ordered
	// chunks the control plane seals for the tenant.
	methodUploadSessionRecording     = "UploadSessionRecording"
	fullMethodUploadSessionRecording = "/" + agentServiceName + "/" + methodUploadSessionRecording
	// B3: the workload-identity node API. Carries a public key up and SVIDs
	// down; no private key crosses it in either direction.
	methodFetchWorkloadSVID     = "FetchWorkloadSVID"
	fullMethodFetchWorkloadSVID = "/" + agentServiceName + "/" + methodFetchWorkloadSVID
	// A219: a host's edge issuance journal, public certificates up.
	methodReportEdgeJournal     = "ReportEdgeJournal"
	fullMethodReportEdgeJournal = "/" + agentServiceName + "/" + methodReportEdgeJournal
	// A220: an attested edge delegation renewal, a CSR and TPM credential up.
	methodRenewEdgeDelegation     = "RenewEdgeDelegation"
	fullMethodRenewEdgeDelegation = "/" + agentServiceName + "/" + methodRenewEdgeDelegation
)

func claimJobsHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(ClaimJobsRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	jobs, ok := srv.(AgentJobServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve the agent job ledger")
	}
	if interceptor == nil {
		return jobs.ClaimJobs(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodClaimJobs}
	handler := func(ctx context.Context, req any) (any, error) {
		return jobs.ClaimJobs(ctx, req.(*ClaimJobsRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func redeemJobCredentialHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(RedeemJobCredentialRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	jobs, ok := srv.(AgentJobServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve the agent job ledger")
	}
	if interceptor == nil {
		return jobs.RedeemJobCredential(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodRedeemJobCredential}
	handler := func(ctx context.Context, req any) (any, error) {
		return jobs.RedeemJobCredential(ctx, req.(*RedeemJobCredentialRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func signJobCSRHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(SignJobCSRRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	jobs, ok := srv.(AgentJobServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve the agent job ledger")
	}
	if interceptor == nil {
		return jobs.SignJobCSR(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodSignJobCSR}
	handler := func(ctx context.Context, req any) (any, error) {
		return jobs.SignJobCSR(ctx, req.(*SignJobCSRRequest))
	}
	return interceptor(ctx, in, info, handler)
}

// AgentGatewayServiceServer is the access gateway's half of the agent service
// (A254). A control plane that does not serve it answers Unimplemented.
type AgentGatewayServiceServer interface {
	// SignGatewayServerCertificate signs a gateway-role agent's listener CSR
	// for host names its target bindings declare, naming the agent's SPIFFE ID.
	SignGatewayServerCertificate(ctx context.Context, req *SignGatewayServerCertificateRequest) (*SignGatewayServerCertificateResponse, error)
	// SignJobSSHKey signs the gateway's per-session SSH key for a session job
	// the gateway holds.
	SignJobSSHKey(ctx context.Context, req *SignJobSSHKeyRequest) (*SignJobSSHKeyResponse, error)
	// UploadSessionRecording takes one chunk of a held session's recording.
	UploadSessionRecording(ctx context.Context, req *UploadSessionRecordingRequest) (*UploadSessionRecordingResponse, error)
}

// SignGatewayServerCertificateRequest carries the gateway listener's CSR and
// the host names clients reach it by; each must be the host of a target
// binding naming this agent.
type SignGatewayServerCertificateRequest struct {
	CSRDER []byte   `json:"csr_der"`
	Hosts  []string `json:"hosts"`
}

// SignGatewayServerCertificateResponse returns the serving certificate.
type SignGatewayServerCertificateResponse struct {
	CertificatePEM []byte `json:"certificate_pem"`
	NotAfterUnix   int64  `json:"not_after_unix"`
}

func signGatewayServerCertificateHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(SignGatewayServerCertificateRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	gateway, ok := srv.(AgentGatewayServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve access gateways")
	}
	if interceptor == nil {
		return gateway.SignGatewayServerCertificate(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodSignGatewayServerCertificate}
	handler := func(ctx context.Context, req any) (any, error) {
		return gateway.SignGatewayServerCertificate(ctx, req.(*SignGatewayServerCertificateRequest))
	}
	return interceptor(ctx, in, info, handler)
}

// SignJobSSHKeyRequest carries the public half of a key an access gateway
// generated for one session it holds. The control plane reads the job's own
// payload to decide the principal and lifetime; the gateway names neither.
type SignJobSSHKeyRequest struct {
	JobID   int64 `json:"job_id"`
	Attempt int   `json:"attempt"`
	// PublicKey is the key in authorized_keys form.
	PublicKey []byte `json:"public_key"`
}

// SignJobSSHKeyResponse returns the session's SSH user certificate.
type SignJobSSHKeyResponse struct {
	// Certificate is the user certificate in authorized_keys form.
	Certificate []byte `json:"certificate"`
	// ValidBeforeUnix is when the certificate stops working (the session's
	// deadline).
	ValidBeforeUnix int64 `json:"valid_before_unix"`
}

func signJobSSHKeyHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(SignJobSSHKeyRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	gateway, ok := srv.(AgentGatewayServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve access gateways")
	}
	if interceptor == nil {
		return gateway.SignJobSSHKey(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodSignJobSSHKey}
	handler := func(ctx context.Context, req any) (any, error) {
		return gateway.SignJobSSHKey(ctx, req.(*SignJobSSHKeyRequest))
	}
	return interceptor(ctx, in, info, handler)
}

// UploadSessionRecordingRequest is one chunk of a held session's recording,
// in order from zero; Final closes the recording.
type UploadSessionRecordingRequest struct {
	JobID   int64  `json:"job_id"`
	Attempt int    `json:"attempt"`
	Seq     int    `json:"seq"`
	Chunk   []byte `json:"chunk"`
	Final   bool   `json:"final,omitempty"`
}

// UploadSessionRecordingResponse says whether the chunk was kept; Stopped
// means the control plane takes no more of this recording.
type UploadSessionRecordingResponse struct {
	Accepted bool `json:"accepted"`
	Stopped  bool `json:"stopped,omitempty"`
}

func uploadSessionRecordingHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(UploadSessionRecordingRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	gateway, ok := srv.(AgentGatewayServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve access gateways")
	}
	if interceptor == nil {
		return gateway.UploadSessionRecording(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodUploadSessionRecording}
	handler := func(ctx context.Context, req any) (any, error) {
		return gateway.UploadSessionRecording(ctx, req.(*UploadSessionRecordingRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func fetchWorkloadSVIDHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(FetchWorkloadSVIDRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	jobs, ok := srv.(AgentJobServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve the agent job ledger")
	}
	if interceptor == nil {
		return jobs.FetchWorkloadSVID(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodFetchWorkloadSVID}
	handler := func(ctx context.Context, req any) (any, error) {
		return jobs.FetchWorkloadSVID(ctx, req.(*FetchWorkloadSVIDRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func reportEdgeJournalHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(EdgeJournalRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	edge, ok := srv.(AgentEdgeServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not accept edge journals over the agent channel")
	}
	if interceptor == nil {
		return edge.ReportEdgeJournal(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodReportEdgeJournal}
	handler := func(ctx context.Context, req any) (any, error) {
		return edge.ReportEdgeJournal(ctx, req.(*EdgeJournalRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func renewEdgeDelegationHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(EdgeRenewalRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	edge, ok := srv.(AgentEdgeRenewalServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not renew edge delegations over the agent channel")
	}
	if interceptor == nil {
		return edge.RenewEdgeDelegation(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodRenewEdgeDelegation}
	handler := func(ctx context.Context, req any) (any, error) {
		return edge.RenewEdgeDelegation(ctx, req.(*EdgeRenewalRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func reportJobResultHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(ReportJobResultRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	jobs, ok := srv.(AgentJobServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this control plane does not serve the agent job ledger")
	}
	if interceptor == nil {
		return jobs.ReportJobResult(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethodReportJobResult}
	handler := func(ctx context.Context, req any) (any, error) {
		return jobs.ReportJobResult(ctx, req.(*ReportJobResultRequest))
	}
	return interceptor(ctx, in, info, handler)
}

// ClaimJobs asks the control plane for work this agent may execute.
func (c *AgentClient) ClaimJobs(ctx context.Context, req *ClaimJobsRequest) (*ClaimJobsResponse, error) {
	out := new(ClaimJobsResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodClaimJobs, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// RedeemJobCredential asks for the credential material a claimed job
// references (epic A3). It is callable once per (job, attempt): a replay, or a
// call after the lease lapsed, returns PermissionDenied with no detail. The
// caller must move each returned value into a locked buffer and wipe it when
// the attempt ends.
func (c *AgentClient) RedeemJobCredential(ctx context.Context, req *RedeemJobCredentialRequest) (*RedeemJobCredentialResponse, error) {
	capabilities := agentCapabilitiesValue
	if ctx.Value(guardedDatabaseRedemptionKey{}) == true {
		capabilities += "," + guardedDatabaseRedemption
	}
	out := new(RedeemJobCredentialResponse)
	if err := c.cc.Invoke(c.withProtocolCapabilities(ctx, capabilities), fullMethodRedeemJobCredential, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// SignJobCSR sends a locally generated CSR up to be signed (epic B2).
//
// The request carries a PKCS#10 and a job reference. It cannot carry a key, and
// the response cannot return one: that structural fact is what lets an operator
// say the private half never left the host and have it be true rather than a
// promise about how the code is used.
func (c *AgentClient) SignJobCSR(ctx context.Context, req *SignJobCSRRequest) (*SignJobCSRResponse, error) {
	out := new(SignJobCSRResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodSignJobCSR, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// SignGatewayServerCertificate asks for an access gateway's serving
// certificate (A254).
func (c *AgentClient) SignGatewayServerCertificate(ctx context.Context, req *SignGatewayServerCertificateRequest) (*SignGatewayServerCertificateResponse, error) {
	out := new(SignGatewayServerCertificateResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodSignGatewayServerCertificate, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// SignJobSSHKey asks for a session's SSH user certificate for a key the
// access gateway generated for it (A254).
func (c *AgentClient) SignJobSSHKey(ctx context.Context, req *SignJobSSHKeyRequest) (*SignJobSSHKeyResponse, error) {
	out := new(SignJobSSHKeyResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodSignJobSSHKey, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// UploadSessionRecording sends one chunk of a held session's recording (A255).
func (c *AgentClient) UploadSessionRecording(ctx context.Context, req *UploadSessionRecordingRequest) (*UploadSessionRecordingResponse, error) {
	out := new(UploadSessionRecordingResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodUploadSessionRecording, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// FetchWorkloadSVID asks for SVIDs for a workload this agent attested (epic B3).
func (c *AgentClient) FetchWorkloadSVID(ctx context.Context, req *FetchWorkloadSVIDRequest) (*FetchWorkloadSVIDResponse, error) {
	out := new(FetchWorkloadSVIDResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodFetchWorkloadSVID, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// ReportEdgeJournal sends certificates this host's edge CA issued (A219).
func (c *AgentClient) ReportEdgeJournal(ctx context.Context, req *EdgeJournalRequest) (*EdgeJournalResponse, error) {
	out := new(EdgeJournalResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodReportEdgeJournal, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// RenewEdgeDelegation re-requests this host's delegated edge CA (A220).
func (c *AgentClient) RenewEdgeDelegation(ctx context.Context, req *EdgeRenewalRequest) (*EdgeRenewalResponse, error) {
	out := new(EdgeRenewalResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodRenewEdgeDelegation, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}

// ReportJobResult reports the outcome of a job this agent holds.
func (c *AgentClient) ReportJobResult(ctx context.Context, req *ReportJobResultRequest) (*ReportJobResultResponse, error) {
	out := new(ReportJobResultResponse)
	if err := c.cc.Invoke(c.withProtocol(ctx), fullMethodReportJobResult, req, out, grpc.CallContentSubtype(AgentCodecName)); err != nil {
		return nil, err
	}
	return out, nil
}
