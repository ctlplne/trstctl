// SPDX-License-Identifier: BUSL-1.1

// Package relay is the agent-side executor for network-relay connector work
// (epic A3). It is what makes the credential lease mean something: a relay
// claims a connector job, redeems its credential for exactly that attempt,
// drives the appliance from inside its own network segment, and wipes.
//
// It runs in the agent binary, so it links only host-neutral packages — the
// connector core, the crypto boundary, and the transport contract. It has no
// database, no event log, no control-plane wiring; everything it learns arrives
// over the mTLS channel the agent opened outbound, and everything it reports
// goes back the same way. docs/agent_binary_import_boundary_test.go enforces
// that structurally.
//
// The custody contract, in order:
//
//  1. Claim a job. Its payload is a reference-only intent — names, never values.
//  2. Redeem, once, for this attempt. The material arrives and is moved
//     immediately into locked buffers (AN-8).
//  3. Execute inside secret.Buffer.Use, so the bytes are live only while the
//     connector holds them.
//  4. Destroy every buffer on every path, including panic and timeout.
//  5. Report. The agent's own words never carry the material: the control plane
//     withholds the detail of a credential-bearing attempt from durable history
//     precisely because a short appliance password defeats every redactor.
package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// DeployIntent is the reference-only envelope a relay receives when it claims a
// connector job. It mirrors the control plane's projection: what to deploy and
// where, plus the NAMES of the credentials this attempt may redeem.
type DeployIntent struct {
	Connector      string          `json:"connector"`
	Target         string          `json:"target"`
	TargetID       string          `json:"target_id,omitempty"`
	Revision       string          `json:"target_revision,omitempty"`
	IdentityID     string          `json:"identity_id,omitempty"`
	Fingerprint    string          `json:"fingerprint,omitempty"`
	TargetConfig   json.RawMessage `json:"target_config,omitempty"`
	CredentialRefs []string        `json:"credential_refs,omitempty"`
	// SoftwareKeyAllowed is an administrator's permission for this destination
	// to replace a key whose place the device does not tell.
	SoftwareKeyAllowed bool `json:"software_key_allowed,omitempty"`
	// SoftwareKeyObject is the object that such a permission is for.
	SoftwareKeyObject string `json:"software_key_object,omitempty"`
	// NeedsApplianceHSM marks a job of a destination whose keys are made in the
	// device's HSM, and ApplianceHSM is what the control plane allows it to do.
	NeedsApplianceHSM bool               `json:"needs_appliance_hsm,omitempty"`
	ApplianceHSM      *connector.HSMPlan `json:"appliance_hsm,omitempty"`
	// Rollout makes this renewal the key step of an ordered rollout: the agent
	// seals copies of the new key for the named receivers, and installs only
	// when the control plane hands the certificate over.
	Rollout *orderedrollout.RenewBlock `json:"rollout,omitempty"`
	// Redelivery is set by the job loop, never by the job: an earlier claim of
	// this job may have reached the target (connector.Deployment.Redelivery).
	Redelivery bool `json:"-"`

	// VerifyAddress is the host:port of the listener this deploy updates, and
	// it is the one thing the pipeline could never derive (epic D2).
	//
	// Not TargetConfig.Endpoint: that is an appliance's MANAGEMENT API, and an
	// F5's management plane and the virtual server it fronts are different
	// sockets. Not Target either: that is a connector routing string. A
	// listener address is operator knowledge, so it arrives as operator
	// configuration or verification does not happen — and an empty value means
	// exactly that, rather than meaning verified.
	VerifyAddress string `json:"verify_address,omitempty"`
	// VerifyServerName overrides SNI when the listener answers to a name other
	// than the address host — a virtual host behind an IP, most often.
	VerifyServerName string `json:"verify_server_name,omitempty"`

	// SubjectCommonName, SubjectDNSNames and SubjectIPAddresses name what a
	// host-generated renewal should certify (epic B2, A35). Present on
	// endpoint.renew only.
	//
	// They are an INSTRUCTION, not a grant. The control plane re-reads the same
	// names from the job payload it queued when the CSR arrives and refuses
	// anything outside that set, so an agent that edited these before building
	// its CSR would get a refusal rather than a wider certificate.
	// HeldKey asks this host to prove that it holds the key of the certificate it
	// reported before the control plane signs a new one.
	HeldKey *transport.HeldKeyDemand `json:"held_key,omitempty"`
	// SubjectKeyAlgorithm is the reviewed key choice retained in this job.
	// Empty preserves legacy ECDSA-P256 jobs. Explicit choices never fall back.
	SubjectKeyAlgorithm string `json:"subject_key_algorithm,omitempty"`
	// KeyCustody "tpm" says the profile requires this renewal's key to be
	// created in the host's TPM and attested there (TPM-O1); empty is a key in
	// locked memory, installed as a file. The control plane checks the
	// attestation itself; this tells the agent where to make the key.
	KeyCustody            string   `json:"key_custody,omitempty"`
	SubjectCommonName     string   `json:"subject_common_name,omitempty"`
	SubjectDNSNames       []string `json:"subject_dns_names,omitempty"`
	SubjectIPAddresses    []string `json:"subject_ip_addresses,omitempty"`
	SubjectEmailAddresses []string `json:"subject_email_addresses,omitempty"`
	SubjectURIs           []string `json:"subject_uris,omitempty"`
	// A PQC certificate migration binds the discovered public predecessor to
	// this exact host job. The agent verifies it on the listener and seals the
	// local certificate/key pair before generating any replacement key.
	PQCRunID                  string `json:"pqc_run_id,omitempty"`
	PQCAssetID                string `json:"pqc_asset_id,omitempty"`
	PQCPredecessorFingerprint string `json:"pqc_predecessor_fingerprint,omitempty"`
	// CA re-protection keeps the installed subject key. The bound job and old
	// public digests are checked again by the agent and SignJobCSR.
	ReprotectJobID                  string `json:"reprotect_job_id,omitempty"`
	ReprotectPredecessorFingerprint string `json:"reprotect_predecessor_fingerprint,omitempty"`
	ReprotectPredecessorSPKISHA256  string `json:"reprotect_predecessor_spki_sha256,omitempty"`
	ReprotectTTLSeconds             int64  `json:"reprotect_ttl_seconds,omitempty"`
	// PredecessorCertificateID is control-plane bookkeeping the agent never
	// reads. It is declared so the intent round-trips without loss.
	PredecessorCertificateID string `json:"predecessor_certificate_id,omitempty"`
	// ReviewedRenewalOwners binds the application and responder at review time.
	ReviewedRenewalOwners string `json:"reviewed_renewal_owners,omitempty"`
	// EndedJobIDs is the control plane's statement that these host renewal
	// jobs for this target have ended (A36 heal): an unsigned pending key one
	// of them left is wiped before this job generates its own. A slot an open
	// job holds still refuses this one.
	EndedJobIDs []int64 `json:"ended_job_ids,omitempty"`
	// RetiredJobIDs are ended host renewal jobs for this target whose identity
	// left service: a pending record one of them left is wiped even when its
	// certificate was signed, because no destination may install it.
	RetiredJobIDs []int64 `json:"retired_job_ids,omitempty"`
	// RotationRunID is read from the durable server-created renewal job so a
	// signed PQC renewal can be joined to its exact lifecycle run.
	RotationRunID string `json:"rotation_run_id,omitempty"`
	// IssuingAuthorityID freezes the signer-backed CA selected by an executable
	// migration manifest. The agent does not interpret it; SignJobCSR re-reads
	// this immutable job field and refuses to mint through any other authority.
	IssuingAuthoritySource string `json:"issuing_authority_source,omitempty"`
	IssuingAuthorityID     string `json:"issuing_authority_id,omitempty"`
	// MigrationRunID/WaveID bind this renewal to the trust gate that licensed
	// it. They are control-plane correlation fields; the executor never chooses
	// or edits them.
	MigrationRunID  string `json:"migration_run_id,omitempty"`
	MigrationWaveID string `json:"migration_wave_id,omitempty"`
	RequiredAgentID string `json:"required_agent_id,omitempty"`
}

// TargetConfig is the relay-side view of a deployment target: the routing
// fields the seven relay-vantage connectors need, and the reference NAMES for
// their credentials. It deliberately covers only relay-vantage connectors —
// host-local targets are a host agent's business, and cloud stores are the
// control plane's. RelayConnectorKinds is the census this must stay aligned
// with, and a guard test fails if the two drift.
type TargetConfig struct {
	Endpoint          string `json:"endpoint,omitempty"`
	Username          string `json:"username,omitempty"`
	PasswordRef       string `json:"password_ref,omitempty"`
	TokenRef          string `json:"token_ref,omitempty"`
	APIKeyRef         string `json:"api_key_ref,omitempty"`
	ObjectName        string `json:"object_name,omitempty"`
	ClientSSLProfile  string `json:"client_ssl_profile,omitempty"`
	CertKeyChainName  string `json:"cert_key_chain_name,omitempty"`
	ConfigurationSave string `json:"configuration_save,omitempty"`
	FileLocation      string `json:"file_location,omitempty"`
	CSRCountry        string `json:"csr_country,omitempty"`
	CSRState          string `json:"csr_state,omitempty"`
	CSROrganization   string `json:"csr_organization,omitempty"`
	SecretName        string `json:"secret_name,omitempty"`
	// BindTo (fortigate: admin or ssl-vpn) and SSLTLSProfile (paloalto) name
	// the binding a deploy points at a fingerprint-named object, which is what
	// makes those targets rollback-capable (A44). Empty keeps the legacy
	// in-place deploy under the target name, with no re-bind rollback.
	BindTo        string `json:"bind_to,omitempty"`
	SSLTLSProfile string `json:"ssl_tls_profile,omitempty"`
	CommitAdmin   string `json:"commit_admin,omitempty"`
	// InspectionRule (paloalto) makes the target keep a decryption rule's
	// certificate current, which only an ordered rollout does.
	InspectionRule string `json:"inspection_rule,omitempty"`
	// Manager and DeviceGroup (paloalto) say that the rule is changed on a
	// Panorama and pushed to the firewalls of a device group.
	Manager     string `json:"manager,omitempty"`
	DeviceGroup string `json:"device_group,omitempty"`
	// NodeHostname and CertificateRoles (cisco) name the ISE node a deploy
	// binds on and the certificate roles it binds, which makes the target
	// rollback- and readback-capable (A122). Empty keeps the legacy import.
	NodeHostname     string   `json:"node_hostname,omitempty"`
	CertificateRoles []string `json:"certificate_roles,omitempty"`
	// PeerEndpoint names the standby BIG-IP of an F5 HA pair (epic E1). When
	// set, the relay deploys, rolls back, and reads back BOTH peers, because an
	// F5 pair keeps its certificate objects in separate stores — updating only
	// the active node leaves the standby serving the old certificate until a
	// failover. Empty is a single appliance, unchanged. The peer shares the
	// pair's synced admin credential; PeerObjectName overrides the crypto
	// object base name on the peer when it differs.
	PeerEndpoint   string `json:"peer_endpoint,omitempty"`
	PeerObjectName string `json:"peer_object_name,omitempty"`
	// Cloud certificate stores (A59). The access key id, project, location,
	// region and API version are routing facts; every credential is a
	// secret:// reference the relay redeems for one attempt.
	Region              string `json:"region,omitempty"`
	AccessKeyID         string `json:"access_key_id,omitempty"`
	SecretAccessKeyRef  string `json:"secret_access_key_ref,omitempty"`
	SessionTokenRef     string `json:"session_token_ref,omitempty"`
	BearerTokenRef      string `json:"bearer_token_ref,omitempty"`
	OAuthCredentialsRef string `json:"oauth_credentials_ref,omitempty"`
	APIVersion          string `json:"api_version,omitempty"`
	Project             string `json:"project,omitempty"`
	Location            string `json:"location,omitempty"`
	PollInterval        string `json:"poll_interval,omitempty"`
	// CertificateMapEntry ("map/entry") makes gcp-certificate-manager deploys
	// fingerprint-named and bound, which is what makes the target
	// rollback-capable (A58).
	CertificateMapEntry string `json:"certificate_map_entry,omitempty"`
	// Vantage is the target's declared executor (A61). Only an envoy target
	// may say "network", which makes a remote SDS endpoint relay work.
	Vantage string `json:"vantage,omitempty"`
	// KeyStorage says that an F5 destination's keys are made in its HSM.
	KeyStorage string `json:"key_storage,omitempty"`
}

// relayVantageOverride reports whether a target config declares the relay as
// its executor for a family that is host work by default: today a remote
// Envoy (A61). It reads only the declaration; the control plane validated it
// when the target was saved and stamped the row's role from it.
func relayVantageOverride(name string, raw json.RawMessage) bool {
	override, ok, err := connector.TargetVantageOverride(name, raw)
	return err == nil && ok && override == connector.VantageNetworkRelay
}

// executesIntent reports whether this relay can execute the named connector
// for this target: a relay-vantage family, or a host-default family whose
// target declared the relay.
func executesIntent(name string, raw json.RawMessage) bool {
	return Executes(name) || relayVantageOverride(name, raw)
}

// RelayConnectorKinds is the closed set a relay can execute.
//
// It READS the control plane's census rather than repeating it. The previous
// version was a second literal list under a comment asserting it was "exactly
// the connectors the control plane's census declares VantageNetworkRelay" — an
// alignment nothing enforced, and the same shape as the duplicated executor
// marker B2's review found, where a comment claimed a guard test existed and no
// such test did. Anything else reaching a relay is a bug in the claim gate and
// is refused here too rather than trusted.
func RelayConnectorKinds() []string {
	return connector.RelayVantageFamilies()
}

// Executes reports whether this relay can execute the named connector.
func Executes(name string) bool {
	for _, kind := range RelayConnectorKinds() {
		if kind == name {
			return true
		}
	}
	return false
}

// Material is the credential set redeemed for one attempt, keyed by reference
// name. The values are borrowed, not owned: Execute reads them inside the
// caller's locked-buffer lifetime and never retains them.
type Material map[string][]byte

// Execute drives one connector deploy against a real target and returns what
// the sandbox denied along the way.
//
// client is the relay's own HTTP client. It deliberately does NOT carry the
// control plane's egress guard or SSRF transport: a relay is inside the private
// segment by design, and re-running a public-internet egress policy here would
// block every appliance it exists to reach. That is a real reduction in what
// the control plane can promise about where a relay connects, and it is stated
// in docs/limitations.md rather than left to be discovered.
func Execute(ctx context.Context, client *http.Client, intent DeployIntent, material Material) (connector.Stats, error) {
	if !executesIntent(intent.Connector, intent.TargetConfig) {
		return connector.Stats{}, fmt.Errorf("relay: connector %q is not relay-executable", intent.Connector)
	}
	certPEM, ok := material["credential.cert_pem"]
	if !ok || len(certPEM) == 0 {
		return connector.Stats{}, errors.New("relay: redeemed material carries no certificate")
	}
	keyPEM, ok := material["credential.key_pem"]
	if !ok || len(keyPEM) == 0 {
		return connector.Stats{}, errors.New("relay: redeemed material carries no private key")
	}

	var target TargetConfig
	if len(intent.TargetConfig) > 0 {
		if err := json.Unmarshal(intent.TargetConfig, &target); err != nil {
			return connector.Stats{}, fmt.Errorf("relay: decode target config: %w", err)
		}
	}
	if strings.TrimSpace(target.Endpoint) == "" {
		return connector.Stats{}, errors.New("relay: target config carries no endpoint")
	}

	if intent.Connector == "paloalto" && target.InspectionRule != "" {
		return connector.Stats{}, errors.New("relay: this destination keeps a decryption rule's certificate current, which an ordered rollout does; a plain deployment is refused")
	}

	if intent.NeedsApplianceHSM || connector.KeysInHSM(intent.TargetConfig) {
		return connector.Stats{}, errSoftwareKeyToHSM
	}

	allowed, note := softwareKeyFor(intent.Connector, intent.TargetConfig, intent.SoftwareKeyAllowed, intent.SoftwareKeyObject, intent.Target)
	dep := connector.Deployment{
		Target:      intent.Target,
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		Fingerprint: intent.Fingerprint,
		Redelivery:  intent.Redelivery,

		SoftwareKeyAllowed: allowed,
	}
	if err := connector.CheckDeployment(intent.Connector, dep, time.Now()); err != nil {
		return connector.Stats{}, err
	}
	built, err := buildRelayConnector(intent.Connector, target, material)
	if err != nil {
		return connector.Stats{}, err
	}
	defer closeBuilt(built, nil)
	stats, err := connector.Run(ctx, built, connector.NewHTTPOps(client), dep)
	note(err)
	return stats, err
}

// softwareKeyFor keeps a permission for a software key only when the object that
// the job changes is the one that the permission is for. A certificate keeps the
// object it was bound to when its destination is changed. note adds both names to
// a refusal that follows from this.
func softwareKeyFor(family string, config json.RawMessage, allowed bool, permitted, changed string) (bool, func(error)) {
	other := connector.OtherPermissionObject(family, config, permitted, changed)
	if !allowed && permitted == "" {
		other = "" // no permission is in effect, so there is nothing to explain
	}
	return allowed && other == "", func(err error) { connector.NoteOtherObject(err, other, changed) }
}

// RollbackIntent is an appliance re-bind or host-local restore an agent executes.
//
// It carries no certificate and no key. That is not an omission — it is the
// reason a rollback is executable at all: the control plane holds no subject
// key after B1. What travels is the predecessor's FINGERPRINT, which names an
// object already installed on an appliance or an encrypted predecessor in the
// exact host agent's local ledger.
type RollbackIntent struct {
	Connector      string          `json:"connector"`
	Target         string          `json:"target"`
	TargetID       string          `json:"target_id,omitempty"`
	TargetRevision string          `json:"target_revision,omitempty"`
	IdentityID     string          `json:"identity_id,omitempty"`
	TargetConfig   json.RawMessage `json:"target_config,omitempty"`
	// Management credentials only; the predecessor key stays in local custody.
	CredentialRefs []string `json:"credential_refs,omitempty"`
	// PredecessorFingerprint identifies the installed object to bind back to.
	PredecessorFingerprint string `json:"predecessor_fingerprint"`
	// PredecessorKeyObject names the appliance-generated predecessor key (A122).
	PredecessorKeyObject string             `json:"predecessor_key_object,omitempty"`
	SoftwareKeyAllowed   bool               `json:"software_key_allowed,omitempty"`
	SoftwareKeyObject    string             `json:"software_key_object,omitempty"`
	NeedsApplianceHSM    bool               `json:"needs_appliance_hsm,omitempty"`
	ApplianceHSM         *connector.HSMPlan `json:"appliance_hsm,omitempty"`
	SuccessorFingerprint string             `json:"successor_fingerprint,omitempty"`
	// PredecessorSerial is carried for the operator-facing receipt only; the
	// restore selects by fingerprint.
	PredecessorSerial string `json:"predecessor_serial,omitempty"`
	// Host restores re-run the same local listener verification the successor
	// deploy used. Empty still means "restored but not listener-verified".
	VerifyAddress    string `json:"verify_address,omitempty"`
	VerifyServerName string `json:"verify_server_name,omitempty"`
	// AllowLegacyObject lets an appliance re-bind fall back to the object a
	// pre-fingerprint deploy installed under the target-derived name (A45).
	AllowLegacyObject bool `json:"allow_legacy_object,omitempty"`
	// Reason is operator context for the transcript. It never reaches the
	// appliance.
	Reason          string `json:"reason,omitempty"`
	MigrationRunID  string `json:"migration_run_id,omitempty"`
	MigrationWaveID string `json:"migration_wave_id,omitempty"`
	RequiredAgentID string `json:"required_agent_id,omitempty"`
	PQCRunID        string `json:"pqc_run_id,omitempty"`
	PQCAssetID      string `json:"pqc_asset_id,omitempty"`
}

// Rollback drives the appliance re-bind model. Host restore is implemented in
// runRollback because it needs the agent-local predecessor ledger.
//
// The credential material it takes is the APPLIANCE credential — the password
// or token that authenticates to the management interface — never a subject
// key. A relay still has to log in to re-point a listener; it just has nothing
// to upload once it is there.
func Rollback(ctx context.Context, client *http.Client, intent RollbackIntent, material Material) (connector.Stats, error) {
	stats, _, err := RollbackWithResult(ctx, client, intent, material)
	return stats, err
}

// RollbackWithResult is Rollback plus which object the re-bind used.
func RollbackWithResult(ctx context.Context, client *http.Client, intent RollbackIntent, material Material) (connector.Stats, connector.RollbackResult, error) {
	if !Executes(intent.Connector) {
		return connector.Stats{}, connector.RollbackResult{}, fmt.Errorf("relay: connector %q is not relay-executable", intent.Connector)
	}
	if !connector.CanRollback(intent.Connector) {
		// Refused rather than attempted. A connector whose API cannot address an
		// installed object separately from uploading one has no re-bind to
		// perform, and pretending otherwise would report a rollback that did
		// nothing while a bad certificate kept serving traffic.
		return connector.Stats{}, connector.RollbackResult{}, connector.ErrRollbackUnsupported
	}
	if strings.TrimSpace(intent.PredecessorFingerprint) == "" {
		return connector.Stats{}, connector.RollbackResult{}, connector.ErrNoPredecessorInstalled
	}

	var target TargetConfig
	if len(intent.TargetConfig) > 0 {
		if err := json.Unmarshal(intent.TargetConfig, &target); err != nil {
			return connector.Stats{}, connector.RollbackResult{}, fmt.Errorf("relay: decode target config: %w", err)
		}
	}
	if strings.TrimSpace(target.Endpoint) == "" {
		return connector.Stats{}, connector.RollbackResult{}, errors.New("relay: target config carries no endpoint")
	}

	// A rollback of such a destination goes through the code for keys in an
	// HSM, never through here.
	if intent.NeedsApplianceHSM || connector.KeysInHSM(intent.TargetConfig) {
		return connector.Stats{}, connector.RollbackResult{}, errSoftwareKeyToHSM
	}

	built, err := buildRelayConnector(intent.Connector, target, material)
	if err != nil {
		return connector.Stats{}, connector.RollbackResult{}, err
	}
	defer closeBuilt(built, nil)
	allowed, note := softwareKeyFor(intent.Connector, intent.TargetConfig, intent.SoftwareKeyAllowed, intent.SoftwareKeyObject, intent.Target)
	stats, result, err := connector.RunRollbackWithResult(ctx, built, connector.NewHTTPOps(client), connector.Rollback{
		Target:                 intent.Target,
		PredecessorFingerprint: intent.PredecessorFingerprint,
		PredecessorKeyObject:   intent.PredecessorKeyObject,
		Reason:                 intent.Reason,
		AllowLegacyObject:      intent.AllowLegacyObject,
		SoftwareKeyAllowed:     allowed,
	})
	note(err)
	return stats, result, err
}

// RollbackCapableKinds is the relay-side census: connectors this relay can both
// reach AND re-bind. It is the intersection, because either half missing means
// the same thing to an operator — this rollback will not execute here.
func RollbackCapableKinds() []string {
	var out []string
	for _, kind := range RelayConnectorKinds() {
		if connector.CanRollback(kind) {
			out = append(out, kind)
		}
	}
	return out
}

// RollbackExecutableKinds is the full agent-side rollback surface: appliance
// re-bind plus host-local predecessor restore. Each row's role still chooses
// the correct executor.
func RollbackExecutableKinds() []string {
	out := append([]string(nil), RollbackCapableKinds()...)
	out = append(out, HostConnectorKinds()...)
	sort.Strings(out)
	return out
}

// requireApplianceHTTPS (N0020) refuses a cleartext appliance or cloud store
// management endpoint on every relay path (execute, rollback, readback, renew, takedown):
// the credential and the private key go to it. http is allowed only for a
// literal loopback host.
func requireApplianceHTTPS(target TargetConfig) error {
	for _, raw := range []string{target.Endpoint, target.PeerEndpoint} {
		raw = strings.TrimSpace(raw)
		if !strings.Contains(raw, "://") {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return errors.New("relay: appliance endpoint is not a valid URL")
		}
		if strings.EqualFold(u.Scheme, "https") {
			continue
		}
		ip := net.ParseIP(u.Hostname())
		if strings.EqualFold(u.Scheme, "http") && (strings.EqualFold(u.Hostname(), "localhost") || ip != nil && ip.IsLoopback()) {
			continue
		}
		return errors.New("relay: the management endpoint of an appliance or cloud store must use https")
	}
	return nil
}

// buildRelayConnector constructs the named appliance or cloud connector from the
// target's routing fields and the credentials the relay redeemed for this
// attempt. It builds through the control plane's constructor census — same
// constructors, same options — because they are the same implementations; only
// the host differs. Unless the agent runs connectors in process, the connector
// runs in the WASM connector sandbox.
func buildRelayConnector(name string, target TargetConfig, material Material) (connector.Connector, error) {
	switch name {
	case "f5", "netscaler", "a10", "kemp", "cisco", "fortigate", "paloalto",
		"aws-acm", "azure-keyvault", "gcp-certificate-manager":
		if err := requireApplianceHTTPS(target); err != nil {
			return nil, err
		}
	case "envoy":
		// A61: only reached for a target that declared the relay as its
		// executor; the host agent keeps the co-resident loopback path.
		if !strings.EqualFold(strings.TrimSpace(target.Vantage), connector.VantageNetworkDeclaration) {
			return nil, errors.New("relay: an envoy target drives a relay only when it declares vantage network")
		}
		if strings.TrimSpace(target.SecretName) == "" {
			return nil, errors.New("relay: envoy target config carries no secret_name")
		}
	default:
		return nil, fmt.Errorf("relay: connector %q is not relay-executable", name)
	}
	return buildShipped(name, relayTarget(target), material)
}

// AdoptMaterial moves redeemed values into locked, zeroized buffers (AN-8) and
// returns them alongside the destroy that ends their life. The caller MUST
// defer destroy on every path.
//
// The wire values are wiped as they are adopted, so the only surviving copies
// are the locked ones. A failure part-way through destroys everything already
// adopted rather than leaking the ones that succeeded.
func AdoptMaterial(items map[string][]byte) (Material, func(), error) {
	buffers := make([]*secret.Buffer, 0, len(items))
	destroy := func() {
		for _, buffer := range buffers {
			buffer.Destroy()
		}
	}
	out := make(Material, len(items))
	names := make([]string, 0, len(items))
	for name := range items {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := items[name]
		buffer, err := secret.NewFrom(value)
		secret.Wipe(value)
		if err != nil {
			destroy()
			return nil, func() {}, fmt.Errorf("relay: adopt %s: %w", name, err)
		}
		buffers = append(buffers, buffer)
		out[name] = buffer.Bytes()
	}
	return out, destroy, nil
}
