// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/caddy"
	"trstctl.com/trstctl/internal/connector/files"
	"trstctl.com/trstctl/internal/connector/iis"
	"trstctl.com/trstctl/internal/connector/javakeystore"
	"trstctl.com/trstctl/internal/connector/mysql"
	"trstctl.com/trstctl/internal/connector/native/filepolicy"
	"trstctl.com/trstctl/internal/connector/nginx"
	"trstctl.com/trstctl/internal/connector/tomcat"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/crypto/windependents"
	"trstctl.com/trstctl/internal/hostaccounts"
)

// Host-executed connector deploys (epic D1).
//
// Thirteen connectors write files and run reload commands. Envoy is the
// fourteenth host-vantage connector: its co-resident SDS endpoint is HTTP, but
// it is still reachable only from the serving host. Until now they did
// that against the CONTROL PLANE's filesystem — which is doctrine D1's founding
// defect stated as plainly as it can be: the machine that decided the deploy is
// not the machine the certificate belongs on, and a product that writes
// /etc/nginx/ on its own host has not deployed anything to a customer's estate.
//
// The connector implementations move here unchanged. They were always
// host-neutral: NewLocalOps canonicalizes its allowed roots, Lstats every
// command, bans shell interpreters, and refuses any argv that is not an exact
// match — none of which cared which machine it ran on. What changes is which
// filesystem it resolves against, and therefore which machine's paths and
// binaries the operator profile has to describe.
//
// That is why the profile moves with it. An exec allowlist that names
// /usr/sbin/nginx is a statement about a host; keeping it on the control plane
// while the exec happens on an agent would mean an operator authorizing a
// binary on one machine and a different binary running on another.

// HostConnectorKinds is the closed set a host agent can execute. It is exactly
// the connectors whose deploys write files and run reloads on the machine they
// serve; anything else reaching a host agent is refused here rather than
// trusted, the same way the relay refuses appliance work it does not carry.
func HostConnectorKinds() []string {
	return []string{
		"apache", "caddy", "elasticsearch", "envoy", "files", "haproxy", "iis", "java-keystore",
		KubernetesSecretConnector, "mysql", "nginx", "postfix", "postgresql", "rabbitmq", "tomcat", "traefik",
	}
}

// RequiresHostExecProfile reports whether this connector writes local files or
// runs allowlisted commands. Envoy is host-vantage too, but uses only the
// co-resident HTTP SDS endpoint and needs no filesystem/exec grant; k8s_secret
// writes through the cluster API, bounded by the profile's namespace allowlist.
func RequiresHostExecProfile(name string) bool {
	return ExecutesOnHost(name) && name != "envoy" && name != KubernetesSecretConnector
}

// ExecutesOnHost reports whether this build can execute the named connector on
// the host it runs on.
func ExecutesOnHost(name string) bool {
	for _, kind := range HostConnectorKinds() {
		if kind == name {
			return true
		}
	}
	return false
}

// HostProfile is the operator-owned exec allowlist, read from a file ON THE
// HOST that will run the commands.
//
// A file rather than flags, deliberately. This is estate topology — which
// directories may be written, which binaries may run, with exactly which
// arguments — and it is the security boundary that keeps a compromised control
// plane from running arbitrary commands on a customer's machine. Putting it in
// argv would expose it in the process table and make it something a deployment
// system rewrites; putting it in a file makes it something an operator owns.
type HostProfile struct {
	IISBindings                   []connector.IISBinding                 `json:"iis_bindings,omitempty"`
	WindowsLocalAccountWrites     []hostaccounts.RotationGrant           `json:"windows_local_account_writes,omitempty"`
	WindowsLocalAccountsInventory bool                                   `json:"windows_local_accounts_inventory,omitempty"`
	WindowsDependentWrites        []connector.WindowsDependentWriteGrant `json:"windows_dependent_writes,omitempty"`
	WindowsDependentProbes        []connector.WindowsDependentProbe      `json:"windows_dependent_probes,omitempty"`
	WindowsDependentSIDs          []string                               `json:"windows_dependent_sids,omitempty"`
	// TLSProbeOpenSSL enables a native direct-TLS probe when Go cannot
	// handshake the served certificate. Only local startup config owns it.
	TLSProbeOpenSSL string `json:"tls_probe_openssl,omitempty"`
	// AllowedRoots are the only directories a connector may write into. Every
	// path is canonicalized and symlinked parents fail closed.
	AllowedRoots []string `json:"allowed_roots"`
	// AllowedLinks names the links that are on the way to a delivered file by
	// design. Any other link that was not there before is refused.
	AllowedLinks []string `json:"allowed_links,omitempty"`
	// ServiceReadGroups grants read access to individual installed files.
	ServiceReadGroups []filepolicy.ReadGroup `json:"service_read_groups,omitempty"`
	// Actions bind a connector's logical command ("reload") to one exact
	// executable and argv on this host. A connector cannot add to this, and
	// neither can a tenant's target configuration.
	Actions []HostAction `json:"actions"`
	// Containments grant an exact target one local listener and one stop action.
	// This mapping is loaded only from the host operator's profile file.
	Containments []HostContainment `json:"containments,omitempty"`
	// KubernetesSecrets is a cluster agent's grant: the namespaces it may write
	// kubernetes.io/tls Secrets in. A cluster agent's profile may name these and
	// no host roots at all.
	KubernetesSecrets *HostKubernetesSecrets `json:"kubernetes_secrets,omitempty"`
	// HostKeyTPM names this host's TPM for the renewal keys a profile
	// requires to be TPM-held (TPM-O1).
	HostKeyTPM *HostKeyTPMProfile `json:"host_key_tpm,omitempty"`
	// CertificateTrust is this host's own rule for what it installs: the CA
	// roots it pins and the names a certificate here may carry. With it set,
	// the agent refuses a delivered certificate that does not chain to a
	// pinned root or names anything outside the lists, whatever the control
	// plane says.
	CertificateTrust *HostCertificateTrust `json:"certificate_trust,omitempty"`
	// KeyCopies names the other agents that may receive a copy of a new private
	// key made on this host, for which certificate names. Nothing without an
	// entry. See docs/custody.md.
	KeyCopies []KeyCopyGrant `json:"key_copies,omitempty"`
}

// HostCertificateTrust is the host profile's certificate rule. The roots file
// is an absolute path to PEM CA certificates the host's owner obtained
// directly from the CA's owner, not from the control plane's API.
type HostCertificateTrust struct {
	PinnedRootsFile    string   `json:"pinned_roots_file"`
	AllowedDNSNames    []string `json:"allowed_dns_names,omitempty"`
	AllowedIPRanges    []string `json:"allowed_ip_ranges,omitempty"`
	AllowedURIPrefixes []string `json:"allowed_uri_prefixes,omitempty"`
	// TenantApproval, when set, also requires the tenant's own approval of
	// each certificate: the control plane must deliver a receipt that verifies
	// under an approver key in this host's file.
	TenantApproval *HostTenantApproval `json:"tenant_approval,omitempty"`
}

// HostTenantApproval names the tenant and the file of its sign approver
// public keys (PEM), obtained from the tenant's own administrator.
type HostTenantApproval struct {
	TenantID         string `json:"tenant_id"`
	ApproverKeysFile string `json:"approver_keys_file"`
}

// maxPinnedRootsBytes bounds the pinned roots file a profile names.
const maxPinnedRootsBytes = 1 << 20

func (p *HostCertificateTrust) config() (*connector.CertificateTrustConfig, error) {
	if p == nil {
		return nil, nil
	}
	if !filepath.IsAbs(p.PinnedRootsFile) {
		return nil, errors.New("relay: certificate_trust needs pinned_roots_file as an absolute path")
	}
	file, err := os.Open(p.PinnedRootsFile) // #nosec G304 -- operator-supplied profile path, read at their instruction (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("relay: read certificate_trust pinned roots: %w", err)
	}
	defer func() { _ = file.Close() }()
	roots, err := io.ReadAll(io.LimitReader(file, maxPinnedRootsBytes+1))
	if err != nil {
		return nil, fmt.Errorf("relay: read certificate_trust pinned roots: %w", err)
	}
	if len(roots) > maxPinnedRootsBytes {
		return nil, errors.New("relay: certificate_trust pinned roots file exceeds 1 MiB")
	}
	if len(p.AllowedDNSNames) > 1024 || len(p.AllowedIPRanges) > 1024 || len(p.AllowedURIPrefixes) > 1024 {
		return nil, errors.New("relay: certificate_trust allow-list exceeds 1024 entries")
	}
	trust := &connector.CertificateTrustConfig{PinnedRootsPEM: roots,
		AllowedDNSNames:    append([]string(nil), p.AllowedDNSNames...),
		AllowedIPRanges:    append([]string(nil), p.AllowedIPRanges...),
		AllowedURIPrefixes: append([]string(nil), p.AllowedURIPrefixes...)}
	if p.TenantApproval != nil {
		if !filepath.IsAbs(p.TenantApproval.ApproverKeysFile) {
			return nil, errors.New("relay: certificate_trust.tenant_approval needs approver_keys_file as an absolute path")
		}
		keys, err := os.ReadFile(p.TenantApproval.ApproverKeysFile) // #nosec G304 -- operator-supplied profile path, read at their instruction (CWE-22)
		if err != nil {
			return nil, fmt.Errorf("relay: read certificate_trust approver keys: %w", err)
		}
		if len(keys) > maxPinnedRootsBytes {
			return nil, errors.New("relay: certificate_trust approver keys file exceeds 1 MiB")
		}
		trust.ApprovalTenantID, trust.ApproverKeysPEM = p.TenantApproval.TenantID, keys
	}
	if err := deliveredLeafPolicy(trust).Validate(); err != nil {
		return nil, fmt.Errorf("relay: certificate_trust: %w", err)
	}
	return trust, nil
}

func deliveredLeafPolicy(trust *connector.CertificateTrustConfig) crypto.DeliveredLeafPolicy {
	return crypto.DeliveredLeafPolicy{PinnedRootsPEM: trust.PinnedRootsPEM, AllowedDNSNames: trust.AllowedDNSNames,
		AllowedIPRanges: trust.AllowedIPRanges, AllowedURIPrefixes: trust.AllowedURIPrefixes,
		ApprovalTenantID: trust.ApprovalTenantID, ApproverKeysPEM: trust.ApproverKeysPEM}
}

// HostKeyTPMProfile is the host profile's TPM for host renewal keys
// (TPM-O1). Every path is absolute; the two attestation files are required.
type HostKeyTPMProfile struct {
	Path                   string `json:"tpm_path,omitempty"`
	AttestationKey         string `json:"attestation_key"`
	AttestationCertChain   string `json:"attestation_cert_chain"`
	AttestationKeyAuthFile string `json:"attestation_key_auth_file,omitempty"`
	OwnerAuthFile          string `json:"owner_auth_file,omitempty"`
}

// config validates the profile's TPM and returns it as connector config.
func (p *HostKeyTPMProfile) config() (*connector.HostKeyTPMConfig, error) {
	if p == nil {
		return nil, nil
	}
	if strings.TrimSpace(p.AttestationKey) == "" || strings.TrimSpace(p.AttestationCertChain) == "" {
		return nil, errors.New("relay: host_key_tpm needs attestation_key and attestation_cert_chain")
	}
	for _, path := range []string{p.Path, p.AttestationKey, p.AttestationCertChain, p.AttestationKeyAuthFile, p.OwnerAuthFile} {
		if path != "" && !filepath.IsAbs(path) {
			return nil, fmt.Errorf("relay: host_key_tpm path %q is not absolute", path)
		}
	}
	return &connector.HostKeyTPMConfig{Path: p.Path, AttestationKey: p.AttestationKey, AttestationCertChain: p.AttestationCertChain,
		AttestationKeyAuthFile: p.AttestationKeyAuthFile, OwnerAuthFile: p.OwnerAuthFile}, nil
}

// HostKubernetesSecrets names the namespaces an in-cluster agent may write
// TLS Secrets in.
type HostKubernetesSecrets struct {
	Namespaces []string `json:"namespaces"`
}

type HostContainment struct {
	TargetID   string `json:"target_id"`
	Address    string `json:"address"`
	ServerName string `json:"server_name,omitempty"`
	Action     string `json:"action"`
	// RecoveryAction names the pinned action that brings the listener back
	// after containment (A210).
	RecoveryAction string `json:"recovery_action,omitempty"`
}

// HostAction is one permitted command.
type HostAction struct {
	LogicalName string   `json:"logical_name"`
	LogicalArgs []string `json:"logical_args,omitempty"`
	Command     string   `json:"command"`
	Args        []string `json:"args,omitempty"`
	PassArgs    bool     `json:"pass_args,omitempty"`
	TimeoutSecs int      `json:"timeout_seconds,omitempty"`
	// Env are the variables this program needs, for example PGDATA or HOME.
	// The action otherwise runs without the service's environment.
	Env map[string]string `json:"env,omitempty"`
	// HideOutput keeps what this program writes out of the agent's log and the
	// console, for a program that prints secrets.
	HideOutput bool `json:"hide_output,omitempty"`
}

// LoadHostProfile reads and validates the operator's profile.
//
// An unreadable or empty profile is an error, never a permissive default: a
// host executor that fell back to "any command" on a missing file would be the
// most dangerous possible failure mode, and one an operator would never see
// until it mattered.
func LoadHostProfile(path string) (connector.LocalOpsConfig, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied profile path, read at their instruction (CWE-22)
	if err != nil {
		return connector.LocalOpsConfig{}, fmt.Errorf("relay: read host profile: %w", err)
	}
	var profile HostProfile
	if err := json.Unmarshal(raw, &profile); err != nil {
		return connector.LocalOpsConfig{}, fmt.Errorf("relay: decode host profile: %w", err)
	}
	if err := validateKeyCopyGrants(profile.KeyCopies); err != nil {
		return connector.LocalOpsConfig{}, err
	}
	if err := filepolicy.Validate(profile.ServiceReadGroups, profile.AllowedRoots); err != nil {
		return connector.LocalOpsConfig{}, fmt.Errorf("relay: invalid host profile: %w", err)
	}
	if e := validateLocalAccountWriteProfile(profile.WindowsLocalAccountWrites); e != nil {
		return connector.LocalOpsConfig{}, e
	}
	if e := validateDependentWriteProfile(profile.WindowsDependentWrites, profile.WindowsDependentProbes); e != nil {
		return connector.LocalOpsConfig{}, e
	}
	if len(profile.WindowsDependentSIDs) > 256 {
		return connector.LocalOpsConfig{}, errors.New("relay: Windows dependent SID allowlist exceeds bound")
	}
	seenSIDs := map[string]bool{}
	for _, sid := range profile.WindowsDependentSIDs {
		if !windependents.ValidAccountSID(sid) || seenSIDs[sid] {
			return connector.LocalOpsConfig{}, errors.New("relay: invalid or duplicate Windows dependent SID grant")
		}
		seenSIDs[sid] = true
	}
	var namespaces []string
	if profile.KubernetesSecrets != nil {
		for _, namespace := range profile.KubernetesSecrets.Namespaces {
			namespace = strings.TrimSpace(namespace)
			if !kubernetesNamespaceName(namespace) {
				return connector.LocalOpsConfig{}, fmt.Errorf("relay: host profile namespace %q is not a Kubernetes namespace name", namespace)
			}
			if !slices.Contains(namespaces, namespace) {
				namespaces = append(namespaces, namespace)
			}
		}
	}
	if len(profile.AllowedRoots) == 0 && len(namespaces) == 0 && len(profile.WindowsDependentSIDs) == 0 && len(profile.WindowsDependentWrites) == 0 && !profile.WindowsLocalAccountsInventory && len(profile.WindowsLocalAccountWrites) == 0 && len(profile.KeyCopies) == 0 {
		return connector.LocalOpsConfig{}, errors.New("relay: host profile must allow at least one filesystem root, Kubernetes namespace or Windows inventory account SID")
	}
	hostKeyTPM, err := profile.HostKeyTPM.config()
	if err != nil {
		return connector.LocalOpsConfig{}, err
	}
	certificateTrust, err := profile.CertificateTrust.config()
	if err != nil {
		return connector.LocalOpsConfig{}, err
	}
	if len(profile.AllowedRoots) == 0 {
		// A cluster agent writes Secrets through the API and touches no host
		// files, so it carries no roots, commands or listener containments.
		if len(profile.Actions) > 0 || len(profile.Containments) > 0 || len(profile.IISBindings) > 0 {
			return connector.LocalOpsConfig{}, errors.New("relay: a host profile with actions or containments must name the allowed roots they act in")
		}
		if hostKeyTPM != nil {
			return connector.LocalOpsConfig{}, errors.New("relay: a host profile with host_key_tpm must name the allowed roots its key files are written in")
		}
		if profile.TLSProbeOpenSSL != "" {
			if err := tlsprobe.ValidateOpenSSLExecutable(profile.TLSProbeOpenSSL); err != nil {
				return connector.LocalOpsConfig{}, err
			}
		}
		return connector.LocalOpsConfig{WindowsLocalAccountsInventory: profile.WindowsLocalAccountsInventory, WindowsLocalAccountWrites: neutralLocalAccountGrants(profile.WindowsLocalAccountWrites), KubernetesSecretNamespaces: namespaces, TLSProbeOpenSSL: profile.TLSProbeOpenSSL, WindowsDependentSIDs: profile.WindowsDependentSIDs, WindowsDependentWrites: profile.WindowsDependentWrites, WindowsDependentProbes: profile.WindowsDependentProbes, CertificateTrust: certificateTrust, KeyCopyProfile: path}, nil
	}
	if profile.TLSProbeOpenSSL != "" {
		if err := tlsprobe.ValidateOpenSSLExecutable(profile.TLSProbeOpenSSL); err != nil {
			return connector.LocalOpsConfig{}, fmt.Errorf("relay: invalid tls_probe_openssl: %w", err)
		}
	}
	setsEnv, holdsSecret := false, false
	for _, action := range profile.Actions {
		for name := range action.Env {
			setsEnv, holdsSecret = true, holdsSecret || connector.NamesSecret(name)
		}
	}
	if setsEnv {
		if err := requireOwnerOnlyProfile(path, holdsSecret); err != nil {
			return connector.LocalOpsConfig{}, err
		}
	}
	actions := make([]connector.LocalAction, 0, len(profile.Actions))
	for _, action := range profile.Actions {
		action.LogicalName = strings.TrimSpace(action.LogicalName)
		if action.LogicalName == "" || strings.TrimSpace(action.Command) == "" {
			return connector.LocalOpsConfig{}, errors.New("relay: every host profile action needs a logical name and a command")
		}
		if action.LogicalName == "haproxy" && !pinnedHAProxyArgs(action.LogicalArgs) {
			return connector.LocalOpsConfig{}, errors.New("relay: haproxy action needs pinned logical_args [-c, -f, absolute config path]")
		}
		timeout := time.Duration(action.TimeoutSecs) * time.Second
		actions = append(actions, connector.LocalAction{
			LogicalName: action.LogicalName,
			LogicalArgs: action.LogicalArgs,
			Command:     action.Command,
			Args:        action.Args,
			PassArgs:    action.PassArgs,
			Timeout:     timeout,
			Env:         action.Env,
			HideOutput:  action.HideOutput,
		})
	}
	containments := make([]connector.LocalContainment, 0, len(profile.Containments))
	for _, binding := range profile.Containments {
		containments = append(containments, connector.LocalContainment{
			TargetID: binding.TargetID, Address: binding.Address,
			ServerName: binding.ServerName, Action: binding.Action, RecoveryAction: binding.RecoveryAction,
		})
	}
	configured := connector.LocalOpsConfig{
		IISBindings:                   profile.IISBindings,
		WindowsLocalAccountsInventory: profile.WindowsLocalAccountsInventory,
		WindowsLocalAccountWrites:     neutralLocalAccountGrants(profile.WindowsLocalAccountWrites),
		WindowsDependentWrites:        profile.WindowsDependentWrites,
		WindowsDependentProbes:        profile.WindowsDependentProbes,
		WindowsDependentSIDs:          profile.WindowsDependentSIDs,
		AllowedRoots:                  profile.AllowedRoots,
		AllowedLinks:                  profile.AllowedLinks,
		ServiceReadGroups:             profile.ServiceReadGroups,
		Actions:                       actions,
		Containments:                  containments,
		TLSProbeOpenSSL:               profile.TLSProbeOpenSSL,
		KubernetesSecretNamespaces:    namespaces,
		HostKeyTPM:                    hostKeyTPM,
		CertificateTrust:              certificateTrust,
		KeyCopyProfile:                path,
	}
	if err := validateIISBindings(configured); err != nil {
		return connector.LocalOpsConfig{}, err
	}
	if _, err := connector.NewLocalOps(configured); err != nil {
		return connector.LocalOpsConfig{}, fmt.Errorf("relay: invalid host profile: %w", err)
	}
	return configured, nil
}

func neutralLocalAccountGrants(grants []hostaccounts.RotationGrant) []connector.LocalAccountWriteGrant {
	out := make([]connector.LocalAccountWriteGrant, 0, len(grants))
	for _, grant := range grants {
		out = append(out, connector.LocalAccountWriteGrant{
			TenantID: grant.TenantID, AgentID: grant.AgentID, MachineSID: grant.MachineSID, AccountSID: grant.AccountSID,
		})
	}
	return out
}

// HostTargetConfig is the host-side view of a deployment target: the paths and
// options the 13 file/exec connectors and co-resident Envoy need. It covers host-vantage
// connectors only, for the same reason TargetConfig covers relay ones — a host
// agent has no business decoding an appliance's endpoint schema.
type HostTargetConfig struct {
	CertPath   string `json:"cert_path,omitempty"`
	KeyPath    string `json:"key_path,omitempty"`
	CRTPath    string `json:"crt_path,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	SecretName string `json:"secret_name,omitempty"`
	TokenRef   string `json:"token_ref,omitempty"`
	// Namespace is the Kubernetes namespace of a k8s_secret target's Secret.
	Namespace string `json:"namespace,omitempty"`

	// IIS.
	Binding   string `json:"binding,omitempty"`
	Store     string `json:"store,omitempty"`
	AppID     string `json:"app_id,omitempty"`
	ImportDir string `json:"import_dir,omitempty"`

	// Postfix/Dovecot pair.
	PostfixCertPath string `json:"postfix_cert_path,omitempty"`
	PostfixKeyPath  string `json:"postfix_key_path,omitempty"`
	DovecotCertPath string `json:"dovecot_cert_path,omitempty"`
	DovecotKeyPath  string `json:"dovecot_key_path,omitempty"`

	// Java keystore.
	KeystorePath        string `json:"keystore_path,omitempty"`
	KeystorePasswordRef string `json:"keystore_password_ref,omitempty"`
	Alias               string `json:"alias,omitempty"`
	Format              string `json:"format,omitempty"`
	ReloadAction        string `json:"reload_action,omitempty"`

	// Files: a service without a connector of its own.
	ChainPath  string `json:"chain_path,omitempty"`
	BundlePath string `json:"bundle_path,omitempty"`
	TestAction string `json:"test_action,omitempty"`
}

func resolveHostKeyCustody(intent *DeployIntent, keyPEM []byte) error {
	// Rollback records retain the provider key file but the rollback intent has
	// no custody field. Recognize only the TPM format on a TPM-capable service;
	// validation below still loads that file through this host's TPM and checks
	// its public key against the certificate before any write or re-exec.
	if intent.KeyCustody == "" && bytes.HasPrefix(bytes.TrimSpace(keyPEM), []byte("-----BEGIN "+"TSS2 PRIVATE KEY-----")) {
		if !slices.Contains(tpmHostKeyConnectors, intent.Connector) {
			return errors.New("relay: this connector cannot restore a TPM host key")
		}
		intent.KeyCustody = HostKeyCustodyTPM
	}
	if intent.KeyCustody == HostKeyCustodyTPM && !slices.Contains(tpmHostKeyConnectors, intent.Connector) {
		return errors.New("relay: this connector cannot install a TPM host key")
	}
	return nil
}

// ExecuteOnHost deploys a credential to a service on the machine this agent runs
// on, through the operator's profile.
//
// It is the host counterpart of Execute, and it is deliberately the same shape:
// same intent, same redeemed material, same connector.Run with the same sandbox.
// The difference is which Ops the connector gets — a filesystem and process
// executor bound to this host's profile, rather than an HTTP client.
func ExecuteOnHost(
	ctx context.Context,
	profile connector.LocalOpsConfig,
	intent DeployIntent,
	material Material,
	clients ...*http.Client,
) (connector.Stats, error) {
	return executeOnHostWithBuilder(ctx, profile, intent, material, buildHostConnector, clients...)
}

func executeOnHostWithBuilder(
	ctx context.Context,
	profile connector.LocalOpsConfig,
	intent DeployIntent,
	material Material,
	build func(string, HostTargetConfig, Material) (connector.Connector, error),
	clients ...*http.Client,
) (connector.Stats, error) {
	if !ExecutesOnHost(intent.Connector) {
		return connector.Stats{}, fmt.Errorf("relay: connector %q is not host-executable", intent.Connector)
	}
	var target HostTargetConfig
	if len(intent.TargetConfig) > 0 {
		if err := json.Unmarshal(intent.TargetConfig, &target); err != nil {
			return connector.Stats{}, fmt.Errorf("relay: decode host target config: %w", err)
		}
	}
	if err := refuseContainmentReloadAction(profile, intent.Connector, target); err != nil {
		return connector.Stats{}, err
	}
	if intent.Connector == "caddy" {
		if err := requireCaddyReload(profile); err != nil {
			return connector.Stats{}, err
		}
	}
	if intent.Connector == "haproxy" {
		if err := requirePinnedHAProxyConfig(profile, target.ConfigPath); err != nil {
			return connector.Stats{}, err
		}
		if filepath.Clean(target.CRTPath) == filepath.Clean(target.ConfigPath) {
			return connector.Stats{}, errors.New("relay: haproxy certificate bundle cannot overwrite its config")
		}
	}
	if err := resolveHostKeyCustody(&intent, material["credential.key_pem"]); err != nil {
		return connector.Stats{}, err
	}
	pinnedIIS := intent.Connector == "iis" && len(profile.IISBindings) > 0
	if pinnedIIS {
		if _, err := iisProfile(profile, target, nil); err != nil {
			return connector.Stats{}, err
		}
	}
	servingCertPEM, keyBuffer, err := validateHostMaterial(profile, intent, material)
	if err != nil {
		return connector.Stats{}, err
	}
	defer keyBuffer.Destroy()
	keyPEM := keyBuffer.Bytes()
	if pinnedIIS {
		profile, err = iisProfile(profile, target, servingCertPEM)
		if err != nil {
			return connector.Stats{}, err
		}
		intent.Fingerprint = connector.CertificateFingerprint(servingCertPEM)
	}

	if intent.Connector == KubernetesSecretConnector {
		return installKubernetesSecret(ctx, profile, intent, servingCertPEM, keyPEM)
	}

	target, err = hostTargetForKeyCustody(intent, target)
	if err != nil {
		return connector.Stats{}, err
	}

	built, err := build(intent.Connector, target, material)
	if err != nil {
		return connector.Stats{}, err
	}
	if closer, ok := built.(interface{ Close() }); ok {
		defer closer.Close()
	}
	// Said before the connector reads or writes anything, so that the operator
	// gets the reason and what to do, not a bare refusal by the system.
	if err := keepsOwners(profile, intent.Connector, target); err != nil {
		return connector.Stats{}, fmt.Errorf("relay: %w", err)
	}
	// A held password stops the deploy before it writes anything.
	if planned, planErr := hostPreflightActions(intent.Connector, target); planErr == nil {
		names := make([]string, 0, len(planned))
		for _, action := range planned {
			names = append(names, action.LogicalName)
		}
		if err := connector.SignInHeld(profile, names); err != nil {
			return connector.Stats{}, fmt.Errorf("relay: %w", err)
		}
	}
	var ops connector.Ops
	if intent.Connector == "envoy" {
		var client *http.Client
		if len(clients) > 0 {
			client = clients[0]
		}
		ops, err = hostEnvoyOps(client)
		if err != nil {
			return connector.Stats{}, err
		}
	} else {
		// NewLocalOps re-canonicalizes roots and re-Lstats every command HERE,
		// so the authorization and effect bind to the same machine.
		local, localErr := connector.NewLocalOps(profile)
		if localErr != nil {
			return connector.Stats{}, fmt.Errorf("relay: host exec profile is not usable: %w", localErr)
		}
		ops = local
		if pinnedIIS {
			ops = iis.RestrictHostOps(local, profile.IISBindings[0], intent.Fingerprint)
		}
	}
	dep := connector.Deployment{
		Target:      intent.Target,
		CertPEM:     servingCertPEM,
		KeyPEM:      keyPEM,
		Fingerprint: intent.Fingerprint,
	}
	if err := connector.CheckDeployment(intent.Connector, dep, time.Now()); err != nil {
		return connector.Stats{}, err
	}
	return connector.Run(ctx, built, ops, dep)
}

// keepsOwners reports whether every file that the destination replaces can stay
// with its owner and group.
func keepsOwners(profile connector.LocalOpsConfig, name string, target HostTargetConfig) error {
	public := func(path string) connector.ServiceFile { return connector.ServiceFile{Path: path} }
	secret := func(path string) connector.ServiceFile { return connector.ServiceFile{Path: path, Secret: true} }
	var files []connector.ServiceFile
	switch name {
	case "haproxy":
		files = []connector.ServiceFile{secret(target.CRTPath)}
	case "files":
		files = []connector.ServiceFile{public(target.CertPath), secret(target.KeyPath), public(target.ChainPath), secret(target.BundlePath)}
	case "postfix":
		files = []connector.ServiceFile{public(target.PostfixCertPath), secret(target.PostfixKeyPath), public(target.DovecotCertPath), secret(target.DovecotKeyPath)}
	default:
		files = []connector.ServiceFile{public(target.CertPath), secret(target.KeyPath)}
		if target.CertPath == target.KeyPath {
			files = files[1:]
		}
	}
	if !slices.ContainsFunc(files, func(f connector.ServiceFile) bool { return f.Path != "" }) {
		return nil
	}
	return connector.PreflightServiceFiles(profile, name, files...)
}

// A fixed command can discard the connector's arguments. Refuse a stale
// profile before writing any files, including on a first install. Never
// silently expand an operator's pinned argument list.
func requireCaddyReload(profile connector.LocalOpsConfig) error {
	for _, action := range profile.Actions {
		if strings.TrimSpace(action.LogicalName) != "caddy" {
			continue
		}
		if action.LogicalArgs != nil && !slices.Equal(action.LogicalArgs, caddy.ReloadArgs()) {
			return errors.New("relay: update the Caddy host action's logical_args to [\"reload\", \"--force\"]")
		}
		if !action.PassArgs && len(action.Args) != 0 && action.Args[0] == "reload" && !slices.Contains(action.Args, "--force") {
			return errors.New("relay: include --force in the fixed Caddy reload command so unchanged paths reopen the certificate")
		}
		return nil
	}
	return errors.New("relay: the host profile needs a caddy action for reload --force")
}

func pinnedHAProxyArgs(args []string) bool {
	return len(args) == 3 && args[0] == "-c" && args[1] == "-f" && filepath.IsAbs(args[2]) && filepath.Clean(args[2]) == args[2]
}

func requirePinnedHAProxyConfig(profile connector.LocalOpsConfig, configPath string) error {
	for _, action := range profile.Actions {
		if action.LogicalName != "haproxy" {
			continue
		}
		if !pinnedHAProxyArgs(action.LogicalArgs) || configPath != action.LogicalArgs[2] {
			return errors.New("relay: haproxy config_path is not pinned by the host profile")
		}
		return nil
	}
	return errors.New("relay: haproxy config action is not pinned by the host profile")
}

// servingCertificatePEM turns the wire representation into the bytes a TLS
// service must install and the rollback ledger must retain. Keeping this in one
// function prevents a subtle split-brain failure where the live deploy receives
// leaf+issuers but recovery remembers only the leaf and restores a listener that
// reloads successfully while standards-compliant clients reject its chain.
func servingCertificatePEM(material Material) ([]byte, error) {
	leafPEM, ok := material["credential.cert_pem"]
	if !ok || len(leafPEM) == 0 {
		return nil, errors.New("relay: redeemed material carries no certificate")
	}
	servingPEM := append([]byte(nil), leafPEM...)
	if chainPEM := material["credential.chain_pem"]; len(chainPEM) > 0 {
		if servingPEM[len(servingPEM)-1] != '\n' {
			servingPEM = append(servingPEM, '\n')
		}
		servingPEM = append(servingPEM, chainPEM...)
	}
	return servingPEM, nil
}

// hostTargetForKeyCustody applies what the key's custody asks of the target:
// a TPM-held key on nginx is activated by re-executing nginx (TPM-O1-L3),
// since with OpenSSL's tpm2 provider an in-place reload leaves nginx failing
// its handshakes or serving the previous certificate. An nginx target never
// names its own reload action.
func hostTargetForKeyCustody(intent DeployIntent, target HostTargetConfig) (HostTargetConfig, error) {
	if intent.Connector != "nginx" {
		return target, nil
	}
	if strings.TrimSpace(target.ReloadAction) != "" {
		return target, errors.New("relay: an nginx target takes no reload_action")
	}
	if intent.KeyCustody == HostKeyCustodyTPM {
		target.ReloadAction = nginx.ReexecAction
	}
	return target, nil
}

// DryRunOnHost validates a host connector on the machine that would execute it
// and, when configured, handshakes the listener it would later update. It
// performs no deployment: PreflightLocalOps only canonicalizes/Lstats roots and
// commands, and the optional listener check is a read-only TLS handshake.
// Certificate/key material is not required because connector.test proves the
// target path, not a credential that has not been selected for deployment yet.
func DryRunOnHost(
	ctx context.Context,
	client *http.Client,
	profile connector.LocalOpsConfig,
	intent DeployIntent,
	material Material,
) (Plan, error) {
	plan := Plan{Connector: intent.Connector, Target: intent.Target}
	if !ExecutesOnHost(intent.Connector) {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "connector", Status: StepFailed,
			Detail: fmt.Sprintf("connector %q is not executable by a host agent", intent.Connector),
		})
		return plan, nil
	}
	plan.Steps = append(plan.Steps, PlanStep{
		Name: "connector", Status: StepOK,
		Detail: "this host agent carries an executor for " + intent.Connector,
	})
	if intent.Connector == KubernetesSecretConnector {
		return dryRunKubernetesSecret(ctx, profile, intent, plan), nil
	}

	var target HostTargetConfig
	if len(intent.TargetConfig) > 0 {
		if err := json.Unmarshal(intent.TargetConfig, &target); err != nil {
			plan.Steps = append(plan.Steps, PlanStep{
				Name: "target-config", Status: StepFailed,
				Detail: "host target configuration did not decode: " + err.Error(),
			})
			return plan, nil
		}
	}
	if intent.Connector == "haproxy" {
		if err := requirePinnedHAProxyConfig(profile, target.ConfigPath); err != nil {
			plan.Steps = append(plan.Steps, PlanStep{Name: "target-config", Status: StepFailed, Detail: err.Error()})
			return plan, nil
		}
		if filepath.Clean(target.CRTPath) == filepath.Clean(target.ConfigPath) {
			plan.Steps = append(plan.Steps, PlanStep{Name: "target-config", Status: StepFailed,
				Detail: "haproxy certificate bundle cannot overwrite its config"})
			return plan, nil
		}
	}
	target, err := hostTargetForKeyCustody(intent, target)
	if err != nil {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "target-config", Status: StepFailed, Detail: err.Error(),
		})
		return plan, nil
	}
	if err := refuseContainmentReloadAction(profile, intent.Connector, target); err != nil {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "target-config", Status: StepFailed, Detail: err.Error(),
		})
		return plan, nil
	}
	actions, err := hostPreflightActions(intent.Connector, target)
	if err != nil {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "target-config", Status: StepFailed, Detail: err.Error(),
		})
		return plan, nil
	}
	for _, ref := range intent.CredentialRefs {
		if len(material[strings.TrimSpace(ref)]) == 0 {
			plan.Steps = append(plan.Steps, PlanStep{
				Name: "credentials", Status: StepFailed,
				Detail: "required credential reference " + strings.TrimSpace(ref) + " was not redeemed for this test",
			})
			return plan, nil
		}
	}
	if len(intent.CredentialRefs) == 0 {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "credentials", Status: StepSkipped,
			Detail: "this host target needs no management credential; certificate material is supplied only when a deploy is authorized",
		})
	} else {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "credentials", Status: StepOK,
			Detail: "every host-target credential reference was redeemed for this one test attempt",
		})
	}

	built, err := buildHostConnector(intent.Connector, target, material)
	if err != nil {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "target-config", Status: StepFailed, Detail: err.Error(),
		})
		return plan, nil
	}
	if closer, ok := built.(interface{ Close() }); ok {
		defer closer.Close()
	}
	plan.Steps = append(plan.Steps, PlanStep{
		Name: "target-config", Status: StepOK,
		Detail: "the host target configuration resolves to the shipped " + intent.Connector + " connector",
	})

	if RequiresHostExecProfile(intent.Connector) {
		if len(profile.AllowedRoots) == 0 {
			plan.Steps = append(plan.Steps, PlanStep{
				Name: "host-authority", Status: StepFailed,
				Detail: "this agent has no host exec profile configured for file and reload operations",
			})
			return plan, nil
		}
		if intent.Connector == "caddy" {
			if err := requireCaddyReload(profile); err != nil {
				plan.Steps = append(plan.Steps, PlanStep{Name: "host-authority", Status: StepFailed, Detail: err.Error()})
				return plan, nil
			}
		}
		if intent.Connector == "iis" && len(profile.IISBindings) > 0 {
			profile, err = iisProfile(profile, target, nil)
			if err != nil {
				plan.Steps = append(plan.Steps, PlanStep{Name: "host-authority", Status: StepFailed, Detail: err.Error()})
				return plan, nil
			}
		}
		if err := connector.PreflightLocalOps(profile, built.Capabilities(), actions); err != nil {
			plan.Steps = append(plan.Steps, PlanStep{
				Name: "host-authority", Status: StepFailed,
				Detail: "operator host authority does not permit this target plan: " + err.Error(),
			})
			return plan, nil
		}
		if err := keepsOwners(profile, intent.Connector, target); err != nil {
			plan.Steps = append(plan.Steps, PlanStep{Name: "host-authority", Status: StepFailed, Detail: err.Error()})
			return plan, nil
		}
		detail := "target directories and logical commands fit inside the operator-owned host exec profile"
		if intent.Connector == "iis" {
			if len(profile.IISBindings) > 0 {
				detail = "The IIS binding and import directory match this host. Test a real renewal to verify Windows store permissions and the served certificate."
			} else {
				detail = "The command names and directory match. An exact PowerShell pin for one certificate can reject the next fingerprint. Configure iis_bindings on the host for automatic renewal."
			}
		}
		if intent.Connector == "files" && target.ReloadAction == "" {
			detail += ". No reload_action is set, so nothing tells the service to read the new files: it must watch them, or it keeps serving the old certificate until it is restarted."
		}
		if intent.Connector == "mysql" {
			detail += ". Preview does not verify MySQL server or client trust. Check ssl_ca or ssl_capath for the current and replacement chains. The agent does not change CA trust."
		}
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "host-authority", Status: StepOK, Detail: detail,
		})
	} else {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "host-authority", Status: StepSkipped,
			Detail: "this co-resident connector uses no filesystem or process authority",
		})
	}

	if intent.Connector == "envoy" {
		// A bare endpoint can return 401 or answer a health check even
		// when the assigned credential cannot read the named Secret.
		plan.Endpoint = strings.TrimSpace(target.Endpoint)
		check, cancel := context.WithTimeout(ctx, dryRunProbeTimeout)
		defer cancel()
		ops, err := hostEnvoyOps(client)
		if err == nil {
			var preview connector.Preview
			preview, err = connector.RunPreview(check, built, ops, intent.Target)
			if err == nil {
				plan.Steps = append(plan.Steps, PlanStep{Name: "target-access", Status: StepOK, Detail: preview.Detail})
				plan.Ready, plan.WouldMutate = true, preview.WouldMutate
				return plan, nil
			}
		}
		plan.Steps = append(plan.Steps, PlanStep{Name: "target-access", Status: StepFailed,
			Detail: "Could not read the named Envoy certificate. Check the management service, secret name, token and read permission. A first delivery can create a missing resource."})
		return plan, nil
	}
	plan.Endpoint = strings.TrimSpace(intent.VerifyAddress)
	reachability := probeHostListenerWithNative(ctx, plan.Endpoint, strings.TrimSpace(intent.VerifyServerName), listenerNegotiation(intent.Connector, plan.Endpoint, verifyProtocolOf(intent.TargetConfig)), profile.TLSProbeOpenSSL)
	plan.Steps = append(plan.Steps, reachability)
	if reachability.Status == StepFailed {
		return plan, nil
	}

	plan.Ready = true
	plan.WouldMutate = wouldMutateOnHost(intent.Connector, target, actions, plan.Endpoint)
	return plan, nil
}

func hostPreflightActions(name string, target HostTargetConfig) ([]connector.LocalActionInvocation, error) {
	require := func(fields ...struct{ label, value string }) error {
		for _, field := range fields {
			if strings.TrimSpace(field.value) == "" {
				return fmt.Errorf("host target configuration requires %s", field.label)
			}
		}
		return nil
	}
	field := func(label, value string) struct{ label, value string } {
		return struct{ label, value string }{label, value}
	}
	action := func(name string, args ...string) connector.LocalActionInvocation {
		return connector.LocalActionInvocation{LogicalName: name, LogicalArgs: args, ArgsKnown: true}
	}

	switch name {
	case "apache":
		if err := require(field("cert_path", target.CertPath), field("key_path", target.KeyPath)); err != nil {
			return nil, err
		}
		return []connector.LocalActionInvocation{action("apachectl", "configtest"), action("apachectl", "graceful")}, nil
	case "nginx":
		if err := require(field("cert_path", target.CertPath), field("key_path", target.KeyPath)); err != nil {
			return nil, err
		}
		if target.ReloadAction == nginx.ReexecAction {
			return []connector.LocalActionInvocation{action("nginx", "-t"), action(nginx.ReexecAction)}, nil
		}
		return []connector.LocalActionInvocation{action("nginx", "-t"), action("nginx", "-s", "reload")}, nil
	case "caddy":
		if err := require(field("cert_path", target.CertPath), field("key_path", target.KeyPath)); err != nil {
			return nil, err
		}
		return []connector.LocalActionInvocation{action("caddy", caddy.ReloadArgs()...)}, nil
	case "haproxy":
		if err := require(field("crt_path", target.CRTPath), field("config_path", target.ConfigPath)); err != nil {
			return nil, err
		}
		return []connector.LocalActionInvocation{action("haproxy", "-c", "-f", target.ConfigPath), action("systemctl", "reload", "haproxy")}, nil
	case "mysql":
		if err := require(field("cert_path", target.CertPath), field("key_path", target.KeyPath)); err != nil {
			return nil, err
		}
		return []connector.LocalActionInvocation{action(mysql.TLSReloadAction)}, nil
	case "postgresql":
		if err := require(field("cert_path", target.CertPath), field("key_path", target.KeyPath)); err != nil {
			return nil, err
		}
		return []connector.LocalActionInvocation{action("pg_ctl", "reload")}, nil
	case "rabbitmq":
		if err := require(field("cert_path", target.CertPath), field("key_path", target.KeyPath)); err != nil {
			return nil, err
		}
		return []connector.LocalActionInvocation{action("rabbitmqctl", "eval", "ssl:clear_pem_cache().")}, nil
	case "tomcat":
		if err := require(field("cert_path", target.CertPath), field("key_path", target.KeyPath)); err != nil {
			return nil, err
		}
		return []connector.LocalActionInvocation{action(tomcat.TLSReloadAction)}, nil
	case "postfix":
		if err := require(
			field("postfix_cert_path", target.PostfixCertPath), field("postfix_key_path", target.PostfixKeyPath),
			field("dovecot_cert_path", target.DovecotCertPath), field("dovecot_key_path", target.DovecotKeyPath)); err != nil {
			return nil, err
		}
		return []connector.LocalActionInvocation{
			action("postfix", "check"), action("doveconf", "-n"),
			action("postfix", "reload"), action("doveadm", "reload"),
		}, nil
	case "iis":
		if err := require(field("binding", target.Binding), field("import_dir", target.ImportDir)); err != nil {
			return nil, err
		}
		// The complete argv includes the certificate thumbprint and staged PFX
		// filename selected only at deploy time. The profile's action names and
		// executable safety are still checked now; exact argv is enforced again
		// by LocalOps when the real deploy supplies it.
		return []connector.LocalActionInvocation{
			{LogicalName: "powershell", ArgsKnown: false},
			{LogicalName: "netsh", ArgsKnown: false},
		}, nil
	case "java-keystore":
		if err := require(field("keystore_path", target.KeystorePath), field("keystore_password_ref", target.KeystorePasswordRef)); err != nil {
			return nil, err
		}
		if err := javakeystore.ValidateReloadAction(target.ReloadAction); err != nil {
			return nil, err
		}
		if target.ReloadAction != "" {
			return []connector.LocalActionInvocation{action(target.ReloadAction)}, nil
		}
		return nil, nil
	case "elasticsearch":
		if err := require(field("cert_path", target.CertPath), field("key_path", target.KeyPath)); err != nil {
			return nil, err
		}
		return nil, nil
	case "files":
		if err := filesTarget(target).Validate(); err != nil {
			return nil, err
		}
		var actions []connector.LocalActionInvocation
		for _, name := range []string{target.TestAction, target.ReloadAction} {
			if name != "" {
				actions = append(actions, action(name))
			}
		}
		return actions, nil
	case "traefik":
		if err := require(field("cert_path", target.CertPath), field("key_path", target.KeyPath), field("config_path", target.ConfigPath)); err != nil {
			return nil, err
		}
		return nil, nil
	case "envoy":
		if err := require(field("endpoint", target.Endpoint), field("secret_name", target.SecretName)); err != nil {
			return nil, err
		}
		return nil, nil
	case KubernetesSecretConnector:
		// The cluster API is the only effect; there is no host command to run.
		if err := require(field("namespace", target.Namespace), field("secret_name", target.SecretName)); err != nil {
			return nil, err
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("connector %q has no host preflight plan", name)
	}
}

func probeHostListener(ctx context.Context, address, serverName string, negotiate tlsprobe.PreHandshake) PlanStep {
	return probeHostListenerWithNative(ctx, address, serverName, negotiate, "")
}

func probeHostListenerWithNative(ctx context.Context, address, serverName string, negotiate tlsprobe.PreHandshake, executable string) PlanStep {
	if strings.TrimSpace(address) == "" {
		return PlanStep{Name: "reachability", Status: StepSkipped,
			Detail: "no verify_address is configured; this deploy can proceed, but trstctl will not claim the certificate is live until a listener address is added and verified"}
	}
	probeCtx, cancel := context.WithTimeout(ctx, dryRunProbeTimeout)
	defer cancel()
	// The probe may fall back to the system OpenSSL, which dials outside the
	// agent (a dial control would turn the fallback off), so the destination is
	// resolved and checked before either attempt.
	if err := egress().CheckHostPort(probeCtx, address); err != nil {
		return PlanStep{Name: "reachability", Status: StepFailed,
			Detail: "could not handshake the configured listener: " + transport.SanitizeProbeError(err)}
	}
	observed, err := tlsprobe.ProbeWithNativeFallback(probeCtx, executable, address,
		tlsprobe.WithTimeout(dryRunProbeTimeout), tlsprobe.WithServerName(serverName), tlsprobe.WithPreHandshake(negotiate))
	if err != nil {
		return PlanStep{Name: "reachability", Status: StepFailed,
			Detail: "could not handshake the configured listener: " + transport.SanitizeProbeError(err)}
	}
	if len(observed.PeerCertificates) == 0 {
		return PlanStep{Name: "reachability", Status: StepFailed,
			Detail: "the configured listener completed TLS but presented no certificate"}
	}
	leaf, err := certinfo.Inspect(observed.PeerCertificates[0])
	if err != nil {
		return PlanStep{Name: "reachability", Status: StepFailed,
			Detail: "the configured listener presented an unreadable certificate"}
	}
	fingerprint := strings.ToLower(strings.ReplaceAll(leaf.SHA256Fingerprint, ":", ""))
	if len(fingerprint) > 12 {
		fingerprint = fingerprint[:12]
	}
	if serverName != "" && certinfo.VerifyHostname(observed.PeerCertificates[0], serverName) != nil {
		// Before the first install a listener usually serves a placeholder or
		// another name's certificate. The deploy replaces it and its own TLS
		// proof checks verify_server_name against the new certificate, so this
		// observation informs rather than blocks.
		return PlanStep{Name: "reachability", Status: StepOK,
			Detail: "TLS handshake reached " + address + " and observed current public leaf " + fingerprint +
				", which is not yet valid for verify_server_name " + serverName +
				"; the deploy replaces it and then requires a certificate valid for " + serverName + " on fresh connections; CA trust was not assumed or changed"}
	}
	return PlanStep{Name: "reachability", Status: StepOK,
		Detail: "TLS handshake reached " + address + " and observed current public leaf " + fingerprint + "; CA trust was not assumed or changed"}
}

func wouldMutateOnHost(name string, target HostTargetConfig, actions []connector.LocalActionInvocation, endpoint string) []string {
	var changes []string
	appendPath := func(label, value string) {
		if strings.TrimSpace(value) != "" {
			changes = append(changes, "replace "+label+" at "+value)
		}
	}
	switch name {
	case "haproxy":
		appendPath("certificate/key bundle", target.CRTPath)
	case "java-keystore":
		appendPath("Java keystore", target.KeystorePath)
	case "iis":
		changes = append(changes, "import the certificate into the Windows "+nonemptyHost(target.Store, "MY")+" store")
		changes = append(changes, "bind it to IIS listener "+target.Binding)
	case "files":
		appendPath("certificate and intermediates", target.CertPath)
		appendPath("private key", target.KeyPath)
		appendPath("intermediate certificates", target.ChainPath)
		appendPath("key, certificate and intermediates", target.BundlePath)
	case "postfix":
		appendPath("Postfix certificate", target.PostfixCertPath)
		appendPath("Postfix private key", target.PostfixKeyPath)
		appendPath("Dovecot certificate", target.DovecotCertPath)
		appendPath("Dovecot private key", target.DovecotKeyPath)
	case "envoy":
		changes = append(changes, "replace co-resident Envoy SDS secret "+target.SecretName)
	default:
		appendPath("certificate", target.CertPath)
		appendPath("private key", target.KeyPath)
	}
	for _, invocation := range actions {
		if invocation.ArgsKnown {
			changes = append(changes, "run operator-approved "+strings.TrimSpace(invocation.LogicalName+" "+strings.Join(invocation.LogicalArgs, " ")))
		} else {
			changes = append(changes, "run operator-approved "+invocation.LogicalName+" action with deploy-bound arguments")
		}
	}
	if endpoint != "" && name != "envoy" {
		changes = append(changes, "handshake "+endpoint+" and require the newly deployed certificate before reporting verified")
	}
	return changes
}

func nonemptyHost(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

// buildHostConnector constructs the named file/exec connector through the
// control plane's constructor census — same constructors, same options —
// because they are the same implementations. Unless the agent runs connectors
// in process, the connector runs in the WASM connector sandbox.
func buildHostConnector(name string, target HostTargetConfig, material Material) (connector.Connector, error) {
	switch name {
	case "nginx", "apache", "caddy", "postgresql", "mysql", "rabbitmq", "elasticsearch",
		"tomcat", "haproxy", "postfix", "iis", "files":
	case "traefik":
		if strings.TrimSpace(target.ConfigPath) == "" {
			return nil, errors.New("relay: traefik target needs config_path so its file provider can be notified after credential changes")
		}
	case "envoy":
		if err := validateCoResidentEnvoyEndpoint(target.Endpoint); err != nil {
			return nil, err
		}
		if target.TokenRef != "" {
			// Only named stored credentials may supply a header. Material
			// also contains the key and certificate during a deployment.
			if _, err := credref.Parse(target.TokenRef); err != nil {
				return nil, errors.New("relay: Envoy token_ref must be a stored secret reference")
			}
			target.TokenRef = strings.TrimSpace(target.TokenRef)
		}
	case "java-keystore":
		ref := strings.TrimSpace(target.KeystorePasswordRef)
		if ref == "" {
			return nil, errors.New("relay: java-keystore target needs a keystore password reference")
		}
		if password, ok := material[ref]; !ok || len(password) == 0 {
			return nil, errors.New("relay: the java keystore password was not redeemed for this attempt")
		}
	default:
		return nil, fmt.Errorf("relay: connector %q is not host-executable", name)
	}
	return buildShipped(name, hostTarget(target), material)
}

// filesTarget is the files connector a host target describes, for the checks
// that run before any certificate exists.
func filesTarget(t HostTargetConfig) *files.Connector {
	return files.New(files.Paths{Cert: t.CertPath, Key: t.KeyPath, Chain: t.ChainPath, Bundle: t.BundlePath},
		files.WithTestAction(t.TestAction), files.WithReloadAction(t.ReloadAction))
}

// Bind both modes to the exact reviewed management endpoint. A redirect
// must never carry a bearer credential or a key-bearing PUT elsewhere.
func hostEnvoyOps(client *http.Client) (connector.Ops, error) {
	if client == nil {
		return nil, errors.New("relay: Envoy requires the host management HTTP client")
	}
	bounded := *client
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	bounded.Jar = nil
	return connector.NewHTTPOps(&bounded), nil
}

func validateCoResidentEnvoyEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return errors.New("relay: host Envoy endpoint must be an absolute HTTP(S) loopback URL without user info")
	}
	host := strings.TrimSpace(u.Hostname())
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("relay: host Envoy endpoint must name localhost or a literal loopback address")
	}
	return nil
}

func preflightJavaRenewal(profile connector.LocalOpsConfig, intent DeployIntent, material Material) error {
	var target HostTargetConfig
	if err := json.Unmarshal(intent.TargetConfig, &target); err != nil {
		return errors.New("java target configuration did not decode")
	}
	if err := refuseContainmentReloadAction(profile, "java-keystore", target); err != nil {
		return err
	}
	actions, err := hostPreflightActions("java-keystore", target)
	if err != nil {
		return err
	}
	built, err := buildHostConnector("java-keystore", target, material)
	if err != nil {
		return err
	}
	defer built.(interface{ Close() }).Close()
	return connector.PreflightLocalOps(profile, built.Capabilities(), actions)
}
