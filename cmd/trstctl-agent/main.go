// SPDX-License-Identifier: BUSL-1.1

// Command trstctl-agent is the in-network agent.
//
// The agent registers with the control plane (bootstrap token; attestation is a
// later addition), communicates over mTLS with a short-lived, auto-rotating
// client certificate, and performs all key operations locally so that private
// keys never leave the host. On Windows it can run under the Service Control
// Manager (--service); see service_windows.go. Discovery, deployment, SSH
// trust, and drift reconciliation build on this core in later sprints.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent"
	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/k8s"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/secretinject"
	"trstctl.com/trstctl/internal/agent/sshdiscovery"
	"trstctl.com/trstctl/internal/agent/transport"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/crypto/wallclock"
	"trstctl.com/trstctl/internal/keyposture"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/plugincensus"
	"trstctl.com/trstctl/internal/revcacheposture"
	"trstctl.com/trstctl/internal/sshkrlreceipt"
)

// exitSettings is sysexits' EX_CONFIG, for a command line or setting that the agent
// cannot use. The service unit does not start it again after it.
const exitSettings = 78

// exit ends the program with code, after a service has written down why.
func exit(code int) {
	endServiceLog(code)
	os.Exit(code)
}

func main() {
	beginServiceLog(os.Args[1:])
	defer endServiceLog(0)
	// The runtime distrust list guards the process default transport too (eMudhra, Part 2).
	netsec.HardenProcessDefaults()
	if len(os.Args) > 1 && os.Args[1] == "upgrade-keys" {
		upgradeKeysCommand(os.Stdout)
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "upgrade-guard" || os.Args[1] == "upgrade-setup") {
		var err error
		if os.Args[1] == "upgrade-guard" {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			err = upgradeGuardCommand(ctx, os.Args[2:], os.Stdout)
			stop()
		} else {
			err = upgradeSetupCommand(os.Args[2:], os.Stdout)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	// The connector module author's commands need no enrollment and no flags of
	// the running agent.
	if len(os.Args) > 1 && os.Args[1] == "module" {
		if err := moduleCommand(os.Stdout, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "key-copy" {
		if err := keyCopyCommand(os.Stdout, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	showVersion := flag.Bool("version", false, "print version information and exit")
	taskExecutionAction := flag.String("task-execution", "", "one-shot with the agent stopped: inspect retained native task fences, or reconcile one exact terminal instance without starting, stopping or updating a task; uses the existing registration and private report state")
	taskExecutionJob := flag.Int64("task-job", 0, "exact retained job ID for --task-execution=reconcile")
	taskExecutionStep := flag.String("task-step", "", "exact retained step ID for --task-execution=reconcile")
	taskExecutionInstance := flag.String("task-instance", "", "existing native instance GUID to observe, never a request to run it")
	taskExecutionReason := flag.String("task-recovery-reason", "", "bounded reason for retaining a separate native terminal observation; the original failed or uncertain result stays unchanged")
	setAsidePendingReport := flag.Bool("set-aside-pending-report", false, "one-shot, with the agent stopped: move a pending job report this registration cannot open (after re-enrollment, a changed --ca-bundle or --server-name, a missing sealing key, or damage) aside, intact and unsent, so job claims resume; a report that the control plane refused is moved too; a report the agent can still send is left in place. Reads --key, --cert, --ca-bundle, --name and --server-name, then exits")
	distrustFile := flag.String("distrust-file", "", "optional operator distrust list, in the control plane's trust.distrust_file format, added to the shipped entries; the agent rates discovered certificates and removes distrusted trust-store roots against it")
	tomcatReloadURL := flag.String("tomcat-reload-url", "", "one-shot: reload TLS through the stock Tomcat Manager /manager/text/sslReload on a literal loopback address, then exit")
	tomcatReloadUser := flag.String("tomcat-reload-user", "", "Tomcat Manager username with manager-script permission (one-shot TLS reload)")
	tomcatReloadPasswordFile := flag.String("tomcat-reload-password-file", "", "private file containing the Tomcat Manager password; never pass it in argv")
	tomcatReloadTLSHost := flag.String("tomcat-reload-tls-host", "_default_", "exact Tomcat SSLHostConfig name to reload; defaults to _default_, never all hosts")
	service := flag.String("service", "", "Windows service control: install | uninstall | run")
	enrollURL := flag.String("enroll-url", "", "control-plane enrollment base URL")
	token := flag.String("bootstrap-token", "", "development-only inline bootstrap token; use --bootstrap-token-file")
	tokenFile := flag.String("bootstrap-token-file", "", "file containing the one-time bootstrap token")
	allowInlineToken := flag.Bool("allow-insecure-dev-bootstrap-token-arg", false, "allow inline bootstrap tokens in process arguments for local development only")
	allowLoopbackEnrollment := flag.Bool("allow-insecure-loopback-enrollment", false, "allow bootstrap over plain HTTP only when --enroll-url is a loopback address; the resolved address is rechecked before every dial")
	caBundle := flag.String("ca-bundle", "", "path to the control-plane CA certificate (PEM)")
	enrollCA := flag.String("enroll-ca-bundle", "", "public TLS certificate bundle for HTTPS bootstrap when its issuer differs from the agent channel CA (defaults to --ca-bundle)")
	relayCABundle := flag.String("relay-ca-bundle", "", "optional PEM CA bundle for private HTTPS appliance APIs reached by this network relay; adds to OS roots, does not change control-plane trust")
	deployFailureLog := flag.String("deploy-failure-log", "", "file where this relay keeps its newest failed deploys: when, the job, the step that failed and why, with redeemed values, private keys and credential-shaped tokens removed (the control plane receives only a closed phrase). Empty keeps it beside --key as deploy-failures.jsonl")
	signApproverPolicy := flag.String("sign-approver-policy", "", "one-shot tenant sign approver: read one signing request (JSON) on stdin, hold it to this tenant-owned policy file, and print a base64 approval signed with --sign-approver-key; a refusal exits non-zero with the reason on stderr")
	signApproverKey := flag.String("sign-approver-key", "", "0600 PKCS#8 PEM file holding the tenant's sign approver private key (ECDSA)")
	signApproverLog := flag.String("sign-approver-log", "", "file where the sign approver appends one JSON line per decision, approved or refused")
	signApproverKeygen := flag.Bool("sign-approver-keygen", false, "one-shot: create the tenant's sign approver key at --sign-approver-key (never overwritten) and print the public key to pin on the signer")
	showDeployFailures := flag.Bool("show-deploy-failures", false, "show this relay's failed deployments and renewal installations, including verification, from --deploy-failure-log or beside --key. Use the running relay's paths and check current job status separately")
	relayEgressAllow := flag.String("relay-egress-allow", "", "comma-separated CIDRs, addresses and address:port pairs the connections this agent opens to run jobs may reach; everything else is refused. Link-local, cloud metadata, unspecified and multicast addresses are always refused")
	connectorIsolation := flag.String("connector-isolation", connector.IsolationWASM, "where this agent runs the shipped connector families: wasm (each operation in a fresh instance of the embedded connector module, reaching only its capability-gated sandbox) or in_process")
	serverAddr := flag.String("server", "", "control-plane gRPC address")
	serverName := flag.String("server-name", "", "expected control-plane server name (defaults to --name)")
	commonName := flag.String("name", "", "this agent's identity (client-cert common name)")
	keyPath := flag.String("key", "agent.key", "path to persist the agent private key")
	certPath := flag.String("cert", "agent.crt", "path to persist the agent certificate")
	rotateEvery := flag.Duration("rotate-every", 12*time.Hour, "how often to rotate the client certificate")
	inventoryCertRoots := flag.String("inventory-cert-roots", "", "comma-separated directories whose public certificates the agent inventories and reports over the agent channel")
	inventoryRescanEvery := flag.Duration("inventory-rescan-every", defaultInventoryRescanEvery, "how often the agent scans --inventory-cert-roots again; it also rescans after finishing host jobs. 0 rescans only after host jobs; otherwise at least 1m")
	inventoryOSTrustRoots := flag.String("inventory-os-trust-roots", "", "comma-separated OS trust-store files/directories whose public CA certificates the agent inventories")
	inventoryJavaTrustStores := flag.String("inventory-java-trust-stores", "", "comma-separated Java JKS/cacerts trust stores whose public CA certificates the agent inventories")
	inventoryJavaTrustStorePassword := flag.String("inventory-java-trust-store-password", "changeit", "password for Java JKS/cacerts trust stores")
	inventoryNSSTrustRoots := flag.String("inventory-nss-trust-roots", "", "comma-separated NSS profile export files/directories whose public CA certificates the agent inventories")
	inventoryBrowserTrustRoots := flag.String("inventory-browser-trust-roots", "", "comma-separated browser profile export files/directories whose public CA certificates the agent inventories")
	inventoryPrivateKeyRoots := flag.String("inventory-private-key-roots", "", "comma-separated directories whose private-key material the agent locates and classifies without sending key bytes")
	relayClaim := flag.Bool("relay-claim", false, "claim certificate lifecycle jobs allowed by this agent's enrolled roles: host agents execute destinations assigned to their agent ID using --host-exec-profile; network agents execute appliance work in their segment. Off by default; enable deliberately because jobs may redeem credentials")
	adcsCertutil := flag.String("adcs-certutil", relay.CertutilPath, "path of certutil.exe for AD CS CA database reads on a domain-joined Windows relay (A162): the relay runs it as its own domain identity and returns per-disposition counts only. Defaults to certutil.exe on Windows; empty disables the reads")
	upgradePublisherKeyFile := flag.String("upgrade-publisher-key", "", "public key (PEM) of the release publisher this agent trusts instead of the official one; for builds that you make yourself")
	selfUpgrade := flag.Bool("self-upgrade", false, "take part in staged rollouts: the machine owner's consent for an agent that is started by hand. Installed agents get it from the consent file that upgrade-setup writes. A signed build replaces this program through the upgrade guard, which takes it back when it does not work")
	upgradeDir := flag.String("upgrade-dir", "", "folder of the upgrade guard (default: the platform's)")
	upgradeConsentFile := flag.String("upgrade-consent-file", "", "the machine owner's upgrade consent file (default: the platform's)")
	hostExecProfile := flag.String("host-exec-profile", "", "path to this host's connector exec profile: the operator-owned allowlist of directories a deploy may write and commands it may run (epic D1). A file rather than flags, because it is the boundary that stops a compromised control plane running arbitrary commands here — and because it describes THIS machine's paths and binaries. Without it the agent claims no file/reload deploys")
	hostRollbackDir := flag.String("host-rollback-dir", "", "directory for this agent's encrypted, two-generation connector predecessor bundles (AUD32/G1): a host agent's deploys and a host or network relay's Envoy TLS posture (A104). Empty stores them beside --key under host-rollbacks. The bundles never return to the control plane and are required for rollback after restart")
	enrollProxyListen := flag.String("enroll-proxy-listen", "", "serve a LAN-local ACME/EST/SCEP proxy on this address for hosts and devices in this segment that have no route to the control plane (epic A4). The proxy is pass-through: it forwards protocol traffic unaltered, adds no credential of its own, and makes no trust decision — the control plane's validators and policy still decide. Empty disables it")
	enrollProxyUpstream := flag.String("enroll-proxy-upstream", "", "comma-separated https control-plane endpoints the enrollment proxy forwards to. More than one gives automatic failover when an endpoint stops answering; a control-plane ERROR is passed back to the client rather than retried, because it is an answer")
	enrollProxySegment := flag.String("enroll-proxy-segment", "", "stable operator name for the dark segment this relay serves; required with --enroll-proxy-listen and reported as tenant-scoped topology evidence")
	enrollProxyPublicURL := flag.String("enroll-proxy-public-url", "", "stable HTTPS URL stock enrollment clients use for this segment; required with --enroll-proxy-listen and shared by redundant relays so ACME absolute URLs remain on the relay path")
	revCacheListen := flag.String("crl-cache-listen", "", "serve the control plane's CRL to relying parties in this segment on this address (epic R3). The relay holds the CA's signed bytes and hands them over — it signs nothing — and REFUSES to serve a list past its nextUpdate, because a stale CRL still verifies and would have a relying party trust a certificate revoked yesterday. Empty disables it")
	revCacheUpstream := flag.String("crl-cache-upstream", "", "the control plane CRL URL this relay caches, e.g. https://cp.example/crl/<tenant>.crl")
	revCacheIssuer := flag.String("crl-cache-issuer", "", "PEM file holding the issuing CA certificate the cached CRL must verify against. Required with --crl-cache-listen: without it the relay cannot tell a CRL from a captive portal's login page")
	revCacheGrace := flag.Duration("crl-cache-grace", 0, "how long past nextUpdate a cached CRL may still be served. Zero — the default — serves nothing past nextUpdate; any other value is a decision to serve a list the CA said had expired, which only the operator can weigh")
	revCacheSegment := flag.String("revocation-cache-segment", "", "stable operator name for the dark segment served by the legacy single-CRL flags; required with --crl-cache-listen")
	revCacheConfig := flag.String("revocation-cache-config", "", "JSON file defining one segment listener and multiple issuer CRL/OCSP caches. The file holds public issuer paths and upstream URLs, never private keys or credentials")
	pluginDir := flag.String("connector-plugin-dir", "", "directory of signature-verified third-party WASM connectors this relay may execute (epic E4). Each <name>.wasm needs a sibling <name>.wasm.sig from a key named by --connector-plugin-key, and a <name>.manifest.json (with its .sig, from the same key) naming its version, the module's SHA-256, host ABI, permissions, actions and limits (A242). A module runs only once its operator approves it (--approve-connector-module). Empty disables third-party connectors; a directory with no trust keys is refused rather than loaded")
	pluginApprovals := flag.String("connector-plugin-approvals", "", "file recording which connector module versions and permissions this relay's operator approved (A242). Empty keeps it beside --key as connector-module-approvals.json; it never lives in --connector-plugin-dir, so dropping files there cannot approve anything")
	pluginCredentials := flag.String("connector-plugin-credential", "", "comma-separated ceiling on how the relay may add a target's credential to third-party connector requests: basic, bearer, header:<Name>. A module's manifest names the modes it uses, which must fit inside this. Empty leaves the ceiling at every mode")
	approveConnectorModule := flag.String("approve-connector-module", "", "review a connector module in --connector-plugin-dir (its version, publisher, digest, permissions and what it adds over the current approval), record it as approved in --connector-plugin-approvals, and exit (A242)")
	checkConnectorModules := flag.Bool("check-connector-modules", false, "run the connector module conformance kit against every module in --connector-plugin-dir under --connector-plugin-key and the capability grant: signatures, manifest, host ABI, grant fit, limits, declared actions exported, and a read-only test against a stand-in target. Prints each check and exits non-zero when one fails (A242)")
	pluginKeys := flag.String("connector-plugin-key", "", "comma-separated PEM files holding the publisher public keys whose signatures this relay accepts for third-party connectors. Required whenever --connector-plugin-dir is set: loading unverified partner code inside a customer network is refused, not warned about")
	pluginPins := flag.String("connector-plugin-pin", "", "comma-separated hex SHA-256 digests restricting third-party connectors to exactly these builds. A signature says who built a module; a pin says which build, which is what stops a compromised publisher key from shipping a new one")
	pluginCaps := flag.String("connector-plugin-capability", "", "comma-separated capability grant every third-party connector runs under (fs.read, fs.write, net.dial, input.read: read the deploy's certificate and target; net.http: HTTP requests the relay makes with the target's credential added). Required with --connector-plugin-dir: an unset grant is refused rather than defaulted, because a grant nobody set and a grant that permits nothing are indistinguishable here")
	pluginCapPrefix := flag.String("connector-plugin-capability-prefix", "", "comma-separated resource constraints for the grant above, as capability=prefix (net.dial=appliance.internal:443, net.http=appliance.internal:443, fs.read=/etc/partner). A capability with no constraint is unrestricted for that capability")
	workloadAPISocket := flag.String("workload-api-socket", "", "serve the SPIFFE Workload API on this Unix socket for workloads on THIS host (epic B3). Linux and macOS attest the caller from kernel peer credentials; unsupported platforms, including Windows, fail closed instead of issuing without attestation. The SVID key is generated here and never leaves the machine; only a public key travels up for signing. Empty disables it")
	relayPollEvery := flag.Duration("relay-poll-every", 15*time.Second, "how often to ask for relay work when --relay-claim is set")
	inventoryPKCS11Module := flag.String("inventory-pkcs11-module", "", "path to a PKCS#11 module (softhsm2.so, libykcs11.so, opensc-pkcs11.so) whose tokens should be inventoried. Metadata only: reads certificate objects, never private keys, over a read-only session. Requires a cgo-enabled agent build — the default build is statically linked and reports an error rather than an empty token estate")
	inventoryPKCS11Token := flag.String("inventory-pkcs11-token", "", "inventory only the PKCS#11 token with this label; empty inventories every token the module presents")
	inventoryPKCS11PINFile := flag.String("inventory-pkcs11-pin-file", "", "file holding the PKCS#11 user PIN, for tokens whose certificate objects are not public. A file rather than a flag, because process arguments expose credentials — the same rule the bootstrap token follows. Omit it to read only public certificate objects")
	inventoryWindowsStores := flag.String("inventory-windows-stores", "", "comma-separated Windows certificate stores to inventory (MY, WEBHOSTING, CA, ROOT, TRUSTEDPUBLISHER), or \"all\" for every supported store. Metadata only: reads certificates, never private keys. Windows builds only — on any other platform this reports an error rather than an empty estate")
	inventoryWindowsLocation := flag.String("inventory-windows-location", "local-machine", "which Windows certificate hierarchy to inventory: local-machine (service and IIS certificates) or current-user")
	inventoryK8sNamespaces := flag.String("inventory-k8s-namespaces", "", "inventory kubernetes.io/tls Secrets beyond this pod's namespace: \"all\" lists every namespace the service account may list, or a comma-separated list names them; a namespace the account cannot list is reported as an error, never as empty. Implies --inventory-k8s-secrets")
	inventoryK8sSecrets := flag.Bool("inventory-k8s-secrets", false, "inventory the TLS Secrets in this pod's Kubernetes namespace (metadata only; reads tls.crt, never tls.key). Requires the in-cluster service-account mount and list access to Secrets in the namespace")
	inventorySSHHostKeyGlobs := flag.String("inventory-ssh-host-key-globs", "", "comma-separated public host-key globs to inventory; empty disables this SSH source")
	inventorySSHUserKeyGlobs := flag.String("inventory-ssh-user-key-globs", "", "comma-separated public user-key globs to inventory; empty disables this SSH source")
	inventorySSHAuthorizedKeys := flag.String("inventory-ssh-authorized-keys", "", "comma-separated authorized_keys paths or globs to inventory; empty disables this SSH source")
	inventorySSHKnownHosts := flag.String("inventory-ssh-known-hosts", "", "comma-separated known_hosts paths or globs to inventory; empty disables this SSH source")
	inventorySSHSSHDConfigs := flag.String("inventory-ssh-sshd-configs", "", "comma-separated sshd_config paths or globs whose trust posture is inventoried (TrustedUserCAKeys fingerprints, RevokedKeys digest and KRL version, HostCertificate details, AuthorizedKeysFile); empty disables this SSH source")
	k8sMode := flag.Bool("k8s", false, "run as a Kubernetes DaemonSet: publish the identity into a Secret and reconcile Kubernetes certificate CRDs")
	cmIssuer := flag.String("cert-manager-issuer", "", "standalone legacy cert-manager bridge for one issuerRef name; cannot combine with --cert-manager-controller")
	cmGroup := flag.String("cert-manager-group", "trstctl.com", "cert-manager issuerRef group")
	cmController := flag.Bool("cert-manager-controller", false, "run the trstctl Issuer/ClusterIssuer/Certificate Kubernetes controller")
	k8sCSRApproverRequesters := flag.String("k8s-csr-approver-requesters", "", "with --k8s-csr-approver, comma-separated Kubernetes users and groups (written group:NAME) whose CertificateSigningRequests the approver may approve; a request from anyone else is denied, as is one whose spec.usages ask for more than server auth, client auth, digital signature and key encipherment. Required with --k8s-csr-approver")
	k8sCSRApprover := flag.Bool("k8s-csr-approver", false, "with --cert-manager-controller, approve or deny pending native Kubernetes CertificateSigningRequests for trstctl signer names by asking the issuing CA whether its profile allows them, writing Denied with the CA's reason. Off by default: a Kubernetes approver decides. Needs deploy/kubernetes/rbac-csr-approver.yaml")
	bridgeSignerURL := flag.String("bridge-signer-url", "", "control-plane issuance URL the cert-manager bridge forwards CSRs to")
	bridgeSignerTokenFile := flag.String("bridge-signer-token-file", "", "file containing the API token used by the cert-manager bridge signer")
	bridgeSignerTokenSecret := flag.String("bridge-signer-token-secret", "", "namespace/name/key of the Secret that holds the token file, named in messages when the control plane refuses the token")
	reconcileEvery := flag.Duration("reconcile-every", 30*time.Second, "how often the cert-manager bridge reconciles, and the Kubernetes controller's posture heartbeat")
	k8sResync := flag.Duration("k8s-resync", 10*time.Minute, "how often the Kubernetes controller re-checks every object, beyond what its watches report")
	k8sTrustRollouts := flag.Bool("k8s-trust-rollouts", false, "opt this Kubernetes controller or CSI trust process into remote TrustBundles (public CA certificates only)")
	k8sTrustNamespaces := flag.String("k8s-trust-namespaces", "", "comma-separated exact namespaces for TrustBundle targets; empty allows no namespaced distribution")
	csiTrustSocket := flag.String("csi-trust-socket", "", "serve trstctl TrustBundles to pods as inline CSI volumes (driver trust.csi.trstctl.com) on this Unix socket; needs only the in-cluster service account, no enrollment")
	csiSecretsSocket := flag.String("csi-secrets-socket", "", "serve trstctl secrets to pods as inline CSI volumes (driver secrets.csi.trstctl.com) on this Unix socket, read with each pod's own service-account token into a memory filesystem; needs --csi-secrets-config, no enrollment")
	csiSecretsConfig := flag.String("csi-secrets-config", "", "the CSI secrets driver's YAML configuration (control-plane server, ca_file, tenant, login method, state_dir)")
	secretRenderConfig := flag.String("secret-render-config", "", "keep the secret templates in this YAML file rendered into files for an application (atomic writes, reload hook, verify probe, freshness bound); needs an API token, no enrollment")
	prepareIdentityDirPath := flag.String("prepare-identity-dir", "", "prepare a Kubernetes hostPath identity directory, then exit")
	prepareIdentityUID := flag.Int("prepare-identity-uid", 65532, "uid that should own --prepare-identity-dir")
	prepareIdentityGID := flag.Int("prepare-identity-gid", 65532, "gid that should own --prepare-identity-dir")
	secretInject := flag.Bool("secret-inject", false, "run as a workload secret-injection sidecar")
	secretInjectSourceDir := flag.String("secret-inject-source-dir", secretinject.DefaultSourceDir, "directory containing source secret files")
	secretInjectTargetDir := flag.String("secret-inject-target-dir", secretinject.DefaultTargetDir, "shared directory where injected secret files are published")
	secretInjectMap := flag.String("secret-inject-map", "", "comma-separated key=relative/path mappings; empty copies every source key")
	secretInjectOnce := flag.Bool("secret-inject-once", false, "copy injected secrets once and exit")
	secretInjectInterval := flag.Duration("secret-inject-interval", secretinject.DefaultInterval, "how often the sidecar republishes source secret files")
	// Privileged SSH-trust rewrite (SIGNER-004) — DEFAULT OFF. A one-shot op that
	// adds the SSH CA to this host's TrustedUserCAKeys (additive; never removes
	// existing trust), validated with `sshd -t`, reloaded, and auto-rolled-back on
	// failure. Gated behind --ssh-trust-confirm because weakening sshd trust is a
	// lockout-class mutation (SIGNER-004).
	sshTrustFleet := flag.Bool("ssh-trust-fleet", false, "claim approved additive SSH CA jobs for this host; requires --ssh-trust-confirm, a staged --ssh-trust-ca-key, and local validate/reload/health commands")
	sshTrustAddCA := flag.Bool("ssh-trust-add-ca", false, "ADD the SSH CA to this host's trust (default off; additive, with rollback). Requires --ssh-trust-confirm")
	sshTrustConfirm := flag.Bool("ssh-trust-confirm", false, "explicit confirmation required to rewrite SSH CA trust")
	sshTrustCAKey := flag.String("ssh-trust-ca-key", "", "path to the SSH CA public key (OpenSSH authorized-key line) to trust")
	sshTrustTenant := flag.String("ssh-trust-tenant", "", "tenant the SSH-trust change is audited under (AN-1)")
	sshTrustConfig := flag.String("ssh-trust-sshd-config", "/etc/ssh/sshd_config", "path to sshd_config")
	sshTrustKeysFile := flag.String("ssh-trust-keys-file", "/etc/ssh/trusted_user_ca_keys", "path to TrustedUserCAKeys")
	sshTrustReloadCmd := flag.String("ssh-trust-reload-cmd", "", "validated argv command line to reload sshd after a validated config change (e.g. \"systemctl reload sshd\"); shell metacharacters are rejected; required for --ssh-trust-add-ca")
	sshTrustValidateCmd := flag.String("ssh-trust-validate-cmd", "sshd -t", "validated argv command line that validates sshd config before reload; shell metacharacters are rejected")
	sshTrustHealthCmd := flag.String("ssh-trust-health-cmd", "", "validated argv command line that proves sshd is healthy after reload (for example, a localhost SSH handshake); shell metacharacters are rejected; required for --ssh-trust-add-ca")
	sshKRLApply := flag.Bool("ssh-krl-apply", false, "install a newer pinned OpenSSH KRL at an already configured RevokedKeys path, with durable predecessor and rollback")
	sshKRLConfirm := flag.Bool("ssh-krl-confirm", false, "explicit confirmation required to update this host's active SSH revocation list")
	sshKRLFile := flag.String("ssh-krl-file", "", "local OpenSSH binary KRL fetched over a verified control-plane channel")
	sshKRLSHA256 := flag.String("ssh-krl-sha256", "", "expected SHA-256 hex digest of the exact KRL artifact")
	sshKRLTarget := flag.String("ssh-krl-target", "", "absolute existing KRL path that sshd's effective RevokedKeys must name")
	sshKRLConfig := flag.String("ssh-krl-sshd-config", "/etc/ssh/sshd_config", "sshd_config whose effective RevokedKeys path must match the target")
	sshKRLRollbackDir := flag.String("ssh-krl-rollback-dir", "", "private durable directory for the previous KRL; required for --ssh-krl-apply")
	sshKRLReloadCmd := flag.String("ssh-krl-reload-cmd", "", "validated argv command to reload sshd after KRL replacement")
	sshKRLHealthCmd := flag.String("ssh-krl-health-cmd", "", "validated argv command that proves sshd still accepts a known-good login")
	sshKRLWatch := flag.Bool("ssh-krl-watch", false, "continuously pull this tenant's KRL over pinned HTTPS and install newer versions on this host; requires --ssh-krl-confirm")
	sshKRLURL := flag.String("ssh-krl-url", "", "exact https://control-plane/ssh/krl endpoint used by --ssh-krl-watch")
	sshKRLTenant := flag.String("ssh-krl-tenant", "", "tenant expected in the served KRL response; refuses cross-tenant artifacts")
	sshKRLServerName := flag.String("ssh-krl-server-name", "", "optional TLS server identity when --ssh-krl-url uses a private address or alias")
	sshKRLWatchEvery := flag.Duration("ssh-krl-watch-every", 30*time.Second, "poll interval for unattended SSH KRL updates; minimum 5s")
	sshKRLResetKeys := flag.String("ssh-krl-reset-keys", "", "PEM file of SSH KRL reset public keys this host pins; --ssh-krl-watch then takes a list that stops revoking something only under a reset one of them signed for --ssh-krl-tenant. Without it the host never does")
	sshKRLResetKeygen := flag.Bool("ssh-krl-reset-keygen", false, "one-shot, offline: create an SSH KRL reset key at --ssh-krl-reset-key (never overwritten) and print the public key that hosts and the control plane pin")
	sshKRLResetKey := flag.String("ssh-krl-reset-key", "", "0600 PKCS#8 PEM file holding an SSH KRL reset private key (ECDSA); keep it offline")
	sshKRLResetSign := flag.String("ssh-krl-reset-sign", "", "one-shot, offline: sign a reset for the release list with this SHA-256 (64 hex digits, from `trstctl-cli ssh krl adoption`) using --ssh-krl-reset-key for --ssh-krl-tenant, and print it as base64")
	sshKRLResetLifetime := flag.Duration("ssh-krl-reset-lifetime", 30*24*time.Hour, "how long hosts accept a reset signed with --ssh-krl-reset-sign; at most 2160h (90 days)")
	sshKRLAllowPrivateCIDRs := flag.String("ssh-krl-allow-private-cidrs", "", "comma-separated exact private CIDRs allowed for the KRL HTTPS endpoint; metadata, link-local, and loopback stay blocked")
	// Workload-held predecessor co-sign (PCAS claim 19, INT-16) — DEFAULT OFF. When
	// --workload-cosign-listen is set, the agent holds the workload's predecessor key
	// and serves the succession co-sign RPC so the control plane can mint a
	// workload-held succession without the platform ever holding the leaf key. It is a
	// self-contained mode (no enrollment settings needed) in every build. A host:port
	// listener requires pinned mutual TLS; a unix socket is owner-only (F261).
	workloadCoSignListen := flag.String("workload-cosign-listen", "", "serve the workload-held predecessor co-sign service at this address: \"unix:/path\" for an owner-only local socket, or \"host:port\" with the pinned mutual-TLS flags below")
	workloadCoSignTLSCert := flag.String("workload-cosign-tls-cert", "", "co-sign listener certificate (PEM); required for a host:port listener")
	workloadCoSignTLSKey := flag.String("workload-cosign-tls-key", "", "co-sign listener private key (PEM); required for a host:port listener")
	workloadCoSignPeerCA := flag.String("workload-cosign-peer-ca", "", "CA bundle (PEM) that anchors the calling control plane's client certificate; required for a host:port listener")
	workloadCoSignPeerPin := flag.String("workload-cosign-peer-pin", "", "hex SHA-256 of the calling control plane's certificate public key (SPKI); only that key may request co-signatures")
	workloadCoSignPeerUID := flag.Int("workload-cosign-peer-uid", -1, "uid allowed to connect to a unix co-sign socket (default: the agent's own uid)")
	workloadIdentity := flag.String("workload-identity", "", "workload identity id the agent co-signs successions for")
	workloadTenant := flag.String("workload-tenant", "", "workload tenant id for the co-sign binding")
	workloadDeployment := flag.String("workload-deployment", "", "workload deployment scope for the co-sign binding")
	workloadPredecessorKey := flag.String("workload-predecessor-key", "", "path to the workload predecessor key (PKCS#8 PEM) the agent holds and co-signs with")
	workloadGenesisProof := flag.Bool("workload-genesis-proof", false, "one-shot: print the public key and proof of possession an operator submits to register this workload's genesis (needs --workload-identity, --workload-tenant, --workload-deployment and --workload-predecessor-key), then exit")
	workloadApprovalAuthority := flag.String("workload-cosign-approval-authority", "", "independent Ed25519 approval authority public key PEM; required for workload co-sign")
	workloadSignerAttestationKey := flag.String("workload-cosign-signer-attestation-key", "", "isolated signer's PCAS successor-attestation public key PEM, copied from the signer host (trstctl-signer --pcas-successor-attestation-key); required for workload co-sign")
	workloadApprovalStateDir := flag.String("workload-cosign-approval-state-dir", "", "agent-only durable spent-approval directory; required for workload co-sign")
	// B6: one-shot, fully offline edge sub-CA modes for a host with no path to
	// the brain. edge-csr generates the delegated key non-extractably in a TPM
	// or PKCS#11 token by default and prints the attestation challenge; edge-issue issues one
	// leaf under the delegated certificate, whose OWN name constraints bound
	// the request — out-of-constraint fails closed here, not at reconcile.
	edgeCSRMode := flag.Bool("edge-csr", false, "one-shot: generate the delegated edge CA's non-extractable key and CSR on this host, print the TPM attestation challenge, and exit")
	edgeAttestMode := flag.Bool("edge-attest", false, "one-shot: have the TPM attest the exact persistent edge CA key and CSR under a separately certified TPM attestation key")
	edgeTenant := flag.String("edge-tenant", "", "tenant id the delegation is for (bound into the attestation challenge)")
	edgeSegment := flag.String("edge-segment", "", "declared segment id the delegation is for (bound into the attestation challenge)")
	edgeCN := flag.String("edge-cn", "", "common name for the delegated edge CA (edge-csr)")
	edgeKeyProvider := flag.String("edge-key-provider", "tpm2", "edge CA custody provider: tpm2 (default), pkcs11, or software (software needs explicit exception flags and policy)")
	edgeKeyGeneration := flag.String("edge-key-generation", "1", "durable generation label; rerunning the same tenant/segment/generation reconciles the same device key")
	edgeAllowSoftwareKey := flag.Bool("edge-allow-software-key", false, "explicitly permit exportable PEM edge CA custody; the control-plane segment policy must separately permit it")
	edgeKeyOut := flag.String("edge-key-out", "edge-ca.key", "software-exception only: where edge-csr writes the exportable delegated CA private key (0600)")
	edgeKeyHandleOut := flag.String("edge-key-handle-out", "edge-ca.keyref.json", "hardware path: where edge-csr writes the opaque TPM/PKCS#11 public key handle (contains no private key)")
	edgeCSROut := flag.String("edge-csr-out", "edge-ca.csr", "where edge-csr writes the CSR (DER) the operator carries to the brain")
	edgeCSRIn := flag.String("edge-csr-in", "", "edge-attest: DER CSR written by edge-csr")
	edgeAIKKeyHandle := flag.String("edge-aik-key-handle", "", "edge-attest: opaque TPM handle of the separately certified attestation signing key")
	edgeAIKCertChain := flag.String("edge-aik-cert-chain", "", "edge-attest: PEM certificate chain for the TPM attestation key, leaf first")
	edgeAIKAuthFile := flag.String("edge-aik-auth-file", "", "edge-attest: optional 0600 authorization file for the attestation key")
	edgeAttestationOut := flag.String("edge-attestation-out", "edge-attestation.json", "edge-attest: WebAuthn TPM credential over the exact CSR")
	edgeMintRequestOut := flag.String("edge-mint-request-out", "", "edge-attest: optional complete JSON body for trstctl-cli edge delegations mint -f")
	edgeMintParentCAID := flag.String("edge-parent-ca-id", "", "edge-attest: intended parent CA id for the optional mint request body")
	edgeMintHost := flag.String("edge-host", "", "edge-attest: edge host name for the optional mint request body")
	edgeMintTTL := flag.Duration("edge-mint-ttl", 0, "edge-attest: optional delegated CA lifetime (default is 7 days, maximum is 30 days)")
	edgeTPMPath := flag.String("edge-tpm-path", "", "TPM device or swtpm Unix socket; empty uses the Linux TPM default")
	edgeTPMOwnerAuthFile := flag.String("edge-tpm-owner-auth-file", "", "optional file holding TPM owner hierarchy authorization")
	edgeTPMKeyAuthFile := flag.String("edge-tpm-key-auth-file", "", "optional file holding TPM edge-key authorization")
	edgeTPMHandleBase := flag.Uint("edge-tpm-persistent-handle-base", 0, "first owner-persistent TPM handle for reconciled edge CA keys; zero uses the safe backend default")
	edgePKCS11Module := flag.String("edge-pkcs11-module", "", "PKCS#11 module path for non-extractable edge CA custody")
	edgePKCS11Token := flag.String("edge-pkcs11-token", "", "PKCS#11 token label for edge CA custody")
	edgePKCS11PINFile := flag.String("edge-pkcs11-pin-file", "", "file holding the PKCS#11 user PIN; required for pkcs11 custody")
	edgePKCS11KeyLabelPrefix := flag.String("edge-pkcs11-key-label-prefix", "trstctl-edge-ca", "PKCS#11 object-label prefix for edge CA keys")
	edgePKCS11AttestationLabels := flag.String("edge-pkcs11-attestation-labels", "", "edge-csr or edge-attest with pkcs11: comma-separated labels of the token's certificate objects that attest the edge key, leaf first (a YubiKey's PIV module names them \"X.509 Certificate for PIV Attestation <slot>\" and \"X.509 Certificate for PIV Attestation\")")
	edgeTokenAttestationOut := flag.String("edge-token-attestation-out", "edge-token-attestation.pem", "where edge-csr writes the token's attestation chain (PEM, leaf first)")
	edgeIssueMode := flag.Bool("edge-issue", false, "one-shot: issue a leaf locally under the delegated edge CA and record it in the journal, then exit")
	edgeCACert := flag.String("edge-ca-cert", "", "the delegated edge CA certificate (PEM) minted by the brain")
	edgeCAKey := flag.String("edge-ca-key", "", "software-exception only: the exportable delegated edge CA private key written by edge-csr")
	edgeCAKeyHandle := flag.String("edge-ca-key-handle", "", "hardware path: opaque TPM/PKCS#11 public key handle written by edge-csr")
	edgeIssueCN := flag.String("edge-issue-cn", "", "leaf common name (edge-issue)")
	edgeIssueDNS := flag.String("edge-issue-dns", "", "comma-separated leaf DNS SANs; every one must sit inside the delegation's name constraints")
	edgeIssueTTL := flag.Duration("edge-issue-ttl", 24*time.Hour, "leaf validity; capped so a leaf never outlives the delegated CA")
	edgeCertOut := flag.String("edge-cert-out", "edge-leaf.crt", "where edge-issue writes the leaf certificate")
	edgeLeafKeyOut := flag.String("edge-leaf-key-out", "edge-leaf.key", "where edge-issue writes the leaf private key (0600)")
	edgeJournalPath := flag.String("edge-journal", "edge-journal.json", "issuance journal, maintained in the exact shape `trstctl-cli edge delegations reconcile -f` posts")
	edgeJournalUpload := flag.Bool("edge-journal-upload", false, "send the edge issuance journal (--edge-journal) over the agent channel when the agent connects or reconnects, for the control plane to reconcile")
	factoryIssueMode := flag.Bool("factory-issue", false, "one-shot factory station (P12): certify one device's own CSR as a birth certificate for a factory batch under the delegated edge CA, refusing past the batch's quota, and append it to the batch journal; no listener, no network")
	factoryManifest := flag.String("factory-manifest", "", "factory-issue: the batch manifest (trstctl-cli edge factory-batches manifest <batch>)")
	factoryCSR := flag.String("factory-csr", "", "factory-issue: the device's certificate request (DER or PEM), made with the device's own key")
	factoryDevice := flag.String("factory-device", "", "factory-issue: the device's name, inside the delegation's name constraints; the CSR must name it")
	factoryJournal := flag.String("factory-journal", "factory-journal.json", "factory-issue: the batch journal, in the shape `trstctl-cli edge factory-batches reconcile -f` posts")
	factoryAttestation := flag.String("factory-attestation", "", "factory-issue (P12-L1): the device's TPM attestation of its own key (trstctl-agent --edge-attest on the device, segment factory/<batch>/<device>); required when the batch pins device attestation roots")
	edgeRenew := flag.Bool("edge-renew", false, "renew the delegated edge CA in --edge-ca-cert over the agent channel with a fresh TPM attestation when it nears expiry; uses the --edge-* TPM handle, AIK, tenant and segment flags")
	edgeRenewBefore := flag.Duration("edge-renew-before", 7*24*time.Hour, "with --edge-renew, how long before the delegation expires the agent asks to renew it")
	// The flag package would exit 2, which is also what a crash exits with.
	flag.CommandLine.Init(flag.CommandLine.Name(), flag.ContinueOnError)
	if err := flag.CommandLine.Parse(os.Args[1:]); errors.Is(err, flag.ErrHelp) {
		return
	} else if err != nil {
		exit(exitSettings)
	}
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "trstctl-agent: unexpected command or argument; use --help for usage")
		exit(exitSettings)
	}
	if err := validInventoryRescanEvery(*inventoryRescanEvery); err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
		exit(exitSettings)
	}
	if *sshKRLResetKeygen {
		if err := runSSHKRLResetKeygen(*sshKRLResetKey, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	if *sshKRLResetSign != "" {
		if err := runSSHKRLResetSign(*sshKRLResetKey, *sshKRLTenant, *sshKRLResetSign, *sshKRLResetLifetime, os.Stdout, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	if *signApproverKeygen {
		if err := runSignApproverKeygen(*signApproverKey, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	if *signApproverPolicy != "" {
		if err := runSignApprover(*signApproverPolicy, *signApproverKey, *signApproverLog, os.Stdin, os.Stdout, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	connectorPrepared, err := applyConnectorIsolation(*connectorIsolation, *relayClaim)
	if err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
		exit(exitSettings)
	}
	if err := setupMCPValidity(); err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
		exit(exitSettings)
	}
	if err := installAgentDistrust(*distrustFile); err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
		exit(1)
	}
	tpmPersistentHandleBase, err := checkedTPMPersistentHandleBase(*edgeTPMHandleBase)
	if err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
		exit(1)
	}

	edgeOpts := edgeCAOptions{
		csrMode: *edgeCSRMode, attestMode: *edgeAttestMode, tenantID: *edgeTenant, segmentID: *edgeSegment,
		commonName: *edgeCN, keyProvider: *edgeKeyProvider, keyGeneration: *edgeKeyGeneration,
		allowSoftwareKey: *edgeAllowSoftwareKey, keyOut: *edgeKeyOut, keyHandleOut: *edgeKeyHandleOut, csrOut: *edgeCSROut,
		csrIn: *edgeCSRIn, aikKeyHandle: *edgeAIKKeyHandle, aikCertChain: *edgeAIKCertChain, aikAuthFile: *edgeAIKAuthFile, attestationOut: *edgeAttestationOut,
		mintRequestOut: *edgeMintRequestOut, mintParentCAID: *edgeMintParentCAID, mintHost: *edgeMintHost, mintTTL: *edgeMintTTL,
		tpmPath: *edgeTPMPath, tpmOwnerAuthFile: *edgeTPMOwnerAuthFile, tpmKeyAuthFile: *edgeTPMKeyAuthFile,
		tpmPersistentHandleBase: tpmPersistentHandleBase, pkcs11Module: *edgePKCS11Module,
		pkcs11Token: *edgePKCS11Token, pkcs11PINFile: *edgePKCS11PINFile, pkcs11KeyLabelPrefix: *edgePKCS11KeyLabelPrefix,
		pkcs11AttestationLabels: *edgePKCS11AttestationLabels, tokenAttestationOut: *edgeTokenAttestationOut,
		issueMode: *edgeIssueMode, caCert: *edgeCACert, caKey: *edgeCAKey, caKeyHandle: *edgeCAKeyHandle,
		leafCN: *edgeIssueCN, leafDNS: *edgeIssueDNS, leafTTL: *edgeIssueTTL,
		certOut: *edgeCertOut, leafKeyOut: *edgeLeafKeyOut, journal: *edgeJournalPath,
		factoryMode: *factoryIssueMode, factoryManifest: *factoryManifest, factoryCSR: *factoryCSR,
		factoryDevice: *factoryDevice, factoryJournal: *factoryJournal, factoryAttestation: *factoryAttestation,
	}
	if *workloadGenesisProof {
		if err := printWorkloadGenesisProof(os.Stdout, *workloadPredecessorKey, *workloadTenant, *workloadIdentity, *workloadDeployment); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	if handled, err := runEdgeCAOps(edgeOpts, *commonName); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}

	if *showVersion {
		fmt.Println(buildinfo.String("trstctl-agent"))
		return
	}
	if *showDeployFailures {
		if err := printDeployFailures(os.Stdout, deployFailureLogPath(*deployFailureLog, *keyPath)); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	if *approveConnectorModule != "" || *checkConnectorModules {
		// The connector library's operator commands (A242) read the same
		// flags the relay loads its modules with, so what they check is what
		// it would run.
		cfg, err := pluginRuntimeConfig(pluginFlags{
			dir: *pluginDir, keys: *pluginKeys, pins: *pluginPins, caps: *pluginCaps, prefixes: *pluginCapPrefix,
			credentials: *pluginCredentials, approvals: pluginApprovalsPath(*pluginApprovals, *keyPath),
		})
		if err == nil && *checkConnectorModules {
			err = checkConnectorModulesCommand(context.Background(), os.Stdout, cfg)
		} else if err == nil {
			err = approveConnectorModuleCommand(context.Background(), os.Stdout, cfg, *approveConnectorModule, time.Now())
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	if handled, err := runTomcatReload(context.Background(), tomcatReloadOptions{
		url: *tomcatReloadURL, user: *tomcatReloadUser, passwordFile: *tomcatReloadPasswordFile, tlsHost: *tomcatReloadTLSHost,
	}); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		fmt.Println("Tomcat acknowledged TLS reload; the connector must verify the served certificate")
		return
	}

	if *prepareIdentityDirPath != "" {
		if err := prepareIdentityDir(*prepareIdentityDirPath, *prepareIdentityUID, *prepareIdentityGID); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}

	// Privileged SSH-trust rewrite (SIGNER-004): a self-contained, default-off,
	// explicitly-confirmed one-shot op that does NOT need the enroll/connection
	// settings, so it runs (and exits) before the steady-state agent loop. With the
	// flag off this is a no-op and the agent proceeds normally.
	if (*sshTrustFleet && (*sshTrustAddCA || *sshKRLApply)) || (*sshTrustAddCA && (*sshKRLApply || *sshKRLWatch)) || (*sshKRLApply && *sshKRLWatch) {
		fmt.Fprintln(os.Stderr, "trstctl-agent: choose one SSH operation mode at a time")
		exit(exitSettings)
	}
	sshCtx, sshStop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	sshTrustConfigOptions := sshTrustOptions{fleet: *sshTrustFleet, addCA: *sshTrustAddCA, confirm: *sshTrustConfirm, caKeyPath: *sshTrustCAKey, tenantID: *sshTrustTenant, sshdConfig: *sshTrustConfig, trustedKeys: *sshTrustKeysFile, reloadCmd: *sshTrustReloadCmd, validateCmd: *sshTrustValidateCmd, healthCmd: *sshTrustHealthCmd}
	if handled, err := runSSHTrustAddCA(sshCtx, sshTrustConfigOptions); handled {
		sshStop()
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	sshStop()
	krlCtx, krlStop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	if handled, err := runSSHKRLApply(krlCtx, sshKRLOptions{
		apply: *sshKRLApply, confirm: *sshKRLConfirm, file: *sshKRLFile, sha256: *sshKRLSHA256,
		target: *sshKRLTarget, sshdConfig: *sshKRLConfig, rollbackDir: *sshKRLRollbackDir,
		reloadCmd: *sshKRLReloadCmd, healthCmd: *sshKRLHealthCmd,
	}, sshdKRLChecks{reloadCmd: *sshKRLReloadCmd, healthCmd: *sshKRLHealthCmd}); handled {
		krlStop()
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}
	krlStop()
	var krlAgentWatch *sshKRLAgentWatch
	if *sshKRLWatch {
		privateCIDRs, err := parseKRLPrivateCIDRs(*sshKRLAllowPrivateCIDRs)
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(exitSettings)
		}
		resetKeys, err := readSSHKRLResetKeys(*sshKRLResetKeys)
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(exitSettings)
		}
		watch := sshKRLWatchOptions{
			Enabled: true, Confirm: *sshKRLConfirm, URL: *sshKRLURL, CAFile: *caBundle,
			ServerName: *sshKRLServerName, TenantID: *sshKRLTenant, ResetKeysPEM: resetKeys,
			AllowPrivateCIDRs: privateCIDRs, PollEvery: *sshKRLWatchEvery,
			TargetPath: *sshKRLTarget, SSHDConfigPath: *sshKRLConfig,
			RollbackDir: *sshKRLRollbackDir, ReloadCmd: *sshKRLReloadCmd, HealthCmd: *sshKRLHealthCmd,
		}
		checks := sshdKRLChecks{reloadCmd: *sshKRLReloadCmd, healthCmd: *sshKRLHealthCmd}
		if *serverAddr != "" {
			// A109: beside an enrolled host agent, the watcher's receipts are
			// signed onto the heartbeat. Check everything before enrolling.
			krlAgentWatch, err = newSSHKRLAgentWatch(watch, checks)
			if err != nil {
				fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
				exit(exitSettings)
			}
		} else {
			watchCtx, watchStop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			_, err = runSSHKRLWatch(watchCtx, watch, checks)
			watchStop()
			if err != nil {
				fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
				exit(1)
			}
			return
		}
	}

	// The CSI trust driver (A139) is a node plugin of its own: it reads
	// TrustBundles with the pod's service account and serves the kubelet, with
	// no enrollment or control-plane connection.
	if *csiTrustSocket != "" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := runCSITrust(ctx, *csiTrustSocket, *k8sTrustRollouts); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}

	// The CSI secrets driver (A238) is a node plugin of its own: each volume is
	// read with its pod's service-account token, never with a credential of
	// the plugin's.
	if *csiSecretsSocket != "" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := runCSISecrets(ctx, *csiSecretsSocket, *csiSecretsConfig); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}

	if *secretRenderConfig != "" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := runSecretRender(ctx, *secretRenderConfig); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}

	if *secretInject {
		mappings, err := secretinject.ParseMappings(*secretInjectMap)
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(exitSettings)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		err = secretinject.Run(ctx, secretinject.Options{
			SourceDir: *secretInjectSourceDir,
			TargetDir: *secretInjectTargetDir,
			Mappings:  mappings,
			Interval:  *secretInjectInterval,
			Once:      *secretInjectOnce,
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}

	// Workload-held predecessor co-sign service (INT-16): a self-contained, default-off
	// mode that serves the succession co-sign RPC and blocks until signal. It needs no
	// enroll/connection settings, so it runs before the steady-state agent loop.
	if *workloadCoSignListen != "" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := runWorkloadCoSign(ctx, workloadCoSignConfig{
			Listen:                *workloadCoSignListen,
			DeploymentScope:       *workloadDeployment,
			IdentityID:            *workloadIdentity,
			TenantID:              *workloadTenant,
			PredecessorKeyPath:    *workloadPredecessorKey,
			ApprovalAuthorityFile: *workloadApprovalAuthority,
			ApprovalStateDir:      *workloadApprovalStateDir,
			SignerAttestationFile: *workloadSignerAttestationKey,
			TLSCertFile:           *workloadCoSignTLSCert,
			TLSKeyFile:            *workloadCoSignTLSKey,
			PeerCAFile:            *workloadCoSignPeerCA,
			PeerPinHex:            *workloadCoSignPeerPin,
			PeerUID:               *workloadCoSignPeerUID,
		}); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}

	o := agentOptions{
		sshTrust:  sshTrustConfigOptions,
		enrollURL: *enrollURL, inlineToken: *token, caBundle: *caBundle, enrollCA: *enrollCA, relayCABundle: *relayCABundle, relayEgressAllow: *relayEgressAllow,
		deployFailureLog:   strings.TrimSpace(*deployFailureLog),
		connectorIsolation: *connectorIsolation,
		connectorPrepared:  connectorPrepared,
		tokenFile:          *tokenFile, serverAddr: *serverAddr, serverName: *serverName, commonName: *commonName,
		keyPath: *keyPath, certPath: *certPath, rotateEvery: *rotateEvery,
		allowInsecureDevBootstrapTokenArg: *allowInlineToken,
		allowInsecureLoopbackEnrollment:   *allowLoopbackEnrollment,
		inventoryCertRoots:                splitList(*inventoryCertRoots),
		inventoryRescanEvery:              *inventoryRescanEvery,
		edgeJournalUpload:                 edgeJournalUploadPath(*edgeJournalUpload, *edgeJournalPath),
		edgeRenewal:                       edgeRenewalOptions{edge: edgeOpts, enabled: *edgeRenew, before: *edgeRenewBefore},
		inventoryOSTrustRoots:             splitList(*inventoryOSTrustRoots),
		inventoryJavaTrustStores:          splitList(*inventoryJavaTrustStores),
		inventoryJavaTrustStorePassword:   *inventoryJavaTrustStorePassword,
		inventoryNSSTrustRoots:            splitList(*inventoryNSSTrustRoots),
		inventoryBrowserTrustRoots:        splitList(*inventoryBrowserTrustRoots),
		inventoryPrivateKeyRoots:          splitList(*inventoryPrivateKeyRoots),
		inventoryK8sSecrets:               *inventoryK8sSecrets || strings.TrimSpace(*inventoryK8sNamespaces) != "",
		inventoryK8sNamespaces:            strings.TrimSpace(*inventoryK8sNamespaces),
		inventoryPKCS11Module:             strings.TrimSpace(*inventoryPKCS11Module),
		inventoryPKCS11Token:              strings.TrimSpace(*inventoryPKCS11Token),
		inventoryPKCS11PINFile:            strings.TrimSpace(*inventoryPKCS11PINFile),
		inventoryWindowsStores:            splitList(*inventoryWindowsStores),
		inventoryWindowsLocation:          strings.TrimSpace(*inventoryWindowsLocation),
		relayClaim:                        *relayClaim,
		adcsCertutil:                      strings.TrimSpace(*adcsCertutil),
		selfUpgrade:                       *selfUpgrade,
		upgradeDir:                        strings.TrimSpace(*upgradeDir),
		upgradeConsentFile:                strings.TrimSpace(*upgradeConsentFile),
		upgradePublisherKeyFile:           strings.TrimSpace(*upgradePublisherKeyFile),
		workloadAPISocket:                 *workloadAPISocket,
		enrollProxyListen:                 *enrollProxyListen,
		enrollProxyUpstream:               *enrollProxyUpstream,
		enrollProxySegment:                *enrollProxySegment,
		enrollProxyPublicURL:              *enrollProxyPublicURL,
		revCacheListen:                    *revCacheListen,
		revCacheUpstream:                  *revCacheUpstream,
		revCacheIssuer:                    *revCacheIssuer,
		revCacheGrace:                     *revCacheGrace,
		revCacheSegment:                   strings.TrimSpace(*revCacheSegment),
		revCacheConfig:                    strings.TrimSpace(*revCacheConfig),
		pluginDir:                         *pluginDir,
		pluginKeys:                        *pluginKeys,
		pluginPins:                        *pluginPins,
		pluginCaps:                        *pluginCaps,
		pluginCapPrefix:                   *pluginCapPrefix,
		pluginCredentials:                 *pluginCredentials,
		pluginApprovals:                   pluginApprovalsPath(*pluginApprovals, *keyPath),
		relayPollEvery:                    *relayPollEvery,
		hostExecProfile:                   strings.TrimSpace(*hostExecProfile),
		hostRollbackDir:                   strings.TrimSpace(*hostRollbackDir),
		sshKRLWatch:                       krlAgentWatch,
		inventorySSH: sshdiscovery.Config{
			HostKeyGlobs:        splitList(*inventorySSHHostKeyGlobs),
			UserKeyGlobs:        splitList(*inventorySSHUserKeyGlobs),
			AuthorizedKeysPaths: splitList(*inventorySSHAuthorizedKeys),
			KnownHostsPaths:     splitList(*inventorySSHKnownHosts),
			SSHDConfigPaths:     splitList(*inventorySSHSSHDConfigs),
		},
	}
	if o.inlineToken != "" && !o.allowInsecureDevBootstrapTokenArg {
		fmt.Fprintln(os.Stderr, "trstctl-agent: inline bootstrap tokens are development-only because process arguments expose bearer credentials; write the token to a 0600 file and use --bootstrap-token-file")
		exit(exitSettings)
	}

	// Uninstalling a service needs no connection settings; everything else does.
	if *service != "uninstall" && *taskExecutionAction == "" {
		if o.enrollURL == "" || o.caBundle == "" || o.serverAddr == "" || o.commonName == "" {
			fmt.Fprintln(os.Stderr, "trstctl-agent: --enroll-url, --ca-bundle, --server, and --name are required on every start. An enrolled agent keeps --enroll-url because it renews an expired certificate there; the bootstrap token file is needed only for the first enrollment")
			exit(exitSettings)
		}
	}

	if *taskExecutionAction != "" {
		if *service != "" || *setAsidePendingReport {
			fmt.Fprintln(os.Stderr, "trstctl-agent: task execution recovery requires its own stopped-agent invocation")
			exit(2)
		}
		raw, err := runTaskExecutionCommand(o, taskRecoveryCommand{Action: *taskExecutionAction, JobID: *taskExecutionJob, StepID: *taskExecutionStep, Instance: *taskExecutionInstance, Reason: *taskExecutionReason})
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		fmt.Println(string(raw))
		return
	}

	// B13-R1: the operator's explicit decision about a pending job report this
	// registration cannot open. It needs no connection, and the report store's
	// process lock refuses it while the agent runs.
	if *setAsidePendingReport {
		moved, err := setAsideAllPendingReportsFor(o)
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		if moved == "" {
			fmt.Println("trstctl-agent: no pending job report that this registration cannot open; nothing was set aside")
		} else {
			fmt.Printf("trstctl-agent: set aside the pending job report this registration cannot open, intact and unsent, at %s; job claims resume when the agent starts\n", moved)
		}
		return
	}

	if *service != "" {
		if err := handleService(*service, o); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	run := runAgent
	if *k8sMode {
		kopts := k8sOptions{
			issuer: *cmIssuer, group: *cmGroup,
			controller: *cmController, signerURL: *bridgeSignerURL, signerTokenFile: *bridgeSignerTokenFile, signerTokenSecret: *bridgeSignerTokenSecret,
			reconcileEvery: *reconcileEvery, resync: *k8sResync, trustRollouts: *k8sTrustRollouts, trustNamespaces: *k8sTrustNamespaces,
			csrApprover:           *k8sCSRApprover,
			csrApproverRequesters: splitList(*k8sCSRApproverRequesters),
		}
		run = func(ctx context.Context, o agentOptions) error { return runKubernetes(ctx, o, kopts) }
	}
	if err := run(ctx, o); err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
		exit(1)
	}
}

func checkedTPMPersistentHandleBase(value uint) (uint32, error) {
	if uint64(value) > uint64(math.MaxUint32) {
		return 0, fmt.Errorf("edge TPM persistent handle base %d exceeds 32 bits", value)
	}
	return uint32(value), nil // #nosec G115 -- the MaxUint32 check above proves the narrowing is exact (CWE-190).
}

type agentOptions struct {
	sshTrust                                                                                                                    sshTrustOptions
	enrollURL, inlineToken, tokenFile, caBundle, enrollCA, relayCABundle, serverAddr, serverName, commonName, keyPath, certPath string
	// relayEgressAllow is the operator's egress allowlist for job connections (A190).
	relayEgressAllow string
	// deployFailureLog is where the relay keeps its failed deploys (A192);
	// empty is beside keyPath.
	deployFailureLog                  string
	connectorIsolation                string
	connectorPrepared                 <-chan struct{}
	rotateEvery                       time.Duration
	clock                             wallclock.Clock
	allowInsecureDevBootstrapTokenArg bool
	allowInsecureLoopbackEnrollment   bool
	inventoryCertRoots                []string
	inventoryRescanEvery              time.Duration
	inventoryOSTrustRoots             []string
	inventoryJavaTrustStores          []string
	inventoryJavaTrustStorePassword   string
	inventoryNSSTrustRoots            []string
	inventoryBrowserTrustRoots        []string
	inventoryPrivateKeyRoots          []string
	inventorySSH                      sshdiscovery.Config
	inventoryK8sSecrets               bool
	// edgeJournalUpload is the edge journal the agent sends when it connects
	// (A219); empty means it is not sent.
	edgeJournalUpload string
	// edgeRenewal renews the delegated edge CA near expiry (A220).
	edgeRenewal edgeRenewalOptions
	// inventoryK8sNamespaces widens the k8s-secret source beyond the pod's own
	// namespace: "all", or a comma-separated list (A19).
	inventoryK8sNamespaces string
	// inventoryWindowsStores names the Windows certificate stores to inventory
	// (epic C1). Empty means the source is off — a Windows estate is only
	// inventoried when an operator says which stores, because "all of them" on a
	// domain controller is a different proposition from the personal store.
	inventoryWindowsStores   []string
	inventoryWindowsLocation string
	// PKCS#11 token inventory (epic C1). The PIN is a FILE path, never an
	// inline value: process arguments are readable by anyone who can list
	// processes, which is why the bootstrap token has the same rule.
	inventoryPKCS11Module  string
	inventoryPKCS11Token   string
	inventoryPKCS11PINFile string
	// relayClaim turns on the A3 relay runtime: claim connector.deploy work for
	// appliances in this segment, redeem its credential for one attempt, deploy,
	// wipe. Off by default because it moves live credential material onto this
	// host, which is an operator's decision to make explicitly.
	relayClaim bool
	// adcsCertutil is the certutil a domain-joined Windows relay runs for AD
	// CS CA database reads (A162); empty refuses them.
	adcsCertutil string
	// selfUpgrade lets this agent claim its own agent.upgrade jobs (A5). Off
	// by default for the same reason relayClaim is: replacing this binary is
	// this machine's operator's decision, made here, not implied by a
	// control-plane campaign alone.
	selfUpgrade bool
	// upgradeFetch runs a download beside the other jobs; nil downloads inside
	// the job.
	upgradeFetch *relay.UpgradeFetch
	// upgradeDir and upgradeConsentFile override the platform's places.
	upgradeDir, upgradeConsentFile string
	// upgradePublisherKeyFile pins the publisher key an artifact's signature must
	// verify against (A68); empty keeps the digest pin as the only control.
	upgradePublisherKeyFile string
	// workloadAPISocket is the host-local SPIFFE Workload API socket (B3).
	// Empty means the agent serves no Workload API, which is the default: the
	// endpoint issues identities to every workload that can reach it.
	workloadAPISocket string
	// E4: third-party WASM connectors this relay may execute. All five are
	// operator-owned: the modules, the keys that vouch for them, the builds
	// pinned, and the capabilities they run under. None of it is derived from
	// the module or from the control plane, because a publisher who could widen
	// their own grant would make the sandbox decorative.
	// A4: the LAN-local enrollment proxy for dark segments.
	enrollProxyListen    string
	enrollProxyUpstream  string
	enrollProxySegment   string
	enrollProxyPublicURL string

	// R3: the LAN revocation cache.
	revCacheListen   string
	revCacheUpstream string
	revCacheIssuer   string
	revCacheGrace    time.Duration
	revCacheSegment  string
	revCacheConfig   string
	// revCacheHTTPClient is a test-only composition seam. Production flag
	// assembly leaves it nil and always gets the SSRF-guarded client below.
	revCacheHTTPClient *http.Client
	// revCacheListener lets assembled tests retain ownership of an ephemeral
	// port until the real cache server takes it. Production leaves it nil.
	revCacheListener net.Listener

	pluginDir       string
	pluginKeys      string
	pluginPins      string
	pluginCaps      string
	pluginCapPrefix string
	// pluginCredentials and pluginApprovals are the credential ceiling and the
	// operator's approval record for connector modules (A242).
	pluginCredentials string
	pluginApprovals   string
	relayPollEvery    time.Duration
	// hostExecProfile is the path to this host's operator-owned exec allowlist
	// (epic D1). Empty means this agent executes no file/reload connectors:
	// without an authorized command set there is nothing safe to default to.
	hostExecProfile string
	// hostRollbackDir holds the encrypted two-generation predecessor ledger on
	// this host. Empty derives a stable directory beside keyPath.
	hostRollbackDir string
	// sshKRLWatch runs the KRL watcher beside this enrolled host agent and
	// signs its receipts onto the heartbeat (A109). Nil runs none.
	sshKRLWatch *sshKRLAgentWatch
}

func prepareIdentityDir(path string, uid, gid int) error {
	if runtime.GOOS == "windows" {
		return errors.New("prepare identity dir is supported only on Unix-like systems")
	}
	if uid < 0 || gid < 0 {
		return fmt.Errorf("prepare identity dir owner must be non-negative, got uid=%d gid=%d", uid, gid)
	}
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "." || clean == string(os.PathSeparator) || !filepath.IsAbs(clean) {
		return fmt.Errorf("refusing unsafe identity directory %q", path)
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return fmt.Errorf("create identity dir: %w", err)
	}
	if err := os.Chown(clean, uid, gid); err != nil {
		return fmt.Errorf("own identity dir: %w", err)
	}
	if err := os.Chmod(clean, 0o700); err != nil { // #nosec G302 -- 0700 on a directory: the execute bit is required to traverse it (CWE-276)
		return fmt.Errorf("chmod identity dir: %w", err)
	}
	return nil
}

var errAgentIdentityRotated = errors.New("agent identity rotated; reconnect the mutual-TLS channel")

// runAgent reconnects the whole steady-state session after each successful
// identity rotation. TLS authenticates only when a connection is established;
// swapping the in-memory certificate cannot change the peer identity of an
// already-open HTTP/2 connection. Re-entering the bounded session closes the old
// channel and every client derived from it, then dials again with the new key and
// certificate before another heartbeat, job, or renewal is attempted.
func runAgent(ctx context.Context, o agentOptions) error {
	if o.selfUpgrade && o.upgradePublisherKeyFile == "" && len(fleet.OfficialPublisherKeys()) == 0 {
		return fmt.Errorf("--self-upgrade: %w", fleet.ErrNoPublisherKey)
	}
	if waitsAsOffboarded(o) {
		return waitOffboarded(ctx, os.Stderr, o)
	}
	// A download of a new build outlives the reconnect after a renewal.
	fetching, stopFetching := context.WithCancel(ctx)
	o.upgradeFetch = relay.NewUpgradeFetch(fetching)
	defer o.upgradeFetch.Wait()
	defer stopFetching()
	for {
		err := runAgentUntilRotation(ctx, o)
		if errors.Is(err, errAgentIdentityRotated) {
			continue
		}
		if errors.Is(err, errAgentOffboarded) {
			if moveErr := setAsideOffboarded(o); moveErr != nil {
				fmt.Fprintln(os.Stderr, "trstctl-agent: the offboarded identity could not be moved aside:", moveErr)
			}
			return waitOffboarded(ctx, os.Stderr, o)
		}
		return err
	}
}

// runAgentUntilRotation bootstraps (or reloads) the agent, connects to the
// control plane over mTLS, and serves one channel lifetime. A successful renewal
// returns errAgentIdentityRotated so runAgent can build a new TLS connection.
func runAgentUntilRotation(ctx context.Context, o agentOptions) error {
	if err := windowsFileCustody(o.caBundle, false); err != nil {
		return fmt.Errorf("CA bundle: %w", err)
	}
	caPEM, err := os.ReadFile(o.caBundle)
	if err != nil {
		return fmt.Errorf("read CA bundle: %w", err)
	}
	token, err := bootstrapTokenForRun(o, caPEM)
	if err != nil {
		return err
	}
	defer secret.Wipe(token)
	enrollPEM, enrollPath := caPEM, o.caBundle
	if o.enrollCA != "" {
		enrollPath = o.enrollCA
		if err := windowsFileCustody(o.enrollCA, false); err != nil {
			return fmt.Errorf("enrollment CA: %w", err)
		}
		enrollPEM, err = os.ReadFile(o.enrollCA) // #nosec G304 -- configured public enrollment trust (CWE-22)
		if err != nil {
			return fmt.Errorf("read enrollment CA: %w", err)
		}
	}
	enrollClient, err := enrollmentHTTPClientFromFile(enrollPath, enrollPEM)
	if err != nil {
		return fmt.Errorf("build enrollment TLS trust: %w", err)
	}
	if err := validateGatewayListen(*accessGatewayListen); err != nil {
		return err
	}
	if o.relayCABundle != "" && !o.relayClaim {
		return errors.New("--relay-ca-bundle requires --relay-claim")
	}
	if o.relayEgressAllow != "" && !o.relayClaim && strings.TrimSpace(*accessGatewayListen) == "" {
		return errors.New("--relay-egress-allow requires --relay-claim or --access-gateway-listen")
	}
	if o.deployFailureLog != "" && !o.relayClaim {
		return errors.New("--deploy-failure-log requires --relay-claim")
	}
	relay.CertutilPath = o.adcsCertutil
	var relayClient *http.Client
	var relayCAStatus func() *transport.RelayCABundleReport
	var databaseEgress *netsec.RelayEgress
	if o.relayClaim || strings.TrimSpace(*accessGatewayListen) != "" {
		databaseEgress, err = netsec.ParseRelayEgress(strings.Split(o.relayEgressAllow, ","))
		if err != nil {
			return fmt.Errorf("--relay-egress-allow: %w", err)
		}
	}
	if o.relayClaim {
		relay.SetEgressPolicy(databaseEgress)
		fmt.Fprintln(os.Stderr, "trstctl-agent: relay egress policy:", databaseEgress.String())
		failures, err := relay.OpenDeployFailureLog(deployFailureLogPath(o.deployFailureLog, o.keyPath), relay.DefaultDeployFailureEntries)
		if err != nil {
			return fmt.Errorf("--deploy-failure-log: %w", err)
		}
		relay.SetDeployFailureLog(failures)
		fmt.Fprintln(os.Stderr, "trstctl-agent: failed deploys are kept in", failures.Path())
		relayClient, err = relayHTTPClient(o.relayCABundle, databaseEgress)
		if err != nil {
			return err
		}
		if reloading, ok := relayClient.Transport.(*relayCATransport); ok {
			relayCAStatus = reloading.Status
		}
	}
	enroller := enrollmentEnroller(o, enrollClient)
	serverName := o.serverName
	if serverName == "" {
		serverName = o.commonName
	}
	// A token is good for one enrollment. Wait for the channel it leads to first, so a wrong
	// address, name or CA does not cost the operator a new token.
	if len(token) > 0 {
		if err := awaitAgentChannel(ctx, os.Stderr, o.serverAddr, serverName, caPEM); err != nil {
			return err
		}
	}

	upgrades := upgradeSetting(o)
	a, err := bootstrapAgent(ctx, o, agent.Config{
		CommonName:     o.commonName,
		BootstrapToken: token,
		KeyPath:        o.keyPath,
		CertPath:       o.certPath,
		ServerName:     serverName,
		ServerCAPEM:    caPEM,
		RefreshBefore:  o.rotateEvery,
		Version:        buildinfo.Version(),
	}, enroller)
	if err != nil {
		return err
	}
	if strings.TrimSpace(o.enrollProxyListen) != "" && !agentCarriesRole(a.Roles(), mtls.AgentRoleNetwork) {
		return fmt.Errorf("--enroll-proxy-listen requires a certificate carrying the %q role; have an operator grant it (trstctl-cli agents roles grant) and let this agent renew, or enroll it with a network-role bootstrap token", mtls.AgentRoleNetwork)
	}
	if revocationCacheConfigured(o) && !agentCarriesRole(a.Roles(), mtls.AgentRoleNetwork) {
		return fmt.Errorf("revocation caching requires a certificate carrying the %q role; have an operator grant it (trstctl-cli agents roles grant) and let this agent renew, or enroll it with a network-role bootstrap token", mtls.AgentRoleNetwork)
	}
	if w := o.sshKRLWatch; w != nil {
		if !agentCarriesRole(a.Roles(), mtls.AgentRoleHost) {
			return fmt.Errorf("--ssh-krl-watch beside an enrolled agent requires a certificate carrying the %q role; have an operator grant it (trstctl-cli agents roles grant) and let this agent renew, or enroll it with a host-role bootstrap token", mtls.AgentRoleHost)
		}
		if id := a.Identity(); id == nil || id.TenantID() != w.options.TenantID {
			return errors.New("--ssh-krl-tenant must be this agent's own tenant: its KRL receipts are reported on the agent's heartbeat")
		}
		w.start(ctx)
	}
	// E4: verify and load third-party connectors BEFORE the first heartbeat.
	// That first beat is the boot record operators trust; reporting an empty
	// runtime and correcting it one interval later would be a false outage.
	pluginRuntime, pluginErr := buildPluginRuntime(ctx, o)
	if pluginErr != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent:", pluginErr)
		return pluginErr
	}
	if pluginRuntime != nil {
		defer func() { _ = pluginRuntime.Close(context.Background()) }()
	}
	creds, err := a.Credentials()
	if err != nil {
		return err
	}
	conn, err := transport.Dial(o.serverAddr, creds)
	if err != nil {
		return fmt.Errorf("connect to control plane: %w", err)
	}
	defer func() { _ = conn.Close() }()
	// The agent steady-state channel (WIRE-004): the agent heartbeats and renews its
	// own certificate over this mTLS gRPC connection. A successful first heartbeat
	// confirms the served channel is reachable and the agent is tenant-attributed.
	// Start the relay before the first heartbeat. Otherwise the most important
	// boot-time observation says "not serving" and the truthful topology does
	// not arrive until the next server-selected interval.
	// Relay appliance trust is independent of bootstrap/control-plane trust.
	// The relay client adds only --relay-ca-bundle to OS roots and attaches no
	// agent certificate to appliance requests.
	reportEnrollmentProxy, stopEnrollProxy := startEnrollProxy(ctx, o, enrollClient)
	defer stopEnrollProxy()
	reportRevocationCaches, stopRevocationCaches := startRevocationCache(ctx, o)
	defer stopRevocationCaches()
	// B13-R1: set when a pending job report pauses claims; every later census
	// carries it so work bound to this agent is refused by name.
	var pendingReportError atomic.Pointer[string]
	var setAsideReport atomic.Pointer[transport.ReportSetAside]
	sshFleet, err := startSSHTrustFleetLoop(ctx, o, a, conn, caPEM, serverName)
	if err != nil {
		return fmt.Errorf("initialize SSH trust receipt state: %w", err)
	}
	defer sshFleet.Stop()
	ch := channelAdapter{
		c:                  transport.NewAgentClient(conn, transport.WithAgentVersion(buildinfo.Version())),
		enrollmentProxy:    reportEnrollmentProxy,
		revocationCaches:   reportRevocationCaches,
		revocationIssuedAt: &atomic.Int64{},
		executors: func() *transport.ExecutorReport {
			report := executorCensus(o, relayCAStatus)
			report.Upgrade = upgrades.report()
			report.SSHTrust = sshFleet.Readiness()
			if reason := pendingReportError.Load(); reason != nil {
				report.PendingReportError = *reason
			}
			report.SetAsideReport = setAsideReport.Load()
			return report
		},
	}
	if w := o.sshKRLWatch; w != nil {
		ch.sshKRL = w.options.Receipts.Latest
		ch.sshKRLIdentity = a.Identity()
		ch.sshKRLIssuedAt = &w.issuedAt
	}
	if agentCarriesRole(a.Roles(), mtls.AgentRoleNetwork) {
		ch.pluginIdentity = a.Identity()
		ch.pluginCensus = func() []plugincensus.Entry {
			if pluginRuntime == nil {
				return []plugincensus.Entry{}
			}
			return pluginRuntime.Census()
		}
	}
	fmt.Printf("trstctl-agent: connected to %s as %s (cert serial %s, expires %s)\n",
		o.serverAddr, o.commonName, a.CertificateSerial(), a.CertificateNotAfter().Format(time.RFC3339))
	rng := rand.New(rand.NewSource(time.Now().UnixNano())) // #nosec G404 -- reconnect jitter, not a security decision (CWE-338)
	var nextHeartbeat time.Duration
	heartbeatFailures := 0
	// renewRequested is the control plane asking for a renewal now (A191): an
	// operator changed the roles this agent's next certificate carries.
	renewRequested := false
	var clock clockSkewNotice
	journalUploader := &edgeJournalUploader{path: o.edgeJournalUpload}
	renewer := newEdgeRenewer(o.edgeRenewal.edge, o.edgeRenewal.enabled, o.edgeRenewal.before)
	if resp, herr := firstHeartbeat(ctx, func() (*agent.HeartbeatResponse, error) {
		return a.Heartbeat(ctx, ch, nil)
	}); herr != nil {
		if offboardedAnswer(herr) {
			return errAgentOffboarded
		}
		nextHeartbeat = rotateBackoff(heartbeatFailures, rng)
		fmt.Fprintln(os.Stderr, "trstctl-agent: initial heartbeat failed:", heartbeatFailureText(herr)+"; "+waitingForControlPlane(nextHeartbeat))
		heartbeatFailures++
	} else {
		fmt.Printf("trstctl-agent: heartbeat ok (tenant %s, next in %ds)\n", resp.TenantID, resp.NextHeartbeatSeconds)
		journalUploader.afterHeartbeat(ctx, ch.c, true)
		renewer.afterHeartbeat(ctx, ch.c)
		nextHeartbeat = heartbeatDelaySeconds(resp.NextHeartbeatSeconds, defaultHeartbeatInterval, rng)
		renewRequested = resp.RenewCertificate
		if notice := clock.observe(resp, time.Now()); notice != "" {
			fmt.Fprintln(os.Stderr, notice)
		}
	}
	// Q6-O1: decoys are planted before any inventory scan, so the scans skip
	// them.
	stopDecoys := startDecoys(ctx, a.Roles(), ch.c, o.keyPath)
	defer stopDecoys()
	// A deadline bounds each start-up scan, so hostile or huge scanned files
	// cannot hold the agent out of its heartbeat and renewal loop (CWE-400).
	// The host-crypto scan (keystores, TLS libraries, Go programs) runs in the
	// background, so a slow file cannot hold out the heartbeat loop (C0417).
	hostCtx, stopHostScan := inventoryScanContext(ctx)
	defer stopHostScan() // cancel before the mTLS channel closes on rotation
	// A report that the control plane did not take waits here and is sent again.
	resendCtx, stopResend := context.WithCancel(ctx)
	reports := newInventoryResender(resendCtx, ch)
	defer reports.wait()
	defer stopResend() // cancel before the mTLS channel closes on rotation
	// X2: keystores, TLS libraries, Go programs.
	startHostCryptoInventory(hostCtx, func(c context.Context) { reportHostCryptoInventory(c, a, reports) })
	if hasSSHInventory(o.inventorySSH) {
		inventoryCtx, stopInventory := context.WithCancel(ctx)
		defer stopInventory() // cancel this run's scan before closing its mTLS channel on rotation
		startSSHInventory(inventoryCtx, a, reports, o.inventorySSH)
	}
	// C0417: the other start-up inventories run in one background sequence,
	// each under its own scan deadline, so none holds out the heartbeat loop.
	otherCtx, stopOther := context.WithCancel(ctx)
	defer stopOther() // cancel before the mTLS channel closes on rotation
	startupDone := startInventorySteps(otherCtx, startupInventorySteps(o, a, reports))
	var rescanner *certificateRescanner
	if rescan := inventoryRescan(o, a, reports); rescan != nil {
		rescanner = startCertificateRescanner(otherCtx, startupDone, o.inventoryRescanEvery, inventoryRescanSettle, minInventoryRescanEvery, rescan)
	}

	stopObserver := startObserver(ctx, a, ch) // X1: passive handshake observation, observer role only
	defer stopObserver()
	stopSessionObserver := startSessionObserver(ctx, a, ch) // X5: host TLS sessions, session-observer role only
	defer stopSessionObserver()
	heartbeatTimer := time.NewTimer(nextHeartbeat)
	defer heartbeatTimer.Stop()
	// On the wall clock: the certificate also gets older while this machine sleeps.
	rotateTimer := o.clock.NewTimer(nextRotationDelay(o.rotateEvery, a.CertificateNotAfter(), time.Now(), rng))
	defer rotateTimer.Stop()
	if renewRequested {
		fmt.Println("trstctl-agent: the control plane changed this agent's roles; renewing now")
		rotateTimer.Reset(0)
	}
	// The relay loop (epic A3) runs beside the heartbeat and renewal timers
	// rather than as its own scheduler, so one agent has one cadence story. It
	// is armed only when the operator asked for it AND this agent's certificate
	// actually carries the network role — a host agent that turned the flag on
	// would poll forever and be handed nothing, which reads as a stalled fabric
	// instead of a misconfiguration.
	// A machine that is ready for upgrades claims its own orders, whether the
	// consent came from the file or from --self-upgrade.
	o.selfUpgrade = len(upgrades.keys) > 0
	relayTimer, relayCh, hostProfile := relayLoopFor(o, a, conn)
	profileWaiting := o.relayClaim && hostProfileUnread(o)
	claimsEnabled := relayCh != nil
	// The gateway claims its own session jobs through the report store, with no
	// relay claiming and no other role.
	pendingReports, err := openAgentReportState(o, a.Identity(), caPEM, serverName, claimsEnabled || gatewayWanted(a))
	if err != nil {
		if relayTimer != nil {
			relayTimer.Stop()
		}
		reason, paused := pendingReportPause(err)
		if !paused {
			return fmt.Errorf("initialize pending agent reports: %w", err)
		}
		// B13-R1: a pending report this registration cannot send pauses job
		// claims instead of stopping the agent. Heartbeats, renewal and
		// inventory continue; the census says why at once, so work bound to
		// this agent is refused by name rather than waiting on a claim.
		fmt.Fprintln(os.Stderr, "trstctl-agent: job claims paused:", reason)
		pendingReportError.Store(&reason)
		relayTimer, relayCh, claimsEnabled, pendingReports = nil, nil, false, nil
		resetTimer(heartbeatTimer, 0)
	}
	if pendingReports != nil {
		defer func() { _ = pendingReports.Close() }()
		reporter := relayChannel{c: ch.c, id: a.Identity, pending: pendingReports, setAside: &setAsideReport, leaseSeconds: int(relayLeaseFor(o.relayPollEvery).Seconds())}
		relayCh = reporter
		if relayTimer == nil {
			relayTimer = time.NewTimer(0)
		}
		stopGateway, err := startGateway(ctx, a, reporter, caPEM, databaseEgress) // A254: brokered access sessions, gateway role only
		if err != nil {
			return err
		}
		defer stopGateway()
	}
	// Nothing delivers yet: what a delivery left behind when the agent stopped can
	// be removed now, and holds a private key.
	if removed, err := connector.RemoveStagedLeftovers(hostProfile); err != nil {
		fmt.Fprintf(os.Stderr, "trstctl-agent: some files of an interrupted delivery could not be removed: %v\n", err)
	} else if removed > 0 {
		fmt.Printf("trstctl-agent: removed %d files that an interrupted delivery left behind\n", removed)
	}
	var hostRollback *relay.HostRollbackStore
	// A network relay keeps a store too: a remote Envoy's TLS posture (A104)
	// restores the predecessor this relay recorded before it changed anything.
	if len(hostProfile.AllowedRoots) > 0 || (relayCh != nil && (slices.Contains(a.Roles(), mtls.AgentRoleHost) ||
		slices.Contains(a.Roles(), mtls.AgentRoleNetwork))) {
		stateDir := strings.TrimSpace(o.hostRollbackDir)
		if stateDir == "" {
			stateDir = filepath.Join(filepath.Dir(o.keyPath), "host-rollbacks")
		}
		stateDir, err = filepath.Abs(stateDir)
		if err != nil {
			return fmt.Errorf("resolve host rollback directory: %w", err)
		}
		hostRollback, err = relay.NewHostRollbackStore(stateDir, a.Identity().TenantID())
		if err != nil {
			// Fail before claiming a host deploy. Running without the ledger would
			// make the deploy work and its rollback impossible after a restart.
			return fmt.Errorf("initialize host rollback predecessor store: %w", err)
		}
		fmt.Printf("trstctl-agent: encrypted host rollback state enabled at %s\n", stateDir)
		// Made at start, so that "key-copy pin" can show it before a first run.
		if o.relayClaim {
			receiver, err := hostRollback.ReceiverKey()
			if err != nil {
				return fmt.Errorf("initialize the receiver key for copies of private keys: %w", err)
			}
			receiver.Destroy()
		}
	}
	// The files this host installed are checked beside the heartbeat, so a slow
	// disk never holds it out, and a difference is sent at once.
	filesChanged := make(chan struct{}, 1)
	if hostRollback != nil {
		watch := hostRollback.Files()
		ch.managedFiles = watch
		go watch.Run(otherCtx, managedFilesEvery, func() {
			select {
			case filesChanged <- struct{}{}:
			default:
			}
		})
	}
	if relayCh != nil {
		reporter := relayCh.(relayChannel)
		reporter.connectorPrepared = o.connectorPrepared
		reporter.caBundle = o.caBundle
		if pendingReports != nil {
			reporter.hostRollback = hostRollback
		}
		relayCh = reporter
	}
	if relayTimer != nil {
		defer relayTimer.Stop()
	}
	// A5: this agent's own upgrade executor. Built once per session, and nil
	// means the claim loop never asks for the kind.
	selfUp := upgrades.executor(o)
	if selfUp != nil && o.upgradeFetch != nil && relayCh != nil {
		selfUp.Fetch = o.upgradeFetch
		// Closed before the connection is: see the deferred Close above.
		defer o.upgradeFetch.Connect(relayCh.(relayChannel))()
	}

	// B3: the SPIFFE Workload API, served on this host for the workloads that
	// run on it. Its own goroutine because it is a listener rather than a
	// polling loop — workloads dial it when they need an SVID, and it must be
	// answering before they do.
	stopWorkloadAPI := startWorkloadAPI(ctx, o, conn)
	defer stopWorkloadAPI()
	// Jobs run on one bounded worker so a slow CA or connector cannot suppress
	// heartbeats. Keep the current mTLS identity until its receipts finish.
	type relayResult struct {
		executed int
		err      error
	}
	var relayDone chan relayResult
	var cancelRelay context.CancelFunc
	rotationPending := false
	defer func() {
		if relayDone != nil {
			cancelRelay()
			<-relayDone
		}
	}()
	for {
		select {
		case <-ctx.Done():
			fmt.Println("trstctl-agent: shutting down")
			return nil
		case <-filesChanged:
			resetTimer(heartbeatTimer, 0)
		case <-heartbeatTimer.C:
			// Heartbeat on the server's requested cadence, with bounded jitter, so a
			// large fleet does not synchronize on the same second after boot or after a
			// control-plane restart. Failures retry with the same full-jitter backoff
			// family as renewal, keeping a saturated control plane from being hammered.
			if resp, herr := a.Heartbeat(ctx, ch, nil); herr != nil {
				if offboardedAnswer(herr) {
					return errAgentOffboarded
				}
				// A throttled beat waits at least as long as the control plane asked.
				wait := rotateBackoff(heartbeatFailures, rng)
				if asked := transport.RetryAfter(herr); asked > wait {
					wait = asked
				}
				fmt.Fprintln(os.Stderr, "trstctl-agent: heartbeat failed:", heartbeatFailureText(herr)+"; "+waitingForControlPlane(wait))
				resetTimer(heartbeatTimer, wait)
				heartbeatFailures++
			} else {
				reconnected := heartbeatFailures > 0
				if notice := heartbeatRecoveryNotice(heartbeatFailures); notice != "" {
					fmt.Println(notice)
				}
				heartbeatFailures = 0
				upgrades.heartbeatAccepted(time.Duration(resp.NextHeartbeatSeconds) * time.Second)
				journalUploader.afterHeartbeat(ctx, ch.c, reconnected)
				renewer.afterHeartbeat(ctx, ch.c)
				resetTimer(heartbeatTimer, heartbeatDelaySeconds(resp.NextHeartbeatSeconds, defaultHeartbeatInterval, rng))
				if notice := clock.observe(resp, time.Now()); notice != "" {
					fmt.Fprintln(os.Stderr, notice)
				}
				if resp.RenewCertificate && !renewRequested {
					fmt.Println("trstctl-agent: the control plane changed this agent's roles; renewing now")
					renewRequested = true
					if relayDone != nil {
						rotationPending = true
					} else {
						rotateTimer.Reset(0)
					}
				}
			}
		case <-relayTimerChan(relayTimer):
			// Leave half the channel certificate's remaining life for agent
			// renewal. Shutdown and claim loss also cancel the worker.
			remaining := time.Until(a.CertificateNotAfter())
			if remaining <= 0 {
				rotateTimer.Reset(0)
				continue
			}
			// A profile that was missing or wrong at the start is read again before each
			// claim, so that putting the file in place is all it takes.
			if profileWaiting {
				hostProfile, profileWaiting = retryHostExecProfile(o, conn)
			}
			workCtx, cancel := context.WithTimeout(ctx, remaining/2)
			cancelRelay = cancel
			relayDone = make(chan relayResult, 1)
			go func(done chan<- relayResult, hostProfile connector.LocalOpsConfig) {
				lease := int(relayLeaseFor(o.relayPollEvery).Seconds())
				var result relayResult
				if !claimsEnabled {
					result.err = relayCh.(relayChannel).recoverPendingReport(workCtx)
				} else if o.relayClaim {
					result.executed, result.err = relay.RunOnceWithRoles(workCtx, relayCh, relayClient, hostProfile, pluginRuntime, selfUp, hostRollback, a.Roles(), relayClaimBatch, lease)
				} else {
					result.executed, result.err = relay.RunOnceSelfUpgradeOnly(workCtx, relayCh, selfUp, relayClaimBatch, lease)
				}
				done <- result
			}(relayDone, hostProfile)
		case result := <-relayDone:
			cancelRelay()
			relayDone = nil
			if offboardedAnswer(result.err) {
				return errAgentOffboarded
			}
			if result.err != nil {
				fmt.Fprintln(os.Stderr, "trstctl-agent: relay claim failed:", result.err.Error()+"; "+waitingForControlPlane(o.relayPollEvery))
			} else if result.executed > 0 {
				fmt.Printf("trstctl-agent: relay executed %d job(s)\n", result.executed)
				// A finished host job may have replaced a certificate file.
				rescanner.Request()
			}
			if rotationPending {
				rotationPending = false
				rotateTimer.Reset(0)
			} else {
				delay := relayPollDelay(o.relayPollEvery, time.Duration(lastSignedLife.Load()))
				if result.executed > 0 {
					// Drain ready work without pre-claiming a batch or adding one
					// polling interval between each successful deployment.
					delay = 0
				}
				resetTimer(relayTimer, delay)
			}
		case <-rotateTimer.C:
			if !rotateTimer.Due() {
				continue
			}
			if relayDone != nil {
				rotationPending = true
				continue
			}
			// Renew with jittered exponential backoff on failure (RESIL-006): a
			// control-plane outage during the refresh window must not be a single missed
			// attempt that then waits a full rotate-every interval. The existing
			// certificate stays valid until expiry and the identity survives restart.
			// A renewal the control plane asked for (A191) makes one attempt: while
			// the grant is unsigned the next heartbeat asks again, and a renewal that
			// keeps failing never holds up the heartbeats.
			budget := o.rotateEvery
			if renewRequested {
				budget, renewRequested = 0, false
			}
			sshFleet.Pause()
			if renewWithBackoff(ctx, a, ch, budget, rng) {
				fmt.Println("trstctl-agent: renewed identity adopted; reconnecting the agent channel with the new certificate")
				return errAgentIdentityRotated
			}
			sshFleet.Resume()
			// A5: re-armed from the credential's remaining life, not from the
			// configured cadence alone, so a renewal that failed through an
			// outage comes back before expiry rather than one interval later.
			rotateTimer.Reset(nextRotationDelay(o.rotateEvery, a.CertificateNotAfter(), time.Now(), rng))
			if relayTimer != nil {
				resetTimer(relayTimer, o.relayPollEvery)
			}
		}
	}
}

func agentCarriesRole(roles []string, want string) bool {
	for _, role := range roles {
		if role == want {
			return true
		}
	}
	return false
}

func bootstrapToken(o agentOptions) ([]byte, error) {
	if o.inlineToken != "" && o.tokenFile != "" {
		return nil, fmt.Errorf("use only one bootstrap token source; prefer --bootstrap-token-file")
	}
	if o.inlineToken != "" {
		if !o.allowInsecureDevBootstrapTokenArg {
			return nil, fmt.Errorf("inline bootstrap tokens are development-only because process arguments expose bearer credentials; write the token to a 0600 file and use --bootstrap-token-file")
		}
		return []byte(o.inlineToken), nil
	}
	if o.tokenFile == "" {
		return nil, nil
	}
	if err := windowsFileCustody(o.tokenFile, true); err != nil {
		return nil, fmt.Errorf("bootstrap token file: %w", err)
	}
	data, err := os.ReadFile(o.tokenFile)
	if err != nil {
		return nil, fmt.Errorf("read bootstrap token file: %w", err)
	}
	defer secret.Wipe(data)
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("bootstrap token file %s is empty", o.tokenFile)
	}
	token := append([]byte(nil), trimmed...)
	return token, nil
}

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func reportFilesystemInventory(ctx context.Context, a *agent.Agent, ch agent.ChannelClient, roots []string) error {
	found, coverage, err := agentdiscovery.NewFilesystemSource(roots...).Scan(ctx)
	if err != nil {
		return err
	}
	if !coverage.Complete() {
		fmt.Fprintf(os.Stderr, "trstctl-agent: incomplete certificate scan (malformed files %d, unreadable or oversized entries %d, limits reached %d). Check certificate encoding, directory access and file sizes, then rescan. Missing files remain unconfirmed.%s\n", coverage.Malformed, coverage.Unreadable, coverage.Limited, coverage.SkippedText())
	}
	if coverage.Scope == "" {
		return errors.New("no certificate scan roots available")
	}
	resp, err := ch.ReportInventory(ctx, &agent.InventoryRequest{SourceKind: agentdiscovery.SourceFilesystem, Findings: foundInventoryFindings(agentdiscovery.SourceFilesystem, found, 10), FilesystemScope: coverage.Scope, FilesystemIncomplete: !coverage.Complete()})
	if err != nil {
		return err
	}
	fmt.Printf("trstctl-agent: reported %d inventory findings (run %s, rejected %d)\n", resp.Recorded, resp.RunID, resp.Rejected)
	return nil
}

// reportKubernetesSecretInventory is the shipped-agent caller for the k8s-secret
// source kind (C1). A cluster's TLS Secrets are frequently the largest population
// of certificates an organization holds and the one nobody has an inventory of;
// the read side existed unwired, so the kind was advertised and collected nothing.
//
// Metadata only: the enumerator reads `tls.crt`, which is public certificate
// material, and never `tls.key`. The control plane derives the tenant from this
// connection's verified client certificate.
//
// A19: --inventory-k8s-namespaces widens the read beyond the pod's namespace.
// Every readable namespace is reported; a namespace the service account cannot
// list fails loudly by name instead of contributing an empty inventory.
func reportKubernetesSecretInventory(ctx context.Context, a *agent.Agent, ch agent.ChannelClient, namespaces string) error {
	client, err := k8s.InCluster()
	if err != nil {
		return fmt.Errorf("kubernetes in-cluster client: %w", err)
	}
	found, collectErr := collectKubernetesSecretInventory(ctx, client.Namespace(), namespaces, client.ListNamespaces, func(ns string) agentdiscovery.KubernetesSecretEnumerator {
		return client.InNamespace(ns)
	})
	if len(found) > 0 {
		if err := reportFoundInventory(ctx, a, ch, agentdiscovery.SourceKubernetes, found, 30, "kubernetes secret inventory"); err != nil {
			return errors.Join(err, collectErr)
		}
	}
	return collectErr
}

// resolveKubernetesInventoryNamespaces turns the flag into the namespaces to
// read: own namespace by default, every listable namespace for "all", or the
// named ones.
func resolveKubernetesInventoryNamespaces(own, flagValue string, list func(context.Context) ([]string, error), ctx context.Context) ([]string, error) {
	switch strings.TrimSpace(flagValue) {
	case "":
		if own == "" {
			return nil, errors.New("kubernetes secret inventory: the pod's namespace is unknown; name namespaces with --inventory-k8s-namespaces")
		}
		return []string{own}, nil
	case "all":
		all, err := list(ctx)
		if err != nil {
			return nil, fmt.Errorf("kubernetes secret inventory: list namespaces (needs cluster-scoped list on namespaces): %w", err)
		}
		if len(all) == 0 {
			return nil, errors.New("kubernetes secret inventory: the cluster listed no namespaces")
		}
		return all, nil
	default:
		names := splitList(flagValue)
		if len(names) == 0 {
			return nil, errors.New("kubernetes secret inventory: --inventory-k8s-namespaces names no namespace")
		}
		return names, nil
	}
}

// collectKubernetesSecretInventory discovers each namespace independently and
// returns everything readable plus one error naming every namespace that failed.
func collectKubernetesSecretInventory(ctx context.Context, own, flagValue string, list func(context.Context) ([]string, error), enumerator func(string) agentdiscovery.KubernetesSecretEnumerator) ([]agentdiscovery.Found, error) {
	namespaces, err := resolveKubernetesInventoryNamespaces(own, flagValue, list, ctx)
	if err != nil {
		return nil, err
	}
	var found []agentdiscovery.Found
	var failures []error
	for _, ns := range namespaces {
		got, err := agentdiscovery.NewKubernetesSecretSource(ns, enumerator(ns)).Discover(ctx)
		if err != nil {
			failures = append(failures, fmt.Errorf("namespace %s: %w", ns, err))
			continue
		}
		found = append(found, got...)
	}
	if len(failures) > 0 {
		return found, fmt.Errorf("kubernetes secret inventory: %d of %d namespaces could not be read (grant list on secrets there or narrow --inventory-k8s-namespaces): %w", len(failures), len(namespaces), errors.Join(failures...))
	}
	return found, nil
}

// reportPKCS11Inventory inventories the certificate objects on the configured
// token(s). Metadata only, over a read-only session; no private key object is
// searched for and none is read.
func reportPKCS11Inventory(ctx context.Context, a *agent.Agent, ch agent.ChannelClient, o agentOptions) error {
	cfg := agentdiscovery.PKCS11Config{
		ModulePath: o.inventoryPKCS11Module,
		TokenLabel: o.inventoryPKCS11Token,
	}
	if o.inventoryPKCS11PINFile != "" {
		pin, err := os.ReadFile(o.inventoryPKCS11PINFile) // #nosec G304 -- operator-supplied PIN file path, read at their instruction (CWE-22)
		if err != nil {
			return fmt.Errorf("read PKCS#11 PIN file: %w", err)
		}
		// The PIN lives as bytes and is wiped as soon as the read completes
		// (AN-8); it is never turned into a long-lived string here.
		cfg.UserPIN = bytes.TrimSpace(pin)
		defer secret.Wipe(cfg.UserPIN)
	}
	found, err := agentdiscovery.NewPKCS11CertSource(cfg).Discover(ctx)
	if err != nil {
		return err
	}
	return reportFoundInventory(ctx, a, ch, agentdiscovery.SourcePKCS11, found, 30, "pkcs11 token inventory")
}

// reportWindowsStoreInventory inventories the requested Windows certificate
// stores. Metadata only: it reads certificates, never the keys behind them.
//
// A store that cannot be read fails the whole report rather than contributing
// nothing, because a partially-read Windows estate presented as complete is the
// false-clean result epic C1 exists to remove.
func reportWindowsStoreInventory(ctx context.Context, a *agent.Agent, ch agent.ChannelClient, o agentOptions) error {
	location := agentdiscovery.WindowsStoreLocation(o.inventoryWindowsLocation)
	if !agentdiscovery.ValidWindowsStoreLocation(location) {
		return fmt.Errorf("unknown --inventory-windows-location %q (want local-machine or current-user)", o.inventoryWindowsLocation)
	}
	stores := o.inventoryWindowsStores
	if len(stores) == 1 && strings.EqualFold(stores[0], "all") {
		stores = agentdiscovery.WindowsStoreNames()
	}
	var found []agentdiscovery.Found
	for _, store := range stores {
		if !agentdiscovery.ValidWindowsStoreName(store) {
			return fmt.Errorf("unknown Windows certificate store %q (want one of %v, or \"all\")", store, agentdiscovery.WindowsStoreNames())
		}
		got, err := agentdiscovery.NewWindowsCertStoreSource(location, store).Discover(ctx)
		if err != nil {
			return fmt.Errorf("read Windows store %s/%s: %w", location, store, err)
		}
		found = append(found, got...)
	}
	return reportFoundInventory(ctx, a, ch, agentdiscovery.SourceWindowsCert, found, 30, "windows certificate store inventory")
}

// inventoryRescan is what a later scan reads again: the certificate folders and the trust
// stores, which host jobs and people both change while the agent runs. It is nil when the
// agent reads neither.
func inventoryRescan(o agentOptions, a *agent.Agent, ch agent.ChannelClient) func(context.Context) error {
	certificates, trust := len(o.inventoryCertRoots) > 0, hasTrustStoreInventory(o)
	if !certificates && !trust {
		return nil
	}
	return func(ctx context.Context) error {
		var err error
		if certificates {
			err = reportFilesystemInventory(ctx, a, ch, o.inventoryCertRoots)
		}
		if trust {
			err = errors.Join(err, reportTrustStoreInventory(ctx, a, ch, o))
		}
		return err
	}
}

func hasTrustStoreInventory(o agentOptions) bool {
	return len(o.inventoryOSTrustRoots) > 0 ||
		len(o.inventoryJavaTrustStores) > 0 ||
		len(o.inventoryNSSTrustRoots) > 0 ||
		len(o.inventoryBrowserTrustRoots) > 0
}

func reportTrustStoreInventory(ctx context.Context, a *agent.Agent, ch agent.ChannelClient, o agentOptions) error {
	var sources []agentdiscovery.Source
	if len(o.inventoryOSTrustRoots) > 0 {
		sources = append(sources, agentdiscovery.NewOSTrustStoreSource(runtime.GOOS, o.inventoryOSTrustRoots...))
	}
	for _, path := range o.inventoryJavaTrustStores {
		sources = append(sources, agentdiscovery.NewJavaTrustStoreSource(path, o.inventoryJavaTrustStorePassword))
	}
	if len(o.inventoryNSSTrustRoots) > 0 {
		sources = append(sources, agentdiscovery.NewNSSTrustStoreSource("configured", o.inventoryNSSTrustRoots...))
	}
	if len(o.inventoryBrowserTrustRoots) > 0 {
		sources = append(sources, agentdiscovery.NewBrowserTrustStoreSource("configured", "configured", o.inventoryBrowserTrustRoots...))
	}
	if len(sources) == 0 {
		return nil
	}
	sink := agentdiscovery.NewMemorySink()
	rep := agentdiscovery.Discover(ctx, sources, sink)
	for _, err := range rep.Errors {
		fmt.Fprintln(os.Stderr, "trstctl-agent: trust-store discovery warning:", err)
	}
	found := sink.All()
	if len(found) == 0 && len(rep.Errors) > 0 {
		return rep.Errors[0]
	}
	findings := foundInventoryFindings(agentdiscovery.SourceTrustStore, found, 20)
	if len(rep.Errors) > 0 {
		// Some store could not be read: an anchor that is not listed is not proven gone.
		for i := range findings {
			findings[i].Metadata["scan_incomplete"] = "true"
		}
	}
	// An empty report is sent too: it says that the anchors seen before are gone.
	resp, err := a.ReportInventory(ctx, ch, agentdiscovery.SourceTrustStore, findings)
	if len(findings) == 0 && status.Code(err) == codes.InvalidArgument {
		return nil // An older control plane takes no empty report.
	}
	if err != nil {
		return err
	}
	fmt.Printf("trstctl-agent: reported %d trust-store inventory findings (run %s, rejected %d)\n", resp.Recorded, resp.RunID, resp.Rejected)
	return nil
}

func reportPrivateKeyInventory(ctx context.Context, _ *agent.Agent, ch agent.ChannelClient, roots []string) error {
	found, coverage, err := agentdiscovery.NewPrivateKeySource(roots...).Scan(ctx)
	if err != nil {
		return err
	}
	if !coverage.Complete() {
		fmt.Fprintf(os.Stderr, "trstctl-agent: incomplete private-key scan (unparsable files %d, unreadable or oversized entries %d). Check directory access and file sizes, then rescan. Missing files remain unconfirmed.%s\n", coverage.Malformed, coverage.Unreadable, coverage.SkippedText())
	}
	if coverage.Scope == "" {
		return errors.New("no private-key scan roots available")
	}
	// An empty report is sent too: it says that the keys seen before are gone.
	report := &agent.InventoryRequest{SourceKind: agentdiscovery.SourcePrivateKey, Findings: privateKeyInventoryFindings(found),
		FilesystemScope: coverage.Scope, FilesystemIncomplete: !coverage.Complete()}
	resp, err := ch.ReportInventory(ctx, report)
	if status.Code(err) == codes.InvalidArgument && len(report.Findings) > 0 {
		// An older control plane takes a scope from the certificate scan only.
		resp, err = ch.ReportInventory(ctx, &agent.InventoryRequest{SourceKind: report.SourceKind, Findings: report.Findings})
	}
	if err != nil {
		return err
	}
	fmt.Printf("trstctl-agent: reported %d private-key inventory findings (run %s, rejected %d)\n", resp.Recorded, resp.RunID, resp.Rejected)
	return nil
}

func reportFoundInventory(ctx context.Context, a *agent.Agent, ch agent.ChannelClient, sourceKind string, found []agentdiscovery.Found, risk int, label string) error {
	findings := foundInventoryFindings(sourceKind, found, risk)
	if len(findings) == 0 {
		return nil
	}
	resp, err := a.ReportInventory(ctx, ch, sourceKind, findings)
	if err != nil {
		return err
	}
	fmt.Printf("trstctl-agent: reported %d %s findings (run %s, rejected %d)\n", resp.Recorded, label, resp.RunID, resp.Rejected)
	return nil
}

// foundInventoryFindings turns found certificates into inventory findings,
// rating each key and issuer while the bytes are at hand (Part 4): the verdict
// travels as metadata and raises the risk.
func foundInventoryFindings(sourceKind string, found []agentdiscovery.Found, risk int) []agent.InventoryFinding {
	findings := make([]agent.InventoryFinding, 0, len(found))
	findingKind := "x509_certificate"
	if sourceKind == agentdiscovery.SourceTrustStore {
		// A trust anchor is still an X.509 certificate, but the Graph builder must
		// distinguish "this public certificate is installed as trusted" from an
		// ordinary leaf inventory record. The source describes the scan; the kind
		// describes what each resulting record means.
		findingKind = agentdiscovery.SourceTrustStore
	}
	for _, f := range found {
		meta := map[string]string{
			"subject":                   f.Cert.Subject,
			"issuer":                    f.Cert.Issuer,
			"serial":                    f.Cert.SerialNumber,
			"key_algorithm":             f.Cert.KeyAlgorithm,
			"public_key_bits":           strconv.Itoa(f.Cert.PublicKeyBits),
			"not_before":                f.Cert.NotBefore.Format(time.RFC3339),
			"is_ca":                     strconv.FormatBool(f.Cert.IsCA),
			"signature_algorithm":       f.Cert.SignatureAlgorithm,
			"not_after":                 f.Cert.NotAfter.Format(time.RFC3339),
			agentdiscovery.MetadataSPKI: f.Cert.SPKISHA256,
			"subject_key_id":            f.Cert.SubjectKeyID,
			"authority_key_id":          f.Cert.AuthorityKeyID,
		}
		if names := f.Cert.Names(); len(names) > 0 {
			if encoded, err := json.Marshal(names); err == nil {
				meta["sans"] = string(encoded)
			}
		}
		for k, v := range f.Metadata {
			meta[k] = v
		}
		// eMudhra, Part 4: an RSA certificate's public key travels with it, so
		// the control plane can apply the operator's blocklists and find a
		// prime shared with another key in the inventory (batch GCD).
		if rsaKey := keyposture.RSASPKIMetadata(f.Raw); rsaKey != "" {
			meta[keyposture.MetaRSASPKI] = rsaKey
		}
		findingRisk := risk
		if verdict, err := foundVerdict(f); err == nil {
			for k, v := range verdict.StringMetadata() {
				meta[k] = v
			}
			if floor := verdict.RiskFloor(); floor > findingRisk {
				findingRisk = floor
			}
		}
		findings = append(findings, agent.InventoryFinding{
			Kind:        findingKind,
			Ref:         f.Location,
			Provenance:  f.Source + ":" + f.Location,
			Fingerprint: f.Cert.SHA256Fingerprint,
			RiskScore:   findingRisk,
			Metadata:    meta,
		})
	}
	return findings
}

// foundVerdict rates a found certificate with whatever was read beside it.
func foundVerdict(f agentdiscovery.Found) (keyposture.Verdict, error) {
	if len(f.Raw) == 0 {
		return keyposture.Verdict{}, errors.New("no certificate bytes")
	}
	if len(f.Chain) == 0 {
		return keyposture.RateCertificateBytes(f.Raw)
	}
	leaf, err := certinfo.LeafDER(f.Raw)
	if err != nil {
		return keyposture.Verdict{}, err
	}
	return keyposture.RateCertificate(leaf, f.Chain)
}

func privateKeyInventoryFindings(found []agentdiscovery.PrivateKeyFound) []agent.InventoryFinding {
	findings := make([]agent.InventoryFinding, 0, len(found))
	for _, f := range found {
		meta := map[string]string{
			"material_class":        "private-key",
			"key_format":            f.Format,
			"key_algorithm":         string(f.Algorithm),
			"fingerprint_basis":     f.FingerprintBasis,
			"encrypted":             strconv.FormatBool(f.Encrypted),
			"key_bytes_present":     "false",
			"file_mode_restricted":  strconv.FormatBool(f.Restricted),
			"source_classification": f.Source,
		}
		for k, v := range f.Metadata {
			meta[k] = v
		}
		weak := len(f.WeakReasons) > 0
		if weak {
			// Part 4: a weak key is rated weak with the reason, whatever its algorithm.
			meta["key_strength"] = "weak"
			meta["key_weak_reason"] = strings.Join(f.WeakReasons, "; ")
		}
		risk := agentdiscovery.PrivateKeyRisk(weak, f.Encrypted)
		findings = append(findings, agent.InventoryFinding{
			Kind:        agentdiscovery.FindingKindPrivateKey,
			Ref:         f.Location,
			Provenance:  f.Source + ":" + f.Location,
			Fingerprint: f.Fingerprint,
			RiskScore:   risk,
			Metadata:    meta,
		})
	}
	return findings
}

type inventoryReporter interface {
	ReportInventory(context.Context, agent.ChannelClient, string, []agent.InventoryFinding) (*agent.InventoryResponse, error)
}

func hasSSHInventory(cfg sshdiscovery.Config) bool {
	return len(cfg.HostKeyGlobs) > 0 ||
		len(cfg.UserKeyGlobs) > 0 ||
		len(cfg.AuthorizedKeysPaths) > 0 ||
		len(cfg.KnownHostsPaths) > 0 ||
		len(cfg.SSHDConfigPaths) > 0
}

// SSH inventory is independent of heartbeat, renewal, and job claiming. A
// large user-owned glob or slow report must not delay those core loops.
func startSSHInventory(ctx context.Context, reporter inventoryReporter, ch agent.ChannelClient, cfg sshdiscovery.Config) {
	go func() {
		scanCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		if err := reportSSHInventory(scanCtx, reporter, ch, cfg); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "trstctl-agent: SSH inventory report failed:", err)
		}
	}()
}

// reportSSHInventory is the shipped-agent caller for F42. Collection is
// explicitly configured and metadata-only: public key bytes never cross the
// agent channel. The control plane derives the tenant from this connection's
// verified client certificate.
func reportSSHInventory(ctx context.Context, reporter inventoryReporter, ch agent.ChannelClient, cfg sshdiscovery.Config) error {
	found, err := sshdiscovery.New(cfg).Discover(ctx)
	if err != nil {
		return err
	}
	findings := make([]agent.InventoryFinding, 0, len(found))
	for _, f := range found {
		risk := 20
		if f.StandingAccess {
			risk = 70
		}
		if f.Orphaned {
			risk = 90
		}
		findings = append(findings, agent.InventoryFinding{
			Kind:        "ssh_key",
			Ref:         f.Location,
			Provenance:  f.Source + ":" + f.Location + ":" + f.Fingerprint,
			Fingerprint: f.Fingerprint,
			RiskScore:   risk,
			Metadata: map[string]string{
				"source":          f.Source,
				"location":        f.Location,
				"key_type":        f.KeyType,
				"comment":         f.Comment,
				"standing_access": strconv.FormatBool(f.StandingAccess),
				"orphaned":        strconv.FormatBool(f.Orphaned),
				"key_bytes":       "not_collected",
			},
		})
	}
	// A115: each sshd configuration's trust posture (the CAs it trusts for
	// user certificates, its RevokedKeys list, the host certificates it
	// presents, AuthorizedKeysFile) rides the same report.
	postures, err := sshdiscovery.New(cfg).TrustPostureContext(ctx)
	if err != nil {
		return err
	}
	trust, err := sshTrustInventoryFindings(postures)
	if err != nil {
		return err
	}
	findings = append(findings, trust...)
	if len(findings) == 0 {
		return nil
	}
	resp, err := reporter.ReportInventory(ctx, ch, sshdiscovery.SourceKind, findings)
	if err != nil {
		return err
	}
	fmt.Printf("trstctl-agent: reported %d SSH inventory findings (run %s, rejected %d)\n", resp.Recorded, resp.RunID, resp.Rejected)
	return nil
}

// bootstrapTokenForRun reads the one-time token when there is a use for it: the agent has
// no identity yet, or an operator has left it a new token because its certificate has ended
// or is another installation's, which the control plane of caPEM refuses.
func bootstrapTokenForRun(o agentOptions, caPEM []byte) ([]byte, error) {
	if o.keyPath != "" && o.certPath != "" {
		if err := mtls.FinishAgentIdentitySave(o.commonName, o.keyPath, o.certPath); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent: the last renewal cannot be finished:", err)
		}
	}
	if !agentIdentityFilesExist(o) {
		return bootstrapToken(o)
	}
	identity, err := mtls.LoadAgentIdentity(o.commonName, o.keyPath, o.certPath)
	if err != nil {
		return nil, nil // its use names the reason
	}
	defer identity.Destroy()
	ours := identity.IssuedUnder(caPEM)
	if ours && time.Now().Before(identity.NotAfter()) {
		return nil, nil
	}
	token, err := bootstrapToken(o)
	if err == nil {
		return token, nil
	}
	// The file of the first enrollment is gone, as it should be.
	if !ours {
		fmt.Fprintf(os.Stderr, "trstctl-agent: no CA in --ca-bundle issued this agent's certificate, so it comes from another installation and this control plane will refuse it. "+
			"To enroll here, save a new token for %s to the --bootstrap-token-file and restart the agent\n", o.commonName)
	}
	return nil, nil
}

// bootstrapAgent starts the agent with the identity it has saved, or enrolls it. An agent
// whose certificate is of no use any more enrolls again if it was given a token. Otherwise,
// or if that token is refused, it goes on with what it has: the control plane may allow a
// renewal.
func bootstrapAgent(ctx context.Context, o agentOptions, cfg agent.Config, enroller agent.Enroller) (*agent.Agent, error) {
	enrolls := len(cfg.BootstrapToken) > 0
	a := agent.New(cfg, enroller)
	err := a.Bootstrap(ctx)
	if err != nil && enrolls && agentIdentityFilesExist(o) {
		fmt.Fprintln(os.Stderr, "trstctl-agent: enrolling again was refused:", err)
		cfg.BootstrapToken = nil
		a = agent.New(cfg, enroller)
		err = a.Bootstrap(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	if end := a.CertificateNotAfter(); !end.IsZero() && !time.Now().Before(end) {
		fmt.Fprintf(os.Stderr, "trstctl-agent: this agent's certificate ended %s, so the control plane accepts it for nothing but a renewal, and for that only if agent_channel.renew_expired_for allows it. "+
			"To enroll again under the same name (%s), save a new token to the --bootstrap-token-file and restart the agent; its destinations and history stay\n", end.UTC().Format(time.RFC3339), o.commonName)
	}
	return a, nil
}

// enrollmentHTTPClientFromFile verifies the control plane under the bundle in caPEM, which it
// read from path, and under that file again whenever it changes.
func enrollmentHTTPClientFromFile(path string, caPEM []byte) (*http.Client, error) {
	enrollTransport, err := newEnrollTrustTransport(path, caPEM)
	if err != nil {
		return nil, err
	}
	return netsec.ClientFor(enrollTransport, 30*time.Second, nil), nil
}

// enrollmentEnroller keeps the development exception narrow. HTTPS always uses
// the operator-provided CA bundle. Only an explicit HTTP loopback command gets a
// nil client, which makes NewHTTPEnroller install its DNS-rechecking loopback-only
// transport; the flag can never turn a general HTTP client into plaintext egress.
func enrollmentEnroller(o agentOptions, pinnedClient *http.Client) *agent.HTTPEnroller {
	if o.allowInsecureLoopbackEnrollment && strings.HasPrefix(strings.ToLower(strings.TrimSpace(o.enrollURL)), "http://") {
		return agent.NewHTTPEnroller(o.enrollURL, nil, agent.WithLoopbackDevHTTP())
	}
	return agent.NewHTTPEnroller(o.enrollURL, pinnedClient)
}

func agentIdentityFilesExist(o agentOptions) bool {
	if o.keyPath == "" || o.certPath == "" {
		return false
	}
	if _, err := os.Stat(o.keyPath); err != nil {
		return false
	}
	if _, err := os.Stat(o.certPath); err != nil {
		return false
	}
	return true
}

// channelAdapter adapts the transport gRPC client to the agent package's
// ChannelClient interface, translating between the transport wire messages and the
// agent core's message types so the agent library has no hard dependency on the
// transport message structs.
type channelAdapter struct {
	c                *transport.AgentClient
	enrollmentProxy  func() *transport.EnrollmentProxyReport
	pluginIdentity   *mtls.AgentIdentity
	pluginCensus     func() []plugincensus.Entry
	revocationCaches func() []revcacheposture.Entry
	// revocationIssuedAt makes signed evidence strictly newer across immediate
	// reconnects even when the wall clock has only one-second wire precision.
	revocationIssuedAt *atomic.Int64
	// executors reports this binary's own executor census (A62).
	executors func() *transport.ExecutorReport
	// sshKRL is the KRL watcher's newest receipt (A109), signed with this
	// host agent's identity; sshKRLIssuedAt keeps signed receipts strictly
	// newer across reconnects of one process.
	sshKRL         func() *sshkrlreceipt.Receipt
	sshKRLIdentity *mtls.AgentIdentity
	sshKRLIssuedAt *atomic.Int64
	// managedFiles is the watch over the files this host installed.
	managedFiles *relay.ManagedFiles
}

// executorCensus is what THIS binary ships and which enabling flags this
// process was started without, so the console can show the enrolled binary's
// own executor list rather than the server build's. It authorizes nothing.
// hostProfileCensus loads the host exec profile the way the relay loop does
// and reports whether this agent can check a post-quantum certificate that a
// service on the host serves and, when the profile cannot be loaded, the bounded
// reason (B7), so a deploy bound to this host is refused by name instead of waiting
// on a claim the relay will never make. This version reads such a listener itself;
// earlier ones could only do so with tls_probe_openssl in the profile.
func hostProfileCensus(o agentOptions) (checksPostQuantum bool, loadError string, roots []string) {
	if o.hostExecProfile == "" {
		return false, "", nil
	}
	loaded, err := relay.LoadHostProfile(o.hostExecProfile)
	if err != nil {
		reason := err.Error()
		if len(reason) > hostProfileErrorLimit {
			reason = reason[:hostProfileErrorLimit]
		}
		return false, reason, nil
	}
	return true, "", loaded.AllowedRoots
}

const hostProfileErrorLimit = 512

// executorCensus builds the heartbeat self-report. relayCAStatus, when the
// relay runs with --relay-ca-bundle, reports the bundle actually in force
// (A86); nil means no relay bundle is configured.
func executorCensus(o agentOptions, relayCAStatus func() *transport.RelayCABundleReport) *transport.ExecutorReport {
	pinsProbe, profileError, roots := hostProfileCensus(o)
	set := map[string]bool{
		"--access-gateway-listen":         gatewayServing.Load(),
		"--access-gateway-desktop-helper": desktopHelperReady(),
		"--relay-claim":                   o.relayClaim,
		"--adcs-certutil":                 o.adcsCertutil != "",
		"--ssh-trust-fleet":               o.sshTrust.fleet, "--ssh-trust-confirm": o.sshTrust.confirm, "--ssh-trust-ca-key": o.sshTrust.caKeyPath != "", "--ssh-trust-reload-cmd": o.sshTrust.reloadCmd != "", "--ssh-trust-health-cmd": o.sshTrust.healthCmd != "",
		// A profile that cannot be loaded switches the same work off as no profile.
		"--host-exec-profile": o.hostExecProfile != "" && profileError == "",
		// Without the flag the store is beside the agent's key, so nothing is missing.
		"--host-rollback-dir": true,
	}
	report := &transport.ExecutorReport{Version: buildinfo.Version(), Kinds: []transport.ExecutorKind{}, HostTLSProbe: pinsProbe, HostProfileError: profileError, HostRoots: roots}
	if relayCAStatus != nil {
		report.RelayCABundle = relayCAStatus()
	}
	if o.relayClaim {
		// A190-L1: the egress policy the relay's job connections follow,
		// validated when the agent started.
		if egress, err := netsec.ParseRelayEgress(strings.Split(o.relayEgressAllow, ",")); err == nil {
			report.RelayEgress = &transport.RelayEgressReport{Allow: egress.Entries()}
		}
	}
	// Not a job kind: the ability that goes with a host renewal's signing request.
	report.Kinds = append(report.Kinds, transport.ExecutorKind{Kind: transport.ExecutorKindHeldKeyProof})
	for _, kind := range relay.ShippedJobKinds() {
		missing := []string{}
		for _, flag := range kind.Flags {
			if enabled, known := set[flag]; known && !enabled {
				missing = append(missing, flag)
			}
		}
		report.Kinds = append(report.Kinds, transport.ExecutorKind{
			Kind: kind.Kind, Connectors: append([]string(nil), kind.Connectors...), MissingFlags: missing,
		})
	}
	return report
}

func (a channelAdapter) Heartbeat(ctx context.Context, req *agent.HeartbeatRequest) (*agent.HeartbeatResponse, error) {
	wire := &transport.HeartbeatRequest{
		AgentID: req.AgentID, Version: req.Version, Status: req.Status,
		CertSerial: req.CertSerial, Inventory: workloadAPICounters(req.Inventory),
		// A194: this host's clock, for the control plane to compare.
		AgentTimeUnixMilli: time.Now().UnixMilli(),
		WorkloadEntries:    workloadEntriesReport(),
	}
	if a.enrollmentProxy != nil {
		wire.EnrollmentProxy = a.enrollmentProxy()
	}
	if a.executors != nil {
		wire.Executors = a.executors()
	}
	if a.pluginCensus != nil {
		if a.pluginIdentity == nil {
			return nil, errors.New("plugin census signer is not configured")
		}
		report, err := transport.SignedPluginCensus(a.pluginIdentity,
			a.pluginIdentity.TenantID(), a.pluginIdentity.CommonName(),
			a.pluginCensus(), time.Now().UTC().Unix())
		if err != nil {
			return nil, fmt.Errorf("sign relay plugin census: %w", err)
		}
		wire.RelayPlugins = report
	}
	if a.revocationCaches != nil {
		if a.pluginIdentity == nil {
			return nil, errors.New("revocation cache posture signer is not configured")
		}
		issuedAt := time.Now().UTC().Unix()
		if a.revocationIssuedAt != nil {
			issuedAt = nextMonotonicUnix(a.revocationIssuedAt, issuedAt)
		}
		report, err := transport.SignedRevocationCachePosture(a.pluginIdentity,
			a.pluginIdentity.TenantID(), a.pluginIdentity.CommonName(),
			a.revocationCaches(), issuedAt)
		if err != nil {
			return nil, fmt.Errorf("sign revocation cache posture: %w", err)
		}
		wire.RevocationCaches = report
	}
	if a.sshKRL != nil && a.sshKRLIdentity != nil {
		if receipt := a.sshKRL(); receipt != nil {
			issuedAt := nextMonotonicUnix(a.sshKRLIssuedAt, time.Now().UTC().Unix())
			report, err := transport.SignedSSHKRLReceipt(a.sshKRLIdentity,
				a.sshKRLIdentity.TenantID(), a.sshKRLIdentity.CommonName(), *receipt, issuedAt)
			if err != nil {
				// A receipt this process cannot sign is left off; failing the
				// heartbeat would take the host offline over a report.
				fmt.Fprintln(os.Stderr, "trstctl-agent: SSH KRL receipt not reported:", err)
			} else {
				wire.SSHKRL = report
			}
		}
	}
	if a.managedFiles != nil {
		wire.ManagedFiles = a.managedFiles.Report()
	}
	resp, err := a.c.Heartbeat(ctx, wire)
	if err != nil {
		return nil, err
	}
	if a.managedFiles != nil {
		a.managedFiles.Release(resp.ReleaseFiles)
	}
	if applyWorkloadEntries(resp.Workload) {
		resp.NextHeartbeatSeconds = 1
	}
	return &agent.HeartbeatResponse{
		TenantID: resp.TenantID, NextHeartbeatSeconds: resp.NextHeartbeatSeconds, RenewCertificate: resp.RenewCertificate,
		ServerTimeUnixMilli: resp.ServerTimeUnixMilli, ClockSkewWarning: resp.ClockSkewWarning,
	}, nil
}

func nextMonotonicUnix(last *atomic.Int64, now int64) int64 {
	for {
		prior := last.Load()
		next := now
		if next <= prior {
			next = prior + 1
		}
		if last.CompareAndSwap(prior, next) {
			return next
		}
	}
}

func (a channelAdapter) Renew(ctx context.Context, req *agent.RenewRequest) (*agent.RenewResponse, error) {
	resp, err := a.c.Renew(ctx, &transport.RenewRequest{CSRDER: req.CSRDER})
	if err != nil {
		return nil, err
	}
	return &agent.RenewResponse{CertChainPEM: resp.CertChainPEM, NotAfterUnix: resp.NotAfterUnix}, nil
}

func (a channelAdapter) ReportInventory(ctx context.Context, req *agent.InventoryRequest) (*agent.InventoryResponse, error) {
	findings := make([]transport.InventoryFinding, 0, len(req.Findings))
	for _, f := range req.Findings {
		findings = append(findings, transport.InventoryFinding{
			Kind: f.Kind, Ref: f.Ref, Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: f.Metadata,
		})
	}
	resp, err := a.c.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: req.SourceKind, Findings: findings, FilesystemScope: req.FilesystemScope, FilesystemIncomplete: req.FilesystemIncomplete})
	if err != nil {
		return nil, err
	}
	return &agent.InventoryResponse{TenantID: resp.TenantID, RunID: resp.RunID, Recorded: resp.Recorded, Rejected: resp.Rejected}, nil
}

// renewWithBackoff attempts a steady-state channel renewal (a.RenewOverChannel), and on
// failure keeps retrying with full-jitter exponential backoff until it succeeds, the
// budget elapses (so the next regular tick takes over), or ctx is canceled (RESIL-006).
func renewWithBackoff(ctx context.Context, a *agent.Agent, ch agent.ChannelClient, budget time.Duration, rng *rand.Rand) bool {
	deadline := time.Now().Add(budget)
	for attempt := 0; ; attempt++ {
		if err := a.RenewOverChannel(ctx, ch); err == nil {
			fmt.Printf("trstctl-agent: renewed client certificate over the agent channel (serial %s)\n", a.CertificateSerial())
			return true
		} else {
			fmt.Fprintln(os.Stderr, "trstctl-agent: channel renewal failed:", err)
		}
		delay := rotateBackoff(attempt, rng)
		if time.Now().Add(delay).After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
	}
}

// rotateBackoffBase / Max bound the agent's retry schedule on a failed rotation
// (RESIL-006). The delay grows exponentially from the base, is capped at Max, and
// has full jitter applied, so retries are prompt but spread across a fleet.
const (
	rotateBackoffBase = 1 * time.Second
	rotateBackoffMax  = 60 * time.Second
)

const defaultHeartbeatInterval = 30 * time.Second

// managedFilesEvery is how often an agent looks at the files it installed.
const managedFilesEvery = time.Minute

// The relay signs its plugin census in whole Unix seconds. During a rapid
// restart the previous process may already have used this second. Rebuild
// the entire heartbeat once after the clock ticks, before starting inventory.
// The server still rejects replays. All other errors use normal backoff.
func firstHeartbeat(ctx context.Context, send func() (*agent.HeartbeatResponse, error)) (*agent.HeartbeatResponse, error) {
	resp, err := send()
	if !errors.Is(err, transport.ErrStalePluginCensus) {
		return resp, err
	}
	now := time.Now()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(time.Second - time.Duration(now.Nanosecond())):
		return send()
	}
}

// waitingForControlPlane tells a reader of the log that a failed call is not the
// end of the agent: it keeps running, waits for the control plane and asks again.
func waitingForControlPlane(wait time.Duration) string {
	return "the agent waits for the control plane and tries again in " + wait.Round(time.Second).String()
}

func heartbeatRecoveryNotice(failures int) string {
	if failures == 0 {
		return ""
	}
	noun := "attempts"
	if failures == 1 {
		noun = "attempt"
	}
	return fmt.Sprintf("trstctl-agent: heartbeat ok (recovered after %d failed %s)", failures, noun)
}

// inventoryScanTimeout bounds each start-up inventory scan: the agent does not
// heartbeat, renew or claim jobs until its start-up scans return, so one that
// stalls on hostile or huge files must end on its own.
const inventoryScanTimeout = 10 * time.Minute

func inventoryScanContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, inventoryScanTimeout)
}

// rotateBackoff returns the delay before retry attempt n (0-based): an exponential
// backoff base*2^n capped at Max, with full jitter (a uniform value in (0, capped]).
// Full jitter is the AWS-recommended schedule for de-correlating a fleet's retries.
// It never returns a non-positive duration, so a recovering agent cannot spin.
func rotateBackoff(attempt int, rng *rand.Rand) time.Duration {
	d := rotateBackoffBase
	for i := 0; i < attempt && d < rotateBackoffMax; i++ {
		d *= 2
	}
	if d > rotateBackoffMax {
		d = rotateBackoffMax
	}
	// Full jitter in (0, d]: a uniform pick, clamped to at least 1ns so it is strictly
	// positive and the loop always makes progress.
	jittered := time.Duration(rng.Int63n(int64(d))) + 1
	return jittered
}

func heartbeatDelaySeconds(seconds int64, fallback time.Duration, rng *rand.Rand) time.Duration {
	base := fallback
	if base <= 0 {
		base = defaultHeartbeatInterval
	}
	if seconds > 0 {
		base = time.Duration(seconds) * time.Second
	}
	return jitterHeartbeat(base, rng)
}

func jitterHeartbeat(base time.Duration, rng *rand.Rand) time.Duration {
	if base <= time.Nanosecond {
		return time.Nanosecond
	}
	floor := base * transport.HeartbeatJitterFloorPercent / 100
	spread := base - floor
	if spread <= 0 {
		return base
	}
	return floor + time.Duration(rng.Int63n(int64(spread))) + 1
}

func resetTimer(t *time.Timer, d time.Duration) {
	if d <= 0 {
		d = time.Nanosecond
	}
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

// nextRotationDelay decides when the agent next attempts to rotate (epic A5).
//
// The rotate timer used to be the configured interval and nothing else, which
// makes the agent's own expiry a thing it can sleep through. Three ordinary
// situations produce that: --rotate-every set longer than the certificate's
// lifetime, a control-plane outage spanning a whole interval so the one attempt
// in the window fails and the next is a full interval away, and an agent that
// starts late holding a certificate already most of the way through its life.
// In each the agent wakes up after its credential expired and can no longer
// authenticate to renew it — the failure that needs a human on the box, for a
// fleet whose whole point is not needing one.
//
// So the delay is bounded by the credential's REMAINING LIFE as the local clock
// sees it, not by the configured cadence. This is deliberately a local-clock
// decision: an agent that cannot reach the control plane is exactly the agent
// that needs to renew early, and it has no other clock to consult.
//
// Jitter spreads a fleet that enrolled together. Without it ten thousand agents
// installed by the same automation renew in the same second, and the thundering
// herd arrives precisely when the control plane is least able to absorb it —
// during the recovery from the outage that synchronized them.
func nextRotationDelay(rotateEvery time.Duration, notAfter, now time.Time, rng *rand.Rand) time.Duration {
	if rotateEvery <= 0 {
		rotateEvery = 12 * time.Hour
	}
	if notAfter.IsZero() {
		// No credential expiry known — bootstrap, or an identity that carries
		// no NotAfter. Fall back to the configured cadence rather than
		// inventing urgency from an absent value.
		return rotateEvery
	}
	remaining := notAfter.Sub(now)
	if remaining <= 0 {
		// Already expired. Retry promptly; the backoff inside renewWithBackoff
		// is what keeps this from becoming a spin.
		return time.Second
	}
	// Aim to renew with a third of the lifetime left, and take the configured
	// cadence only when it is SOONER.
	//
	// This min() is the whole guarantee, and it is worth being precise about
	// which half carries it: two-thirds-of-remaining is strictly less than
	// remaining, so the next attempt lands before expiry no matter how long the
	// operator set --rotate-every. A first draft also clamped to
	// remaining-remaining/10 "so it never sleeps past expiry"; mutation-testing
	// showed deleting that clamp changed no outcome, because 2/3 is already
	// below 9/10. It was dead code under a comment claiming to be load-bearing,
	// which is worse than no comment.
	//
	// Two thirds through is early enough that a failed attempt has room for
	// several retries before anything is at risk, and late enough not to churn
	// certificates.
	target := remaining * 2 / 3
	if target > rotateEvery {
		target = rotateEvery
	}
	// +/-10% jitter, floored so it never returns zero or negative.
	if rng != nil && target > 0 {
		spread := target / 5
		if spread > 0 {
			target = target - spread/2 + time.Duration(rng.Int63n(int64(spread)))
		}
	}
	if target < time.Second {
		target = time.Second
	}
	return target
}

// windowsFileCustody refuses, on Windows, a file the agent is about to trust
// that other accounts can change, or for a secret, read (N0001). A Windows
// file takes its directory's access list, and the usual state directory sits
// under ProgramData, which ordinary users may read and add to. A missing file
// is left to the read that follows. Unix deployments keep their file modes.
func windowsFileCustody(path string, secretFile bool) error {
	if runtime.GOOS != "windows" || path == "" {
		return nil
	}
	if _, err := os.Lstat(path); err != nil {
		return nil
	}
	check, problem := secretfile.PublicFileTamperSafe, "can be changed by other accounts"
	if secretFile {
		check, problem = secretfile.IsPrivate, "can be read or changed by other accounts"
	}
	safe, err := check(path)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", path, err)
	}
	if !safe {
		return fmt.Errorf("%s %s, or is owned by one; keep it in a directory restricted to Local System and Administrators", path, problem)
	}
	return nil
}
