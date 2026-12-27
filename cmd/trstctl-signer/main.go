// SPDX-License-Identifier: BUSL-1.1

// Command trstctl-signer is the isolated signing service (AN-4).
//
// It is a separate, sacred process: it serves the SignerService over gRPC on a
// Unix domain socket, performs all private-key operations behind that boundary,
// and has no HTTP server, no SQL driver, and no third-party logging. In
// single-node mode the control plane launches it as a child process (see
// internal/signing.StartChild). The design is in docs/design/signing-service.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/kmswrap"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/signing"
)

func main() {
	// The KMS/HSM wrap adapter is this same executable started as a separate
	// child process (see kmswrap.AdapterSubcommand). It runs before any flag,
	// key store, listener or signer hardening is touched: the adapter holds the
	// cloud and HSM client code, the signer process holds the keys, and the two
	// never share a process.
	if code, ok := runKMSWrapAdapter(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr); ok {
		os.Exit(code)
	}
	// The runtime distrust list guards the process default transport too (eMudhra, Part 2).
	netsec.HardenProcessDefaults()
	showVersion := flag.Bool("version", false, "print version information and exit")
	fipsRequired := flag.Bool("fips", false, "require an active Go FIPS 140-3 module before the signer loads or serves keys")
	parentStdin := flag.Bool("parent-stdin", false, "child mode: shut down when the control plane closes its empty stdin pipe")
	socket := flag.String("socket", "", "path to the Unix domain socket to listen on (single-node/sidecar transport)")
	keystore := flag.String("keystore", "", "directory for sealed key persistence; keys survive a restart (R3.2)")
	kekFile := flag.String("kek", "", "path to the key-encryption key file that seals persisted keys (required with --keystore)")
	kmsProvider := flag.String("kms-provider", "", "Enterprise: external KMS/HSM provider for signer keystore DEK wrapping (awskms|gcpkms|azurekv|pkcs11); needs --license. After a license lapses a store already wrapped keeps working")
	kmsKeyRef := flag.String("kms-key-ref", "", "external KMS/HSM key identifier used by the signer keystore wrapper")
	kmsWrapCommand := flag.String("kms-wrap-command", "", "optional absolute path to a custom signer-local KMS/HSM wrapper command; receives wrap|unwrap provider keyRef and DEK bytes on stdin. Empty (the default) runs this executable again as 'trstctl-signer kms-wrap', a separate child process. A path to the retired trstctl-kms-wrap helper is honored while it exists, with a warning")
	kmsTimeout := flag.Duration("kms-timeout", 10*time.Second, "deadline for each external KMS/HSM wrap/unwrap operation")
	rewrapKeystore := flag.Bool("rewrap-keystore", false, "one-shot: move the --keystore directory from the --kek that sealed it onto the --kms-provider/--kms-key-ref/--kms-wrap-command adapter, or onto another KEK file with --rewrap-to-kek, or, with --kms-* and --rewrap-to-kek and no --kek, out of KMS/HSM custody onto a local KEK file (needs no license), keeping the original as a rollback copy, then exit (stop the signer first)")
	rewrapToKEK := flag.String("rewrap-to-kek", "", "with --rewrap-keystore: the KEK file the key store moves to (created 0600 if absent), for giving the signer a KEK the control plane cannot read")
	createDeploymentKEK := flag.String("create-deployment-kek", "", "create this KEK file (random, 0600) when it does not exist, for a control plane that mounts it read-only as its own credential KEK; the signer never seals with it")
	kekMigrateFrom := flag.String("kek-migrate-from", "", "the KEK file an older install sealed the key store under (the deployment KEK the control plane also reads); when the key store is not yet under --kek, the signer re-wraps it onto --kek once before serving and keeps the original as a rollback copy")
	initImportOfferIdentity := flag.Bool("init-import-offer-identity", false, "one-shot: initialize the CA import offer identity in an existing signer keystore and print its fingerprint")
	importOfferFingerprint := flag.Bool("import-offer-fingerprint", false, "one-shot: print the fingerprint of the existing CA import offer identity")
	successorAttestationKey := flag.Bool("pcas-successor-attestation-key", false, "one-shot: create the PCAS successor-attestation key in --keystore if absent, print its public key PEM to stdout and the SHA-256 of its DER to stderr, then exit; pin the PEM on workload agents with --workload-cosign-signer-attestation-key")
	agentTrustProvision := flag.String("agid-provision-trust", "", "one-shot: install an operator-reviewed public AGID trust binding from JSON into the signer-local keystore")
	verdictPEM := flag.String("agid-provision-verdict-pem", "", "one-shot: install the control plane's exported public AGID verdict key (a PEM file, typically a read-only mount of the control plane's public export, or - for standard input) as this signer's reachability trust, under --agid-verdict-key-id; the signer builds and validates the binding itself")
	verdictKeyID := flag.String("agid-verdict-key-id", "", "with --agid-provision-verdict-pem: the verdict key ID to bind (the control plane uses agentid-reach-verdict)")
	verdictWait := flag.Duration("agid-provision-wait", 0, "with --agid-provision-verdict-pem: wait up to this long for the PEM file to appear (a control plane that has not exported it yet); 0 does not wait")
	managedKeysConfig := flag.String("managed-keys-config", "", "Enterprise: path to signer-local managed-key provider JSON (credentials must be file references, never argv/env); needs --license. After a license lapses existing keys keep signing and no new key is made")
	tenantKEKConfig := flag.String("tenant-kek-config", "", "Enterprise, needs --license: path to signer-local tenant KEK custody JSON: the PKCS#11 token and the HSM AES keys that wrap tenant domain KEKs, and the wrapper keys a cloud KMS key wraps through the KMS wrap adapter with an optional cache time limit (credentials must be file references)")
	authSecret := flag.String("auth-secret", "", "path to the signer content-authorization secret (required for dual-control CA handles)")
	tenantApprovers := flag.String("tenant-approvers", "", "signer-local directory of <tenant-id>.pem files, each the ECDSA public keys of that tenant's own sign approver; a CA key sealed to a listed tenant signs only with a fresh approval made by one of them")
	legacyAuditKey := flag.String("legacy-audit-key", "", "signer-local path to a historical audit PKCS#8 PEM; migrated once into the sealed audit-export handle, then deleted")
	offlineInitPolicy := flag.String("offline-init-policy", "", "initialize a separate sealed offline recovery authority from a public policy JSON file")
	offlineCATTL := flag.Duration("offline-ca-ttl", 365*24*time.Hour, "lifetime of a newly initialized offline recovery CA")
	offlineIssueRequest := flag.String("offline-issue-request", "", "signed offline recovery request JSON; runs one-shot without the control plane")
	offlineIssueApprovals := flag.String("offline-issue-approvals", "", "JSON list of independently signed custodian approvals")
	offlineApproveRequest := flag.String("offline-approve-request", "", "request JSON to approve using a custodian key held only by this signer process")
	offlineApproveKey := flag.String("offline-approve-key", "", "0600 PEM private key for --offline-approve-request")
	offlineApproveCustodian := flag.String("offline-approve-custodian", "", "enrolled custodian ID for --offline-approve-request")
	offlinePrepareCRL := flag.String("offline-prepare-crl", "", "comma-separated hexadecimal serials of every emergency certificate to revoke; writes a list request for the custodians (with --offline-prepare-kit)")
	offlineCRLValidity := flag.Duration("offline-crl-valid", 7*24*time.Hour, "how long the list of the recovery CA lasts before a new one is needed")
	offlineCRLRequest := flag.String("offline-crl-request", "", "approved list request JSON; signs the list of the recovery CA (with --offline-issue-approvals)")
	offlineApproveCRLRequest := flag.String("offline-approve-crl-request", "", "list request JSON to approve using a custodian key")
	offlineGenerateCustodian := flag.String("offline-generate-custodian", "", "generate a distinct custodian signing key and public roster entry")
	offlineCustodianPrivateOut := flag.String("offline-custodian-private-out", "", "0600 output path for a new custodian private key")
	offlineCustodianPublicOut := flag.String("offline-custodian-public-out", "", "output path for a new public custodian roster entry")
	offlinePrepareKit := flag.String("offline-prepare-kit", "", "public offline kit JSON used to prepare an exact request")
	offlinePrepareCSR := flag.String("offline-prepare-csr", "", "signed PKCS#10 CSR PEM used in an offline request")
	offlinePrepareRequester := flag.String("offline-prepare-requester", "", "authenticated requester identity included in offline approval evidence")
	offlinePrepareSubject := flag.String("offline-prepare-subject", "", "reviewed subject, which must equal the signed CSR common name")
	offlinePrepareReason := flag.String("offline-prepare-reason", "", "incident reason bound to the offline request")
	offlinePrepareTTL := flag.Duration("offline-prepare-ttl", 10*time.Minute, "requested offline emergency certificate lifetime")
	offlineOutput := flag.String("offline-output", "", "0600 output path for an offline bundle or approval")
	pcasRecoveryMode := flag.String("pcas-recovery-mode", "", "one-shot PCAS recovery ceremony: keygen|statement|roster|replace|approve|assemble")
	pcasRecoveryID := flag.String("pcas-recovery-id", "", "custodian ID for keygen or approve")
	pcasRecoveryKey := flag.String("pcas-recovery-key", "", "owner-only PKCS#8 private key for roster or approve")
	pcasRecoveryPrivateOut := flag.String("pcas-recovery-private-out", "", "new owner-only PKCS#8 private-key output for keygen")
	pcasRecoveryPublicOut := flag.String("pcas-recovery-public-out", "", "new public roster-entry output for keygen")
	pcasRecoveryPolicy := flag.String("pcas-recovery-policy", "", "public exact recovery policy JSON from the tenant readback")
	pcasRecoveryCurrentPolicy := flag.String("pcas-recovery-current-policy", "", "public recovery policy JSON now configured, for replace")
	pcasRecoveryChain := flag.String("pcas-recovery-chain", "", "public current PCAS chain JSON")
	pcasRecoverySuccessor := flag.String("pcas-recovery-successor", "", "public signer-prepared successor JSON")
	pcasRecoveryPinnedRoot := flag.String("pcas-recovery-pinned-root", "", "independently pinned genesis trust-root public entry")
	pcasRecoveryPinnedAttestation := flag.String("pcas-recovery-pinned-attestation", "", "signer recovery attestation key entry copied from the signer host's startup log")
	pcasRecoveryPinnedRecoveryRoots := flag.String("pcas-recovery-pinned-recovery-roots", "", "comma-separated recovery trust-root entries pinned at enrollment; needed when the chain holds a recovery record")
	pcasRecoveryStatement := flag.String("pcas-recovery-statement", "", "public statement JSON for approve or assemble")
	pcasRecoveryRosterSignature := flag.String("pcas-recovery-roster-signature", "", "root-signed roster JSON for assemble")
	pcasRecoveryApprovals := flag.String("pcas-recovery-approvals", "", "JSON array of separately produced custodian approvals")
	pcasRecoveryNonce := flag.String("pcas-recovery-nonce", "", "incident-unique nonce for statement; generated when omitted")
	pcasRecoveryOutput := flag.String("pcas-recovery-output", "", "new owner-only public output for statement, roster, approve or assemble")
	allowInsecureDevNonLinux := flag.Bool("allow-insecure-dev-nonlinux", false, "development-only: allow signer startup on non-Linux where process hardening, UDS peer UID checks, and locked memory are unavailable")

	// Cross-node mTLS transport (AN-4 multi-node mode, SIGNER-005 / design §3,§5.2).
	// When --mtls-listen is set the signer serves the SAME gRPC SignerService over
	// a mutually-authenticated, mutually-pinned TLS 1.3 channel instead of the UDS,
	// so a separately-hosted signer pod is reachable across nodes. It remains AN-4:
	// no HTTP server, no SQL driver — mTLS is only a transport credential.
	mtlsListen := flag.String("mtls-listen", "", "host:port to serve the cross-node mTLS gRPC channel on (e.g. :9443); alternative to --socket")
	mtlsCert := flag.String("mtls-cert", "", "PEM certificate the signer presents on the mTLS channel (required with --mtls-listen)")
	mtlsKey := flag.String("mtls-key", "", "PEM private key for --mtls-cert (required with --mtls-listen)")
	mtlsPeerCA := flag.String("mtls-peer-ca", "", "PEM CA bundle that anchors the control plane's client certificate (required with --mtls-listen)")
	mtlsPeerPin := flag.String("mtls-peer-pin", "", "hex SHA-256 of the control plane client certificate's public key, pinned both ways (required with --mtls-listen)")

	// The tagged Enterprise seam uses the license for managed-key providers.
	// Core family mechanisms, including PCAS succession, attach independently.
	licenseFile := flag.String("license", "", "path to the signed license file for Enterprise managed-key providers (BYOK) and HSM or KMS key custody; PCAS succession is included in core")
	licenseInstallID := flag.String("license-install-id", "", "this installation's ID, as `trstctl license install-id` prints it; a control plane that starts the signer passes it; an evaluation image has one built in")
	licenseEnvironment := flag.String("license-environment", "", "optional: the environment the operator expects (production or non_production); the license slot decides")
	licenseClockFloor := flag.String("license-clock-floor", "", "RFC 3339 time the installation has already recorded seeing; the license clock never reads earlier")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "trstctl-signer: unexpected command or argument; use --help for usage")
		os.Exit(2)
	}

	if *showVersion {
		fmt.Println(buildinfo.String("trstctl-signer"))
		return
	}

	// loadLicense verifies the license the flags name; no --license is Community.
	loadLicense := func() (*license.Manager, error) {
		if *licenseFile == "" {
			return nil, nil
		}
		installID := *licenseInstallID
		if installID == "" {
			installID = license.BuiltinInstallID()
		}
		m, err := loadSignerLicense(*licenseFile, license.DeploymentIdentity{
			ID:          installID,
			Environment: license.Environment(*licenseEnvironment),
		}, license.TrustedKeys())
		if err != nil {
			return nil, err
		}
		if *licenseClockFloor != "" {
			floor, err := time.Parse(time.RFC3339, *licenseClockFloor)
			if err != nil {
				return nil, fmt.Errorf("--license-clock-floor: %w", err)
			}
			m.SetClockFloor(floor)
		}
		return m, nil
	}
	// Keeping the signer's key store under a cloud KMS or HSM key is an
	// Enterprise capability. Every mode that opens the key store that way
	// (serving, the one-shot commands, the offline signer, --rewrap-keystore)
	// is refused here, before any of them runs, unless the license grants it.
	// The one exception is --rewrap-keystore from the KMS/HSM adapter onto a
	// local --rewrap-to-kek: it only moves keys out of Enterprise custody, so
	// it needs no license (an installation that lost or never renewed its
	// license can always take its keys back).
	if (*kmsProvider != "" || *kmsKeyRef != "" || *kmsWrapCommand != "") &&
		!rewrapFromKMSOnly(*rewrapKeystore, *kekFile, *rewrapToKEK, *kmsProvider, *kmsKeyRef) {
		gateLicense, err := loadLicense()
		if err == nil {
			err = requireKeystoreWrapLicense(gateLicense, newExternalCustody(*rewrapKeystore, *keystore))
		} else {
			err = fmt.Errorf("load license: %w", err)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: %v\n", err)
			os.Exit(1)
		}
	}

	offlineMode := *offlineCRLRequest != "" || *offlineApproveCRLRequest != "" || *offlineInitPolicy != "" || *offlineIssueRequest != "" || *offlineApproveRequest != "" || *offlineGenerateCustodian != "" || *offlinePrepareKit != "" || *pcasRecoveryMode != ""
	useMTLS := *mtlsListen != ""
	importOfferMode := *initImportOfferIdentity || *importOfferFingerprint
	if *agentTrustProvision != "" && *verdictPEM != "" {
		fmt.Fprintln(os.Stderr, "trstctl-signer: --agid-provision-trust and --agid-provision-verdict-pem are two ways to run the same one-shot; use one")
		os.Exit(2)
	}
	agentTrustMode := *agentTrustProvision != "" || *verdictPEM != ""
	successorAttestationMode := *successorAttestationKey
	if successorAttestationMode && (offlineMode || importOfferMode || agentTrustMode || *rewrapKeystore || useMTLS || *socket != "") {
		fmt.Fprintln(os.Stderr, "trstctl-signer: --pcas-successor-attestation-key is a one-shot mode and cannot serve a socket or run another ceremony")
		os.Exit(2)
	}
	if agentTrustMode && (offlineMode || importOfferMode || *rewrapKeystore || useMTLS || *socket != "") {
		fmt.Fprintln(os.Stderr, "trstctl-signer: AGID trust provisioning is a one-shot mode and cannot serve a socket or run another ceremony")
		os.Exit(2)
	}
	if importOfferMode && (*initImportOfferIdentity == *importOfferFingerprint || offlineMode || *rewrapKeystore || useMTLS || *socket != "") {
		fmt.Fprintln(os.Stderr, "trstctl-signer: choose one CA import offer identity operation; it cannot run with a listener or another one-shot mode")
		os.Exit(2)
	}
	if *rewrapKeystore && (offlineMode || useMTLS || *socket != "") {
		fmt.Fprintln(os.Stderr, "trstctl-signer: --rewrap-keystore is a one-shot mode: it serves no socket and runs no offline ceremony")
		os.Exit(2)
	}
	if !offlineMode && !*rewrapKeystore && !importOfferMode && !agentTrustMode && !successorAttestationMode && !useMTLS && *socket == "" {
		fmt.Fprintln(os.Stderr, "trstctl-signer: one of --socket (UDS) or --mtls-listen (cross-node mTLS) is required")
		os.Exit(2)
	}
	if useMTLS && *socket != "" {
		// A single listener (AN-4): refuse an ambiguous both-transports invocation
		// rather than silently picking one.
		fmt.Fprintln(os.Stderr, "trstctl-signer: --socket and --mtls-listen are mutually exclusive (the signer has one listener)")
		os.Exit(2)
	}
	if offlineMode && (*socket != "" || useMTLS) {
		fmt.Fprintln(os.Stderr, "trstctl-signer: offline one-shot mode cannot serve a signing socket")
		os.Exit(2)
	}

	// Process-level memory protection before any key touches memory (AN-8).
	if err := signing.Harden(); err != nil {
		if !*allowInsecureDevNonLinux || !errors.Is(err, signing.ErrUnsupportedHardening) {
			fmt.Fprintf(os.Stderr, "trstctl-signer: harden: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "trstctl-signer: WARNING: non-Linux development hardening override active; process hardening, UDS peer UID checks, and locked memory are unavailable\n")
	}
	// The signer is a separate process, so the control plane's startup check
	// cannot prove the module loaded here. Assert this process's module before
	// opening a key store or listening, and always run the boundary KAT.
	if _, err := crypto.PowerOnSelfTest(*fipsRequired || signerFIPSEnvRequired(os.Getenv("TRSTCTL_FIPS"))); err != nil {
		fmt.Fprintf(os.Stderr, "trstctl-signer: crypto power-on self-test: %v\n", err)
		os.Exit(1)
	}
	if agentTrustMode {
		provision := func() error { return runAgentTrustProvision(*agentTrustProvision, *keystore) }
		if *verdictPEM != "" {
			provision = func() error { return runVerdictPEMProvision(*verdictPEM, *verdictKeyID, *keystore, *verdictWait) }
		}
		if err := provision(); err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: AGID trust provisioning: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if successorAttestationMode {
		if err := runSuccessorAttestationKey(*keystore, *kekFile, *kmsProvider, *kmsKeyRef, *kmsWrapCommand, *kmsTimeout, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: PCAS successor attestation key: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if importOfferMode {
		fingerprint, err := runImportOfferIdentity(*initImportOfferIdentity,
			*keystore, *kekFile, *kmsProvider, *kmsKeyRef, *kmsWrapCommand, *kmsTimeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: CA import offer identity: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(fingerprint)
		return
	}
	if *rewrapKeystore {
		if err := runRewrapKeystore(*keystore, *kekFile, *rewrapToKEK, *kmsProvider, *kmsKeyRef, *kmsWrapCommand, *kmsTimeout, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: re-wrap the key store: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if offlineMode {
		if *pcasRecoveryMode != "" {
			if *offlineCRLRequest != "" || *offlineApproveCRLRequest != "" || *offlineInitPolicy != "" || *offlineIssueRequest != "" || *offlineApproveRequest != "" || *offlineGenerateCustodian != "" || *offlinePrepareKit != "" {
				fmt.Fprintln(os.Stderr, "trstctl-signer: PCAS and break-glass one-shot modes are mutually exclusive")
				os.Exit(2)
			}
			if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: *pcasRecoveryMode, ID: *pcasRecoveryID,
				PrivateKey: *pcasRecoveryKey, PrivateOut: *pcasRecoveryPrivateOut, PublicOut: *pcasRecoveryPublicOut,
				PolicyFile: *pcasRecoveryPolicy, CurrentPolicyFile: *pcasRecoveryCurrentPolicy, ChainFile: *pcasRecoveryChain, SuccessorFile: *pcasRecoverySuccessor,
				PinnedRootFile: *pcasRecoveryPinnedRoot, StatementFile: *pcasRecoveryStatement,
				PinnedAttestationFile: *pcasRecoveryPinnedAttestation, PinnedRecoveryRootFiles: *pcasRecoveryPinnedRecoveryRoots,
				RosterSignatureFile: *pcasRecoveryRosterSignature, ApprovalsFile: *pcasRecoveryApprovals,
				Nonce: *pcasRecoveryNonce, Output: *pcasRecoveryOutput}); err != nil {
				fmt.Fprintf(os.Stderr, "trstctl-signer: PCAS recovery ceremony: %v\n", err)
				os.Exit(1)
			}
			return
		}
		if *offlinePrepareKit != "" {
			if *offlineCRLRequest != "" || *offlineApproveCRLRequest != "" || *offlineInitPolicy != "" || *offlineIssueRequest != "" || *offlineApproveRequest != "" || *offlineGenerateCustodian != "" {
				fmt.Fprintln(os.Stderr, "trstctl-signer: choose one offline mode")
				os.Exit(2)
			}
			prepare := func() error {
				if *offlinePrepareCRL != "" {
					return runOfflinePrepareCRL(*offlinePrepareKit, *offlinePrepareCRL, *offlinePrepareRequester,
						*offlinePrepareReason, *offlineCRLValidity, *offlineOutput)
				}
				return runOfflinePrepare(*offlinePrepareKit, *offlinePrepareCSR, *offlinePrepareRequester,
					*offlinePrepareSubject, *offlinePrepareReason, *offlinePrepareTTL, *offlineOutput)
			}
			if err := prepare(); err != nil {
				fmt.Fprintf(os.Stderr, "trstctl-signer: offline preparation: %v\n", err)
				os.Exit(1)
			}
			return
		}
		if err := runOfflineBreakglass(*offlineInitPolicy, *offlineCATTL, *offlineIssueRequest,
			*offlineIssueApprovals, *offlineApproveRequest, *offlineApproveKey,
			*offlineApproveCustodian, *offlineCRLRequest, *offlineApproveCRLRequest, *offlineGenerateCustodian, *offlineCustodianPrivateOut,
			*offlineCustodianPublicOut, *offlineOutput, *keystore, *kekFile,
			*kmsProvider, *kmsKeyRef, *kmsWrapCommand, *kmsTimeout); err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: offline recovery: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *parentStdin {
		// The control plane never sends bytes here. EOF, an unexpected byte
		// or a read error all initiate the normal shutdown and key cleanup.
		go func() {
			var b [1]byte
			_, _ = os.Stdin.Read(b[:])
			stop()
		}()
	}

	// Verify any supplied license before the Enterprise managed-key attach seam.
	// An absent license leaves those providers unavailable; core families still attach.
	lic, err := loadLicense()
	if err != nil {
		fmt.Fprintf(os.Stderr, "trstctl-signer: load license: %v\n", err)
		os.Exit(1)
	}

	var opts []signing.ServerOption
	if *authSecret != "" {
		authz, err := signing.LoadOrCreateAuthorizer(*authSecret)
		if err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: load sign authorizer: %v\n", err)
			os.Exit(1)
		}
		defer authz.Destroy()
		opts = append(opts, signing.WithAuthorizer(authz))
	}
	if *tenantApprovers != "" {
		approvers, err := signing.LoadTenantApprovers(*tenantApprovers)
		if err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: %v\n", err)
			os.Exit(1)
		}
		opts = append(opts, signing.WithTenantApprovers(approvers))
	}
	managedOpts, err := appendManagedKeyOptions(opts, lic, *managedKeysConfig, *keystore)
	if err != nil {
		fmt.Fprintf(os.Stderr, "trstctl-signer: configure managed-key provider: %v\n", err)
		os.Exit(1)
	}
	opts = managedOpts
	opts, closeTenantKEK, err := appendTenantKEKOptions(opts, lic, *tenantKEKConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "trstctl-signer: configure tenant KEK custody: %v\n", err)
		os.Exit(1)
	}
	// Shutdown wipes cached KMS wrapper keys (OD-10) and ends the HSM session.
	defer closeTenantKEK()
	// With a key store, persist keys sealed at rest so a restart preserves the
	// issuing CA instead of silently rotating it (R3.2). Without one, keys are
	// in-memory only.
	var srv *signing.Server
	var wrapper seal.KeyWrapper
	cleanup := func() {}
	if *keystore != "" {
		var err error
		if _, err := migrateKeystoreKEK(*keystore, *kekFile, *kekMigrateFrom, time.Now(), os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: %v\n", err)
			os.Exit(1)
		}
		// After the migration check, so a missing old KEK is never mistaken
		// for one that sealed the key store.
		if err := ensureDeploymentKEK(*createDeploymentKEK, *kekFile); err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: %v\n", err)
			os.Exit(1)
		}
		wrapper, cleanup, err = signerKeystoreWrapper(*kekFile, *kmsProvider, *kmsKeyRef, *kmsWrapCommand, *kmsTimeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: configure key store wrapper: %v\n", err)
			os.Exit(1)
		}
	}
	defer cleanup()
	keystoreCustody = describeKeystoreCustody(*kekFile, *kmsProvider, *kmsKeyRef)
	opts = appendFamilyOptions(opts, *keystore, wrapper)
	if *keystore != "" {
		var err error
		srv, err = signing.NewPersistentServer(signing.NewKeyStore(*keystore, wrapper), opts...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: open key store: %v\n", explainKeystoreCustody(err))
			os.Exit(1)
		}
	} else {
		srv = signing.NewServer(opts...)
	}
	if *legacyAuditKey != "" {
		if _, err := srv.MigrateLegacySigningKeyFile(*legacyAuditKey, "audit-export", []signing.KeyPurpose{signing.PurposeAuditEvidence}); err != nil {
			fmt.Fprintf(os.Stderr, "trstctl-signer: migrate legacy audit key: %v\n", err)
			os.Exit(1)
		}
	}

	var serveErr error
	serveOpts := signing.ServeOptions{AllowInsecureDevNonLinux: *allowInsecureDevNonLinux}
	if useMTLS {
		serveErr = signing.ServeServerMTLS(ctx, *mtlsListen, srv, mtls.SignerPeerConfig{
			CertFile:   *mtlsCert,
			KeyFile:    *mtlsKey,
			PeerCAFile: *mtlsPeerCA,
			PeerPinHex: *mtlsPeerPin,
		}, serveOpts)
	} else {
		serveErr = signing.ServeServerWithOptions(ctx, *socket, srv, serveOpts)
	}
	if serveErr != nil {
		closeTenantKEK()
		fmt.Fprintf(os.Stderr, "trstctl-signer: %v\n", serveErr)
		os.Exit(1)
	}
}

// newExternalCustody reports whether a run under --kms-* would newly put a key
// store under a KMS or HSM key: a --rewrap-keystore onto it, or a key store
// that holds nothing yet. A store that cannot be read counts as existing, so
// the run goes on to report why.
func newExternalCustody(rewrap bool, keystore string) bool {
	if rewrap {
		return true
	}
	if keystore == "" {
		return false
	}
	holds, err := keystoreHoldsFiles(keystore)
	return err == nil && !holds
}

func signerFIPSEnvRequired(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func loadSignerLicense(path string, identity license.DeploymentIdentity, trustedPubPEMs [][]byte) (*license.Manager, error) {
	return license.LoadForDeployment(path, trustedPubPEMs, identity)
}

// probeKeystoreWrapper wraps and unwraps a random value through the external
// KMS/HSM adapter before the signer serves. The key store reports any unwrap
// failure as one generic seal error, so without the probe a missing, disabled
// or unreachable key surfaces only at the first key load, without the
// adapter's reason; with it, startup stops with that reason.
func probeKeystoreWrapper(w seal.KeyWrapper) error {
	probe, err := crypto.RandomBytes(32)
	if err != nil {
		return err
	}
	defer secret.Wipe(probe)
	wrapped, err := w.WrapDEK(probe)
	if err != nil {
		return fmt.Errorf("external KMS custody probe: %w", err)
	}
	opened, err := w.UnwrapDEK(wrapped)
	if err != nil {
		return fmt.Errorf("external KMS custody probe: %w", err)
	}
	defer secret.Wipe(opened)
	if !crypto.ConstantTimeEqual(opened, probe) {
		return errors.New("external KMS custody probe: the adapter unwrapped a different value than it wrapped")
	}
	return nil
}

func signerKeystoreWrapper(kekFile, provider, keyRef, wrapCommand string, timeout time.Duration) (seal.KeyWrapper, func(), error) {
	external := provider != "" || keyRef != "" || wrapCommand != ""
	if external {
		if kekFile != "" {
			return nil, func() {}, fmt.Errorf("--kek and --kms-* are mutually exclusive for signer key-store custody")
		}
		wrapper, err := externalSignerKeystoreWrapper(provider, keyRef, wrapCommand, timeout)
		if err != nil {
			return nil, func() {}, err
		}
		if err := probeKeystoreWrapper(wrapper); err != nil {
			return nil, func() {}, err
		}
		return wrapper, func() {}, nil
	}
	if kekFile == "" {
		return nil, func() {}, fmt.Errorf("--kek or --kms-provider/--kms-key-ref/--kms-wrap-command is required with --keystore")
	}
	wrapper, err := kek.LoadOrCreate(kekFile)
	if err != nil {
		return nil, func() {}, fmt.Errorf("load KEK: %w", err)
	}
	return wrapper, wrapper.Destroy, nil
}

func externalSignerKeystoreWrapper(provider, keyRef, wrapCommand string, timeout time.Duration) (seal.KeyWrapper, error) {
	return kmswrap.NewExternalKMSWrapper(kmswrap.ExternalKMSConfig{
		Provider: provider, KeyRef: keyRef, WrapCommand: wrapCommand, SelfAdapter: true, Timeout: timeout,
	})
}

// keystoreCustody names the key the signer's key store is configured to open
// under, for startup errors.
var keystoreCustody string

func describeKeystoreCustody(kekFile, provider, keyRef string) string {
	if strings.TrimSpace(provider) != "" {
		return provider + " key " + keyRef
	}
	if strings.TrimSpace(kekFile) != "" {
		return "the KEK file " + kekFile
	}
	return "the configured key"
}

// explainKeystoreCustody turns a sealed object that does not open into what
// to check: the key store was sealed under another key than the configured
// custody (a different HSM token or key label, KMS key, or KEK file).
func explainKeystoreCustody(err error) error {
	if !errors.Is(err, seal.ErrDecrypt) {
		return err
	}
	return fmt.Errorf("%w: the key store was sealed under a different key than %s; start the signer with the key it was sealed under, or move the key store with --rewrap-keystore", err, keystoreCustody)
}
