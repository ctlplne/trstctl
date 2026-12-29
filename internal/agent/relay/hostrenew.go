// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
)

// Host-generated renewal: the key is born here and dies here (epic B2).
//
// Every other job kind in this package RECEIVES material. This one MAKES it,
// and that inversion is the entire epic: a private key generated on the machine
// that will serve it never crosses the network, never rests in an outbox row,
// and never enters the tenant's append-only event log — because it never exists
// anywhere the control plane can see.
//
// What travels up is a CSR. What comes back is a certificate. Neither can carry
// a private key, so the property does not depend on anyone remembering to keep
// it: there is no field to put a key in.
//
// The failure discipline is the same one D1 and D2 established. This code does
// three things in order — generate, get signed, install — and each has its own
// failure that must be reported as itself. A renewal that got a certificate and
// could not install it is a very different situation from one that never got a
// certificate, and collapsing them into "failed" sends an operator to the wrong
// machine.

// KindEndpointRenew is the host-generated renewal kind (epic B2).
const KindEndpointRenew = "endpoint.renew"

// CSRSigner is the control-plane call that turns a locally generated CSR into a
// certificate.
//
// It is a SEPARATE interface from Channel rather than another method on it. A
// relay that cannot generate host keys — a network relay driving an appliance —
// has no use for this call and should not be made to implement it to satisfy a
// compiler. A channel that does not implement it simply cannot take renewal
// work, and says so, which is exactly the right behavior for a build that
// predates the RPC.
type CSRSigner interface {
	SignJobCSR(ctx context.Context, jobID int64, attempt int, csrDER []byte) (certPEM, chainPEM []byte, fingerprint string, err error)
}

// runHostRenew generates a key, gets a certificate for it, installs both, and
// verifies the result.
func runHostRenew(ctx context.Context, ch Channel, client *http.Client, profile connector.LocalOpsConfig, hostRollback *HostRollbackStore, job Job) bool {
	var intent DeployIntent
	if err := decodeIntent(job.Payload, &intent); err != nil {
		report(ctx, ch, job, OutcomeFailed, "job payload is not a renewal intent")
		return false
	}
	if intent.Rollout != nil && (intent.PQCRunID != "" || intent.ReprotectJobID != "" || hostRollback == nil) {
		report(ctx, ch, job, OutcomeFailed, "this renewal cannot run as a step of an ordered rollout on this agent")
		return false
	}
	if intent.Rollout != nil && len(intent.Rollout.Recipients) > 0 && intent.KeyCustody != "" {
		report(ctx, ch, job, OutcomeFailed, "the certificate's rules require a private key that cannot leave this host's TPM, so no copy is made. "+
			"Use a key made for this purpose under rules that do not require the TPM, or leave this site uninspected")
		return false
	}
	if intent.NeedsApplianceHSM || custody.TargetGeneratesKeyOnAppliance(intent.Connector, intent.TargetConfig) {
		if intent.Rollout != nil && len(intent.Rollout.Recipients) > 0 {
			report(ctx, ch, job, OutcomeFailed, "the appliance makes this key and does not give it out, so no copy can be made. "+
				"Make the key on an agent instead (turn off key generation on the appliance for this destination), or leave this site uninspected")
			return false
		}
		// A122: the appliance generates the key; this relay only asks for it.
		return runApplianceRenew(ctx, ch, client, job, intent)
	}
	if intent.ReprotectJobID != "" || intent.ReprotectPredecessorFingerprint != "" ||
		intent.ReprotectPredecessorSPKISHA256 != "" || intent.ReprotectTTLSeconds != 0 {
		return runHostReprotect(ctx, ch, client, profile, hostRollback, job, intent)
	}

	signer, ok := ch.(CSRSigner)
	if !ok {
		// Refused before generating anything. A key generated for a certificate
		// that can never be requested is pure liability: material on disk-adjacent
		// memory with no purpose and no consumer.
		report(ctx, ch, job, OutcomeFailed,
			"this agent build cannot request signing for a locally generated key")
		return false
	}
	custodyReporter, ok := ch.(CustodyReceiptChannel)
	if !ok {
		report(ctx, ch, job, OutcomeFailed,
			"this agent build cannot sign certificate custody receipts")
		return false
	}
	var hostRenewReporter HostRenewReceiptChannel
	if hostRollback != nil && intent.PQCRunID == "" {
		hostRenewReporter, ok = ch.(HostRenewReceiptChannel)
		if !ok {
			report(ctx, ch, job, OutcomeFailed,
				"this agent build cannot recover an acknowledged host issuance report")
			return false
		}
	}
	if !ExecutesOnHost(intent.Connector) && (intent.Rollout == nil || !Executes(intent.Connector)) {
		// B2 is host-only by construction, but for an ordered rollout in which
		// no server has an agent: there the relay that reaches the load
		// balancer makes the key. A relay generating a key for an
		// appliance it merely reaches would rebuild the custody hop this epic
		// removes, with one more machine in the chain rather than one fewer.
		report(ctx, ch, job, OutcomeFailed,
			"host-generated renewal requires a host-executable connector")
		return false
	}
	if RequiresHostExecProfile(intent.Connector) && len(profile.AllowedRoots) == 0 {
		report(ctx, ch, job, OutcomeFailed,
			transport.HostRenewNoExecProfileDetail)
		return false
	}
	if intent.Connector == KubernetesSecretConnector {
		// The operator's namespace allowlist is checked before a key exists.
		if _, _, err := kubernetesSecretTarget(profile, intent); err != nil {
			report(ctx, ch, job, OutcomeFailed, strings.TrimPrefix(err.Error(), "relay: "))
			return false
		}
	}
	// The agent reads a listener that serves an ML-DSA certificate itself. A composite one
	// it cannot check: require the operator-pinned native probe before taking custody of the
	// predecessor or changing the listener; otherwise a real successful deploy is reported as
	// failed and the original files may already have been replaced.
	if (intent.PQCRunID != "" || intent.VerifyAddress != "") && profile.TLSProbeOpenSSL == "" &&
		crypto.IsComposite(crypto.Algorithm(strings.TrimSpace(intent.SubjectKeyAlgorithm))) {
		report(ctx, ch, job, OutcomeFailed, transport.RenewRefusedNoPQCProbe)
		return false
	}

	names := renewalSubjectNames(intent)
	if len(names) == 0 {
		report(ctx, ch, job, OutcomeFailed, "renewal intent names no subject to certify")
		return false
	}
	// TPM-O1: a profile that requires a TPM-held key is refused here, before
	// any key exists, when this host cannot provide one.
	if intent.KeyCustody != "" {
		if refusal := tpmHostKeyRefusal(ch, profile, intent); refusal != "" {
			report(ctx, ch, job, OutcomeFailed, refusal)
			return false
		}
	}
	var hostTPM *hostKeyTPM
	defer func() { hostTPM.Close() }()
	openTPM := func() bool {
		if hostTPM != nil {
			return true
		}
		opened, err := openHostKeyTPM(*profile.HostKeyTPM)
		if err != nil {
			log.Printf("trstctl-agent: job %d attempt %d: host key TPM: %v", job.JobID, job.Attempt, err)
			report(ctx, ch, job, OutcomeFailed, "this host's TPM could not be opened for the renewal key")
			return false
		}
		hostTPM = opened
		return true
	}
	var claim *hostRenewClaim
	if maintainer, ok := ch.(JobLeaseMaintainer); ok {
		var err error
		claim, err = maintainHostRenewClaim(ctx, maintainer, job)
		if err != nil {
			report(ctx, ch, job, OutcomeFailed, "the host renewal job claim could not be maintained")
			return false
		}
		defer claim.stop()
		ctx = claim.ctx
	}
	management, destroyManagement, err := redeemHostManagement(ctx, ch, job, intent.CredentialRefs)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "host management credentials were not available for this attempt")
		return false
	}
	defer destroyManagement()
	if intent.Connector == "java-keystore" {
		// Prove the password format and local reload authority before minting
		// another certificate. A changed host profile must fail before signing.
		if err := preflightJavaRenewal(profile, intent, management); err != nil {
			report(ctx, ch, job, OutcomeFailed, "Java keystore preparation failed before signing: "+err.Error())
			return false
		}
	}
	if err := adoptPQCPredecessor(ctx, profile, hostRollback, intent); err != nil {
		report(ctx, ch, job, OutcomeFailed, "PQC predecessor cannot be retained before issuance: "+err.Error())
		return false
	}

	var csrDER, certPEM, chainPEM []byte
	var fingerprint string
	// External CAs may keep an order pending across outbox backoffs. Release a
	// pending answer to the durable job so its next attempt uses the same
	// retained key. Keep the claim during this pass, including its report.
	retry := csrRetryPolicy{maintained: claim != nil, admissionOnly: intent.IssuingAuthoritySource == "external"}
	var keyBuf *secret.Buffer
	var pending *hostPQCPending
	var ordinaryPending *hostRenewPending
	ordinaryBinding := crypto.SHA256Hex(job.Payload)
	if intent.PQCRunID != "" {
		pending, err = hostRollback.LoadPQCPending(intent.Connector, intent.TargetID, intent.PQCRunID, intent.PQCAssetID)
		if err != nil {
			report(ctx, ch, job, OutcomeFailed, "PQC pending key could not be recovered")
			return false
		}
		defer wipePQCPending(pending)
	} else if hostRollback != nil {
		// A36 heal: a job the control plane ended may have left its key in the
		// target's slot; this job says it has ended, so wipe that key rather
		// than refuse this renewal as another job's.
		if len(intent.EndedJobIDs) > 0 {
			if _, err := hostRollback.ReleaseEndedHostRenewPending(intent.Connector, intent.TargetID, intent.EndedJobIDs, job.JobID); err != nil {
				report(ctx, ch, job, OutcomeFailed, "the ended job's pending host key could not be released")
				return false
			}
		}
		// A job of an identity that left service (revoked or retired) may have
		// left a signed key that nothing will install; free the slot for this one.
		if len(intent.RetiredJobIDs) > 0 {
			if _, err := hostRollback.ReleaseRetiredHostRenewPending(intent.Connector, intent.TargetID, intent.RetiredJobIDs, job.JobID); err != nil {
				report(ctx, ch, job, OutcomeFailed, "the retired job's pending host key could not be released")
				return false
			}
		}
		// A record that no job can use must not refuse this one, whatever the
		// control plane could or could not name. It is kept, set aside, and said so.
		setAside, err := hostRollback.SetAsideHostRenewPending(intent.Connector, intent.TargetID, job.JobID, time.Now())
		if err != nil {
			report(ctx, ch, job, OutcomeFailed, transport.HostRenewSlotBusyDetail)
			return false
		}
		if setAside != nil {
			log.Printf("trstctl-agent: job %d attempt %d: the pending host key of another job for target %s cannot be used (%s). It is kept, set aside, at %s; this job makes a new key",
				job.JobID, job.Attempt, intent.TargetID, setAside.Reason, setAside.Path)
		}
		if err := hostRollback.PruneSetAsideHostRenewPending(time.Now()); err != nil {
			log.Printf("trstctl-agent: job %d attempt %d: old set-aside host keys could not be removed: %v", job.JobID, job.Attempt, err)
		}
		ordinaryPending, err = hostRollback.LoadHostRenewPending(intent.Connector, intent.TargetID, job.JobID, ordinaryBinding)
		if err != nil {
			report(ctx, ch, job, OutcomeFailed, transport.HostRenewSlotBusyDetail)
			return false
		}
		defer wipeHostRenewPending(ordinaryPending)
	}
	// A certificate signed for this job was proven when it was signed, and may be installed
	// by now. Otherwise the proof is tried before a key is made for a request that would fail.
	proofNeeded := intent.HeldKey != nil && (pending == nil || len(pending.CertPEM) == 0) &&
		(ordinaryPending == nil || len(ordinaryPending.CertPEM) == 0)
	prover, canSendProof := ch.(HeldKeyCSRSigner)
	if proofNeeded {
		if !canSendProof {
			report(ctx, ch, job, OutcomeFailed, transport.HostHeldKeyUnsupportedDetail)
			return false
		}
		if _, refusal := heldKeyProof(profile, intent, job.JobID, job.Attempt, nil); refusal != "" {
			report(ctx, ch, job, OutcomeFailed, refusal)
			return false
		}
	}
	// Who receives a copy, and whether this host allows it, is settled before a
	// key exists. A held request was sent with its copies before.
	var recipients []keyCopyRecipient
	held := ordinaryPending != nil && ordinaryPending.Held
	if intent.Rollout != nil && len(intent.Rollout.Recipients) > 0 && !held && (ordinaryPending == nil || len(ordinaryPending.CertPEM) == 0) {
		var refusal string
		if recipients, refusal = keyCopyRecipients(ch, profile, hostRollback, intent); refusal != "" {
			report(ctx, ch, job, OutcomeFailed, refusal)
			return false
		}
	}
	// Without a kept key this claim makes a new one, also when the job was claimed before:
	// that claim may have ended before it had a key. Whether it got as far as a signature is
	// recorded at the control plane, which then refuses this request.
	reclaimedWithoutKey := hostRollback != nil && intent.PQCRunID == "" && ordinaryPending == nil && job.Attempt > 1
	if pending != nil {
		csrDER, certPEM, chainPEM, fingerprint = pending.CSRDER, pending.CertPEM, pending.ChainPEM, pending.Fingerprint
		keyBuf, err = secret.NewFrom(pending.KeyPEM)
	} else if ordinaryPending != nil {
		csrDER, certPEM, chainPEM, fingerprint = ordinaryPending.CSRDER, ordinaryPending.CertPEM, ordinaryPending.ChainPEM, ordinaryPending.Fingerprint
		keyBuf, err = secret.NewFrom(ordinaryPending.KeyPEM)
	} else {
		var key *hostRenewSubjectKey
		var keyErr error
		if intent.KeyCustody == HostKeyCustodyTPM {
			if !openTPM() {
				return false
			}
			key, keyErr = generateTPMHostRenewSubjectKey(hostTPM, intent)
		} else {
			key, keyErr = generateHostRenewSubjectKey(intent)
		}
		if keyErr != nil {
			if intent.KeyCustody == HostKeyCustodyTPM {
				log.Printf("trstctl-agent: job %d attempt %d: host key TPM: %v", job.JobID, job.Attempt, keyErr)
				report(ctx, ch, job, OutcomeFailed, "this host's TPM could not create the renewal key")
				return false
			}
			report(ctx, ch, job, OutcomeFailed, "a subject key could not be generated on this host")
			return false
		}
		defer key.Destroy()
		csrDER = key.CSRDER
		// Move the exported PEM into locked memory before recording the pending
		// job. The encrypted host ledger is the only durable copy of this key.
		exported, exportErr := key.PrivateKeyPEM()
		if exportErr != nil {
			report(ctx, ch, job, OutcomeFailed, "the generated key could not be exported for installation")
			return false
		}
		keyBuf, err = secret.NewFrom(exported)
		secret.Wipe(exported)
		if err == nil && intent.PQCRunID != "" {
			err = hostRollback.RecordPQCKey(intent.Connector, intent.TargetID, intent.PQCRunID, intent.PQCAssetID, csrDER, keyBuf.Bytes())
		} else if err == nil && hostRollback != nil {
			err = hostRollback.RecordHostRenewKey(intent.Connector, intent.TargetID, job.JobID, ordinaryBinding, csrDER, keyBuf.Bytes())
		}
	}
	if err != nil {
		if keyBuf != nil {
			keyBuf.Destroy()
		}
		report(ctx, ch, job, OutcomeFailed, "host subject key could not be locked and retained")
		return false
	}
	defer keyBuf.Destroy()
	if intent.Rollout != nil && !held {
		if err := hostRollback.MarkHostRenewRollout(intent.Connector, intent.TargetID, job.JobID, ordinaryBinding, intent.Rollout.Ref.RunID, false); err != nil {
			report(ctx, ch, job, OutcomeFailed, "host subject key could not be locked and retained")
			return false
		}
	}
	var made []copyMade
	if ordinaryPending != nil {
		made = ordinaryPending.Copies
	}
	attested, _ := ch.(AttestedCSRSigner)
	if proofNeeded && len(certPEM) == 0 {
		proof, refusal := heldKeyProof(profile, intent, job.JobID, job.Attempt, csrDER)
		if refusal != "" {
			report(ctx, ch, job, OutcomeFailed, refusal)
			return false
		}
		signer, attested = provingSigner{prover, proof}, provingSigner{prover, proof}
	}
	if len(certPEM) == 0 && len(recipients) > 0 {
		copies, err := sealKeyCopies(recipients, csrDER, keyBuf.Bytes())
		if err != nil {
			report(ctx, ch, job, OutcomeFailed, "the copies of the new private key could not be sealed")
			return false
		}
		sending := keyCopySigner{signer: ch.(KeyCopyCSRSigner), copies: copies}
		if proving, ok := signer.(provingSigner); ok {
			sending.proof = &proving.proof
		}
		signer = sending
		for _, one := range copiesMade(recipients) {
			if !slices.Contains(made, one) {
				made = append(made, one)
			}
		}
		if err := hostRollback.markHostRenewCopies(intent.Connector, intent.TargetID, job.JobID, ordinaryBinding, made); err != nil {
			report(ctx, ch, job, OutcomeFailed, "host subject key could not be locked and retained")
			return false
		}
		logKeyCopies(job, recipients)
	}
	if len(certPEM) == 0 && intent.KeyCustody == HostKeyCustodyTPM {
		// The TPM proves the key under its attestation key, over this job's
		// binding; a reclaimed job's retained key file is certified again.
		if !openTPM() {
			return false
		}
		attestation, attestErr := hostTPM.attest(job.JobID, keyBuf.Bytes(), csrDER)
		if attestErr != nil {
			log.Printf("trstctl-agent: job %d attempt %d: host key TPM attestation: %v", job.JobID, job.Attempt, attestErr)
			report(ctx, ch, job, OutcomeFailed, "this host's TPM could not attest the renewal key")
			return false
		}
		certPEM, chainPEM, fingerprint, err = signHostCSRWithKeyAttestation(ctx, attested, job, csrDER, attestation, retry)
		if err == nil && hostRollback != nil {
			err = hostRollback.RecordHostRenewCertificate(intent.Connector, intent.TargetID, job.JobID, ordinaryBinding, certPEM, chainPEM, fingerprint)
		}
	} else if len(certPEM) == 0 {
		certPEM, chainPEM, fingerprint, err = signHostCSR(ctx, signer, job, csrDER, retry)
		if err == nil && intent.PQCRunID != "" {
			err = hostRollback.RecordPQCCertificate(intent.Connector, intent.TargetID, intent.PQCRunID, intent.PQCAssetID, certPEM, chainPEM, fingerprint)
		} else if err == nil && hostRollback != nil {
			err = hostRollback.RecordHostRenewCertificate(intent.Connector, intent.TargetID, job.JobID, ordinaryBinding, certPEM, chainPEM, fingerprint)
		}
	}
	if err != nil && intent.Rollout != nil && transport.RolloutHeld(err) {
		// Signed and waiting for its turn: key and request stay, and nothing is
		// reported. The control plane has taken the job back and offers it again.
		if err := hostRollback.MarkHostRenewRollout(intent.Connector, intent.TargetID, job.JobID, ordinaryBinding, intent.Rollout.Ref.RunID, true); err != nil {
			log.Printf("trstctl-agent: job %d: the pending key could not be marked as waiting: %v", job.JobID, err)
		}
		log.Printf("trstctl-agent: job %d: the certificate waits until its rollout reaches the switch", job.JobID)
		return false
	}
	if err != nil {
		if transport.IsHeldKeyRefused(err) {
			report(ctx, ch, job, OutcomeFailed, transport.HostHeldKeyRefusedDetail)
			return false
		}
		if transport.IsCSRValidityRefusal(err) {
			report(ctx, ch, job, OutcomeFailed, transport.CSRValidityRefusalDetail)
			return false
		}
		if reclaimedWithoutKey && transport.IsJobSignedOtherRequest(err) {
			// The key of the signed request is gone, with this host's folder or its disk.
			// The new key has no use either, so the next job finds the target's slot free.
			if _, releaseErr := hostRollback.ReleaseEndedHostRenewPending(intent.Connector, intent.TargetID, []int64{job.JobID}, 0); releaseErr != nil {
				log.Printf("trstctl-agent: job %d attempt %d: the unused key could not be removed: %v", job.JobID, job.Attempt, releaseErr)
			}
			report(ctx, ch, job, OutcomeFailed, transport.HostRenewNoRetainedKeyDetail)
			return false
		}
		// The control plane holds the reason — a name outside the binding, a
		// profile refusal, a lapsed lease — and has already recorded it.
		// Guessing here would put a second, less accurate account into the
		// tenant's history alongside the accurate one.
		report(ctx, ch, job, OutcomeFailed, "the control plane did not sign this host's request")
		return false
	}
	if len(certPEM) == 0 {
		report(ctx, ch, job, OutcomeFailed, "signing returned no certificate")
		return false
	}
	// A job resumed after a long outage can hold a certificate that has expired
	// in the meantime. Installing it would replace a listener's certificate with
	// one every client refuses, so the job ends and the next renewal starts with
	// its own key and certificate.
	if notAfter, expired := expiredCertificate(certPEM, time.Now()); expired {
		log.Printf("trstctl-agent: job %d attempt %d: the certificate signed for it expired at %s and was not installed (this host's clock reads %s)",
			job.JobID, job.Attempt, notAfter.Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339))
		report(ctx, ch, job, OutcomeFailed, transport.HostRenewCertificateExpiredDetail)
		return false
	}
	if len(made) > 0 {
		tenantID := ""
		if channel, ok := ch.(RolloutChannel); ok && channel.RolloutIdentity() != nil {
			tenantID = channel.RolloutIdentity().TenantID()
		}
		if err := checkCopiedCertificate(profile, tenantID, certPEM, made); err != nil {
			// The key was copied, so no certificate that is refused here may
			// stay with it for a later attempt.
			if _, releaseErr := hostRollback.ReleaseEndedHostRenewPending(intent.Connector, intent.TargetID, []int64{job.JobID}, 0); releaseErr != nil {
				log.Printf("trstctl-agent: job %d attempt %d: the unused key could not be removed: %v", job.JobID, job.Attempt, releaseErr)
			}
			report(ctx, ch, job, OutcomeFailed, "the certificate was not installed: "+err.Error())
			return false
		}
	}
	if claim != nil {
		if err := claim.confirm(); err != nil {
			report(ctx, ch, job, OutcomeFailed, "the host renewal job claim was lost before installation")
			return false
		}
	}
	if ctx.Err() != nil {
		return false
	}

	keyPEM := keyBuf.Bytes()

	material := Material{
		"credential.cert_pem": certPEM,
		"credential.key_pem":  keyPEM,
	}
	for ref, value := range management {
		material[ref] = value
	}
	if len(chainPEM) > 0 {
		material["credential.chain_pem"] = chainPEM
	}

	// The fingerprint the control plane reported is what the deploy records and
	// what verification compares against. Taking it from the response rather
	// than re-deriving it locally means an agent cannot report a deploy of a
	// certificate other than the one that was issued to it.
	installIntent := intent
	if fingerprint != "" {
		installIntent.Fingerprint = fingerprint
	}

	if !ExecutesOnHost(intent.Connector) {
		return installRolloutOnLoadBalancer(ctx, ch, client, profile, hostRollback, job, installIntent, material, ordinaryBinding, fingerprint)
	}

	// Compare against the newly signed leaf, including on a retried install.
	adopted := readAdoptablePredecessor(ctx, profile, hostRollback, true, installIntent)
	defer adopted.wipe()
	if ctx.Err() != nil {
		return false
	}
	deployStarted := time.Now()
	if _, err := ExecuteOnHost(ctx, profile, installIntent, material, client); err != nil {
		// Issuance completed. Preserve the installation failure locally even
		// if reporting the receipt is interrupted.
		detail := recordHostInstallFailure(job, installIntent, err, material)
		report(ctx, ch, job, OutcomeFailed, transport.JoinHostDetail(hostInstallFailurePhrase(err), detail))
		return false
	}
	if (intent.MigrationRunID != "" || intent.PQCRunID != "") && hostRollback == nil {
		report(ctx, ch, job, OutcomeFailed,
			"migration renewal cannot retain its local predecessor for rollback")
		return false
	}
	if hostRollback != nil {
		if strings.TrimSpace(intent.TargetID) == "" || strings.TrimSpace(fingerprint) == "" {
			report(ctx, ch, job, OutcomeFailed,
				"host renewal is missing target or fingerprint rollback identity")
			return false
		}
		servingCertPEM, servingErr := servingCertificatePEM(material)
		if servingErr != nil {
			failDeploy(ctx, ch, job, intent, DeployStepPredecessor, "host predecessor state could not be assembled", nil, nil)
			return false
		}
		if err := hostRollback.recordHostDeploy(intent.Connector, intent.TargetID, fingerprint, servingCertPEM, keyPEM, adopted, job); err != nil {
			failDeploy(ctx, ch, job, intent, DeployStepPredecessor, "host predecessor state could not be committed", nil, nil)
			return false
		}
	}

	// D2's post-deploy handshake, unchanged. A renewal that installed and does
	// not serve is not a success, and the whole reason this pipeline reports
	// three outcomes rather than two is so it can say which happened.
	outcome, detail, evidence := postDeployVerificationWithNative(ctx, installIntent, material, profile.TLSProbeOpenSSL)
	recordInstallVerification(job, installIntent, outcome)
	if outcome == transport.OutcomeVerified {
		// A245-L2: the listener's sessions against the renewal's start.
		detail, evidence = withListenerSessions(installIntent, detail, evidence, deployStarted)
	}
	detail = profile.Notes.AppendTo(detail)
	record, err := HostRenewCustody(intent.Connector, intent.KeyCustody, "")
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "the installed key custody could not be classified")
		return false
	}
	var accepted bool
	var reportErr error
	if claim != nil {
		claim.reporting.Store(true)
	}
	if adoptive, ok := hostRenewReporter.(HostRenewAdoptionReceiptChannel); ok && adopted.retained {
		accepted, reportErr = adoptive.ReportHostRenewResultWithAdoption(ctx, job.JobID, job.Attempt,
			outcome, detail, evidence, fingerprint, record, intent.Connector, intent.TargetID, ordinaryBinding, adopted.fingerprint, adopted.leafPEM)
	} else if hostRenewReporter != nil {
		accepted, reportErr = hostRenewReporter.ReportHostRenewResultWithCustody(ctx, job.JobID, job.Attempt,
			outcome, detail, evidence, fingerprint, record, intent.Connector, intent.TargetID, ordinaryBinding)
	} else {
		accepted, reportErr = custodyReporter.ReportJobResultWithCustody(ctx, job.JobID, job.Attempt,
			outcome, detail, evidence, fingerprint, record)
	}
	logReportOutcome(job, outcome, accepted, reportErr)
	if accepted && reportErr == nil && outcome == transport.OutcomeVerified && intent.PQCRunID != "" {
		if err := hostRollback.ClearPQCPending(intent.Connector, intent.TargetID, intent.PQCRunID, intent.PQCAssetID); err != nil {
			return false
		}
	} else if intent.PQCRunID == "" && accepted && reportErr == nil &&
		(outcome == transport.OutcomeVerified || outcome == OutcomeExecuted) && hostRollback != nil {
		if err := hostRollback.ClearHostRenewPending(intent.Connector, intent.TargetID, job.JobID, ordinaryBinding, fingerprint); err != nil {
			return false
		}
	}
	return outcome != OutcomeFailed
}

// expiredCertificate reports whether the leaf's validity has ended, and when. A
// leaf that cannot be read is left to the checks that install and verify it.
func expiredCertificate(certPEM []byte, now time.Time) (time.Time, bool) {
	leaf, err := certinfo.Inspect(certPEM)
	if err != nil || leaf.NotAfter.IsZero() {
		return time.Time{}, false
	}
	return leaf.NotAfter.UTC(), !now.Before(leaf.NotAfter)
}

// HostRenewCustody maps a host connector to the storage boundary it actually
// uses after a successful deploy. The caller supplies generatedBy when it knows
// the certificate identity; the relay runtime leaves it empty and the channel
// adapter fills it from the same mTLS identity that signs the receipt. A key
// the renewal had the host's TPM make (keyCustody "tpm", TPM-O1) was generated
// on a device that will not export it, so it is a device-origin, device-bound,
// non-exportable key whatever the connector: the same claim the control plane
// records from the TPM's attestation.
func HostRenewCustody(connectorName, keyCustody, generatedBy string) (custody.Record, error) {
	if !ExecutesOnHost(connectorName) {
		return custody.Record{}, errors.New("relay: connector is not a host renewal target")
	}
	record := custody.Record{Origin: custody.OriginHostAgent, GeneratedBy: generatedBy}
	switch keyCustody {
	case "":
	case HostKeyCustodyTPM:
		record.Origin = custody.OriginDevice
		record.Storage = custody.StorageDeviceBound
		record.Exportable = custody.NonExportable
		return record, nil
	default:
		return custody.Record{}, fmt.Errorf("relay: unknown host key custody %q", keyCustody)
	}
	switch connectorName {
	case "iis":
		record.Storage = custody.StorageOSStore
		record.Exportable = custody.NonExportable
	case "envoy":
		record.Storage = custody.StorageService
		record.Exportable = custody.Exportable
	case KubernetesSecretConnector:
		record.Storage = custody.StorageKubernetesSecret
		record.Exportable = custody.Exportable
	default:
		record.Storage = custody.StorageFile
		record.Exportable = custody.Exportable
	}
	return record, nil
}

// renewalSubjectNames is the set the intent asks to certify.
//
// Advisory only on this side. The control plane re-derives the authorized set
// from the job payload it queued and refuses anything outside it, so this check
// exists to fail fast and locally rather than to be the gate — an agent cannot
// widen its own authorization by editing this function.
func renewalSubjectNames(intent DeployIntent) []string {
	out := make([]string, 0, len(intent.SubjectDNSNames)+1)
	seen := map[string]bool{}
	add := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" || seen[strings.ToLower(n)] {
			return
		}
		seen[strings.ToLower(n)] = true
		out = append(out, n)
	}
	for _, n := range intent.SubjectDNSNames {
		add(n)
	}
	for _, n := range intent.SubjectIPAddresses {
		add(n)
	}
	for _, n := range intent.SubjectEmailAddresses {
		add(n)
	}
	for _, n := range intent.SubjectURIs {
		add(n)
	}
	add(intent.SubjectCommonName)
	return out
}

// hostInstallFailurePhrase names the install step that failed (B6-2): a
// sandbox denial is the grant, the connector's own wording tells the
// configuration test from the reload, and anything else keeps the generic
// phrase. The error itself never leaves this host.
func hostInstallFailurePhrase(err error) string {
	// The connector's own action label survives the module boundary.
	// Apache and HAProxy say "not reloading" when validation failed.
	// A path or a preflight message can also contain the word "reload".
	message := err.Error()
	var material *hostMaterialError
	switch {
	case errors.As(err, &material), errors.Is(err, connector.ErrDeploymentMaterial):
		return transport.RenewInstallRefusedMaterial
	case errors.Is(err, connector.ErrSignInRefused):
		return transport.RenewInstallSignInRefused
	case errors.Is(err, connector.ErrDenied):
		return transport.RenewInstallRefusedWrite
	case strings.Contains(message, "nginx: configuration test failed, not reloading:"),
		strings.Contains(message, "apache: configtest failed, not reloading:"),
		strings.Contains(message, "haproxy: configuration check failed, not reloading:"),
		strings.Contains(message, "files: configuration test failed, not reloading:"):
		return transport.RenewInstallFailedConfigTest
	case strings.Contains(message, ": reload:"), strings.Contains(message, ": graceful reload:"),
		strings.Contains(message, ": reload failed"), strings.Contains(message, ": TLS reload failed"):
		return transport.RenewInstallFailedReload
	}
	return transport.RenewInstallFailed
}
