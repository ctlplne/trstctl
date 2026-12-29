// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/sshtrustrollout"
)

// The key home of an ordered rollout: the agent that makes the new key. It
// seals a copy for each receiver that the job names and that this host's
// administrator allowed, sends the copies with its certificate request, and
// keeps key and request until the control plane hands the certificate over at
// the switch.

// KeyCopyCSRSigner is the SignJobCSR call that carries sealed copies of the new
// private key, and the host's proof of the old key when the job asks for one.
type KeyCopyCSRSigner interface {
	SignJobCSRWithKeyCopies(ctx context.Context, jobID int64, attempt int, csrDER []byte, copies []transport.SealedKeyCopy, proof *transport.HeldKeyProof) (certPEM, chainPEM []byte, fingerprint string, err error)
}

type keyCopySigner struct {
	signer KeyCopyCSRSigner
	copies []transport.SealedKeyCopy
	proof  *transport.HeldKeyProof
}

func (s keyCopySigner) SignJobCSR(ctx context.Context, jobID int64, attempt int, csrDER []byte) ([]byte, []byte, string, error) {
	return s.signer.SignJobCSRWithKeyCopies(ctx, jobID, attempt, csrDER, s.copies, s.proof)
}

type keyCopyRecipient struct {
	destinationID, agentID string
	offer                  crypto.KeyCopyOffer
}

// keyCopyRecipients checks, before a key is made, that every copy the job asks
// for is allowed by this host's profile and offered by the agent it names. The
// second result is what to report when one is not.
func keyCopyRecipients(ch Channel, profile connector.LocalOpsConfig, store *HostRollbackStore, intent DeployIntent) ([]keyCopyRecipient, string) {
	rollout := intent.Rollout
	channel, ok := ch.(RolloutChannel)
	if _, canSend := ch.(KeyCopyCSRSigner); !ok || !canSend || channel.RolloutIdentity() == nil {
		return nil, "this agent build cannot send a sealed copy of a private key"
	}
	if (&serverDestination{profile: profile, target: targetOfIntent(intent)}).installedKeyIsDeviceBound() {
		return nil, deviceBoundCopyRefusal
	}
	tenantID := channel.RolloutIdentity().TenantID()
	ca, err := channel.AgentCABundle()
	if err != nil {
		return nil, "this agent cannot read its CA bundle, so it cannot check who receives the copy"
	}
	grants, err := LoadKeyCopyGrants(profile.KeyCopyProfile)
	if err != nil {
		return nil, strings.TrimPrefix(err.Error(), "relay: ")
	}
	verify := func(certDER, statement, signature []byte, at time.Time) (string, string, error) {
		return mtls.VerifyAgentStatement(ca, certDER, statement, signature, at)
	}
	names, now, seen := renewalSubjectNames(intent), time.Now(), map[string]bool{}
	out := make([]keyCopyRecipient, 0, len(rollout.Recipients))
	for _, recipient := range rollout.Recipients {
		var offer crypto.KeyCopyOffer
		if err := json.Unmarshal(recipient.Offer, &offer); err != nil || recipient.DestinationID == "" || seen[recipient.DestinationID] {
			return nil, "the job names a receiver of the private key without a usable offer"
		}
		seen[recipient.DestinationID] = true
		if sshtrustrollout.EnrolledAgentID(tenantID, offer.Agent) != recipient.AgentID {
			return nil, "the offer of a receiver is signed by another agent than the job names"
		}
		want := crypto.KeyCopyPlace{TenantID: tenantID, RolloutID: rollout.Ref.RolloutID, RunID: rollout.Ref.RunID,
			DestinationID: recipient.DestinationID, Agent: offer.Agent, Device: offer.Device}
		if err := offer.Verify(want, verify, now); err != nil {
			return nil, "the offer of agent " + offer.Agent + " does not check: " + strings.TrimPrefix(err.Error(), "crypto: ")
		}
		if _, err := CheckKeyCopy(grants, KeyCopyWanted{TenantID: tenantID, Names: names, Agent: offer.Agent, Pin: offer.ReceiverPin(), Device: offer.Device}); err != nil {
			return nil, err.Error()
		}
		out = append(out, keyCopyRecipient{destinationID: recipient.DestinationID, agentID: recipient.AgentID, offer: offer})
	}
	return out, ""
}

func targetOfIntent(intent DeployIntent) orderedrollout.JobTarget {
	return orderedrollout.JobTarget{Connector: intent.Connector, Config: intent.TargetConfig}
}

// copyMade is a copy of a pending key that was sealed for a receiver. It stays
// with the pending key, so that the certificate that comes back is held against
// the permission for that copy.
type copyMade struct {
	Agent  string `json:"agent"`
	Pin    string `json:"pin"`
	Device string `json:"device"`
}

func copiesMade(recipients []keyCopyRecipient) []copyMade {
	out := make([]copyMade, 0, len(recipients))
	for _, recipient := range recipients {
		out = append(out, copyMade{Agent: recipient.offer.Agent, Pin: recipient.offer.ReceiverPin(), Device: recipient.offer.Device})
	}
	return out
}

// checkCopiedCertificate refuses a certificate for a key that was copied when
// the host profile does not allow each copy for every name of the certificate
// itself. The names of a job are the control plane's word; these are what the
// server would answer to.
func checkCopiedCertificate(profile connector.LocalOpsConfig, tenantID string, certPEM []byte, made []copyMade) error {
	der, err := certinfo.LeafDER(certPEM)
	if err != nil {
		return errors.New("the signed certificate cannot be read")
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		return errors.New("the signed certificate cannot be read")
	}
	other, err := crypto.CountOtherSubjectNames(der)
	if err != nil || other != len(info.SmtpUTF8Mailboxes) {
		return errors.New("the certificate carries a kind of name that no permission to copy a key can list")
	}
	grants, err := LoadKeyCopyGrants(profile.KeyCopyProfile)
	if err != nil {
		return errors.New(strings.TrimPrefix(err.Error(), "relay: "))
	}
	for _, one := range made {
		if _, err := CheckKeyCopy(grants, KeyCopyWanted{TenantID: tenantID, Names: orderedrollout.CertificateNames(info),
			Agent: one.Agent, Pin: one.Pin, Device: one.Device}); err != nil {
			return err
		}
	}
	return nil
}

// sealKeyCopies seals keyPEM once for each recipient.
func sealKeyCopies(recipients []keyCopyRecipient, csrDER, keyPEM []byte) ([]transport.SealedKeyCopy, error) {
	spki, err := crypto.CertificateRequestPublicKeyInfo(csrDER)
	if err != nil {
		return nil, err
	}
	out := make([]transport.SealedKeyCopy, 0, len(recipients))
	for _, recipient := range recipients {
		sealed, err := crypto.SealKeyCopy(recipient.offer, spki, keyPEM)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(sealedKeyCopyV1{Version: 1, Sealed: sealed})
		if err != nil {
			return nil, err
		}
		out = append(out, transport.SealedKeyCopy{DestinationID: recipient.destinationID, AgentID: recipient.agentID, Sealed: raw})
	}
	return out, nil
}

func logKeyCopies(job Job, recipients []keyCopyRecipient) {
	for _, recipient := range recipients {
		log.Printf("trstctl-agent: job %d: a copy of the new private key is sealed for agent %s (destination %s, receiver key %s, device %s)",
			job.JobID, recipient.offer.Agent, recipient.destinationID, recipient.offer.ReceiverPin(), recipient.offer.Device)
	}
}

// installRolloutOnLoadBalancer installs the certificate of a key home that is a
// load balancer: the relay that reaches it made the key, because no server has
// an agent.
func installRolloutOnLoadBalancer(ctx context.Context, ch Channel, client *http.Client, profile connector.LocalOpsConfig, hostRollback *HostRollbackStore, job Job,
	intent DeployIntent, material Material, binding, fingerprint string) bool {
	reporter, ok := ch.(HostRenewReceiptChannel)
	if !ok {
		report(ctx, ch, job, OutcomeFailed, "this agent build cannot report an installed key")
		return false
	}
	serving, err := servingCertificatePEM(material)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "the certificate could not be assembled")
		return false
	}
	leaf := material["credential.cert_pem"]
	material["credential.cert_pem"] = serving
	intent.Redelivery = true
	if stats, err := Execute(ctx, client, intent, material); err != nil || stats.Denied > 0 {
		failDeploy(ctx, ch, job, intent, DeployStepConnector, transport.RenewInstallFailed, errors.Join(err, deniedOperations(stats.Denied)), material)
		return false
	}
	material["credential.cert_pem"] = leaf
	outcome, detail, evidence := postDeployVerificationWithNative(ctx, intent, material, profile.TLSProbeOpenSSL)
	record := custody.Record{Origin: custody.OriginHostAgent, Storage: custody.StorageAppliance, Exportable: custody.Exportable}
	accepted, reportErr := reporter.ReportHostRenewResultWithCustody(ctx, job.JobID, job.Attempt, outcome, detail, evidence,
		fingerprint, record, intent.Connector, intent.TargetID, binding)
	logReportOutcome(job, outcome, accepted, reportErr)
	if accepted && reportErr == nil && (outcome == transport.OutcomeVerified || outcome == OutcomeExecuted) {
		if err := hostRollback.ClearHostRenewPending(intent.Connector, intent.TargetID, job.JobID, binding, fingerprint); err != nil {
			log.Printf("trstctl-agent: job %d: the pending key could not be removed: %v", job.JobID, err)
			return false
		}
	}
	return outcome != OutcomeFailed
}

func deniedOperations(n int) error {
	if n == 0 {
		return nil
	}
	return fmt.Errorf("the connector was refused %d operations", n)
}
