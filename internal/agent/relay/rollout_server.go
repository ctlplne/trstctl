// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// serverDestination does the phases of an ordered rollout at a server or a load
// balancer with the connector that serves it. Every phase first asks the
// listener what it serves, so a repeated job changes nothing twice.
type serverDestination struct {
	// softwareKeyAllowed is the permission the step was claimed with.
	softwareKeyAllowed bool
	softwareKeyObject  string
	profile            connector.LocalOpsConfig
	ledger             *HostRollbackStore
	client             *http.Client
	target             orderedrollout.JobTarget
	credentials        Material
	job                Job
	tenantID           string
	// copiesTo names the agents that the key made here is to be copied to.
	copiesTo []orderedrollout.Recipient
}

func (*serverDestination) Phases() []orderedrollout.Phase {
	return []orderedrollout.Phase{orderedrollout.PhaseCheck, orderedrollout.PhaseSwitch, orderedrollout.PhaseUndo}
}

func (d *serverDestination) Run(ctx context.Context, _ connector.Sandbox, request orderedrollout.Request) (orderedrollout.Answer, error) {
	unit := orderedrollout.Unit{ID: d.target.TargetID, Name: d.target.TargetName, Kind: "server"}
	if !ExecutesOnHost(d.target.Connector) {
		unit.Kind = "load balancer"
	}
	if len(request.Only) > 0 && !slices.Contains(request.Only, unit.ID) {
		return orderedrollout.Answer{}, nil
	}
	var err error
	phase := request.Phase
	if !request.Names(unit.ID) {
		refusedUnit(&unit, "the step does not name this destination, so nothing was changed here", "Approve the rollout again.")
		phase = ""
	}
	switch phase {
	case "":
	case orderedrollout.PhaseCheck:
		err = d.check(ctx, request, &unit)
	case orderedrollout.PhaseSwitch:
		err = d.switchTo(ctx, request, &unit)
	case orderedrollout.PhaseUndo:
		err = d.undo(ctx, request, &unit)
	default:
		err = rolloutRefusal("a server has no step " + string(request.Phase))
	}
	if err != nil {
		return orderedrollout.Answer{}, err
	}
	unit.At = time.Now().UTC()
	return orderedrollout.Answer{Units: []orderedrollout.Unit{unit}}, nil
}

// object is what a step changes at the destination: the object that its settings name, else
// its own name, as for every other delivery.
func (d *serverDestination) object() string {
	return cmp.Or(connector.RouteFromConfig(d.target.Config), d.target.TargetName)
}

func (d *serverDestination) intent(fingerprint string) DeployIntent {
	return DeployIntent{Connector: d.target.Connector, Target: d.object(), TargetID: d.target.TargetID,
		Revision: d.target.TargetRevision, TargetConfig: d.target.Config, CredentialRefs: d.target.CredentialRefs,
		Fingerprint: fingerprint, VerifyAddress: d.target.VerifyAddress, VerifyServerName: d.target.VerifyName,
		SoftwareKeyAllowed: d.softwareKeyAllowed, SoftwareKeyObject: d.softwareKeyObject}
}

func refusedUnit(unit *orderedrollout.Unit, why, next string) {
	unit.State, unit.Why, unit.Next = orderedrollout.UnitRefused, why, next
}

func failedUnit(unit *orderedrollout.Unit, why, next string) {
	unit.State, unit.Why, unit.Next = orderedrollout.UnitFailed, why, next
}

// loadBalancerRefusal says why a load balancer did not take a change, naming
// the key in use where that is what stopped it.
func loadBalancerRefusal(err error, otherwise string) string {
	var refusal *connector.KeyStorageError
	if errors.As(err, &refusal) {
		return refusal.Reading.Words()
	}
	return otherwise
}

// served is the fingerprint of the leaf that the listener presents now.
func (d *serverDestination) served(ctx context.Context) (string, error) {
	leaf, err := servedLeaf(ctx, d.target.VerifyAddress, d.target.VerifyName,
		listenerNegotiation(d.target.Connector, d.target.VerifyAddress, verifyProtocolOf(d.target.Config)), d.profile.TLSProbeOpenSSL)
	return leaf.fingerprint, err
}

type presentedLeaf struct {
	der         []byte
	fingerprint string
	// from is the local address of the connection that got it.
	from string
}

func servedLeaf(ctx context.Context, address, serverName string, negotiate tlsprobe.PreHandshake, executable string) (presentedLeaf, error) {
	probeCtx, cancel := context.WithTimeout(ctx, dryRunProbeTimeout)
	defer cancel()
	if err := egress().CheckHostPort(probeCtx, address); err != nil {
		return presentedLeaf{}, errors.New(transport.SanitizeProbeError(err))
	}
	observed, err := tlsprobe.ProbeWithNativeFallback(probeCtx, executable, address,
		tlsprobe.WithTimeout(dryRunProbeTimeout), tlsprobe.WithServerName(serverName), tlsprobe.WithPreHandshake(negotiate))
	if err != nil {
		return presentedLeaf{}, errors.New(transport.SanitizeProbeError(err))
	}
	if len(observed.PeerCertificates) == 0 {
		return presentedLeaf{}, errors.New("the listener presented no certificate")
	}
	info, err := certinfo.Inspect(observed.PeerCertificates[0])
	if err != nil {
		return presentedLeaf{}, errors.New("the listener presented an unreadable certificate")
	}
	return presentedLeaf{der: observed.PeerCertificates[0], fingerprint: info.SHA256Fingerprint, from: observed.LocalAddress}, nil
}

func (d *serverDestination) check(ctx context.Context, request orderedrollout.Request, unit *orderedrollout.Unit) error {
	name := d.target.Connector
	switch {
	case d.target.VerifyAddress == "":
		refusedUnit(unit, "this destination has no listener address, so nothing can show which certificate it serves",
			"Set the listener address of the destination and approve the rollout again.")
		return nil
	case ExecutesOnHost(name) && (!connector.CanRollbackOnHost(name) || d.ledger == nil):
		refusedUnit(unit, "this agent cannot put the old certificate back on a "+name+" server", "Change this server by hand, or take it out of the rollout.")
		return nil
	case !ExecutesOnHost(name) && (!connector.CanRollback(name) || connector.RebindBindingMissing(name, d.target.Config) != ""):
		refusedUnit(unit, "this agent cannot bind the old certificate again on this "+name+" destination",
			"Complete the settings of the destination, or take it out of the rollout.")
		return nil
	}
	if RequiresHostExecProfile(name) && len(d.profile.AllowedRoots) == 0 {
		refusedUnit(unit, "this host has no host profile that lets the agent write and reload the service",
			"On the host, allow the service (allow-service, or a host profile) and try again.")
		return nil
	}
	if ExecutesOnHost(name) {
		plan, err := DryRunOnHost(ctx, d.client, d.profile, d.intent(""), d.credentials)
		if err != nil {
			return err
		}
		if !plan.Ready {
			why := "the host is not ready for this destination"
			for _, step := range plan.Steps {
				if step.Status == StepFailed {
					why = step.Detail
				}
			}
			refusedUnit(unit, why, "Fix this on the host and try again.")
			return nil
		}
	}
	served, err := d.served(ctx)
	if err != nil {
		failedUnit(unit, "the listener "+d.target.VerifyAddress+" did not answer: "+err.Error(), "Start the service and try again.")
		return nil
	}
	unit.Active = []string{served}
	if len(d.copiesTo) > 0 {
		if why := d.copiesRefusal(request.Old); why != "" {
			refusedUnit(unit, why, "On this host, add the permission to the host profile (trstctl-agent key-copy), then try again.")
			return nil
		}
	}
	unit.State = orderedrollout.UnitDone
	return nil
}

// copiesRefusal says why a key made on this host may not be copied, before a
// key is made.
func (d *serverDestination) copiesRefusal(old *orderedrollout.Certificate) string {
	if d.installedKeyIsDeviceBound() {
		return deviceBoundCopyRefusal
	}
	if old == nil {
		return ""
	}
	leaf, err := certinfo.LeafDER(old.ChainPEM)
	if err != nil {
		return "the certificate in service cannot be read"
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil {
		return "the certificate in service cannot be read"
	}
	grants, err := LoadKeyCopyGrants(d.profile.KeyCopyProfile)
	if err != nil {
		return strings.TrimPrefix(err.Error(), "relay: ")
	}
	names := orderedrollout.CertificateNames(info)
	for _, to := range d.copiesTo {
		if _, err := CheckKeyCopy(grants, KeyCopyWanted{TenantID: d.tenantID, Names: names, AgentID: to.AgentID, Named: to.AgentName, Device: to.Device}); err != nil {
			return err.Error()
		}
	}
	return ""
}

const deviceBoundCopyRefusal = "the key of this server is held by the host's TPM and cannot leave it, and a copy in a file would weaken that. " +
	"Use a key made for this purpose on a destination that does not require the TPM, or leave this site uninspected"

// installedKeyIsDeviceBound reports whether the service on this host now uses a
// key file of its TPM.
func (d *serverDestination) installedKeyIsDeviceBound() bool {
	var target HostTargetConfig
	if !ExecutesOnHost(d.target.Connector) || json.Unmarshal(d.target.Config, &target) != nil {
		return false
	}
	cert, key, err := readInstalledHostPredecessor(d.profile, d.target.Connector, target)
	if err != nil {
		return false
	}
	defer secret.Wipe(key)
	secret.Wipe(cert)
	return bytes.Contains(key, []byte("-----BEGIN "+"TSS2 PRIVATE KEY-----"))
}

// installedFingerprint is the fingerprint of the certificate in the files of
// the service on this host, or "" where they cannot be read.
func (d *serverDestination) installedFingerprint() string {
	var target HostTargetConfig
	if !ExecutesOnHost(d.target.Connector) || json.Unmarshal(d.target.Config, &target) != nil {
		return ""
	}
	cert, key, err := readInstalledHostPredecessor(d.profile, d.target.Connector, target)
	if err != nil {
		return ""
	}
	secret.Wipe(key)
	defer secret.Wipe(cert)
	info, err := certinfo.Inspect(cert)
	if err != nil {
		return ""
	}
	return info.SHA256Fingerprint
}

// splitChain returns the leaf and the certificates after it.
func splitChain(chainPEM []byte) (leaf, rest []byte) {
	block, after := pem.Decode(chainPEM)
	if block == nil {
		return nil, nil
	}
	return pem.EncodeToMemory(block), bytes.TrimSpace(after)
}

func (d *serverDestination) switchTo(ctx context.Context, request orderedrollout.Request, unit *orderedrollout.Unit) error {
	if request.New == nil {
		return rolloutRefusal("the switch names no new certificate")
	}
	served, err := d.served(ctx)
	if err == nil && sameHostRollbackFingerprint(served, request.New.Fingerprint) {
		unit.State, unit.Active = orderedrollout.UnitDone, []string{served}
		return nil
	}
	if len(request.Key) == 0 {
		return rolloutRefusal("the switch brought no private key; this destination's copy is missing")
	}
	if d.installedKeyIsDeviceBound() {
		refusedUnit(unit, deviceBoundCopyRefusal, "Take this server out of the rollout.")
		return nil
	}
	leaf, chain := splitChain(request.New.ChainPEM)
	if leaf == nil {
		return rolloutRefusal("the new certificate cannot be read")
	}
	material := Material{"credential.cert_pem": leaf, "credential.key_pem": request.Key}
	if len(chain) > 0 {
		material["credential.chain_pem"] = chain
	}
	for ref, value := range d.credentials {
		material[ref] = value
	}
	intent := d.intent(request.New.Fingerprint)
	serving, err := servingCertificatePEM(material)
	if err != nil {
		return err
	}
	if ExecutesOnHost(intent.Connector) {
		if d.ledger == nil {
			return rolloutRefusal("this agent keeps no local state, so it could not put the old certificate back")
		}
		adopted := readAdoptablePredecessor(ctx, d.profile, d.ledger, true, intent)
		defer adopted.wipe()
		if _, err := ExecuteOnHost(ctx, d.profile, intent, material, d.client); err != nil {
			recordHostInstallFailure(d.job, intent, err, material)
			failedUnit(unit, hostInstallFailurePhrase(err), "Read the agent's log on the host, fix the cause and retry.")
			return nil
		}
		if err := d.ledger.recordHostDeploy(intent.Connector, intent.TargetID, request.New.Fingerprint, serving, request.Key, adopted, d.job); err != nil {
			return fmt.Errorf("record the installed certificate for rollback: %w", err)
		}
	} else {
		intent.Redelivery = true
		material["credential.cert_pem"] = serving
		if stats, err := Execute(ctx, d.client, intent, material); err != nil || stats.Denied > 0 {
			log.Printf("trstctl-agent: job %d: rollout switch at %s was not taken (denied operations: %d)", d.job.JobID, intent.Target, stats.Denied)
			failedUnit(unit, loadBalancerRefusal(err, "the load balancer did not take the certificate"), "Read the agent's log, fix the cause and retry.")
			return nil
		}
		material["credential.cert_pem"] = leaf
	}
	outcome, detail, _ := postDeployVerificationWithNative(ctx, intent, material, d.profile.TLSProbeOpenSSL)
	if outcome != transport.OutcomeVerified {
		if detail == "" {
			detail = "no fresh connection showed the new certificate"
		}
		failedUnit(unit, "installed, but not confirmed: "+detail, "Check the service's reload and the listener address, then retry or take the run back.")
		return nil
	}
	unit.State, unit.Active = orderedrollout.UnitDone, []string{request.New.Fingerprint}
	return nil
}

func (d *serverDestination) undo(ctx context.Context, request orderedrollout.Request, unit *orderedrollout.Unit) error {
	if request.Old == nil {
		return rolloutRefusal("the way back names no old certificate")
	}
	old := request.Old.Fingerprint
	newFingerprint := ""
	if request.New != nil {
		newFingerprint = request.New.Fingerprint
	}
	served, probeErr := d.served(ctx)
	onDisk := d.installedFingerprint()
	// Somebody may have put a certificate here by hand since this run changed the
	// server. It is theirs, with a key that may be nowhere else.
	ours := func(fingerprint string) bool {
		return sameHostRollbackFingerprint(fingerprint, old) || sameHostRollbackFingerprint(fingerprint, newFingerprint)
	}
	if (probeErr == nil && !ours(served)) || (onDisk != "" && !ours(onDisk)) {
		refusedUnit(unit, "this server holds neither the certificate from before nor the new one of this run; nothing was changed",
			"Keep what is there and leave this server out, or put the certificate from before there by hand, then retry.")
		return nil
	}
	installed := newFingerprint != "" && (sameHostRollbackFingerprint(onDisk, newFingerprint) ||
		d.ledger != nil && ExecutesOnHost(d.target.Connector) && d.ledger.retains(d.target.Connector, d.target.TargetID, newFingerprint))
	if probeErr == nil && sameHostRollbackFingerprint(served, old) && !installed {
		unit.State, unit.Active = orderedrollout.UnitDone, []string{served}
		return nil
	}
	if ExecutesOnHost(d.target.Connector) {
		if d.ledger == nil {
			return rolloutRefusal("this agent keeps no local state to put the old certificate back from")
		}
		err := d.ledger.Restore(d.target.Connector, d.target.TargetID, old, func(certPEM, keyPEM []byte) (bool, error) {
			material := Material{"credential.cert_pem": certPEM, "credential.key_pem": keyPEM}
			for ref, value := range d.credentials {
				material[ref] = value
			}
			if err := d.ledger.Files().reapplyAccess(d.profile, d.target.TargetID, true); err != nil {
				return false, err
			}
			stats, err := ExecuteOnHost(ctx, d.profile, d.intent(old), material, d.client)
			if err != nil {
				return false, err
			}
			if err := d.ledger.Files().reapplyAccess(d.profile, d.target.TargetID, false); err != nil {
				return false, err
			}
			if stats.Denied > 0 {
				return false, errors.New("the host profile does not allow the way back")
			}
			return true, nil
		})
		if err != nil {
			log.Printf("trstctl-agent: job %d: rollout way back at %s: %v", d.job.JobID, d.target.TargetName, err)
			failedUnit(unit, "the old certificate could not be put back from this host's record", "Restore the service's files by hand, then retry.")
			return nil
		}
	} else {
		stats, err := Rollback(ctx, d.client, RollbackIntent{Connector: d.target.Connector, Target: d.object(),
			TargetID: d.target.TargetID, TargetConfig: d.target.Config, CredentialRefs: d.target.CredentialRefs,
			PredecessorFingerprint: old, SuccessorFingerprint: newFingerprint, AllowLegacyObject: true,
			SoftwareKeyAllowed: d.softwareKeyAllowed, SoftwareKeyObject: d.softwareKeyObject}, d.credentials)
		if err != nil || stats.Denied > 0 {
			log.Printf("trstctl-agent: job %d: rollout way back at %s was not taken", d.job.JobID, d.target.TargetName)
			failedUnit(unit, loadBalancerRefusal(err, "the load balancer did not bind the old certificate again"), "Bind it on the device, then retry.")
			return nil
		}
	}
	served, probeErr = d.served(ctx)
	for deadline := time.Now().Add(postDeployConvergenceWindow); time.Now().Before(deadline) && (probeErr != nil || !sameHostRollbackFingerprint(served, old)); {
		if !waitHostRenew(ctx, 200*time.Millisecond) {
			break
		}
		served, probeErr = d.served(ctx)
	}
	if probeErr != nil || !sameHostRollbackFingerprint(served, old) {
		failedUnit(unit, "the old certificate was put back, but the listener does not serve it", "Restart the service, then retry.")
		return nil
	}
	unit.State, unit.Active = orderedrollout.UnitDone, []string{served}
	return nil
}
