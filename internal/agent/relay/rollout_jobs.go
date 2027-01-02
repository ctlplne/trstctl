// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/pluginhost"
)

// The agent's part of an ordered rollout: it offers a one-time key to receive a
// copy of a private key, runs one phase at one destination, and connects once
// from the clients' side. The control plane decides the order; see
// internal/orderedrollout.

// RolloutChannel is what an agent needs beside Channel to offer and to seal
// copies of a private key.
type RolloutChannel interface {
	// RolloutIdentity is the current enrollment identity.
	RolloutIdentity() *mtls.AgentIdentity
	// AgentCABundle is the CA certificate bundle that the operator gave this
	// agent, the only trust anchor for another agent's offer.
	AgentCABundle() ([]byte, error)
}

// sealedKeyCopyV1 is what travels in SealedKeyCopy.Sealed.
type sealedKeyCopyV1 struct {
	Version int    `json:"version"`
	Sealed  []byte `json:"sealed"`
}

// RolloutDestination is a destination of one device type that is not one of the
// connectors: it gets the connector sandbox with Grant.
type RolloutDestination struct {
	Destination orderedrollout.Destination
	Grant       pluginhost.Grant
	Close       func()
}

// ErrNotThisRolloutUse says that a destination of this type is used as an
// ordinary server, not through the registered implementation.
var ErrNotThisRolloutUse = errors.New("relay: not a destination of this kind")

// RolloutDestinationBuilder builds a destination from its saved settings and
// the management credentials redeemed for this attempt.
type RolloutDestinationBuilder func(config json.RawMessage, credentials Material, client *http.Client) (RolloutDestination, error)

var rolloutDestinations sync.Map // connector type -> RolloutDestinationBuilder

// RegisterRolloutDestination adds the implementation of a device type.
func RegisterRolloutDestination(connectorType string, build RolloutDestinationBuilder) {
	rolloutDestinations.Store(connectorType, build)
}

// destinationRun adapts one destination call to the sandbox that a connector run
// gives it, so it holds no more than its grant.
type destinationRun struct {
	name    string
	grant   pluginhost.Grant
	destiny orderedrollout.Destination
	request orderedrollout.Request
	answer  orderedrollout.Answer
}

func (d *destinationRun) Name() string                   { return d.name }
func (d *destinationRun) Capabilities() pluginhost.Grant { return d.grant }
func (d *destinationRun) Deploy(ctx context.Context, sb connector.Sandbox, _ connector.Deployment) error {
	answer, err := d.destiny.Run(ctx, sb, d.request)
	d.answer = answer
	return err
}

// maxRolloutSentence bounds a sentence that people read and the record keeps.
const maxRolloutSentence = 800

// bounded keeps a sentence to one short line of printable characters.
func bounded(text string) string {
	out := []rune(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, text))
	if len(out) > maxRolloutSentence {
		out = append(out[:maxRolloutSentence], '…')
	}
	return string(out)
}

// reportRollout answers a job of a rollout.
func reportRollout(ctx context.Context, ch Channel, job Job, answer orderedrollout.Report) bool {
	answer.Error = bounded(answer.Error)
	if answer.Answer != nil {
		for i := range answer.Answer.Units {
			unit := &answer.Answer.Units[i]
			unit.Why, unit.Next = bounded(unit.Why), bounded(unit.Next)
		}
	}
	raw, err := json.Marshal(answer)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "the answer to this rollout job could not be written")
		return false
	}
	accepted, err := ch.ReportJobResult(ctx, job.JobID, job.Attempt, OutcomeExecuted, string(raw), "")
	logReportOutcome(job, OutcomeExecuted, accepted, err)
	return err == nil && accepted
}

func refuseRollout(ctx context.Context, ch Channel, job Job, ref orderedrollout.JobRef, why string) bool {
	reportRollout(ctx, ch, job, orderedrollout.Report{Ref: ref, Error: why, Refused: true})
	return false
}

func failRollout(ctx context.Context, ch Channel, job Job, ref orderedrollout.JobRef, why string) bool {
	reportRollout(ctx, ch, job, orderedrollout.Report{Ref: ref, Error: why})
	return false
}

// runRolloutOffer makes this agent's one-time key for one destination of a run,
// or forgets a run that is over.
func runRolloutOffer(ctx context.Context, ch Channel, hostRollback *HostRollbackStore, job Job) bool {
	var payload orderedrollout.OfferPayload
	if err := decodeJobPayload(job.Payload, &payload); err != nil || payload.Ref.RunID == "" {
		report(ctx, ch, job, OutcomeFailed, "job payload is not a rollout offer")
		return false
	}
	ref := payload.Ref
	if hostRollback == nil {
		return refuseRollout(ctx, ch, job, ref, "this agent keeps no local state, so it cannot hold a one-time key; start it with --host-rollback-dir")
	}
	if payload.Forget {
		err := errors.Join(hostRollback.ForgetOneTimeKeys(ref.RunID, ""),
			hostRollback.ForgetRolloutPending(payload.Target.Connector, payload.Target.TargetID, ref.RunID))
		if err != nil {
			log.Printf("trstctl-agent: job %d: forget rollout run: %v", job.JobID, err)
			return failRollout(ctx, ch, job, ref, "this agent could not remove what it kept for the run")
		}
		return reportRollout(ctx, ch, job, orderedrollout.Report{Ref: ref, Offer: json.RawMessage(`{}`)})
	}
	channel, ok := ch.(RolloutChannel)
	if !ok || channel.RolloutIdentity() == nil {
		return refuseRollout(ctx, ch, job, ref, "this agent has no enrollment identity to sign an offer with")
	}
	identity := channel.RolloutIdentity()
	device, err := orderedrollout.CopyDevice(payload.Target.Connector, payload.Target.Config, payload.Target.VerifyAddress)
	if err != nil {
		return refuseRollout(ctx, ch, job, ref, err.Error())
	}
	offer, err := makeKeyCopyOffer(hostRollback, identity, ref, device, time.Now())
	if err != nil {
		log.Printf("trstctl-agent: job %d: rollout offer: %v", job.JobID, err)
		return failRollout(ctx, ch, job, ref, "this agent could not make its one-time key")
	}
	raw, err := json.Marshal(offer)
	if err != nil {
		return failRollout(ctx, ch, job, ref, "this agent could not write its offer")
	}
	return reportRollout(ctx, ch, job, orderedrollout.Report{Ref: ref, Offer: raw})
}

func makeKeyCopyOffer(store *HostRollbackStore, identity *mtls.AgentIdentity, ref orderedrollout.JobRef, device string, now time.Time) (crypto.KeyCopyOffer, error) {
	oneTime, err := store.OneTimeKey(ref.RolloutID, ref.RunID, ref.DestinationID, now)
	if err != nil {
		return crypto.KeyCopyOffer{}, err
	}
	defer oneTime.Destroy()
	receiver, err := store.ReceiverKey()
	if err != nil {
		return crypto.KeyCopyOffer{}, err
	}
	defer receiver.Destroy()
	place := crypto.KeyCopyPlace{TenantID: identity.TenantID(), RolloutID: ref.RolloutID, RunID: ref.RunID,
		DestinationID: ref.DestinationID, Agent: identity.CommonName(), Device: device}
	return crypto.NewKeyCopyOffer(place, oneTime.Public(), now, identity, identity.CertificateDER(), receiver)
}

// openSealedCopy opens the copy of a step with the one-time key of its run and
// destination. It opens only for the device that the step's own settings name,
// which is the one that this agent signed into its offer. The caller wipes the
// key.
func openSealedCopy(store *HostRollbackStore, identity *mtls.AgentIdentity, ref orderedrollout.JobRef, target orderedrollout.JobTarget,
	cert *orderedrollout.Certificate, raw json.RawMessage,
) ([]byte, error) {
	device, err := orderedrollout.CopyDevice(target.Connector, target.Config, target.VerifyAddress)
	if err != nil {
		return nil, err
	}
	var sealed sealedKeyCopyV1
	if err := json.Unmarshal(raw, &sealed); err != nil || sealed.Version != 1 {
		return nil, errors.New("the sealed private key has a form that this agent does not know; upgrade this agent")
	}
	if cert == nil {
		return nil, errors.New("the job names no certificate for the sealed private key")
	}
	leaf, err := certinfo.LeafDER(cert.ChainPEM)
	if err != nil {
		return nil, errors.New("the certificate of the job cannot be read")
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil || !sameHostRollbackFingerprint(info.SHA256Fingerprint, cert.Fingerprint) {
		return nil, errors.New("the certificate of the job is not the one that its fingerprint names")
	}
	spki, err := crypto.CertificateSubjectPublicKeyInfo(leaf)
	if err != nil {
		return nil, errors.New("the certificate of the job cannot be read")
	}
	oneTime, err := store.LoadOneTimeKey(ref.RunID, ref.DestinationID)
	if err != nil {
		return nil, errors.New("this agent holds no one-time key for this run and destination; start the run again")
	}
	defer oneTime.Destroy()
	key, err := oneTime.OpenKeyCopy(crypto.KeyCopyPlace{TenantID: identity.TenantID(), RolloutID: ref.RolloutID, RunID: ref.RunID,
		DestinationID: ref.DestinationID, Agent: identity.CommonName(), Device: device}, spki, sealed.Sealed)
	if errors.Is(err, crypto.ErrKeyCopyOpen) {
		return nil, fmt.Errorf("%w; the settings in this step name %s", err, device)
	}
	return key, err
}

const rolloutStepLimit = 10 * time.Minute

// runRolloutStep runs one phase at one destination.
func runRolloutStep(ctx context.Context, ch Channel, client *http.Client, profile connector.LocalOpsConfig, hostRollback *HostRollbackStore, job Job) bool {
	done, _ := runRolloutStepWithFiles(ctx, ch, client, profile, hostRollback, job)
	return done
}

// runRolloutStepWithFiles keeps report acknowledgement separate from completed
// file work: an accepted answer may still contain a failed or refused unit.
func runRolloutStepWithFiles(ctx context.Context, ch Channel, client *http.Client, profile connector.LocalOpsConfig, hostRollback *HostRollbackStore, job Job) (bool, bool) {
	var payload orderedrollout.StepPayload
	if err := decodeJobPayload(job.Payload, &payload); err != nil || payload.Ref.RunID == "" || payload.Ref.Phase != payload.Request.Phase ||
		payload.Target.TargetID == "" || payload.Target.TargetID != payload.Ref.DestinationID {
		report(ctx, ch, job, OutcomeFailed, "job payload is not a rollout step")
		return false, false
	}
	ref, request := payload.Ref, payload.Request
	request.Key = nil
	// A destination works with the settings that the agent checks, not with a
	// second set beside them.
	request.Config = payload.Target.Config
	if maintainer, ok := ch.(JobLeaseMaintainer); ok {
		claim, err := maintainClaim(ctx, maintainer, job, rolloutStepLimit)
		if err != nil {
			return false, false
		}
		defer claim.stop()
		ctx = claim.ctx
	}
	credentials, destroy, err := redeemHostManagement(ctx, ch, job, payload.Target.CredentialRefs)
	if err != nil {
		return failRollout(ctx, ch, job, ref, "the management credentials of this destination were not available for this attempt"), false
	}
	defer destroy()

	identity := (*mtls.AgentIdentity)(nil)
	if channel, ok := ch.(RolloutChannel); ok {
		identity = channel.RolloutIdentity()
	}
	if len(payload.SealedKey) > 0 {
		if request.Phase != orderedrollout.PhaseAdd && request.Phase != orderedrollout.PhaseSwitch {
			return refuseRollout(ctx, ch, job, ref, "a private key comes with a step that needs none"), false
		}
		if hostRollback == nil || identity == nil {
			return refuseRollout(ctx, ch, job, ref, "this agent keeps no local state, so it cannot open a copy of a private key"), false
		}
		key, err := openSealedCopy(hostRollback, identity, ref, payload.Target, request.New, payload.SealedKey)
		if err != nil {
			return refuseRollout(ctx, ch, job, ref, err.Error()), false
		}
		defer secret.Wipe(key)
		request.Key = key
		if err := hostRollback.KeepOneTimeKey(ref.RunID, ref.DestinationID, time.Now()); err != nil {
			log.Printf("trstctl-agent: job %d: keep the one-time key of the run: %v", job.JobID, err)
		}
	}

	name := payload.Target.Connector
	var destination orderedrollout.Destination
	var grant pluginhost.Grant
	if build, ok := rolloutDestinations.Load(name); ok {
		built, err := build.(RolloutDestinationBuilder)(payload.Target.Config, credentials, client)
		switch {
		case errors.Is(err, ErrNotThisRolloutUse):
		case err != nil:
			return refuseRollout(ctx, ch, job, ref, err.Error()), false
		default:
			destination, grant = built.Destination, built.Grant
			if built.Close != nil {
				defer built.Close()
			}
		}
	}
	if destination == nil {
		if !ExecutesOnHost(name) && !Executes(name) {
			return refuseRollout(ctx, ch, job, ref, "this agent cannot work with a destination of type "+name), false
		}
		var permission struct {
			Object string `json:"software_key_object"`
		}
		_ = decodeJobPayload(job.Payload, &permission)
		server := &serverDestination{profile: profile, ledger: hostRollback, client: client, target: payload.Target,
			credentials: credentials, job: job, softwareKeyAllowed: payload.SoftwareKeyAllowed, softwareKeyObject: permission.Object}
		server.copiesTo = append(server.copiesTo, payload.Recipients...)
		if identity != nil {
			server.tenantID = identity.TenantID()
		}
		destination = server
	}
	if !slices.Contains(destination.Phases(), request.Phase) {
		return refuseRollout(ctx, ch, job, ref, fmt.Sprintf("a destination of type %s has no step %q", name, request.Phase)), false
	}
	run := &destinationRun{name: name, grant: grant, destiny: destination, request: request}
	if _, err := connector.Run(ctx, run, connector.NewHTTPOps(client), connector.Deployment{}); err != nil {
		log.Printf("trstctl-agent: job %d attempt %d: rollout step %s: %v", job.JobID, job.Attempt, request.Phase, deviceFailureReason(err))
		var refusal rolloutRefusal
		if errors.As(err, &refusal) {
			return refuseRollout(ctx, ch, job, ref, refusal.Error()), false
		}
		// A device's own words may hold what a person typed there.
		return failRollout(ctx, ch, job, ref, "the step did not finish; the agent's log on this host says why"), false
	}
	// Only after the report was accepted: until then the job may come again, and
	// this agent has to open its copy once more.
	if !reportRollout(ctx, ch, job, orderedrollout.Report{Ref: ref, Answer: &run.answer}) {
		return false, false
	}
	forgetAfterStep(hostRollback, payload, run.answer)
	filesComplete := len(run.answer.Units) > 0 && !slices.ContainsFunc(run.answer.Units, func(unit orderedrollout.Unit) bool { return unit.State != orderedrollout.UnitDone })
	return true, filesComplete
}

// A remote device can echo credentials in its response, including inside a
// wrapped error. Only controlled diagnostics belong in the relay log.
func deviceFailureReason(err error) string {
	switch {
	case errors.Is(err, connector.ErrSignInRefused):
		return "the device rejected the management credentials"
	case errors.Is(err, context.DeadlineExceeded):
		return "the device did not finish before the deadline"
	case errors.Is(err, context.Canceled):
		return "the request was canceled"
	}
	if hint := connector.LocalActivationHint(err); hint != "" {
		return hint
	}
	return "device operation failed, check connectivity and the device event log"
}

// rolloutRefusal is an error whose text is written for a person and holds
// nothing secret.
type rolloutRefusal string

func (r rolloutRefusal) Error() string { return string(r) }

// forgetAfterStep drops what a destination no longer needs: the one-time key of
// a server that serves the copy, or of any destination whose run is finished
// with it, and the pending key of a key home that was taken back.
func forgetAfterStep(store *HostRollbackStore, payload orderedrollout.StepPayload, answer orderedrollout.Answer) {
	if store == nil || len(answer.Units) == 0 ||
		slices.ContainsFunc(answer.Units, func(u orderedrollout.Unit) bool { return u.State != orderedrollout.UnitDone }) {
		return
	}
	var err error
	switch payload.Ref.Phase {
	case orderedrollout.PhaseSwitch, orderedrollout.PhaseRemove:
		err = store.ForgetOneTimeKeys(payload.Ref.RunID, payload.Ref.DestinationID)
	case orderedrollout.PhaseUndo:
		err = errors.Join(store.ForgetOneTimeKeys(payload.Ref.RunID, payload.Ref.DestinationID),
			store.ForgetRolloutPending(payload.Target.Connector, payload.Target.TargetID, payload.Ref.RunID))
	}
	if err != nil {
		log.Printf("trstctl-agent: a finished rollout step left a record behind: %v", err)
	}
}

// runRolloutObserve connects once from here to the public address and says what
// it got.
func runRolloutObserve(ctx context.Context, ch Channel, job Job) bool {
	var payload orderedrollout.ObservePayload
	if err := decodeJobPayload(job.Payload, &payload); err != nil || payload.Address == "" || payload.ServerName == "" {
		report(ctx, ch, job, OutcomeFailed, "job payload is not a rollout observation")
		return false
	}
	from := ""
	if channel, ok := ch.(RolloutChannel); ok && channel.RolloutIdentity() != nil {
		from = channel.RolloutIdentity().CommonName()
	}
	leaf, err := servedLeaf(ctx, payload.Address, payload.ServerName, nil, "")
	if err != nil {
		return failRollout(ctx, ch, job, payload.Ref, "no TLS connection to "+payload.Address+" from this agent: "+err.Error())
	}
	if certinfo.VerifyHostname(leaf.der, payload.ServerName) != nil {
		return failRollout(ctx, ch, job, payload.Ref, payload.Address+" presents a certificate that is not for "+payload.ServerName)
	}
	return reportRollout(ctx, ch, job, orderedrollout.Report{Ref: payload.Ref, Probe: &orderedrollout.Probe{
		From: from, FromAddress: leaf.from, To: payload.Address, ServerName: payload.ServerName, Fingerprint: leaf.fingerprint, At: time.Now().UTC()}})
}

// stepFiles names the destination of a step as the record of managed files
// reads it from a job.
func stepFiles(job Job) Job {
	var payload orderedrollout.StepPayload
	if decodeJobPayload(job.Payload, &payload) != nil {
		return job
	}
	about := jobFiles{Connector: payload.Target.Connector, TargetID: payload.Target.TargetID}
	if payload.Request.New != nil && payload.Ref.Phase == orderedrollout.PhaseSwitch {
		about.Fingerprint = payload.Request.New.Fingerprint
	}
	if raw, err := json.Marshal(about); err == nil {
		job.Payload = raw
	}
	return job
}
