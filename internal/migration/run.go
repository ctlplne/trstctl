// SPDX-License-Identifier: BUSL-1.1

package migration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	maxExecutableAnchorBytes = 64 << 10
	maxExecutableConfigBytes = 64 << 10
	maxExecutableRunBytes    = 16 << 20
)

// RunStatus is the durable lifecycle of an executable migration plan.
type RunStatus string

const (
	RunPlanned     RunStatus = "planned"
	RunRunning     RunStatus = "running"
	RunPaused      RunStatus = "paused"
	RunHalted      RunStatus = "halted"
	RunRollingBack RunStatus = "rolling_back"
	RunRolledBack  RunStatus = "rolled_back"
	RunComplete    RunStatus = "complete"
	// RunEnded is a halted run that a person ended with a reason. It no longer counts as open work
	// and does nothing more; what it changed on the hosts stays.
	RunEnded RunStatus = "ended"
)

// Verdict is a signed member observation. Empty means nobody has checked.
type Verdict string

const (
	VerdictVerified Verdict = "verified"
	VerdictFailed   Verdict = "failed"
	// VerdictNotApplicable is set by the engine, never by a receipt, on a stage
	// a member has no work in: an appliance member (A33) or a cloud-store
	// member (A166) distributes no trust anchor, because neither holds a trust
	// store this control plane manages. A host that refused the trust file and
	// wrote nothing has none to remove either. The stage is honestly named
	// rather than silently counted as verified.
	VerdictNotApplicable Verdict = "not_applicable"
)

// ExecutionModel names where a member's leaf work executes (A33).
const (
	// ExecutionHost: an enrolled host agent writes the trust anchor, generates
	// the successor key on the host and reloads the listener.
	ExecutionHost = "host"
	// ExecutionAppliance: an enrolled network relay installs a control-plane
	// issued successor on a network appliance and re-binds the predecessor on
	// rollback. The appliance has no trust stage of its own.
	ExecutionAppliance = "appliance"
	// ExecutionCloudStore: the control plane's own client installs a
	// control-plane issued successor in a cloud certificate store, reads the
	// store back as the live gate and re-binds the predecessor on rollback
	// (A166). No agent is bound and, like an appliance, the store has no trust
	// stage of its own.
	ExecutionCloudStore = "cloud_store"
)

// ObservationStage identifies which safety gate a receipt licenses.
type ObservationStage string

const (
	StageTrust     ObservationStage = "trust"
	StageSuccessor ObservationStage = "successor"
	// StageRevocation is an incident-only control-plane receipt. It proves the
	// exact predecessor certificate was revoked after the signed live listener
	// gate. Ordinary CA migrations do not revoke predecessors and never enter it.
	StageRevocation        ObservationStage = "revocation"
	StageRollbackSuccessor ObservationStage = "rollback_successor"
	StageRollbackTrust     ObservationStage = "rollback_trust"
	// StageObservedTraffic is wire evidence (X3): an observer saw new
	// connections at the member's endpoint after its successor went live. A
	// run that requires it completes a wave only with this and the live
	// receipt; its absence pauses the run, it never fails a member.
	StageObservedTraffic ObservationStage = "observed_traffic"
)

// ActionKind is work the command side must publish through an outbox.
type ActionKind string

const (
	ActionDistributeTrust   ActionKind = "distribute_trust"
	ActionIssueSuccessor    ActionKind = "issue_successor"
	ActionRevokePredecessor ActionKind = "revoke_predecessor"
	ActionRollbackSuccessor ActionKind = "rollback_successor"
	ActionRemoveTrust       ActionKind = "remove_trust"
)

// IncidentMode distinguishes a real compromise response from an isolated
// rehearsal. The engine treats game-day as a safety boundary, not a display
// label: every frozen member binding must name a non-production environment.
type IncidentMode string

const (
	IncidentModeLive    IncidentMode = "live"
	IncidentModeGameDay IncidentMode = "game_day"
)

// IncidentPlan is the immutable H3 authority attached to an H2 run. It records
// the exact compromised and replacement authorities, the authoritative H1
// TRUSTS scope, and the complete affected identity set before any estate intent
// is published. Candidate trust relationships are deliberately absent: they
// are operator guidance, never automation authority.
type IncidentPlan struct {
	Mode                   IncidentMode `json:"mode"`
	CompromisedIssuerID    string       `json:"compromised_issuer_id"`
	ReplacementAuthorityID string       `json:"replacement_authority_id"`
	ExactTrustStoreIDs     []string     `json:"exact_trust_store_ids"`
	ExactTrustHosts        []string     `json:"exact_trust_hosts"`
	AffectedIdentityIDs    []string     `json:"affected_identity_ids"`
	// RevocationOnCommand holds every predecessor revocation until a person asks for it
	// (StartRevocation). Until then a site, a group or the whole run can still go back.
	RevocationOnCommand bool `json:"revocation_on_command,omitempty"`
	RevocationStarted   bool `json:"revocation_started,omitempty"`
}

// Action names one exact member effect. It contains no credential material.
type Action struct {
	Kind       ActionKind `json:"kind"`
	WaveID     string     `json:"wave_id"`
	IdentityID string     `json:"identity_id"`
}

// Observation is the semantic part of a lease-bound signed agent receipt.
// Transport authority is checked before this value reaches the engine.
type Observation struct {
	WaveID               string           `json:"wave_id"`
	IdentityID           string           `json:"identity_id"`
	Stage                ObservationStage `json:"stage"`
	Verdict              Verdict          `json:"verdict"`
	SuccessorFingerprint string           `json:"successor_fingerprint,omitempty"`
	// Cause is why a failed observation failed, in one of the host's closed phrases, and
	// HostUnchanged says that the host wrote nothing.
	Cause         string `json:"cause,omitempty"`
	HostUnchanged bool   `json:"host_unchanged,omitempty"`
	// At is when the receipt landed; a verified live receipt records it as
	// the member's LiveVerifiedAt, the start of its observed-traffic window.
	At time.Time `json:"at,omitempty"`
}

// RecordSuccessorIssued binds the one idempotently minted successor to its run
// before the CSR response leaves the control plane. It is not a live verdict:
// only the later signed listener receipt may advance the gate. Keeping these
// facts separate lets a failed deploy still name the exact inventory row its
// automatic inverse must supersede.
func RecordSuccessorIssued(in Run, waveID, identityID, fingerprint string) (Run, error) {
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return in, errors.New("migration: issued successor fingerprint is required")
	}
	out := cloneRun(in)
	waveIndex, memberIndex := memberIndex(out, waveID, identityID)
	if waveIndex < 0 || !out.Waves[waveIndex].Started || out.Waves[waveIndex].Phase != PhaseVerifyingLive {
		return in, errors.New("migration: issued successor does not name the active published leaf gate")
	}
	if out.Status != RunRunning && out.Status != RunPaused {
		return in, fmt.Errorf("migration: issued successor is not licensed in run %s", out.Status)
	}
	member := &out.Waves[waveIndex].Members[memberIndex]
	if member.Binding.SuccessorFingerprint != "" && member.Binding.SuccessorFingerprint != fingerprint {
		return in, errors.New("migration: issued successor fingerprint conflicts with retained issuance")
	}
	member.Binding.SuccessorFingerprint = fingerprint
	return out, nil
}

// MemberBinding is the immutable authority for every estate effect a run may
// publish. It is captured when the operator starts the run. Recovery therefore
// never re-reads a deployment target that may have been edited after review.
// AnchorPEM and certificate metadata are public; private-key material has no
// field in this contract.
type MemberBinding struct {
	IssuingAuthorityID string `json:"issuing_authority_id"`
	// IssuingAuthoritySource is "external" when the successor's issuer is a
	// vendor CA from the external CA registry (P3-L2), named by
	// IssuingAuthorityID; empty for a trstctl authority.
	IssuingAuthoritySource string           `json:"issuing_authority_source,omitempty"`
	Issuance               *IssuanceBinding `json:"issuance,omitempty"`
	TargetID               string           `json:"target_id"`
	TargetRevision         string           `json:"target_revision"`
	Connector              string           `json:"connector"`
	Target                 string           `json:"target"`
	TargetConfig           json.RawMessage  `json:"target_config"`
	// RequiredAgentID is empty only for a cloud-store member (A166), which no
	// agent executes.
	RequiredAgentID        string   `json:"required_agent_id,omitempty"`
	TrustAnchorPath        string   `json:"trust_anchor_path"`
	TrustAnchorPEM         []byte   `json:"trust_anchor_pem"`
	TrustAnchorFingerprint string   `json:"trust_anchor_fingerprint"`
	VerifyAddress          string   `json:"verify_address"`
	VerifyServerName       string   `json:"verify_server_name,omitempty"`
	SubjectCommonName      string   `json:"subject_common_name"`
	SubjectDNSNames        []string `json:"subject_dns_names"`
	SubjectIPAddresses     []string `json:"subject_ip_addresses,omitempty"`
	// SubjectEmailAddresses and SubjectURIs are the rfc822Name and URI halves of
	// the binding (A35 extension), frozen from the predecessor exactly: a
	// successor asserts every identifier the predecessor carried and no other.
	SubjectEmailAddresses    []string `json:"subject_email_addresses,omitempty"`
	SubjectURIs              []string `json:"subject_uris,omitempty"`
	PredecessorCertificateID string   `json:"predecessor_certificate_id"`
	PredecessorFingerprint   string   `json:"predecessor_fingerprint"`
	// PredecessorNotAfter is when the predecessor ends. A rollback does not put
	// an ended certificate back into service.
	PredecessorNotAfter *time.Time `json:"predecessor_not_after,omitempty"`
	// TrustAlreadyHeld says why this host needs no new anchor. Such a member has
	// no trust work, and a rollback removes nothing that the run did not install.
	TrustAlreadyHeld string `json:"trust_already_held,omitempty"`
	// PredecessorSource and PredecessorExternalCAID record where the predecessor
	// came from (A34): its inventory source as recorded, and, for a leaf the
	// external CA registry issued, that authority's id as authenticated from the
	// issuance event. A migration replaces the leaf a target serves whichever
	// authority issued it; these fields keep that provenance in the run.
	PredecessorSource       string `json:"predecessor_source,omitempty"`
	PredecessorExternalCAID string `json:"predecessor_external_ca_id,omitempty"`
	// ExecutionModel is ExecutionHost (the default when empty),
	// ExecutionAppliance (A33) or ExecutionCloudStore (A166). It decides which
	// stages the member has work in and which agent role, if any, the outbox
	// rows demand.
	ExecutionModel string `json:"execution_model,omitempty"`
	// PredecessorCAID is the exact responder/revocation authority. Incident
	// response requires it; a generic migration may leave it empty. A planned
	// switch away from an external CA (P3-L2) leaves it empty and revokes
	// through PredecessorExternalCAID, the vendor that issued the predecessor.
	PredecessorCAID string `json:"predecessor_ca_id,omitempty"`
	// Environment is frozen from the owner and target classification. Game-day
	// validation accepts only an explicit non-production value.
	Environment          string `json:"environment,omitempty"`
	SuccessorFingerprint string `json:"successor_fingerprint,omitempty"`
	// ObservedAddresses are where an observer sees this endpoint's traffic
	// when NAT or a load balancer sits in front of VerifyAddress: the
	// backends (host:port) the observer is beside (X3-L2), frozen from the
	// deployment target's observed_addresses.
	ObservedAddresses []string `json:"observed_addresses,omitempty"`
}

// OnAppliance reports whether the member's leaf work executes on a network
// relay against an appliance (A33), which has no trust stage of its own.
func (b MemberBinding) OnAppliance() bool { return b.ExecutionModel == ExecutionAppliance }

// OnControlPlane reports whether the member's leaf work executes on the
// control plane's own client against a cloud certificate store (A166). No
// agent is bound to it.
func (b MemberBinding) OnControlPlane() bool { return b.ExecutionModel == ExecutionCloudStore }

// HasTrustStage reports whether the member distributes a trust anchor. Only a
// host member does: an appliance or a cloud store holds no trust store this
// control plane manages, so the hosts that must trust the new anchor are
// members of their own.
func (b MemberBinding) HasTrustStage() bool {
	return !b.OnAppliance() && !b.OnControlPlane() && b.TrustAlreadyHeld == ""
}

// IssuanceBinding freezes the certificate profile and lifetime reviewed when
// the run starts. It has the same wire shape as the store's issuance binding,
// while keeping the event-sourced migration aggregate independent of storage.
type IssuanceBinding struct {
	ProfileName         string `json:"profile_name,omitempty"`
	ProfileID           string `json:"profile_id,omitempty"`
	ProfileVersion      int    `json:"profile_version,omitempty"`
	ProfileSpecDigest   string `json:"profile_spec_digest,omitempty"`
	RequestedTTLSeconds int64  `json:"requested_ttl_seconds"`
	EffectiveTTLSeconds int64  `json:"effective_ttl_seconds"`
}

// RunMember carries gate state beside the immutable command authority that
// produced it. Signed receipts remain in the job/event ledgers and are joined
// by run, wave, member, and stage.
type RunMember struct {
	IdentityID   string        `json:"identity_id"`
	Binding      MemberBinding `json:"binding"`
	TrustVerdict Verdict       `json:"trust_verdict,omitempty"`
	// TrustUnchanged says that the host refused the trust file and wrote nothing, so that a
	// rollback has nothing to remove there.
	TrustUnchanged           bool    `json:"trust_unchanged,omitempty"`
	SuccessorVerdict         Verdict `json:"successor_verdict,omitempty"`
	RevocationVerdict        Verdict `json:"revocation_verdict,omitempty"`
	RollbackSuccessorVerdict Verdict `json:"rollback_successor_verdict,omitempty"`
	RollbackTrustVerdict     Verdict `json:"rollback_trust_verdict,omitempty"`
	// TrafficVerdict is the observed-traffic gate (X3); LiveVerifiedAt is
	// when the live receipt for the successor landed.
	TrafficVerdict Verdict    `json:"traffic_verdict,omitempty"`
	LiveVerifiedAt *time.Time `json:"live_verified_at,omitempty"`
	// Attempt counts retries of this member's current gate after a failed
	// verification in a planned switch (P3); it keys the retried work.
	Attempt int `json:"attempt,omitempty"`
	// KeptSuccessor says why a rollback leaves this member on its successor
	// and the new trust: putting its predecessor back would break the service.
	KeptSuccessor string `json:"kept_successor,omitempty"`
	// KeptTrust says that a rollback left this member's trust file, because it
	// or another service on the host stays on the new certificate.
	KeptTrust bool `json:"kept_trust,omitempty"`
	// TakenBack says that a person put this service back on its previous certificate and it
	// has not moved again since. Generation counts how often it was moved again, so that the
	// new work is not mistaken for the finished one.
	TakenBack   bool       `json:"taken_back,omitempty"`
	TakenBackAt *time.Time `json:"taken_back_at,omitempty"`
	Generation  int        `json:"generation,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

type RunWave struct {
	ID         string      `json:"id"`
	Ordinal    int         `json:"ordinal"`
	Members    []RunMember `json:"members"`
	Phase      Phase       `json:"phase"`
	Started    bool        `json:"started"`
	HaltReason string      `json:"halt_reason,omitempty"`
	// Confirm holds the run before this cohort until a person resumes it.
	Confirm bool `json:"confirm,omitempty"`
}

// Run is the event-projected executable aggregate. RollbackWaveID and
// RollbackStage are durable cursors, so a restart resumes the same newest-first
// inverse rather than recalculating from mutable estate state.
type Run struct {
	ID              string           `json:"id"`
	PlanID          string           `json:"plan_id,omitempty"`
	Incident        *IncidentPlan    `json:"incident,omitempty"`
	Status          RunStatus        `json:"status"`
	Waves           []RunWave        `json:"waves"`
	HaltReason      string           `json:"halt_reason,omitempty"`
	RollbackWaveID  string           `json:"rollback_wave_id,omitempty"`
	RollbackStage   ObservationStage `json:"rollback_stage,omitempty"`
	RollbackAttempt int              `json:"rollback_attempt,omitempty"`
	PauseReason     string           `json:"pause_reason,omitempty"`
	// TakeBack names the members that the running rollback puts back; empty means all of them.
	TakeBack []string `json:"take_back,omitempty"`
	// AwaitingConfirmation is the cohort that the paused run holds for a person.
	AwaitingConfirmation string `json:"awaiting_confirmation,omitempty"`
	// AnchorRemovals are the trust files of the compromised CA that a person had removed.
	AnchorRemovals []AnchorRemoval `json:"anchor_removals,omitempty"`
	// EndReason is why a person ended a halted run.
	EndReason string `json:"end_reason,omitempty"`
	// RequireObservedTraffic holds each wave's live gate until an observer
	// has also seen new connections at every member's endpoint (X3); a member
	// still unobserved ObservedTrafficWindowSeconds after going live pauses
	// the run instead of letting it advance.
	RequireObservedTraffic       bool `json:"require_observed_traffic,omitempty"`
	ObservedTrafficWindowSeconds int  `json:"observed_traffic_window_seconds,omitempty"`
	// RevokePredecessors makes the run a planned CA switch (P3): once a
	// member's successor is verified live, its predecessor is revoked through
	// the CA that issued it (reason superseded), never before. A failed
	// verification pauses such a run instead of rolling its cohort back;
	// resuming retries the failed members, and a rollback stays the
	// operator's call.
	RevokePredecessors bool `json:"revoke_predecessors,omitempty"`
	// Approval is the exact single-use operation approval that authorized the
	// start when a member issues under an approval-required profile (A40). It
	// mirrors the store's approval-use wire shape so the aggregate stays
	// independent of storage; the projector validates and consumes it in the
	// same transaction that records the run.
	Approval *ApprovalUse `json:"approval,omitempty"`
}

// ApprovalUse is the wire shape of one consumed operation approval.
type ApprovalUse struct {
	RequestID         string           `json:"request_id"`
	IntentDigest      string           `json:"intent_digest"`
	Requester         string           `json:"requester"`
	ResourceKind      string           `json:"resource_kind"`
	ResourceID        string           `json:"resource_id"`
	Action            string           `json:"action"`
	FromState         string           `json:"from_state,omitempty"`
	ToState           string           `json:"to_state,omitempty"`
	TargetVersion     uint64           `json:"target_version"`
	RequiredApprovals int              `json:"required_approvals"`
	Reason            string           `json:"reason,omitempty"`
	EvidenceRefs      []string         `json:"evidence_refs,omitempty"`
	Issuance          *IssuanceBinding `json:"issuance,omitempty"`
}

// ApprovedMember begins the evidence line of one member that a second person approved, and
// ApprovedPredecessor is the part that names the certificate it replaces.
func ApprovedMember(identityID string) string { return "member:" + identityID + ":" }

func ApprovedPredecessor(certificateID, fingerprint string) string {
	return ":predecessor:" + certificateID + "/" + fingerprint + ":"
}

// CoversMember reports whether the approval was given for this member with the certificate
// that it replaces, and so for the names on that certificate.
func (u *ApprovalUse) CoversMember(identityID, predecessorID string) bool {
	return u != nil && identityID != "" && predecessorID != "" && slices.ContainsFunc(u.EvidenceRefs, func(ref string) bool {
		return strings.HasPrefix(ref, ApprovedMember(identityID)) && strings.Contains(ref, ":predecessor:"+predecessorID+"/")
	})
}

// StartRun validates and starts only the lowest-ordinal cohort.
func StartRun(in Run) (Run, []Action, error) {
	if err := validateRun(in); err != nil {
		return in, nil, err
	}
	out := cloneRun(in)
	sort.SliceStable(out.Waves, func(i, j int) bool { return out.Waves[i].Ordinal < out.Waves[j].Ordinal })
	out.Status = RunRunning
	out.HaltReason = ""
	out.PauseReason = ""
	out.RollbackWaveID = ""
	out.RollbackStage = ""
	out.RollbackAttempt = 0
	out.TakeBack, out.AwaitingConfirmation = nil, ""
	for i := range out.Waves {
		out.Waves[i].Phase = PhasePlanned
		out.Waves[i].Started = false
		out.Waves[i].HaltReason = ""
	}
	actions := openWave(&out, 0)
	return out, actions, nil
}

// openWave starts a cohort at its trust gate. Appliance and cloud-store members
// have no trust work (A33, A166): their trust stage is marked not applicable,
// and a cohort with no host member has nothing to wait for, so it moves
// straight to the leaf gate and licenses its successor issuance.
func openWave(out *Run, index int) []Action {
	wave := &out.Waves[index]
	wave.Phase = PhaseVerifyingTrust
	wave.Started = true
	for i := range wave.Members {
		if !wave.Members[i].Binding.HasTrustStage() && wave.Members[i].TrustVerdict == "" {
			wave.Members[i].TrustVerdict = VerdictNotApplicable
		}
	}
	if allVerified(*wave, StageTrust) {
		wave.Phase = PhaseVerifyingLive
		return actionsFor(*wave, ActionIssueSuccessor)
	}
	return actionsFor(*wave, ActionDistributeTrust)
}

// openRollbackTrust enters the trust-removal stage of a rollback. Appliance and
// cloud-store members have no anchor to remove (A33, A166); a cohort with no
// host member finishes the stage at once. So does a host that refused the file and wrote nothing.
func openRollbackTrust(out *Run, waveIndex int) []Action {
	out.RollbackStage = StageRollbackTrust
	wave := &out.Waves[waveIndex]
	kept := keptTrust(*out)
	earlier := earlierTrust(*out, waveIndex)
	for i := range wave.Members {
		b := wave.Members[i].Binding
		target := trustTarget{b.RequiredAgentID, b.TrustAnchorPath}
		keep := b.HasTrustStage() && (kept[target] || earlier[target])
		if (!b.HasTrustStage() || wave.Members[i].TrustUnchanged || keep) && wave.Members[i].RollbackTrustVerdict == "" {
			wave.Members[i].KeptTrust = keep
			wave.Members[i].RollbackTrustVerdict = VerdictNotApplicable
		}
	}
	if allVerified(*wave, StageRollbackTrust) {
		return finishRollbackWave(out, waveIndex)
	}
	return missingActions(*wave, StageRollbackTrust, ActionRemoveTrust)
}

// openRollbackSuccessor enters the leaf stage of a rollback. A member that
// keeps its successor has no leaf to put back.
func openRollbackSuccessor(out *Run, waveIndex int) []Action {
	out.RollbackStage = StageRollbackSuccessor
	wave := &out.Waves[waveIndex]
	for i := range wave.Members {
		if wave.Members[i].KeptSuccessor != "" && wave.Members[i].RollbackSuccessorVerdict == "" {
			wave.Members[i].RollbackSuccessorVerdict = VerdictNotApplicable
		}
	}
	if len(out.TakeBack) > 0 {
		return rollbackActions(*out, *wave)
	}
	if allVerified(*wave, StageRollbackSuccessor) {
		return openRollbackTrust(out, waveIndex)
	}
	return missingActions(*wave, StageRollbackSuccessor, ActionRollbackSuccessor)
}

type trustTarget struct{ agentID, path string }

// keptTrust names the trust files that a member keeping its successor needs, so
// that a rollback of another member on the same host does not remove them.
func keptTrust(run Run) map[trustTarget]bool {
	out := map[trustTarget]bool{}
	for _, wave := range run.Waves {
		for _, member := range wave.Members {
			if member.KeptSuccessor != "" {
				out[trustTarget{member.Binding.RequiredAgentID, member.Binding.TrustAnchorPath}] = true
			}
		}
	}
	return out
}

// keepEndedPredecessors marks, in every cohort a rollback will visit, the
// members whose previous certificate has ended by at.
func keepEndedPredecessors(out *Run, at time.Time) {
	for wi := range out.Waves {
		wave := &out.Waves[wi]
		if !wave.Started || !successorWorkWasPublished(*wave) {
			continue
		}
		for mi := range wave.Members {
			end := wave.Members[mi].Binding.PredecessorNotAfter
			if end != nil && !at.IsZero() && !at.Before(*end) {
				wave.Members[mi].KeptSuccessor = "the previous certificate ended on " + end.UTC().Format("2006-01-02 15:04 UTC")
			}
		}
	}
}

// finishRollbackWave closes a rolled-back cohort and moves the cursor to the
// next one that may have live successors, or ends the rollback.
func finishRollbackWave(out *Run, waveIndex int) []Action {
	out.Waves[waveIndex].Phase = PhaseRolledBack
	if next := nextRollbackWave(*out, waveIndex); next >= 0 {
		out.RollbackWaveID = out.Waves[next].ID
		return openRollbackSuccessor(out, next)
	}
	out.Status = RunRolledBack
	out.RollbackWaveID = ""
	out.RollbackStage = ""
	return nil
}

// Observe applies one already-authorized signed fact and returns newly licensed
// work. Exact duplicates are no-ops; semantic drift is refused.
func Observe(in Run, obs Observation) (Run, []Action, error) {
	out := cloneRun(in)
	waveIndex, memberIndex := memberIndex(out, obs.WaveID, obs.IdentityID)
	if waveIndex < 0 {
		return in, nil, errors.New("migration: observation does not name a run member")
	}
	if obs.Verdict != VerdictVerified && obs.Verdict != VerdictFailed {
		return in, nil, fmt.Errorf("migration: unsupported observation verdict %q", obs.Verdict)
	}
	if obs.Stage == StageRevocation && obs.Verdict != VerdictVerified {
		return in, nil, errors.New("migration: predecessor revocation accepts only a verified control-plane receipt")
	}
	if obs.Stage == StageObservedTraffic && (obs.Verdict != VerdictVerified || !in.RequireObservedTraffic) {
		return in, nil, errors.New("migration: observed traffic is verified wire evidence for a run that requires it; its absence pauses the run")
	}
	member := &out.Waves[waveIndex].Members[memberIndex]
	if obs.Stage == StageRollbackTrust && obs.Verdict == VerdictFailed && member.TrustUnchanged {
		// The removal was sent before the host said that it had refused the file. There is none.
		obs.Verdict = VerdictNotApplicable
	}
	verdict := verdictForStage(member, obs.Stage)
	if verdict == nil {
		return in, nil, fmt.Errorf("migration: unsupported observation stage %q", obs.Stage)
	}
	if *verdict != "" {
		if *verdict == obs.Verdict {
			if obs.Stage == StageSuccessor && obs.Verdict == VerdictVerified &&
				strings.TrimSpace(obs.SuccessorFingerprint) != "" &&
				member.Binding.SuccessorFingerprint != "" &&
				member.Binding.SuccessorFingerprint != strings.TrimSpace(obs.SuccessorFingerprint) {
				return in, nil, errors.New("migration: successor fingerprint conflicts with retained evidence")
			}
			return out, nil, nil
		}
		return in, nil, errors.New("migration: observation conflicts with the retained signed verdict")
	}
	// Every member effect in a gate is published together. Another member can
	// fail while this job is still leased. Its later signed receipt must close
	// cleanly so the inverse queued in the same effect lane can run; it must not
	// restart forward progress. Retaining a late successor fingerprint also
	// gives the rollback projection the most exact inventory identity available.
	if (out.Status == RunRollingBack || (out.Status == RunHalted && out.RollbackWaveID != "")) &&
		(obs.Stage == StageTrust || obs.Stage == StageSuccessor) && out.Waves[waveIndex].Started {
		if obs.Stage == StageSuccessor && obs.Verdict == VerdictVerified {
			fingerprint := strings.TrimSpace(obs.SuccessorFingerprint)
			if member.Binding.SuccessorFingerprint != "" && fingerprint != "" &&
				member.Binding.SuccessorFingerprint != fingerprint {
				return in, nil, errors.New("migration: successor fingerprint conflicts with retained evidence")
			}
			if fingerprint != "" {
				member.Binding.SuccessorFingerprint = fingerprint
			}
		}
		*verdict = obs.Verdict
		if obs.Stage == StageTrust {
			member.TrustUnchanged = obs.HostUnchanged
		}
		return out, nil, nil
	}
	if err := requireObservationPhase(out, waveIndex, obs.Stage); err != nil {
		return in, nil, err
	}
	*verdict = obs.Verdict
	if obs.Stage == StageTrust {
		member.TrustUnchanged = obs.HostUnchanged
	}
	if obs.Stage == StageRevocation && !obs.At.IsZero() && Led(out) {
		at := obs.At.UTC()
		member.RevokedAt = &at
	}
	if obs.Stage == StageSuccessor && obs.Verdict == VerdictVerified {
		fingerprint := strings.TrimSpace(obs.SuccessorFingerprint)
		if member.Binding.SuccessorFingerprint != "" && fingerprint != "" &&
			member.Binding.SuccessorFingerprint != fingerprint {
			return in, nil, errors.New("migration: successor fingerprint conflicts with retained evidence")
		}
		if fingerprint != "" {
			member.Binding.SuccessorFingerprint = fingerprint
		}
		if !obs.At.IsZero() {
			at := obs.At.UTC()
			member.LiveVerifiedAt = &at
		}
	}
	wave := &out.Waves[waveIndex]
	if obs.Verdict == VerdictFailed {
		reason := fmt.Sprintf("%s verification failed for member %s in wave %s%s", obs.Stage, obs.IdentityID, obs.WaveID, failureWhere(member.Binding, obs.Stage))
		if obs.Cause != "" {
			reason += ": " + obs.Cause
		}
		if out.Status == RunRollingBack {
			out.Status = RunHalted
			out.HaltReason = "rollback halted: " + reason
			wave.HaltReason = out.HaltReason
			return out, nil, nil
		}
		if pausesOnFailure(out) {
			// A planned switch stops here: nothing further is published until
			// the operator resumes (retrying the failed members) or rolls back.
			out.Status = RunPaused
			out.PauseReason = reason
			wave.HaltReason = reason
			return out, nil, nil
		}
		out.HaltReason = reason
		wave.HaltReason = reason
		return beginRollback(out, reason, obs.At)
	}
	gate := obs.Stage
	if gate == StageObservedTraffic {
		gate = StageSuccessor // wire evidence completes the same live gate
	}
	if len(out.TakeBack) > 0 && obs.Stage == StageRollbackSuccessor {
		if len(rollbackActions(out, *wave)) > 0 {
			return out, nil, nil
		}
		actions := finishTakeBackWave(&out, waveIndex, obs.At)
		return out, actions, nil
	}
	if !allVerified(*wave, obs.Stage) || (gate == StageSuccessor && !liveGatePassed(out, *wave)) {
		return out, nil, nil
	}
	// A pause cannot recall a job already leased to an agent. Retain its signed
	// fact, but publish no next-stage work until ResumeRun explicitly releases
	// this complete gate.
	if out.Status == RunPaused {
		return out, nil, nil
	}

	switch gate {
	case StageTrust:
		wave.Phase = PhaseVerifyingLive
		return out, actionsFor(*wave, ActionIssueSuccessor), nil
	case StageSuccessor:
		if revokesPerWave(out) {
			wave.Phase = PhaseRevokingPredecessor
			return out, actionsFor(*wave, ActionRevokePredecessor), nil
		}
		wave.Phase = PhaseComplete
		actions := advance(&out)
		return out, actions, nil
	case StageRevocation:
		wave.Phase = PhaseComplete
		actions := advance(&out)
		return out, actions, nil
	case StageRollbackSuccessor:
		actions := openRollbackTrust(&out, waveIndex)
		return out, actions, nil
	case StageRollbackTrust:
		actions := finishRollbackWave(&out, waveIndex)
		return out, actions, nil
	default:
		return in, nil, fmt.Errorf("migration: unsupported observation stage %q", obs.Stage)
	}
}

// EndRun ends a halted run for a reason a person gives, so that it no longer counts as open work. The
// hosts keep what the run changed on them; rolling back first undoes it.
func EndRun(in Run, reason string) (Run, error) {
	if in.Status != RunHalted {
		return in, fmt.Errorf("migration: only a halted run can be ended, and this one is %q", in.Status)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return in, errors.New("migration: a reason is required to end a run")
	}
	out := cloneRun(in)
	out.Status = RunEnded
	out.EndReason = reason
	return out, nil
}

// failureWhere names the file and the host, or the check, that a failed verification was about.
func failureWhere(b MemberBinding, stage ObservationStage) string {
	host := ""
	if b.RequiredAgentID != "" {
		host = " on the host of agent " + b.RequiredAgentID
	}
	switch stage {
	case StageTrust, StageRollbackTrust:
		if b.TrustAnchorPath != "" {
			return " (trust file " + b.TrustAnchorPath + host + ")"
		}
	case StageSuccessor, StageRollbackSuccessor:
		if b.VerifyAddress != "" {
			return " (live check of " + b.VerifyAddress + host + ")"
		}
	}
	return ""
}

// Guidance says what can be done with a run now, and why it stands still if it does. The
// sentence is for a person who was refused an operation.
func Guidance(run Run) string {
	switch run.Status {
	case RunHalted:
		if run.RollbackWaveID != "" {
			return "The rollback stopped: " + run.HaltReason + ". Repair the cause on the host, then start the rollback again; it retries the step that failed. Or end the run with a reason; what it changed on the hosts then stays. A halted run cannot be resumed."
		}
		return "The run stopped: " + run.HaltReason + ". Start a rollback to undo what it did, or end the run with a reason; what it changed on the hosts then stays. A halted run cannot be resumed."
	case RunPaused:
		return "The run is paused" + reasonSuffix(run.PauseReason) + " Resume it to retry, or start a rollback."
	case RunRunning:
		return "The run is running. Pause it, or start a rollback."
	case RunRollingBack:
		return "The run is rolling back; wait for it to end."
	case RunComplete:
		return "The run is complete. Start a rollback to undo it."
	case RunRolledBack:
		if run.HaltReason != "" {
			return "The run was rolled back: " + run.HaltReason + ". Repair the cause, then start a new run."
		}
		return "The run is rolled back and nothing more can be done with it."
	case RunEnded:
		return "The run was ended: " + run.EndReason + ". Nothing more can be done with it."
	}
	return ""
}

func reasonSuffix(reason string) string {
	if reason == "" {
		return "."
	}
	return ": " + reason + "."
}

// PauseRun holds advancement after work already leased to an agent. Signed
// receipts may still arrive, but the receiver refuses to advance the aggregate
// until ResumeRun is called; no new cohort or stage is published meanwhile.
func PauseRun(in Run, reason string) (Run, error) {
	if in.Status == RunPaused && in.AwaitingConfirmation != "" {
		return in, fmt.Errorf("migration: nothing to pause: the run already waits for a person to confirm group %q. "+
			"Resume it to move that group, or take back what has moved", in.AwaitingConfirmation)
	}
	if in.Status != RunRunning {
		return in, fmt.Errorf("migration: run in %q cannot be paused", in.Status)
	}
	out := cloneRun(in)
	out.Status = RunPaused
	out.PauseReason = strings.TrimSpace(reason)
	return out, nil
}

// ResumeRun releases an operator pause. Current-stage receipts are retained;
// ReconcileActions returns the exact work still required to complete the gate.
func ResumeRun(in Run) (Run, []Action, error) {
	if in.Status != RunPaused {
		return in, nil, fmt.Errorf("migration: run in %q cannot be resumed", in.Status)
	}
	out := cloneRun(in)
	out.Status = RunRunning
	out.PauseReason = ""
	out.AwaitingConfirmation = ""
	if pausesOnFailure(out) {
		if retry := retryFailedMembers(&out); len(retry) > 0 {
			return out, retry, nil
		}
	}
	for waveIndex := range out.Waves {
		wave := &out.Waves[waveIndex]
		switch {
		case wave.Phase == PhaseVerifyingTrust && allVerified(*wave, StageTrust):
			wave.Phase = PhaseVerifyingLive
			return out, actionsFor(*wave, ActionIssueSuccessor), nil
		case wave.Phase == PhaseVerifyingLive && liveGatePassed(out, *wave):
			if revokesPerWave(out) {
				wave.Phase = PhaseRevokingPredecessor
				return out, actionsFor(*wave, ActionRevokePredecessor), nil
			}
			wave.Phase = PhaseComplete
			actions := advance(&out)
			return out, actions, nil
		}
		if waveInProgress(*wave) {
			return out, ReconcileActions(out), nil
		}
	}
	// Nothing is under way: this resume is the person's word to go on with the next cohort,
	// or, when every cohort has moved, to move again what was taken back.
	if next := nextPlannedWave(out, -1); next >= 0 {
		actions := openWave(&out, next)
		return out, actions, nil
	}
	if next := firstTakenBackWave(out); next >= 0 {
		actions := reopenTakenBack(&out, next)
		return out, actions, nil
	}
	return out, ReconcileActions(out), nil
}

// ReconcileActions reconstructs only unfinished work for the aggregate's
// current durable cursor. Outbox idempotency makes republishing safe.
func ReconcileActions(run Run) []Action {
	if run.Status == RunComplete {
		return pendingAnchorRemovals(run)
	}
	if run.Status == RunPaused || run.Status == RunHalted || run.Status == RunRolledBack || run.Status == RunEnded {
		return nil
	}
	if run.Status == RunRollingBack {
		for _, wave := range run.Waves {
			if wave.ID != run.RollbackWaveID {
				continue
			}
			kind := ActionRollbackSuccessor
			if run.RollbackStage == StageRollbackTrust {
				kind = ActionRemoveTrust
			}
			if len(run.TakeBack) > 0 {
				return rollbackActions(run, wave)
			}
			return missingActions(wave, run.RollbackStage, kind)
		}
		return nil
	}
	for _, wave := range run.Waves {
		switch wave.Phase {
		case PhaseVerifyingTrust:
			return missingActions(wave, StageTrust, ActionDistributeTrust)
		case PhaseVerifyingLive:
			return missingActions(wave, StageSuccessor, ActionIssueSuccessor)
		case PhaseRevokingPredecessor:
			return missingActions(wave, StageRevocation, ActionRevokePredecessor)
		}
	}
	return nil
}

// StartRollback begins with the highest-ordinal wave whose successor may be
// live. Trust-only or never-started cohorts need no leaf inverse.
func StartRollback(in Run, at time.Time) (Run, []Action, error) {
	if in.Status != RunHalted && in.Status != RunComplete && in.Status != RunRunning && in.Status != RunPaused {
		return in, nil, fmt.Errorf("migration: run in %q cannot start rollback", in.Status)
	}
	out := cloneRun(in)
	if revokesPredecessors(out) {
		guard := out.Waves
		if in.Incident == nil && in.RevokePredecessors {
			// A planned switch rolls back only its newest started cohort;
			// cohorts that finished have revoked predecessors and stay switched.
			guard = nil
			if i := newestStartedWave(out); i >= 0 {
				guard = out.Waves[i : i+1]
			}
		}
		for _, wave := range guard {
			if wave.Phase == PhaseRevokingPredecessor || hasVerified(wave, StageRevocation) {
				return in, nil, errors.New("migration: predecessor revocation is irreversible; rollback must start before that gate")
			}
		}
	}
	if out.Status == RunHalted && out.RollbackWaveID != "" {
		return retryRollback(out)
	}
	out.TakeBack, out.AwaitingConfirmation = nil, ""
	rolling, actions, err := beginRollback(out, out.HaltReason, at)
	if err == nil && noneGoesBack(out, rolling) {
		return in, nil, errors.New("migration: no service in this run can go back" + keptReasons(rolling) +
			"; issue a new certificate from the old CA for each service that must leave the new one")
	}
	return rolling, actions, err
}

// noneGoesBack reports that a rollback would keep every successor it would
// otherwise have replaced, and would change nothing else.
func noneGoesBack(before, after Run) bool {
	kept, other := false, false
	for wi, wave := range after.Waves {
		if !before.Waves[wi].Started {
			continue
		}
		published := successorWorkWasPublished(before.Waves[wi])
		for _, member := range wave.Members {
			switch {
			case member.KeptSuccessor != "":
				kept = true
			case published || member.Binding.HasTrustStage():
				other = true
			}
		}
	}
	return kept && !other
}

func retryRollback(out Run) (Run, []Action, error) {
	for wi := range out.Waves {
		if out.Waves[wi].ID != out.RollbackWaveID {
			continue
		}
		for mi := range out.Waves[wi].Members {
			verdict := verdictForStage(&out.Waves[wi].Members[mi], out.RollbackStage)
			if verdict != nil && *verdict == VerdictFailed {
				*verdict = ""
			}
		}
		out.Status = RunRollingBack
		out.RollbackAttempt++
		return out, ReconcileActions(out), nil
	}
	return out, nil, errors.New("migration: halted rollback cursor names no run wave")
}

func beginRollback(out Run, reason string, at time.Time) (Run, []Action, error) {
	index := newestStartedWave(out)
	if index < 0 {
		out.Status = RunRolledBack
		return out, nil, nil
	}
	out.Status = RunRollingBack
	out.HaltReason = strings.TrimSpace(reason)
	out.PauseReason = ""
	out.RollbackAttempt++
	out.RollbackWaveID = out.Waves[index].ID
	keepEndedPredecessors(&out, at)
	if successorWorkWasPublished(out.Waves[index]) {
		actions := openRollbackSuccessor(&out, index)
		return out, actions, nil
	}
	actions := openRollbackTrust(&out, index)
	return out, actions, nil
}

func validateRun(run Run) error {
	if strings.TrimSpace(run.ID) == "" || len(run.Waves) == 0 || len(run.Waves) > 100 {
		return errors.New("migration: run id and at least one wave are required")
	}
	if run.ObservedTrafficWindowSeconds < 0 || run.ObservedTrafficWindowSeconds > 7*24*3600 ||
		(run.ObservedTrafficWindowSeconds > 0 && !run.RequireObservedTraffic) {
		return errors.New("migration: observed_traffic_window_seconds needs require_observed_traffic and is at most seven days")
	}
	ordinals := map[int]bool{}
	members := map[string]bool{}
	for _, wave := range run.Waves {
		if strings.TrimSpace(wave.ID) == "" || wave.Ordinal <= 0 || len(wave.Members) == 0 {
			return errors.New("migration: every wave needs an id, positive ordinal, and members")
		}
		if ordinals[wave.Ordinal] {
			return errors.New("migration: wave ordinals must be unique")
		}
		ordinals[wave.Ordinal] = true
		for _, member := range wave.Members {
			id := strings.TrimSpace(member.IdentityID)
			if id == "" || members[id] {
				return errors.New("migration: every identity must appear exactly once")
			}
			members[id] = true
			if len(members) > 10000 {
				return errors.New("migration: run exceeds the 10000-member bound")
			}
		}
	}
	if err := validateIncidentPlan(run, members); err != nil {
		return err
	}
	return nil
}

func validateIncidentPlan(run Run, members map[string]bool) error {
	if run.Incident == nil {
		return nil
	}
	p := run.Incident
	if p.Mode != IncidentModeLive && p.Mode != IncidentModeGameDay {
		return fmt.Errorf("migration: incident mode %q is unsupported", p.Mode)
	}
	if p.RevocationStarted && !p.RevocationOnCommand {
		return errors.New("migration: revocation on command was not planned for this run")
	}
	if strings.TrimSpace(p.CompromisedIssuerID) == "" || strings.TrimSpace(p.ReplacementAuthorityID) == "" ||
		len(p.ExactTrustStoreIDs) == 0 || len(p.ExactTrustHosts) == 0 {
		return errors.New("migration: incident plan requires exact authorities and authoritative H1 trust scope")
	}
	affected := map[string]bool{}
	for _, id := range p.AffectedIdentityIDs {
		id = strings.TrimSpace(id)
		if id == "" || affected[id] {
			return errors.New("migration: incident affected identities must be non-empty and unique")
		}
		affected[id] = true
	}
	if len(affected) != len(members) {
		return errors.New("migration: incident cohorts must exactly cover the frozen affected identity set")
	}
	for id := range members {
		if !affected[id] {
			return errors.New("migration: incident cohort contains an identity outside its frozen scope")
		}
	}
	return nil
}

// ValidateRun checks aggregate shape without advancing it.
func ValidateRun(run Run) error { return validateRun(run) }

// ValidateExecutableRun additionally checks the immutable estate authority
// required to turn every action into one exact-agent outbox command.
func ValidateExecutableRun(run Run) error {
	if err := validateRun(run); err != nil {
		return err
	}
	switch run.Status {
	case RunRunning, RunPaused, RunHalted, RunRollingBack, RunRolledBack, RunComplete, RunEnded:
	default:
		return fmt.Errorf("migration: executable run has unsupported status %q", run.Status)
	}
	if refused := SharedBindings(run); len(refused) > 0 {
		return errors.New("migration: " + refused[0].Detail)
	}
	started := 0
	var authorityID, anchorFingerprint, authoritySource string
	var anchorPEM []byte
	for _, wave := range run.Waves {
		if _, ok := phaseOrder[wave.Phase]; !ok {
			return fmt.Errorf("migration: wave %s has unsupported phase %q", wave.ID, wave.Phase)
		}
		if wave.Started {
			started++
		} else if wave.Phase != PhasePlanned {
			return fmt.Errorf("migration: unstarted wave %s cannot have phase %q", wave.ID, wave.Phase)
		}
		for _, member := range wave.Members {
			b := member.Binding
			if b.Issuance != nil {
				issued := b.Issuance
				if issued.RequestedTTLSeconds <= 0 || issued.EffectiveTTLSeconds <= 0 ||
					issued.EffectiveTTLSeconds > issued.RequestedTTLSeconds ||
					(issued.ProfileName != "" && (issued.ProfileID == "" || issued.ProfileVersion <= 0 || issued.ProfileSpecDigest == "")) {
					return fmt.Errorf("migration: member %s has an incomplete immutable issuance profile", member.IdentityID)
				}
			}
			if err := validateMemberExecution(b, member.IdentityID); err != nil {
				return err
			}
			switch b.IssuingAuthoritySource {
			case "":
			case "external":
				// A vendor CA signs a CSR the host generated; a member the
				// control plane or a relay issues for has no CSR it can send.
				if b.ExecutionModel != "" && b.ExecutionModel != ExecutionHost {
					return fmt.Errorf("migration: member %s: a switch to an external CA moves host members only", member.IdentityID)
				}
				if run.Incident != nil {
					return fmt.Errorf("migration: incident member %s cannot move to an external CA", member.IdentityID)
				}
			default:
				return fmt.Errorf("migration: member %s names an unknown issuing authority source", member.IdentityID)
			}
			if authorityID == "" {
				authorityID, anchorFingerprint = b.IssuingAuthorityID, b.TrustAnchorFingerprint
				anchorPEM, authoritySource = b.TrustAnchorPEM, b.IssuingAuthoritySource
			} else if b.IssuingAuthorityID != authorityID || b.IssuingAuthoritySource != authoritySource ||
				b.TrustAnchorFingerprint != anchorFingerprint || !bytes.Equal(b.TrustAnchorPEM, anchorPEM) {
				return errors.New("migration: every member must retain the same reviewed CA authority and public anchor")
			}
			if run.RevokePredecessors && run.Incident == nil &&
				(strings.TrimSpace(b.PredecessorCAID) == "") == (strings.TrimSpace(b.PredecessorExternalCAID) == "") {
				return fmt.Errorf("migration: switch member %s has no exact predecessor revocation authority", member.IdentityID)
			}
			if run.Incident != nil {
				if strings.TrimSpace(b.PredecessorCAID) == "" {
					return fmt.Errorf("migration: incident member %s has no exact predecessor revocation authority", member.IdentityID)
				}
				if b.IssuingAuthorityID != run.Incident.ReplacementAuthorityID {
					return fmt.Errorf("migration: incident member %s replacement authority drifted from the plan", member.IdentityID)
				}
				if run.Incident.Mode == IncidentModeGameDay && !nonProductionEnvironment(b.Environment) {
					return fmt.Errorf("migration: game-day member %s is not explicitly non-production", member.IdentityID)
				}
			}
		}
	}
	if started == 0 {
		return errors.New("migration: executable run has no started wave")
	}
	if run.Status == RunRollingBack && (run.RollbackAttempt <= 0 || strings.TrimSpace(run.RollbackWaveID) == "" ||
		(run.RollbackStage != StageRollbackSuccessor && run.RollbackStage != StageRollbackTrust)) {
		return errors.New("migration: rolling back run has no durable rollback attempt cursor")
	}
	encoded, err := json.Marshal(run)
	if err != nil {
		return fmt.Errorf("migration: encode executable run for size check: %w", err)
	}
	if len(encoded) > maxExecutableRunBytes {
		return fmt.Errorf("migration: executable run exceeds the %d-byte event bound", maxExecutableRunBytes)
	}
	return nil
}

// SharedBinding is one member that a run cannot hold beside another one.
type SharedBinding struct{ Member, Detail string }

// SharedBindings lists the members that share what only one member, or one
// cohort, may use: a deployment target, or a trust file across cohorts. The
// assessment reports them and the start refuses them by the same rule.
func SharedBindings(run Run) []SharedBinding {
	var out []SharedBinding
	targets := map[string]bool{}
	trustWaves := map[trustTarget]string{}
	for _, wave := range run.Waves {
		for _, member := range wave.Members {
			b := member.Binding
			if targets[b.TargetID] {
				out = append(out, SharedBinding{member.IdentityID, fmt.Sprintf("deployment target %s appears more than once", b.TargetID)})
			}
			targets[b.TargetID] = true
			if !b.HasTrustStage() {
				continue
			}
			// A run that revokes on command takes a site back without touching its trust
			// file, and a full rollback keeps a file until its first cohort goes back.
			if run.Incident != nil && run.Incident.RevocationOnCommand {
				continue
			}
			trust := trustTarget{agentID: b.RequiredAgentID, path: b.TrustAnchorPath}
			if prior, found := trustWaves[trust]; found && prior != wave.ID {
				out = append(out, SharedBinding{member.IdentityID, fmt.Sprintf("agent trust path %s cannot be shared across waves: "+
					"wave %s already writes it on the same host; put these services in one wave, or give each wave its own trust file", b.TrustAnchorPath, prior)})
				continue
			}
			trustWaves[trust] = wave.ID
		}
	}
	return out
}

// JobKinds names the agent jobs a member needs to move and to go back. A
// cloud-store member needs none: the control plane carries it.
func (b MemberBinding) JobKinds() []string {
	switch {
	case b.OnControlPlane():
		return nil
	case b.OnAppliance():
		return []string{"connector.deploy", "connector.rollback"}
	case b.TrustAlreadyHeld != "":
		return []string{"endpoint.renew", "connector.rollback"}
	default:
		return []string{"trust.distribute", "endpoint.renew", "connector.rollback"}
	}
}

// validateMemberExecution checks the execution authority one member binds:
// who runs its leaf work, where its trust anchor goes and what its live gate
// observes. A host or appliance member names its exact agent, and its target
// names the same agent: credential redemption grants material only to the
// agent the target names, so an unnamed relay could claim but never deploy. A
// cloud-store member (A166) names no agent at all, because the control plane's
// own client carries its store; a target assigned to a relay is that relay's
// appliance-model member instead. Its live gate reads the store back rather
// than handshaking a listener, so it may omit verify_address.
func validateMemberExecution(b MemberBinding, identityID string) error {
	cloud := b.OnControlPlane()
	if strings.TrimSpace(b.IssuingAuthorityID) == "" || strings.TrimSpace(b.TargetID) == "" || strings.TrimSpace(b.TargetRevision) == "" ||
		strings.TrimSpace(b.Connector) == "" || strings.TrimSpace(b.Target) == "" ||
		(b.ExecutionModel != "" && b.ExecutionModel != ExecutionHost && b.ExecutionModel != ExecutionAppliance && !cloud) ||
		cloud != (strings.TrimSpace(b.RequiredAgentID) == "") ||
		(b.HasTrustStage() && strings.TrimSpace(b.TrustAnchorPath) == "") || (cloud && strings.TrimSpace(b.TrustAnchorPath) != "") ||
		len(b.TrustAnchorPEM) == 0 || strings.TrimSpace(b.TrustAnchorFingerprint) == "" ||
		(!cloud && strings.TrimSpace(b.VerifyAddress) == "") || strings.TrimSpace(b.SubjectCommonName) == "" ||
		(len(b.SubjectDNSNames) == 0 && len(b.SubjectIPAddresses) == 0 && len(b.SubjectEmailAddresses) == 0 && len(b.SubjectURIs) == 0) || strings.TrimSpace(b.PredecessorCertificateID) == "" ||
		strings.TrimSpace(b.PredecessorFingerprint) == "" || len(b.TargetConfig) == 0 {
		return fmt.Errorf("migration: member %s has incomplete immutable execution authority", identityID)
	}
	if len(b.TrustAnchorPEM) > maxExecutableAnchorBytes || len(b.TargetConfig) > maxExecutableConfigBytes {
		return fmt.Errorf("migration: member %s exceeds a bounded public anchor or target configuration", identityID)
	}
	var targetAssignment struct {
		Executor        string `json:"executor"`
		RequiredAgentID string `json:"required_agent_id"`
	}
	err := json.Unmarshal(b.TargetConfig, &targetAssignment)
	if cloud {
		if err != nil || strings.EqualFold(strings.TrimSpace(targetAssignment.Executor), "agent") || strings.TrimSpace(targetAssignment.RequiredAgentID) != "" {
			return fmt.Errorf("migration: cloud-store member %s target is assigned to an agent", identityID)
		}
		return nil
	}
	if err != nil || !strings.EqualFold(strings.TrimSpace(targetAssignment.Executor), "agent") {
		return fmt.Errorf("migration: member %s target does not bind an enrolled agent executor", identityID)
	}
	if strings.TrimSpace(targetAssignment.RequiredAgentID) != b.RequiredAgentID {
		return fmt.Errorf("migration: member %s target does not bind its exact agent", identityID)
	}
	return nil
}

// ValidateExecutableRunForStart validates immutable authority before StartRun
// changes the aggregate from planned to running.
func ValidateExecutableRunForStart(run Run) error {
	copy := cloneRun(run)
	copy.Status = RunRunning
	first, ordinal := -1, 0
	for i := range copy.Waves {
		copy.Waves[i].Phase = PhasePlanned
		copy.Waves[i].Started = false
		if first < 0 || copy.Waves[i].Ordinal < ordinal {
			first, ordinal = i, copy.Waves[i].Ordinal
		}
	}
	if first >= 0 {
		copy.Waves[first].Started = true
		copy.Waves[first].Phase = PhaseVerifyingTrust
	}
	return ValidateExecutableRun(copy)
}

// ValidateActions proves that an event cannot smuggle work past the aggregate's
// current durable gate. Empty is valid because many observations only retain a
// partial verdict; every non-empty set must be exactly the unfinished work the
// current cursor licenses.
func ValidateActions(run Run, actions []Action) error {
	if len(actions) == 0 {
		return nil
	}
	want := ReconcileActions(run)
	if len(actions) != len(want) {
		return errors.New("migration: event actions do not match the current safety gate")
	}
	keys := make(map[string]bool, len(want))
	for _, action := range want {
		keys[actionKey(action)] = true
	}
	for _, action := range actions {
		key := actionKey(action)
		if !keys[key] {
			return errors.New("migration: event action is not licensed by the current safety gate")
		}
		delete(keys, key)
	}
	if len(keys) != 0 {
		return errors.New("migration: event actions omit work licensed by the current safety gate")
	}
	return nil
}

func actionKey(action Action) string {
	return string(action.Kind) + "\x00" + action.WaveID + "\x00" + action.IdentityID
}

func cloneRun(in Run) Run {
	out := in
	out.TakeBack = append([]string(nil), in.TakeBack...)
	out.AnchorRemovals = append([]AnchorRemoval(nil), in.AnchorRemovals...)
	if in.Incident != nil {
		incident := *in.Incident
		incident.ExactTrustStoreIDs = append([]string(nil), in.Incident.ExactTrustStoreIDs...)
		incident.ExactTrustHosts = append([]string(nil), in.Incident.ExactTrustHosts...)
		incident.AffectedIdentityIDs = append([]string(nil), in.Incident.AffectedIdentityIDs...)
		out.Incident = &incident
	}
	out.Waves = append([]RunWave(nil), in.Waves...)
	for i := range out.Waves {
		out.Waves[i].Members = append([]RunMember(nil), in.Waves[i].Members...)
	}
	return out
}

func memberIndex(run Run, waveID, identityID string) (int, int) {
	for i := range run.Waves {
		if run.Waves[i].ID != waveID {
			continue
		}
		for j := range run.Waves[i].Members {
			if run.Waves[i].Members[j].IdentityID == identityID {
				return i, j
			}
		}
	}
	return -1, -1
}

func verdictForStage(member *RunMember, stage ObservationStage) *Verdict {
	switch stage {
	case StageTrust:
		return &member.TrustVerdict
	case StageSuccessor:
		return &member.SuccessorVerdict
	case StageRevocation:
		return &member.RevocationVerdict
	case StageRollbackSuccessor:
		return &member.RollbackSuccessorVerdict
	case StageRollbackTrust:
		return &member.RollbackTrustVerdict
	case StageObservedTraffic:
		return &member.TrafficVerdict
	default:
		return nil
	}
}

// liveGatePassed is the live gate: every successor verified live and, when
// the run requires it, every member's new connections observed on the wire.
func liveGatePassed(run Run, wave RunWave) bool {
	return allVerified(wave, StageSuccessor) && (!run.RequireObservedTraffic || allVerified(wave, StageObservedTraffic))
}

// AwaitingObservedTraffic lists the members of the run's verifying-live waves
// whose successor is verified live but whose traffic is not yet observed.
func AwaitingObservedTraffic(run Run) []RunMemberRef {
	if !run.RequireObservedTraffic {
		return nil
	}
	var out []RunMemberRef
	for _, wave := range run.Waves {
		if wave.Phase != PhaseVerifyingLive || !wave.Started {
			continue
		}
		for _, member := range wave.Members {
			if member.SuccessorVerdict == VerdictVerified && member.TrafficVerdict == "" {
				out = append(out, RunMemberRef{WaveID: wave.ID, Member: member})
			}
		}
	}
	return out
}

// RunMemberRef names one member with its wave.
type RunMemberRef struct {
	WaveID string
	Member RunMember
}

// ObservedTrafficWindow is how long a live member may wait for wire evidence
// before the run pauses: the run's setting, one hour by default.
func ObservedTrafficWindow(run Run) time.Duration {
	if run.ObservedTrafficWindowSeconds > 0 {
		return time.Duration(run.ObservedTrafficWindowSeconds) * time.Second
	}
	return time.Hour
}

func requireObservationPhase(run Run, waveIndex int, stage ObservationStage) error {
	wave := run.Waves[waveIndex]
	switch stage {
	case StageTrust:
		if (run.Status == RunRunning || run.Status == RunPaused) && wave.Phase == PhaseVerifyingTrust {
			return nil
		}
	case StageSuccessor, StageObservedTraffic:
		if (run.Status == RunRunning || run.Status == RunPaused) && wave.Phase == PhaseVerifyingLive {
			return nil
		}
	case StageRevocation:
		if revokesPredecessors(run) && (run.Status == RunRunning || run.Status == RunPaused) && wave.Phase == PhaseRevokingPredecessor {
			return nil
		}
	case StageRollbackSuccessor, StageRollbackTrust:
		if run.Status == RunRollingBack && run.RollbackWaveID == wave.ID && run.RollbackStage == stage {
			return nil
		}
	}
	return fmt.Errorf("migration: %s observation is not licensed in run %s wave phase %s", stage, run.Status, wave.Phase)
}

func allVerified(wave RunWave, stage ObservationStage) bool {
	for i := range wave.Members {
		verdict := verdictForStage(&wave.Members[i], stage)
		if verdict == nil {
			return false
		}
		if *verdict == VerdictNotApplicable && trustStage(stage) &&
			(!wave.Members[i].Binding.HasTrustStage() || (stage == StageRollbackTrust && wave.Members[i].TrustUnchanged)) {
			continue
		}
		if *verdict == VerdictNotApplicable && ((stage == StageRollbackTrust && wave.Members[i].KeptTrust) ||
			(stage == StageRollbackSuccessor && wave.Members[i].KeptSuccessor != "")) {
			continue
		}
		if *verdict != VerdictVerified {
			return false
		}
	}
	return true
}

// trustStage reports the two stages an appliance member has no work in (A33).
func trustStage(stage ObservationStage) bool {
	return stage == StageTrust || stage == StageRollbackTrust
}

// trustAction reports the two action kinds that never target an appliance.
func trustAction(kind ActionKind) bool {
	return kind == ActionDistributeTrust || kind == ActionRemoveTrust
}

func hasVerified(wave RunWave, stage ObservationStage) bool {
	for i := range wave.Members {
		verdict := verdictForStage(&wave.Members[i], stage)
		if verdict != nil && *verdict == VerdictVerified {
			return true
		}
	}
	return false
}

func actionsFor(wave RunWave, kind ActionKind) []Action {
	out := make([]Action, 0, len(wave.Members))
	for _, member := range wave.Members {
		if trustAction(kind) && !member.Binding.HasTrustStage() {
			continue
		}
		out = append(out, Action{Kind: kind, WaveID: wave.ID, IdentityID: member.IdentityID})
	}
	return out
}

func missingActions(wave RunWave, stage ObservationStage, kind ActionKind) []Action {
	out := make([]Action, 0, len(wave.Members))
	for i := range wave.Members {
		verdict := verdictForStage(&wave.Members[i], stage)
		if trustAction(kind) && !wave.Members[i].Binding.HasTrustStage() {
			continue
		}
		if verdict != nil && *verdict == "" {
			out = append(out, Action{Kind: kind, WaveID: wave.ID, IdentityID: wave.Members[i].IdentityID})
		}
	}
	return out
}

// Member returns a copy of one run member without exposing mutable aggregate
// slices to command construction.
func Member(run Run, waveID, identityID string) (RunMember, bool) {
	wi, mi := memberIndex(run, waveID, identityID)
	if wi < 0 {
		return RunMember{}, false
	}
	return run.Waves[wi].Members[mi], true
}

func nextPlannedWave(run Run, from int) int {
	for i := from + 1; i < len(run.Waves); i++ {
		if run.Waves[i].Phase == PhasePlanned || run.Waves[i].Phase == PhaseHalted {
			return i
		}
	}
	return -1
}

func newestStartedWave(run Run) int {
	best, ordinal := -1, -1
	for i := range run.Waves {
		wave := run.Waves[i]
		if wave.Started && wave.Phase != PhaseRolledBack && wave.Ordinal > ordinal {
			best, ordinal = i, wave.Ordinal
		}
	}
	return best
}

func nextRollbackWave(run Run, from int) int {
	// An incident or a planned switch revokes each completed cohort's
	// predecessor before advancing. Those predecessors cannot be made valid
	// again, so a failure inverse is deliberately bounded to the current cohort.
	if revokesPerWave(run) || (run.Incident == nil && run.RevokePredecessors) {
		return -1
	}
	best, ordinal := -1, -1
	current := run.Waves[from].Ordinal
	for i := range run.Waves {
		wave := run.Waves[i]
		if wave.Ordinal >= current || wave.Phase == PhaseRolledBack || !wave.Started {
			continue
		}
		if wave.Ordinal > ordinal {
			best, ordinal = i, wave.Ordinal
		}
	}
	return best
}

func successorWorkWasPublished(wave RunWave) bool {
	return wave.Phase == PhaseVerifyingLive || wave.Phase == PhaseRevokingPredecessor ||
		wave.Phase == PhaseComplete || hasVerified(wave, StageSuccessor)
}

func nonProductionEnvironment(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "test", "testing", "qa", "quality-assurance", "staging", "stage", "development", "dev", "sandbox", "game-day", "game_day", "non-production", "non_production", "nonproduction":
		return true
	default:
		return false
	}
}
