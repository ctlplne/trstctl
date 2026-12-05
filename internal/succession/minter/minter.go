// SPDX-License-Identifier: BUSL-1.1

// Package minter implements PCAS succession minting inside the AN-4 isolated
// signer. It attaches to the core signer through the feature-neutral
// signing.WithSuccessionMinter seam. The predecessor and successor private keys
// live inside the signer boundary and never cross it: a mint returns only the
// successor public key and the encoded dual-signed record (INV-1). The
// per-identity epoch floor is durable signer state that survives restart
// (INV-3, mint-time half).
//
// This package is the isolated-signing-process limb of the independent method
// claim (PCAS-claim-1): the process that does not release private key material,
// that enforces monotonicity of the algorithm-epoch value at the time of
// minting, that generates the second private key, and under whose control the
// first signature over the commitment is obtained.
package minter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/succession"
)

// Minter errors. They map to the signer's fail-closed refusals.
var (
	ErrPredecessorHandle     = errors.New("minter: unknown predecessor handle")
	ErrEpochNotCurrent       = errors.New("minter: asserted predecessor epoch is not the recorded high-water")
	ErrPolicyRequired        = errors.New("minter: a signed policy decision is required")
	ErrPolicyInvalid         = errors.New("minter: policy decision invalid")
	ErrAuthorizationRequired = errors.New("minter: a dual-control authorization is required")
	ErrAuthorizationInvalid  = errors.New("minter: authorization invalid")
	ErrKeygen                = errors.New("minter: successor key generation failed")
	ErrFloorPersist          = errors.New("minter: failed to persist epoch floor")
	ErrStrengthDowngrade     = errors.New("minter: refused forward succession to a weaker algorithm class absent break-glass")
	ErrAttestation           = errors.New("minter: successor-custody attestation verification failed")
	ErrDelegation            = errors.New("minter: succession violates the delegated-authority effective constraint")
)

// BreakGlassVerifier verifies a distinct, single-use, request-bound break-glass
// token authorizing a forward strength-downgrade succession, inside the signer
// (PCAS-claim-17 / INV-8). It is separate from the dual-control AuthVerifier.
type BreakGlassVerifier interface {
	VerifyAndConsume(token []byte, req signing.MintRequest) error
}

// KeyResolver returns the predecessor signer for an opaque in-signer handle. The
// private key stays inside the signer; only the Signer handle is returned.
type KeyResolver interface {
	Resolve(handle string) (crypto.Signer, error)
}

// FloorStore is the durable per-identity epoch-floor state of the signer. Load
// returns the sealed floors at startup (so a restart preserves them); Advance
// durably records a new floor before the succession is considered minted
// (record-then-activate).
type FloorStore interface {
	Load() (map[string]uint64, error)
	Advance(identityID string, epoch uint64) error
}

// PolicyVerifier verifies that a signed policy decision authorizes this specific
// request. It is passed the full request so a decision can be bound to the request's
// isolation scope (identity, tenant, deployment) and target — not just (identity,
// target) — closing a scope-confusion replay across tenants/deployments. When one is
// configured, minting requires a valid decision, verified BEFORE successor-key
// generation (PCAS-claim-23).
type PolicyVerifier interface {
	Verify(decision []byte, req signing.MintRequest) error
}

// AuthVerifier verifies a single-use dual-control authorization token that binds
// the request, and marks it spent (PCAS-claim-5). paramsDigest is the digest of the
// committed request parameters that exist before successor-key generation.
type AuthVerifier interface {
	VerifyAndConsume(token []byte, req signing.MintRequest, paramsDigest []byte) error
}

// Minter mints dual-signed successions inside the signer. It implements
// signing.SuccessionMinter.
type Minter struct {
	resolver    KeyResolver
	keygen      crypto.KeyGenerator
	succStore   signing.SuccessorKeyStore // optional; when set (INT-03) successors persist in the signer keystore under a per-epoch handle instead of being ephemeral
	journal     MintJournal               // optional; production signer persists request-bound mint intent/result before keygen/floor advance
	floors      FloorStore
	policy      PolicyVerifier // optional
	auth        AuthVerifier   // optional
	requireAuth bool

	enforceStrength bool
	breakGlass      BreakGlassVerifier // optional; nil => downgrades always refused

	attestSigner crypto.Signer // optional; when set, every mint is countersigned and every refusal is a signed artifact (PCAS-20)
	signerID     string

	provenance PlanProvenanceVerifier // optional; verifies the policy-decision provenance chain before keygen (PCAS-21)
	attestGate AttestationGate        // optional; verifies successor-custody attestation before keygen (PCAS-29)

	commitmentV2 bool                 // when set, mint records with the v2 commitment binding RecordType/authz/attestation/delegation (INT-08)
	delegation   DelegationConstraint // optional; enforces the delegated-authority effective constraint before keygen (INT-13)

	mu    sync.Mutex
	floor map[string]uint64
}

// AttestationGate verifies the successor-custodian attestation evidence carried in the
// request and enforces the class gate, BEFORE successor keygen (PCAS-claim-35, PCAS-29). On
// success it returns the evidence digest + type to bind into the record; an error
// refuses the mint. internal/succession/attest.Gate implements it.
type AttestationGate interface {
	Verify(req signing.MintRequest) (evidenceDigest []byte, attestationType string, err error)
}

// PlanProvenanceVerifier verifies the policy-decision provenance chain (finding ⟵
// plan ⟵ decision) carried in the request, inside the signer and BEFORE successor
// keygen (PCAS-claims-24, 40, PCAS-21). internal/succession/policy.ProvenanceVerifier implements
// it.
type PlanProvenanceVerifier interface {
	Verify(req signing.MintRequest) error
}

// Option configures a Minter.
type Option func(*Minter)

// WithMintJournal makes a signer mint replayable after a lost RPC response or a
// failed control-plane record transaction. The journal is sealed signer state.
func WithMintJournal(j MintJournal) Option { return func(m *Minter) { m.journal = j } }

// WithPolicy requires a policy-authority-signed decision on every mint (PCAS-claim-23).
func WithPolicy(v PolicyVerifier) Option { return func(m *Minter) { m.policy = v } }

// WithCommitmentV2 mints records with the version-2 commitment (INT-08), which binds
// RecordType, the authz digest, the attestation evidence digest + type, and the
// delegation path IN the commitment (PCAS-claims-24/33/35/42) so both dual signatures cover
// them and base chain verification detects a tamper. v1 records remain verifiable.
func WithCommitmentV2() Option { return func(m *Minter) { m.commitmentV2 = true } }

// DelegationConstraint enforces the delegated-authority effective constraint for a
// scope BEFORE successor keygen (PCAS-claim-33, INT-13): given the scope and the target
// (new) epoch, it refuses a succession that violates the effective ancestor floor and,
// on success, returns the canonical delegation-path representation to bind in the
// commitment. internal/succession/delegation.MinterConstraint implements it.
type DelegationConstraint interface {
	CheckAndBind(tenantID, scope string, targetEpoch uint64) (delegationPath string, err error)
}

// WithDelegation enforces delegated-authority succession domains at the signer (claim
// 33, INT-13): a succession whose target epoch violates the effective ancestor
// constraint of req.DelegationScope is refused before keygen, and the delegation path
// is bound in the v2 commitment.
func WithDelegation(d DelegationConstraint) Option { return func(m *Minter) { m.delegation = d } }

// WithDualControl requires a single-use authorization token on every mint (PCAS-claim-5).
func WithDualControl(v AuthVerifier) Option {
	return func(m *Minter) {
		m.auth = v
		m.requireAuth = true
	}
}

// WithStrengthOrdering enforces the class partial order (PurePQ >= Hybrid >=
// Classical): a forward succession to a strictly weaker class is refused unless
// the request carries a valid break-glass token that bg verifies. A nil bg means
// downgrades are always refused (PCAS-claim-17 / INV-8).
func WithStrengthOrdering(bg BreakGlassVerifier) Option {
	return func(m *Minter) {
		m.enforceStrength = true
		m.breakGlass = bg
	}
}

// WithAttestationGate verifies the successor-custodian attestation evidence and the
// class gate inside the signer BEFORE successor keygen (PCAS-claim-35): a failing or
// absent attestation prevents keygen entirely, and the evidence digest + type are
// bound into the record.
func WithAttestationGate(g AttestationGate) Option {
	return func(m *Minter) { m.attestGate = g }
}

// WithPlanProvenance verifies the policy-decision provenance chain (finding ⟵ plan ⟵
// decision, its authority signatures, both digest bindings, the policy_ref = recorded-
// decision digest, and recording) inside the signer before successor keygen (claims
// 24, 40).
func WithPlanProvenance(v PlanProvenanceVerifier) Option {
	return func(m *Minter) { m.provenance = v }
}

// WithAttestation makes the signer countersign every minted record with its
// attestation key (PCAS-claim-28) and emit a signed refusal artifact on every refusal
// (PCAS-claim-41). Once configured there is no mint path that skips the countersignature
// (INV-13). signerID names the signer in both.
func WithAttestation(attestSigner crypto.Signer, signerID string) Option {
	return func(m *Minter) {
		m.attestSigner = attestSigner
		m.signerID = signerID
	}
}

// RefusalError wraps a refusal sentinel with the signer's signed refusal artifact
// (PCAS-claim-41). errors.Is against the underlying sentinel still succeeds, so callers
// that match on ErrEpochNotCurrent, ErrStrengthDowngrade, etc. are unaffected.
type RefusalError struct {
	Artifact succession.RefusalArtifact
	sentinel error
}

func (e *RefusalError) Error() string { return "minter: refused — " + e.sentinel.Error() }
func (e *RefusalError) Unwrap() error { return e.sentinel }

// refuse builds a signed refusal artifact (when attestation is configured) and wraps
// the sentinel; otherwise it returns the sentinel unchanged (pre-PCAS-20 behavior).
func (m *Minter) refuse(constraint string, req signing.MintRequest, sentinel error) error {
	if m.attestSigner == nil {
		return sentinel
	}
	art, err := succession.SignRefusal(m.attestSigner, succession.RefusalArtifact{
		SignerID: m.signerID, IdentityID: req.IdentityID, TenantID: req.TenantID,
		RequestDigest: RequestParamsDigest(req), Constraint: constraint, IssuedAt: time.Now().Unix(),
	})
	if err != nil {
		return sentinel
	}
	return &RefusalError{Artifact: art, sentinel: sentinel}
}

// New builds a Minter, loading the sealed epoch floors from the store.
func New(resolver KeyResolver, keygen crypto.KeyGenerator, floors FloorStore, opts ...Option) (*Minter, error) {
	m := &Minter{resolver: resolver, keygen: keygen, floors: floors}
	for _, o := range opts {
		o(m)
	}
	loaded, err := floors.Load()
	if err != nil {
		return nil, fmt.Errorf("minter: load floors: %w", err)
	}
	if loaded == nil {
		loaded = map[string]uint64{}
	}
	m.floor = loaded
	return m, nil
}

var _ signing.SuccessionMinter = (*Minter)(nil)

// SetPredecessorResolver replaces the minter's predecessor key resolver. The
// signer-attachment wrapper (internal/succession/signerwiring) uses it to bind the
// signer's own key custody as the resolver at attach time (INT-02), so a minter
// built for attachment resolves predecessor handles against keys the signer holds.
// A bare minter built with an explicit resolver keeps it. Call before serving; not
// safe for concurrent use with MintSuccessor.
func (m *Minter) SetPredecessorResolver(r KeyResolver) { m.resolver = r }

// SetSuccessorKeyStore makes the minter generate successor keys through the signer's
// key custody (INT-03), so each successor persists in the signer keystore under its
// tenant-scoped per-epoch handle instead of being generated
// ephemerally. The signer-attachment wrapper sets it at attach time. Call before
// serving; not safe for concurrent use with MintSuccessor.
func (m *Minter) SetSuccessorKeyStore(s signing.SuccessorKeyStore) { m.succStore = s }

// MintSuccessor verifies the request inside the signer, generates the successor
// key inside the boundary, forms the PCAS-04 commitment, dual-signs it with the
// predecessor and successor keys, durably advances the epoch floor, and returns
// only the successor public key + encoded record. Neither private key crosses the
// boundary. This is the independent PCAS-claim-49 method: in-signer keygen, the
// commitment over both algorithms and public keys, dual signatures neither of
// which alone establishes the succession, and the custody-side refusal of any
// duplicate or preceding transition.
func (m *Minter) MintSuccessor(ctx context.Context, req signing.MintRequest) (signing.MintResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if req.AssertedPredecessorEpoch == math.MaxUint64 {
		return signing.MintResult{}, m.refuse(succession.RefusalEpoch, req, ErrEpochNotCurrent)
	}
	epoch := req.AssertedPredecessorEpoch + 1
	floorKey := succession.TenantIdentityKey(req.TenantID, req.IdentityID)
	journalKey := succession.TenantKeyHandle(req.TenantID, req.IdentityID, epoch)
	var journalEntry MintJournalEntry
	var resume bool
	if m.journal != nil {
		requestHash, err := MintRequestHash(req)
		if err != nil {
			return signing.MintResult{}, err
		}
		entry, found, err := m.journal.Load(journalKey)
		if err != nil {
			return signing.MintResult{}, err
		}
		if found {
			if entry.RequestHash != requestHash {
				return signing.MintResult{}, errors.New("minter: epoch already bound to a different mint request")
			}
			if entry.State == "completed" {
				rec, err := DecodeRecord(entry.Result.EncodedRecord)
				if err != nil {
					return signing.MintResult{}, fmt.Errorf("minter: decode completed mint: %w", err)
				}
				if rec.Fields.TenantID != req.TenantID || rec.Fields.IdentityID != req.IdentityID ||
					rec.Fields.Epoch != epoch || rec.Fields.PredecessorEpoch != req.AssertedPredecessorEpoch ||
					rec.Fields.DeploymentScope != req.DeploymentScope || rec.Fields.PolicyRef != req.PolicyRef ||
					rec.Fields.SuccessorAlg != req.TargetAlgorithm ||
					entry.Result.Epoch != epoch || entry.Result.SuccessorAlgorithm != req.TargetAlgorithm ||
					!bytes.Equal(entry.Result.SuccessorPublicDER, rec.Fields.SuccessorPub) {
					return signing.MintResult{}, errors.New("minter: completed mint result binding mismatch")
				}
				if err := succession.VerifyRecord(rec); err != nil {
					return signing.MintResult{}, fmt.Errorf("minter: completed mint signature invalid: %w", err)
				}
				if m.floor[floorKey] < epoch {
					if err := m.floors.Advance(floorKey, epoch); err != nil {
						return signing.MintResult{}, fmt.Errorf("%w: %v", ErrFloorPersist, err)
					}
					m.floor[floorKey] = epoch
				}
				return entry.Result, nil
			}
			resume = true
			journalEntry = entry
		} else {
			journalEntry.RequestHash = requestHash
		}
	}

	// Resolve the predecessor handle (its private key stays in the signer).
	pred, err := m.resolver.Resolve(req.PredecessorHandle)
	if err != nil {
		return signing.MintResult{}, fmt.Errorf("%w: %v", ErrPredecessorHandle, err)
	}

	// Epoch monotonicity: the asserted predecessor epoch must equal the recorded
	// floor. Stale, equal-but-already-advanced, or skipped epochs are refused
	// (PCAS-claim-12 / INV-3).
	floor := m.floor[floorKey]
	if req.AssertedPredecessorEpoch != floor {
		return signing.MintResult{}, m.refuse(succession.RefusalEpoch, req, ErrEpochNotCurrent)
	}
	paramsDigest := RequestParamsDigest(req)
	var breakGlassUsed bool
	var delegationPath string
	var attestEvidenceDigest []byte
	var attestType string
	if resume {
		// An executing intent was sealed only AFTER every signer-side gate passed.
		// Resume its exact request without consuming one-time authorization again.
		breakGlassUsed = journalEntry.BreakGlassUsed
		delegationPath = journalEntry.DelegationPath
		attestEvidenceDigest = journalEntry.AttestDigest
		attestType = journalEntry.AttestType
	} else {
		// A key already held at the epoch handle with no mint journal entry
		// was not generated by this request, and GenerateSuccessorKey cannot
		// replace it. Refuse before a break-glass or dual-control token is
		// consumed, so the one-time approval is not spent on a mint that
		// cannot complete (N0273).
		if m.succStore != nil {
			if _, held := m.resolver.Resolve(journalKey); held == nil {
				return signing.MintResult{}, fmt.Errorf("%w: the successor handle for epoch %d already holds a key", ErrKeygen, epoch)
			}
		}

		// Strength ordering: refuse a FORWARD succession to a strictly weaker
		// algorithm class absent a valid, single-use break-glass token verified inside
		// the signer (PCAS-claim-17 / INV-8). This is distinct from epoch rollback (INV-3).
		if m.enforceStrength && succession.IsStrengthDowngrade(pred.Algorithm(), req.TargetAlgorithm) {
			if m.breakGlass == nil || len(req.BreakGlass) == 0 {
				return signing.MintResult{}, m.refuse(succession.RefusalStrength, req, ErrStrengthDowngrade)
			}
			if err := m.breakGlass.VerifyAndConsume(req.BreakGlass, req); err != nil {
				return signing.MintResult{}, m.refuse(succession.RefusalStrength, req, ErrStrengthDowngrade)
			}
			breakGlassUsed = true
		}

		// Delegated-authority effective constraint BEFORE successor-key generation (claim
		// 33, INT-13): refuse a succession whose target epoch violates the effective
		// ancestor floor of the scope, and capture the delegation path to bind in the v2
		// commitment. A weaker local floor can never undercut an ancestor's.
		if req.DelegationScope != "" {
			if m.delegation == nil {
				return signing.MintResult{}, m.refuse(succession.RefusalPolicy, req, ErrDelegation)
			}
			dp, derr := m.delegation.CheckAndBind(req.TenantID, req.DelegationScope, epoch)
			if derr != nil {
				return signing.MintResult{}, m.refuse(succession.RefusalPolicy, req, fmt.Errorf("%w: %v", ErrDelegation, derr))
			}
			delegationPath = dp
		}

		// Policy verification BEFORE successor-key generation (PCAS-claim-23).
		if m.policy != nil {
			if len(req.PolicyDecision) == 0 {
				return signing.MintResult{}, m.refuse(succession.RefusalPolicy, req, ErrPolicyRequired)
			}
			if err := m.policy.Verify(req.PolicyDecision, req); err != nil {
				return signing.MintResult{}, m.refuse(succession.RefusalPolicy, req, ErrPolicyInvalid)
			}
		}

		// Policy-decision provenance verification BEFORE successor-key generation (claims
		// 24, 40): the finding⟵plan⟵decision chain, its digest bindings, and the
		// policy_ref = recorded-decision digest are checked in-signer.
		if m.provenance != nil {
			if err := m.provenance.Verify(req); err != nil {
				return signing.MintResult{}, m.refuse(succession.RefusalPolicy, req, fmt.Errorf("%w: %v", ErrPolicyInvalid, err))
			}
		}

		// Custody-attestation verification BEFORE successor-key generation (PCAS-claim-35): the
		// successor-custodian evidence is verified and class-gated in-signer; a failing or
		// absent attestation prevents keygen entirely.
		if m.attestGate != nil {
			d, ty, err := m.attestGate.Verify(req)
			if err != nil {
				return signing.MintResult{}, m.refuse(succession.RefusalPolicy, req, fmt.Errorf("%w: %v", ErrAttestation, err))
			}
			attestEvidenceDigest, attestType = d, ty
		}

		// Dual-control verification BEFORE successor-key generation (PCAS-claim-5).
		if m.requireAuth {
			if len(req.Authorization) == 0 {
				return signing.MintResult{}, m.refuse(succession.RefusalDualControl, req, ErrAuthorizationRequired)
			}
			if err := m.auth.VerifyAndConsume(req.Authorization, req, paramsDigest); err != nil {
				return signing.MintResult{}, m.refuse(succession.RefusalDualControl, req, ErrAuthorizationInvalid)
			}
		}
		if m.journal != nil {
			journalEntry.BreakGlassUsed = breakGlassUsed
			journalEntry.DelegationPath = delegationPath
			journalEntry.AttestDigest = attestEvidenceDigest
			journalEntry.AttestType = attestType
			if err := m.journal.Begin(journalKey, journalEntry); err != nil {
				return signing.MintResult{}, err
			}
		}
	}

	// Generate the successor key INSIDE the boundary, only after all checks pass.
	// When the signer injects a successor key store (production), the key is PERSISTED
	// in the signer keystore under the deterministic per-epoch handle so it survives,
	// the identity can use it, and it becomes the next predecessor (INT-03). Otherwise
	// (library/test use) it is generated ephemerally by the injected keygen.
	var succ crypto.Signer
	if m.succStore != nil {
		if resume {
			succ, err = m.resolver.Resolve(journalKey)
		}
		if succ == nil {
			succ, err = m.succStore.GenerateSuccessorKey(journalKey, req.TargetAlgorithm)
		}
	} else {
		succ, err = m.keygen.GenerateKey(req.TargetAlgorithm)
	}
	if err != nil {
		return signing.MintResult{}, fmt.Errorf("%w: %v", ErrKeygen, err)
	}
	if succ.Algorithm() != req.TargetAlgorithm {
		return signing.MintResult{}, fmt.Errorf("%w: resumed key algorithm mismatch", ErrKeygen)
	}

	// Form the commitment (PCAS-04) and dual-sign it.
	fields := succession.CommitmentFields{
		DeploymentScope:  req.DeploymentScope,
		IdentityID:       req.IdentityID,
		TenantID:         req.TenantID,
		PredecessorEpoch: floor,
		Epoch:            epoch,
		PredecessorAlg:   pred.Algorithm(),
		PredecessorPub:   pred.Public().DER,
		SuccessorAlg:     succ.Algorithm(),
		SuccessorPub:     succ.Public().DER,
		PolicyRef:        req.PolicyRef,
		HashAlg:          succession.HashAlgSHA256,
		NotBefore:        req.NotBefore,
		NotAfter:         req.NotAfter,
	}
	authzDigest := succession.AuthzDigest(req.Authorization)
	if m.commitmentV2 {
		// Bind the record-level fields IN the commitment (INT-08): RecordType (ordinary
		// for the minter), the authz digest (PCAS-claim-42), and the attestation evidence
		// digest + type (PCAS-claim-35). Both dual signatures then cover them, so base
		// VerifyChain alone detects a tamper (INT-09) and "the commitment binds ..." is
		// literally true.
		fields.CommitmentVersion = 2
		fields.RecordType = succession.RecOrdinary
		fields.AuthzDigest = authzDigest
		fields.AttestationEvidenceDigest = attestEvidenceDigest
		fields.AttestationType = attestType
		fields.DelegationPath = delegationPath
	}
	commitment, err := succession.Commit(fields)
	if err != nil {
		return signing.MintResult{}, err
	}
	predSig, err := pred.Sign(commitment, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		return signing.MintResult{}, fmt.Errorf("minter: predecessor sign: %w", err)
	}
	succSig, err := succ.Sign(commitment, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		return signing.MintResult{}, fmt.Errorf("minter: successor sign: %w", err)
	}
	rec := succession.SuccessionRecord{
		Fields:         fields,
		PredecessorAtt: predSig,
		Possession:     succession.PossessionProof{Kind: succession.ProofSuccessorSignature, Signature: succSig},
	}
	if breakGlassUsed {
		// Mark the record as a break-glass succession; the RP requires this for any
		// weaker-class succession (PCAS-claim-17). It is self-authenticating (authority
		// signature), so it needs no commitment binding.
		rec.BreakGlassAuth = cloneBytesBG(req.BreakGlass)
	}

	// authz_digest on the record mirrors the v2 commitment binding (or, for v1, is bound
	// by the signer attestation), so the authorization is verifiable from the record.
	rec.AuthzDigest = authzDigest

	// Bind the successor-custody attestation evidence digest + type (PCAS-claim-35), so the
	// record proves what custody evidence gated it. The signer attestation binds these.
	rec.AttestationEvidenceDigest = attestEvidenceDigest
	rec.AttestationType = attestType

	// Signer attestation: countersign every record with the signer's attestation key
	// (PCAS-claim-28 / INV-13). When attestation is configured there is no path here that
	// leaves a record unattested. It binds the commitment and authz_digest.
	if m.attestSigner != nil {
		att, err := succession.Attest(m.attestSigner, m.signerID, rec)
		if err != nil {
			return signing.MintResult{}, fmt.Errorf("minter: signer attestation: %w", err)
		}
		rec.SignerAttestation = att
	}

	encoded, err := EncodeRecord(rec)
	if err != nil {
		return signing.MintResult{}, err
	}

	result := signing.MintResult{
		Epoch:              epoch,
		SuccessorAlgorithm: succ.Algorithm(),
		SuccessorPublicDER: succ.Public().DER,
		EncodedRecord:      encoded,
	}
	if m.journal != nil {
		journalEntry.Result = result
		if err := m.journal.Complete(journalKey, journalEntry); err != nil {
			return signing.MintResult{}, fmt.Errorf("minter: persist completed mint: %w", err)
		}
	}
	// Record-then-activate: durably advance the sealed floor after the exact
	// public result is recoverable and before the RPC response can escape.
	if err := m.floors.Advance(floorKey, epoch); err != nil {
		return signing.MintResult{}, fmt.Errorf("%w: %v", ErrFloorPersist, err)
	}
	m.floor[floorKey] = epoch

	return result, nil
}

type paramsForDigest struct {
	IdentityID               string
	TenantID                 string
	DeploymentScope          string
	PredecessorHandle        string
	AssertedPredecessorEpoch uint64
	TargetAlgorithm          crypto.Algorithm
	PolicyRef                string
	DelegationScope          string
	NotBefore                int64
	NotAfter                 int64
	PolicyDecisionDigest     []byte
	BreakGlassDigest         []byte
	AttestationDigest        []byte
}

// PairedKEMDeploymentScope is the scope every paired KEM record commits to.
const PairedKEMDeploymentScope = "pcas-kem-rewrap"

// PairedKEMGateRequest is the request a paired KEM mint is gated, journaled
// and approved as. It names everything the mint commits to: the policy
// reference carries the request ID and the KEM algorithm, which the ordinary
// token fields (tenant, identity, epoch, signing algorithm) do not. The signer
// and whoever prepares an approval build it the same way, so a token for one
// rewrap request cannot serve another.
func PairedKEMGateRequest(tenantID, identityID, requestID string, predecessorEpoch uint64,
	signingAlgorithm crypto.Algorithm, kemAlgorithm string) signing.MintRequest {
	return signing.MintRequest{
		IdentityID: identityID, TenantID: tenantID, DeploymentScope: PairedKEMDeploymentScope,
		PredecessorHandle:        succession.TenantKeyHandle(tenantID, identityID, predecessorEpoch),
		AssertedPredecessorEpoch: predecessorEpoch,
		TargetAlgorithm:          signingAlgorithm,
		PolicyRef:                "pcas:kem-rewrap:" + requestID + ":" + kemAlgorithm,
	}
}

var errPairedMintBinding = errors.New("minter: epoch already bound to a different mint request")

// GuardPairedSuccession runs mint, which forms a successor record for req's
// identity at the next epoch by another ceremony (the paired KEM mint), under
// the gates an ordinary succession passes and under the same lock: the
// asserted predecessor epoch must be the sealed floor, a dual-control signer
// needs a single-use authority token bound to req, the intent is journaled
// before any key is made, and the floor advances once the record exists
// (N0012). Without this a paired mint moved an identity to a new key with no
// approval and left the floor behind, so the approved succession that followed
// was refused. A finished mint is answered from the journal for the same
// request; the epoch cannot be taken twice by different requests.
func (m *Minter) GuardPairedSuccession(req signing.MintRequest, mint func() ([]byte, error)) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if req.AssertedPredecessorEpoch == math.MaxUint64 {
		return nil, m.refuse(succession.RefusalEpoch, req, ErrEpochNotCurrent)
	}
	epoch := req.AssertedPredecessorEpoch + 1
	floorKey := succession.TenantIdentityKey(req.TenantID, req.IdentityID)
	journalKey := succession.TenantKeyHandle(req.TenantID, req.IdentityID, epoch)
	var entry MintJournalEntry
	resume := false
	if m.journal != nil {
		requestHash, err := MintRequestHash(req)
		if err != nil {
			return nil, err
		}
		found := false
		if entry, found, err = m.journal.Load(journalKey); err != nil {
			return nil, err
		}
		switch {
		case found && entry.RequestHash != requestHash:
			return nil, errPairedMintBinding
		case found && entry.State == "completed":
			if entry.Result.Epoch != epoch || len(entry.Result.EncodedRecord) == 0 {
				return nil, errors.New("minter: completed paired mint result binding mismatch")
			}
			if m.floor[floorKey] < epoch {
				if err := m.floors.Advance(floorKey, epoch); err != nil {
					return nil, fmt.Errorf("%w: %v", ErrFloorPersist, err)
				}
				m.floor[floorKey] = epoch
			}
			return append([]byte(nil), entry.Result.EncodedRecord...), nil
		case found:
			resume = true
		default:
			entry.RequestHash = requestHash
		}
	}
	if req.AssertedPredecessorEpoch != m.floor[floorKey] {
		return nil, m.refuse(succession.RefusalEpoch, req, ErrEpochNotCurrent)
	}
	if !resume {
		// The paired mint adopts a signing key an interrupted earlier mint left
		// at the epoch handle, but only one of the requested algorithm. Refuse
		// any other before the token is spent, so the approval is not consumed
		// by a mint that cannot complete (N0273).
		if m.succStore != nil && m.resolver != nil {
			if held, err := m.resolver.Resolve(journalKey); err == nil && held.Algorithm() != req.TargetAlgorithm {
				return nil, fmt.Errorf("%w: the successor handle for epoch %d holds a %s key, not %s", ErrKeygen, epoch, held.Algorithm(), req.TargetAlgorithm)
			}
		}
		// An executing intent was journaled only after the token was spent, so
		// a resumed mint does not ask for it again.
		if m.requireAuth {
			if len(req.Authorization) == 0 {
				return nil, m.refuse(succession.RefusalDualControl, req, ErrAuthorizationRequired)
			}
			if err := m.auth.VerifyAndConsume(req.Authorization, req, RequestParamsDigest(req)); err != nil {
				return nil, m.refuse(succession.RefusalDualControl, req, ErrAuthorizationInvalid)
			}
		}
		if m.journal != nil {
			if err := m.journal.Begin(journalKey, entry); err != nil {
				return nil, err
			}
		}
	}
	encoded, err := mint()
	if err != nil {
		return nil, err
	}
	if m.journal != nil {
		entry.Result = signing.MintResult{Epoch: epoch, SuccessorAlgorithm: req.TargetAlgorithm, EncodedRecord: encoded}
		if err := m.journal.Complete(journalKey, entry); err != nil {
			return nil, fmt.Errorf("minter: persist completed paired mint: %w", err)
		}
	}
	if err := m.floors.Advance(floorKey, epoch); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFloorPersist, err)
	}
	m.floor[floorKey] = epoch
	return encoded, nil
}

// EpochFloor returns the signer's sealed epoch floor for one tenant identity.
func (m *Minter) EpochFloor(tenantID, identityID string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.floor[succession.TenantIdentityKey(tenantID, identityID)]
}

// GuardRecoverySuccession runs mint, which forms a recovery record at
// highWaterEpoch+1 under its own trust-root authorization, under the same lock
// as an ordinary succession and keeps the sealed epoch floor in step (N0275).
// A floor above the recovered epoch is refused as stale. A floor equal to the
// recovered epoch is a retry of a mint whose response was lost and re-mints.
// After the record exists the floor advances, so the signer's ordinary
// succession of that identity is not refused for a floor left behind.
func (m *Minter) GuardRecoverySuccession(tenantID, identityID string, highWaterEpoch uint64, mint func() ([]byte, error)) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if highWaterEpoch == math.MaxUint64 {
		return nil, ErrEpochNotCurrent
	}
	epoch := highWaterEpoch + 1
	floorKey := succession.TenantIdentityKey(tenantID, identityID)
	if m.floor[floorKey] > epoch {
		return nil, ErrEpochNotCurrent
	}
	encoded, err := mint()
	if err != nil {
		return nil, err
	}
	if m.floor[floorKey] < epoch {
		if err := m.floors.Advance(floorKey, epoch); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFloorPersist, err)
		}
		m.floor[floorKey] = epoch
	}
	return encoded, nil
}

// RequestParamsDigest is the digest of the committed request parameters that
// exist before successor-key generation (PCAS-claim-5). An approval authority binds a
// dual-control token to this value; the minter recomputes and compares it.
func RequestParamsDigest(req signing.MintRequest) []byte {
	data, _ := json.Marshal(paramsForDigest{
		IdentityID:               req.IdentityID,
		TenantID:                 req.TenantID,
		DeploymentScope:          req.DeploymentScope,
		PredecessorHandle:        req.PredecessorHandle,
		AssertedPredecessorEpoch: req.AssertedPredecessorEpoch,
		TargetAlgorithm:          req.TargetAlgorithm,
		PolicyRef:                req.PolicyRef,
		DelegationScope:          req.DelegationScope,
		NotBefore:                req.NotBefore,
		NotAfter:                 req.NotAfter,
		PolicyDecisionDigest:     digestIfPresent(req.PolicyDecision),
		BreakGlassDigest:         digestIfPresent(req.BreakGlass),
		AttestationDigest:        digestIfPresent(req.Attestation),
	})
	return crypto.SHA256Sum(data)
}

func digestIfPresent(value []byte) []byte {
	if len(value) == 0 {
		return nil
	}
	return crypto.SHA256Sum(value)
}

// EncodeRecord / DecodeRecord serialize a succession record for transport as the
// opaque MintResult.EncodedRecord body.
func EncodeRecord(rec succession.SuccessionRecord) ([]byte, error) { return json.Marshal(rec) }

// DecodeRecord parses an encoded succession record.
func DecodeRecord(b []byte) (succession.SuccessionRecord, error) {
	var r succession.SuccessionRecord
	err := json.Unmarshal(b, &r)
	return r, err
}

// --- Concrete authority-signed verifiers -----------------------------------

type signedEnvelope struct {
	Payload json.RawMessage `json:"payload"`
	Sig     []byte          `json:"sig"`
}

// Operator authority files carry Ed25519 public keys; older in-process callers
// use ECDSA/RSA. VerifyMessage covers the latter, while Ed25519 signs the exact
// payload bytes and must use its dedicated AN-3 boundary operation.
func verifyAuthorityEnvelopeSignature(pubDER, payload, sig []byte) error {
	if crypto.ValidateEd25519PublicKeyDER(pubDER) == nil {
		return crypto.VerifyEd25519(pubDER, payload, sig)
	}
	return crypto.VerifyMessage(pubDER, payload, sig)
}

// PolicyDecision is the payload an approval/policy authority signs to authorize a
// succession target.
type PolicyDecision struct {
	IdentityID      string           `json:"identity_id"`
	TenantID        string           `json:"tenant_id"`
	DeploymentScope string           `json:"deployment_scope"`
	TargetAlgorithm crypto.Algorithm `json:"target_algorithm"`
}

// SignedPolicyAuthorizer verifies policy decisions signed by a policy authority
// whose public key the signer holds (PCAS-claim-23).
type SignedPolicyAuthorizer struct{ AuthorityPubDER []byte }

// Verify checks the authority signature and that the decision authorizes the
// (identity, target) pair.
func (p SignedPolicyAuthorizer) Verify(decision []byte, req signing.MintRequest) error {
	var env signedEnvelope
	if err := json.Unmarshal(decision, &env); err != nil {
		return fmt.Errorf("policy decode: %w", err)
	}
	if err := crypto.VerifyMessage(p.AuthorityPubDER, env.Payload, env.Sig); err != nil {
		return fmt.Errorf("policy authority signature: %w", err)
	}
	var d PolicyDecision
	if err := json.Unmarshal(env.Payload, &d); err != nil {
		return err
	}
	// Bind the decision to the request's full isolation scope, not just (identity,
	// target): a decision signed for one tenant/deployment cannot authorize a
	// succession in another. TenantID/DeploymentScope are matched only when the decision
	// carries them, so a decision that omits them still binds identity+target (backward
	// compatible), but a decision that names a scope must match the request's.
	if d.IdentityID != req.IdentityID {
		return fmt.Errorf("policy decision identity %q != %q", d.IdentityID, req.IdentityID)
	}
	if d.TargetAlgorithm != req.TargetAlgorithm {
		return fmt.Errorf("policy decision target %q != %q", d.TargetAlgorithm, req.TargetAlgorithm)
	}
	if d.TenantID != "" && d.TenantID != req.TenantID {
		return fmt.Errorf("policy decision tenant %q != %q", d.TenantID, req.TenantID)
	}
	if d.DeploymentScope != "" && d.DeploymentScope != req.DeploymentScope {
		return fmt.Errorf("policy decision deployment %q != %q", d.DeploymentScope, req.DeploymentScope)
	}
	return nil
}

// AuthorizationToken is the single-use dual-control artifact an approval authority
// signs. The m-of-n approval is gathered OUTSIDE the signer; the signer verifies
// only this one artifact and never tallies per-approver approvals (PCAS-claim-5).
type AuthorizationToken struct {
	IdentityID               string           `json:"identity_id"`
	TenantID                 string           `json:"tenant_id"`
	PredecessorCustody       string           `json:"predecessor_custody"`
	AssertedPredecessorEpoch uint64           `json:"asserted_predecessor_epoch"`
	TargetAlgorithm          crypto.Algorithm `json:"target_algorithm"`
	ParamsDigest             []byte           `json:"params_digest"`
	Nonce                    string           `json:"nonce"`
}

// SignedTokenAuthorizer verifies authority-signed AuthorizationTokens and enforces
// single-use by retaining spent nonces (PCAS-claim-5).
type SignedTokenAuthorizer struct {
	AuthorityPubDER []byte
	spent           SpentStore
	expectedCustody string
}

// NewSignedTokenAuthorizer builds an authorizer trusting authorityPubDER with an
// in-memory single-use store (spent nonces do not survive a restart).
func NewSignedTokenAuthorizer(authorityPubDER []byte) *SignedTokenAuthorizer {
	return NewSignedTokenAuthorizerForCustody(authorityPubDER, succession.PredecessorCustodySigner)
}

// NewSignedTokenAuthorizerForCustody binds an approval verifier to the custody
// path that will actually release the predecessor signature.
func NewSignedTokenAuthorizerForCustody(authorityPubDER []byte, custody string) *SignedTokenAuthorizer {
	return &SignedTokenAuthorizer{AuthorityPubDER: authorityPubDER, spent: NewMemSpentStore(), expectedCustody: custody}
}

// NewDurableSignedTokenAuthorizer builds a dual-control authorizer whose single-use
// state is durable within the signer custody dir, so a consumed token replayed after
// a signer restart is refused (INT-06, PCAS-claim-5).
func NewDurableSignedTokenAuthorizer(authorityPubDER []byte, dir string) (*SignedTokenAuthorizer, error) {
	return NewDurableSignedTokenAuthorizerForCustody(authorityPubDER, dir, succession.PredecessorCustodySigner)
}

func NewDurableSignedTokenAuthorizerForCustody(authorityPubDER []byte, dir, custody string) (*SignedTokenAuthorizer, error) {
	if custody != succession.PredecessorCustodySigner && custody != succession.PredecessorCustodyWorkload {
		return nil, errors.New("minter: invalid predecessor custody for approval authority")
	}
	s, err := NewDurableSpentStore(dir, "pcas-dualcontrol-spent")
	if err != nil {
		return nil, err
	}
	return &SignedTokenAuthorizer{AuthorityPubDER: authorityPubDER, spent: s, expectedCustody: custody}, nil
}

// VerifyAndConsume checks the authority signature, the binding to the request and
// params digest, and single-use.
func (a *SignedTokenAuthorizer) VerifyAndConsume(token []byte, req signing.MintRequest, paramsDigest []byte) error {
	var env signedEnvelope
	if err := json.Unmarshal(token, &env); err != nil {
		return fmt.Errorf("token decode: %w", err)
	}
	if err := verifyAuthorityEnvelopeSignature(a.AuthorityPubDER, env.Payload, env.Sig); err != nil {
		return fmt.Errorf("token authority signature: %w", err)
	}
	var t AuthorizationToken
	if err := json.Unmarshal(env.Payload, &t); err != nil {
		return err
	}
	if t.IdentityID != req.IdentityID || t.TenantID != req.TenantID ||
		t.PredecessorCustody != a.expectedCustody ||
		t.AssertedPredecessorEpoch != req.AssertedPredecessorEpoch ||
		t.TargetAlgorithm != req.TargetAlgorithm || !bytes.Equal(t.ParamsDigest, paramsDigest) {
		return errors.New("token binding mismatch")
	}
	already, err := a.spent.Consume(t.Nonce)
	if err != nil {
		return fmt.Errorf("token single-use store: %w", err)
	}
	if already {
		return errors.New("token already used (single-use)")
	}
	return nil
}

// SignEnvelope signs payload with authority and returns the {payload, sig}
// envelope both concrete verifiers accept. It is exported so orchestration and
// tests can mint policy decisions and authorization tokens.
func SignEnvelope(authority crypto.Signer, payload []byte) ([]byte, error) {
	sig, err := authority.Sign(payload, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedEnvelope{Payload: payload, Sig: sig})
}

// BreakGlassToken is the distinct, single-use m-of-n artifact an approval
// authority signs to authorize one forward strength-downgrade succession (claim
// 17). It binds the succession so it cannot be replayed or rebound.
type BreakGlassToken struct {
	IdentityID               string           `json:"identity_id"`
	TenantID                 string           `json:"tenant_id"`
	DeploymentScope          string           `json:"deployment_scope"`
	AssertedPredecessorEpoch uint64           `json:"asserted_predecessor_epoch"`
	TargetAlgorithm          crypto.Algorithm `json:"target_algorithm"`
	Nonce                    string           `json:"nonce"`
}

// SignedBreakGlassAuthorizer verifies authority-signed BreakGlassTokens and
// enforces single-use. The RP mirror (internal/rpverify) verifies the same token.
type SignedBreakGlassAuthorizer struct {
	AuthorityPubDER []byte
	spent           SpentStore
}

// NewSignedBreakGlassAuthorizer builds an authorizer trusting authorityPubDER with an
// in-memory single-use store.
func NewSignedBreakGlassAuthorizer(authorityPubDER []byte) *SignedBreakGlassAuthorizer {
	return &SignedBreakGlassAuthorizer{AuthorityPubDER: authorityPubDER, spent: NewMemSpentStore()}
}

// NewDurableSignedBreakGlassAuthorizer builds a break-glass authorizer whose
// single-use state is durable within the signer custody dir (INT-06, PCAS-claim-17).
func NewDurableSignedBreakGlassAuthorizer(authorityPubDER []byte, dir string) (*SignedBreakGlassAuthorizer, error) {
	s, err := NewDurableSpentStore(dir, "pcas-breakglass-spent")
	if err != nil {
		return nil, err
	}
	return &SignedBreakGlassAuthorizer{AuthorityPubDER: authorityPubDER, spent: s}, nil
}

// VerifyAndConsume checks the authority signature, the binding to the request,
// and single-use.
func (a *SignedBreakGlassAuthorizer) VerifyAndConsume(token []byte, req signing.MintRequest) error {
	var env signedEnvelope
	if err := json.Unmarshal(token, &env); err != nil {
		return fmt.Errorf("break-glass decode: %w", err)
	}
	if err := verifyAuthorityEnvelopeSignature(a.AuthorityPubDER, env.Payload, env.Sig); err != nil {
		return fmt.Errorf("break-glass authority signature: %w", err)
	}
	var t BreakGlassToken
	if err := json.Unmarshal(env.Payload, &t); err != nil {
		return err
	}
	if t.IdentityID != req.IdentityID || t.TenantID != req.TenantID ||
		t.DeploymentScope != req.DeploymentScope ||
		t.AssertedPredecessorEpoch != req.AssertedPredecessorEpoch || t.TargetAlgorithm != req.TargetAlgorithm {
		return errors.New("break-glass token binding mismatch")
	}
	already, err := a.spent.Consume(t.Nonce)
	if err != nil {
		return fmt.Errorf("break-glass single-use store: %w", err)
	}
	if already {
		return errors.New("break-glass token already used (single-use)")
	}
	return nil
}

func cloneBytesBG(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
