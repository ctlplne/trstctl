// SPDX-License-Identifier: BUSL-1.1

// Package agent implements the workload-held-predecessor succession path (PCAS-claim-19,
// FIG. 5): the predecessor private key is held by a workload agent, not the platform
// signer. The signer forms the commitment, the agent co-signs it as the predecessor,
// the signer verifies that first signature against the commitment IT supplied,
// generates the successor and contributes the successor signature, and assembles the
// record — so the first signature is obtained "under the control of" the signer
// (INV-1) without the platform ever holding the leaf key.
//
// The agent is a signing-oracle risk by construction, so it enforces the FIG. 5
// oracle-prevention rules: it never signs opaque bytes (it takes STRUCTURED
// commitment fields and reconstructs the domain-separated commitment itself), it
// signs only under a distinct key-usage Purpose, and it refuses any commitment whose
// identity / tenant / deployment scope or predecessor key is not its own. Epoch
// monotonicity is NOT the agent's job — it is enforced solely by the signer's floor
// (PCAS-05); an agent cannot advance or regress an epoch, because changing the epoch
// changes the commitment and the signer verifies the co-signature against its own.
//
// For workload-held-predecessor successions, transparency-log inclusion is MANDATORY
// on verification: it is what distinguishes the authentic, logged chain from a fork
// minted with an exfiltrated predecessor key. All crypto routes through the core
// AN-3 boundary.
package agent

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/minter"
)

// Purpose is the distinct key-usage purpose under which the workload agent will
// co-sign succession commitments — and only these. A request under any other
// purpose is refused, so the agent cannot be repurposed as a generic signing oracle
// (AN-4 key-usage separation).
const Purpose = "trstctl/pcas/workload-cosign/v1"

// Errors.
var (
	ErrForeignPurpose = errors.New("agent: refusing to co-sign outside the succession co-sign purpose")
	ErrForeignBinding = errors.New("agent: refusing a commitment whose identity/tenant/deployment is not this agent's")
	ErrNotPredecessor = errors.New("agent: refusing a commitment whose predecessor key is not this agent's")
	ErrMalformed      = errors.New("agent: refusing a malformed / non-domain-separated succession commitment")
	ErrApproval       = errors.New("agent: refusing a co-sign request without valid independent approval")

	// Structural refusals of a commitment the control plane formed (N0071).
	ErrEpochNotNext          = errors.New("agent: refusing a commitment whose epoch is not the predecessor epoch plus one")
	ErrRecordTypeNotAllowed  = errors.New("agent: refusing a commitment with a record type; workload co-sign signs ordinary successions only")
	ErrDelegationPathPresent = errors.New("agent: refusing a commitment with a delegation path")
	ErrAuthzDigestPresent    = errors.New("agent: refusing a commitment with an authorization digest")
	ErrAttestationEvidence   = errors.New("agent: refusing a commitment with custody attestation evidence")
	ErrCommitmentVersion     = errors.New("agent: refusing a commitment that is not version 2")
	ErrHashAlg               = errors.New("agent: refusing a commitment whose hash algorithm is not SHA-256")
	ErrValidityStart         = errors.New("agent: refusing a commitment whose not-before time is not within the allowed skew of the agent clock")
	ErrValidityWindow        = errors.New("agent: refusing a commitment whose validity window is empty or longer than the allowed maximum")

	// ErrSuccessorAttestation: the successor key carries no valid attestation from
	// the isolated signer under the signer key pinned on this agent.
	ErrSuccessorAttestation = errors.New("agent: refusing a successor key the isolated signer has not attested")

	ErrCoSignInvalid     = errors.New("agent: predecessor co-signature does not verify against the supplied commitment")
	ErrInclusionRequired = errors.New("agent: workload-held-predecessor record requires a transparency-log inclusion proof")
)

const (
	// MaxNotBeforeSkew is how far the commitment's not-before may differ from the
	// agent's own clock.
	MaxNotBeforeSkew = 10 * time.Minute
	// MaxValidity is the longest validity window the agent will co-sign.
	MaxValidity = succession.WorkloadMaxValidity
)

// Config binds a workload agent to exactly one identity and holds its predecessor
// signing key (which never leaves the agent).
type Config struct {
	DeploymentScope string
	IdentityID      string
	TenantID        string
	Signer          crypto.Signer       // the workload-held predecessor key
	Approval        minter.AuthVerifier // required for the served workload co-sign process
	ApprovalResults ApprovalResultStore // durable reply cache for lost co-sign RPC results
	// SignerAttestationKey is the isolated signer's successor-attestation public key
	// (SubjectPublicKeyInfo DER), pinned from the signer host. Required whenever
	// Approval is set; when set, every co-sign must carry a verifying attestation.
	SignerAttestationKey []byte
	// Now is the agent's clock; nil means time.Now. Tests inject one.
	Now func() time.Time
}

// Request is a structured co-sign request. It carries the STRUCTURED commitment
// fields — never opaque bytes — so the agent reconstructs and domain-separates the
// commitment itself and can never be coerced into signing an arbitrary value.
type Request struct {
	Purpose       string
	Fields        succession.CommitmentFields
	Authorization []byte
	// SuccessorAttestation is the isolated signer's signature over the successor
	// key's binding (succession.SuccessorAttestationMessage).
	SuccessorAttestation []byte
}

// Response carries the predecessor co-signature over the reconstructed commitment.
type Response struct {
	Signature []byte
}

// CoSigner is the workload agent's succession co-signer.
type CoSigner struct {
	cfg Config
}

// New validates cfg and returns a CoSigner.
func New(cfg Config) (*CoSigner, error) {
	if cfg.IdentityID == "" || cfg.TenantID == "" || cfg.DeploymentScope == "" {
		return nil, errors.New("agent: identity, tenant, and deployment scope are required")
	}
	if cfg.Signer == nil {
		return nil, errors.New("agent: a predecessor signer is required")
	}
	if cfg.ApprovalResults != nil && cfg.Approval == nil {
		return nil, errors.New("agent: approval results require an approval verifier")
	}
	if cfg.Approval != nil && len(cfg.SignerAttestationKey) == 0 {
		return nil, errors.New("agent: a pinned signer successor-attestation key is required with an approval verifier")
	}
	if len(cfg.SignerAttestationKey) != 0 {
		if err := crypto.ValidatePublicKeyDER(cfg.SignerAttestationKey); err != nil {
			return nil, fmt.Errorf("agent: signer successor-attestation key: %w", err)
		}
		cfg.SignerAttestationKey = append([]byte(nil), cfg.SignerAttestationKey...)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &CoSigner{cfg: cfg}, nil
}

// PublicDER returns the agent's predecessor public key (SubjectPublicKeyInfo DER).
func (a *CoSigner) PublicDER() []byte { return a.cfg.Signer.Public().DER }

// CoSign verifies the request against the agent's own configuration (FIG. 5
// oracle-prevention), reconstructs the domain-separated commitment from the
// structured fields, and returns the predecessor signature over it. It signs only
// under Purpose, only for its own identity/tenant/deployment, and only as its own
// predecessor key; a malformed or aliased request is refused.
func (a *CoSigner) CoSign(req Request) (Response, error) {
	if req.Purpose != Purpose {
		return Response{}, ErrForeignPurpose
	}
	f := req.Fields
	if f.IdentityID != a.cfg.IdentityID || f.TenantID != a.cfg.TenantID || f.DeploymentScope != a.cfg.DeploymentScope {
		return Response{}, ErrForeignBinding
	}
	if !bytes.Equal(f.PredecessorPub, a.cfg.Signer.Public().DER) {
		return Response{}, ErrNotPredecessor
	}
	if err := a.checkStructure(f); err != nil {
		return Response{}, err
	}
	// The signer attests the successor key before anything else is spent on the
	// request, and before the approval token is consumed.
	if len(a.cfg.SignerAttestationKey) != 0 {
		if err := succession.VerifySuccessorAttestation(a.cfg.SignerAttestationKey, f.TenantID, f.IdentityID,
			f.Epoch, f.SuccessorAlg, f.SuccessorPub, req.SuccessorAttestation); err != nil {
			return Response{}, ErrSuccessorAttestation
		}
	}
	// Reconstruct + domain-separate the commitment. A malformed/aliased request fails
	// here (INV-11), so the agent never produces a signature over non-succession bytes.
	commitment, err := succession.Commit(f)
	if err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if a.cfg.Approval != nil {
		if a.cfg.ApprovalResults != nil {
			// A retried RPC finds the signature this agent already issued for the
			// same approval and commitment. It signs nothing new, so the clock
			// check below does not apply to it.
			if saved, found, err := a.cfg.ApprovalResults.Load(req.Authorization, commitment); err != nil {
				return Response{}, fmt.Errorf("%w: saved result: %v", ErrApproval, err)
			} else if found {
				if err := crypto.VerifyAlgorithmMessage(a.cfg.Signer.Public(), commitment, saved); err != nil {
					return Response{}, fmt.Errorf("%w: saved signature: %v", ErrApproval, err)
				}
				return Response{Signature: saved}, nil
			}
		}
		if err := a.checkClock(f); err != nil {
			return Response{}, err
		}
		approvalRequest := signing.MintRequest{
			IdentityID: f.IdentityID, TenantID: f.TenantID,
			DeploymentScope:          f.DeploymentScope,
			PredecessorHandle:        succession.TenantKeyHandle(f.TenantID, f.IdentityID, f.PredecessorEpoch),
			AssertedPredecessorEpoch: f.PredecessorEpoch,
			TargetAlgorithm:          f.SuccessorAlg, PolicyRef: f.PolicyRef,
		}
		if len(req.Authorization) == 0 || a.cfg.Approval.VerifyAndConsume(req.Authorization, approvalRequest, minter.RequestParamsDigest(approvalRequest)) != nil {
			return Response{}, ErrApproval
		}
	}
	if a.cfg.Approval == nil {
		if err := a.checkClock(f); err != nil {
			return Response{}, err
		}
	}
	sig, err := a.cfg.Signer.Sign(commitment, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		return Response{}, err
	}
	if a.cfg.ApprovalResults != nil {
		if err := a.cfg.ApprovalResults.Save(req.Authorization, commitment, sig); err != nil {
			return Response{}, fmt.Errorf("agent: save co-sign result: %w", err)
		}
	}
	return Response{Signature: sig}, nil
}

// checkStructure refuses a commitment whose shape the agent will not sign: the
// control plane chose these fields, so the agent verifies each against what a
// legitimate ordinary workload-held succession looks like (N0071).
func (a *CoSigner) checkStructure(f succession.CommitmentFields) error {
	err := succession.CheckWorkloadHeldStructure(f)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, succession.ErrWorkloadEpochNotNext):
		return ErrEpochNotNext
	case errors.Is(err, succession.ErrWorkloadRecordTypeNotAllowed):
		return ErrRecordTypeNotAllowed
	case errors.Is(err, succession.ErrWorkloadDelegationPathPresent):
		return ErrDelegationPathPresent
	case errors.Is(err, succession.ErrWorkloadAuthzDigestPresent):
		return ErrAuthzDigestPresent
	case errors.Is(err, succession.ErrWorkloadAttestationEvidence):
		return ErrAttestationEvidence
	case errors.Is(err, succession.ErrWorkloadCommitmentVersion):
		return ErrCommitmentVersion
	case errors.Is(err, succession.ErrWorkloadHashAlg):
		return ErrHashAlg
	default:
		return ErrValidityWindow
	}
}

// checkClock refuses a not-before that is not close to this agent's own clock, so
// a stale or future-dated commitment is never signed.
func (a *CoSigner) checkClock(f succession.CommitmentFields) error {
	skew := a.cfg.Now().Unix() - f.NotBefore
	if skew < 0 {
		skew = -skew
	}
	if skew > int64(MaxNotBeforeSkew/time.Second) {
		return ErrValidityStart
	}
	return nil
}

// PredecessorCoSigner is the remote workload agent, from the signer's perspective.
type PredecessorCoSigner interface {
	CoSign(Request) (Response, error)
}

// MintWorkloadHeld runs the FIG. 5 commitment-transfer flow on the signer side. The
// signer supplies the predecessor-side fields and the successor it generated; this
// sets the successor into the commitment, requests the predecessor co-signature from
// the agent, verifies that first signature against the commitment IT supplied
// (INV-1: obtained under signer control), contributes the successor possession
// signature, and assembles the record. A co-signature over any other commitment
// (e.g. a substituted epoch) fails verification, so the agent cannot alter the
// succession.
func MintWorkloadHeld(fields succession.CommitmentFields, agent PredecessorCoSigner, successor crypto.Signer) (succession.SuccessionRecord, error) {
	return MintWorkloadHeldAuthorized(fields, agent, successor, nil, nil)
}

// MintWorkloadHeldAuthorized passes the independent approval artifact and the
// signer's attestation of the successor key to the workload agent, which verifies
// both before releasing the predecessor signature.
func MintWorkloadHeldAuthorized(fields succession.CommitmentFields, agent PredecessorCoSigner, successor crypto.Signer, authorization, successorAttestation []byte) (succession.SuccessionRecord, error) {
	return MintWorkloadHeldWithPossession(fields, successor.Algorithm(), successor.Public().DER, agent, authorization, successorAttestation,
		func(commitment []byte, _ succession.CommitmentFields, _ []byte) ([]byte, error) {
			return successor.Sign(commitment, crypto.SignOptions{Hash: crypto.SHA256})
		})
}

// PossessionSigner produces the successor key's possession signature. It receives
// the commitment and the fields it was built from, and the verified predecessor
// co-signature, so a signer that cannot sign caller-chosen bytes (the isolated
// signer) can rebuild and re-check the commitment itself.
type PossessionSigner func(commitment []byte, fields succession.CommitmentFields, predecessorCoSignature []byte) ([]byte, error)

// MintWorkloadHeldWithPossession is MintWorkloadHeldAuthorized for a successor key
// this process cannot sign with directly: the successor is named by algorithm and
// public key, and possess supplies the possession signature after the predecessor
// co-signature has been verified.
func MintWorkloadHeldWithPossession(fields succession.CommitmentFields, successorAlg crypto.Algorithm, successorPub []byte, agent PredecessorCoSigner, authorization, successorAttestation []byte, possess PossessionSigner) (succession.SuccessionRecord, error) {
	fields.SuccessorAlg = successorAlg
	fields.SuccessorPub = append([]byte(nil), successorPub...)

	commitment, err := succession.Commit(fields)
	if err != nil {
		return succession.SuccessionRecord{}, err
	}
	resp, err := agent.CoSign(Request{Purpose: Purpose, Fields: fields, Authorization: authorization, SuccessorAttestation: successorAttestation})
	if err != nil {
		return succession.SuccessionRecord{}, fmt.Errorf("agent co-sign: %w", err)
	}
	if err := crypto.VerifyAlgorithmMessage(crypto.PublicKey{Algorithm: fields.PredecessorAlg, DER: fields.PredecessorPub}, commitment, resp.Signature); err != nil {
		return succession.SuccessionRecord{}, fmt.Errorf("%w: %v", ErrCoSignInvalid, err)
	}
	succSig, err := possess(commitment, fields, resp.Signature)
	if err != nil {
		return succession.SuccessionRecord{}, err
	}
	return succession.SuccessionRecord{
		Fields:         fields,
		PredecessorAtt: resp.Signature,
		Possession:     succession.PossessionProof{Kind: succession.ProofSuccessorSignature, Signature: succSig},
	}, nil
}

// VerifyWorkloadHeld is the relying-party verification for a workload-held-predecessor
// record. Beyond the base dual-attestation (VerifyRecord), a transparency-log
// inclusion proof is MANDATORY: it is what separates the authentic, logged chain from
// a fork minted with an exfiltrated predecessor key. A record with no inclusion proof,
// or one whose proof fails verifyInclusion, is rejected.
func VerifyWorkloadHeld(rec succession.SuccessionRecord, verifyInclusion func(proof []byte) error) error {
	if err := succession.VerifyRecord(rec); err != nil {
		return err
	}
	if len(rec.InclusionProof) == 0 || verifyInclusion == nil {
		return ErrInclusionRequired
	}
	if err := verifyInclusion(rec.InclusionProof); err != nil {
		return fmt.Errorf("agent: inclusion proof: %w", err)
	}
	return nil
}
