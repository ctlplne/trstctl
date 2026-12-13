// SPDX-License-Identifier: BUSL-1.1

// Package rpverify is the proprietary relying-party verifier for PCAS succession
// chains (independent PCAS-claim-13). It verifies a chain OFFLINE: no algorithm
// negotiation, no runtime cryptographic-provider load, and no network fetch — the
// caller supplies the chain. Verification primitives come from internal/succession
// (PCAS-04) and internal/translog (PCAS-06); all hashing and signature verification
// route through the core internal/crypto AN-3 boundary.
//
// LICENSE (decision 2026-07-05, revised 2026-09-20 and 2026-12-13): this package
// ships in the BSL core (SPDX BUSL-1.1). The patent license in the root LICENSE
// covers using this package as published, in every way the BSL permits; it does
// not license an independent implementation of what the pending PCAS application
// covers. It is NOT the internal/license offline license checker (a different
// thing the AN-9 editions boundary keeps in core).
package rpverify

import (
	"encoding/json"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/translog"
)

// Verification errors.
var (
	ErrWrongTenant         = errors.New("rpverify: record tenant does not match the expected tenant")
	ErrRecordOutsideWindow = errors.New("rpverify: the head succession record is outside its signed validity window")
	ErrInclusionRequired   = errors.New("rpverify: transparency-log inclusion proof required but missing")
	ErrInclusionInvalid    = errors.New("rpverify: transparency-log inclusion proof invalid")
	ErrPreCRQC             = errors.New("rpverify: classical-predecessor record lacks a pre-cryptanalysis-relevance log timestamp")
	ErrOverlapClosed       = errors.New("rpverify: predecessor credential rejected (overlap window closed / fail-closed)")
	ErrRevoked             = errors.New("rpverify: the identity's chain ends in a revocation tombstone")
	ErrStrengthRefusal     = errors.New("rpverify: weaker-class succession rejected (no valid break-glass authorization)")
)

// EpochStore is the caller-supplied durable last-accepted-epoch state per identity
// (PCAS-claim-13). The verifier reads it before accepting a chain and advances it on
// success, so a stale or downgraded chain is refused even across a verifier
// restart. A nil store disables the discipline (single-shot verification).
type EpochStore interface {
	LastAccepted(identityID string) (epoch uint64, ok bool, err error)
	SetLastAccepted(identityID string, epoch uint64) error
}

// InclusionEvidence is a transparency-log inclusion proof for one record: the STH
// it is proven under, the audit path, and the leaf index. The verified leaf is the
// record's commitment (a canonical per-record identifier).
type InclusionEvidence struct {
	STH   translog.STH
	Proof [][]byte
	Index int
}

// Options configure verification policy. The absence of any negotiation or
// provider-selection option is deliberate — it is the design-around.
type Options struct {
	ExpectedTenant   string
	RequireInclusion bool
	STHVerifyKeyDER  []byte // when set, each inclusion STH's signature is checked
	PreCRQCBefore    int64  // classical-predecessor records need a log timestamp < this (unix nanos); 0 disables

	// BreakGlassAuthorityDER is the break-glass authority's public key. When a
	// record is a strength-downgrade (weaker successor class), the RP mirrors the
	// signer's refusal (PCAS-claim-17 / INV-8): it accepts the record only if it carries
	// a valid, request-bound break-glass token this key signed. Empty => any
	// weaker-class succession is rejected (fail-closed).
	BreakGlassAuthorityDER []byte

	// VerifyAt is the verification time in unix seconds. When non-zero, the
	// head record's signed NotBefore/NotAfter window must contain it (within
	// WindowSkewSeconds), and every record must carry a window that ends
	// after it begins (N0267). Zero keeps the window unchecked.
	VerifyAt int64
}

// WindowSkewSeconds is the clock-skew allowance applied to the validity window.
const WindowSkewSeconds = 300

// Input is everything the relying party needs, supplied by the caller (no network
// fetch): the genesis anchor + trust-root key, the succession chain, and optional
// per-record inclusion evidence (index-aligned with Chain).
type Input struct {
	TrustRootPubDER []byte
	Genesis         succession.GenesisRecord
	Chain           []succession.SuccessionRecord
	Inclusion       []InclusionEvidence
}

// Result is the current cryptographic posture the verifier selected.
type Result struct {
	Algorithm crypto.Algorithm
	PublicDER []byte
	Epoch     uint64
}

// classical registry algorithms (pre-quantum). Used only to decide which records
// require a pre-CRQC log timestamp (PCAS-claim-18).
var classical = map[crypto.Algorithm]bool{
	crypto.RSA2048: true, crypto.RSA3072: true, crypto.RSA4096: true,
	crypto.ECDSAP256: true, crypto.ECDSAP384: true, crypto.ECDSAP521: true, crypto.Ed25519: true,
}

// Verify verifies the chain offline and, on success, advances the last-accepted
// epoch for the identity. It performs no algorithm negotiation and loads no
// runtime provider (PCAS-claim-13 / INV-6).
func Verify(in Input, store EpochStore, opts Options) (Result, error) {
	if err := succession.VerifyGenesis(in.TrustRootPubDER, in.Genesis); err != nil {
		return Result{}, err
	}
	if opts.ExpectedTenant != "" && in.Genesis.TenantID != opts.ExpectedTenant {
		return Result{}, fmt.Errorf("%w: genesis tenant %q", ErrWrongTenant, in.Genesis.TenantID)
	}
	identity := in.Genesis.IdentityID

	var last uint64
	if store != nil {
		l, ok, err := store.LastAccepted(identity)
		if err != nil {
			return Result{}, err
		}
		if ok {
			last = l
		}
	}

	// Dual signatures + monotonic epoch + linkage + genesis anchor + downgrade vs
	// the durable last-accepted epoch (PCAS-04 VerifyChain).
	if err := succession.VerifyChain(in.Genesis, in.Chain, last); err != nil {
		return Result{}, err
	}

	// A chain whose head is a revocation tombstone is a revoked identity: it must
	// not be returned as a current posture (N0067).
	if succession.Revoked(in.Chain) {
		return Result{}, ErrRevoked
	}

	if opts.RequireInclusion && len(in.Inclusion) != len(in.Chain) {
		return Result{}, ErrInclusionRequired
	}
	for i, rec := range in.Chain {
		if opts.ExpectedTenant != "" && rec.Fields.TenantID != opts.ExpectedTenant {
			return Result{}, fmt.Errorf("%w: record %d tenant %q", ErrWrongTenant, i, rec.Fields.TenantID)
		}
		// Mirror the signer's strength-downgrade refusal (PCAS-claim-17 / INV-8): a
		// weaker-class succession is accepted only with a valid break-glass token.
		if succession.IsStrengthDowngrade(rec.Fields.PredecessorAlg, rec.Fields.SuccessorAlg) {
			if err := verifyBreakGlass(rec, opts.BreakGlassAuthorityDER); err != nil {
				return Result{}, fmt.Errorf("record %d: %w", i, err)
			}
		}
		if opts.RequireInclusion {
			if err := verifyInclusion(rec, in.Inclusion[i], opts); err != nil {
				return Result{}, err
			}
		}
	}

	if opts.VerifyAt != 0 {
		for i, rec := range in.Chain {
			f := rec.Fields
			if f.NotAfter != 0 && f.NotAfter <= f.NotBefore {
				return Result{}, fmt.Errorf("%w: record %d window ends before it begins", ErrRecordOutsideWindow, i)
			}
		}
		if n := len(in.Chain); n > 0 {
			f := in.Chain[n-1].Fields
			if opts.VerifyAt+WindowSkewSeconds < f.NotBefore || (f.NotAfter != 0 && opts.VerifyAt-WindowSkewSeconds > f.NotAfter) {
				return Result{}, fmt.Errorf("%w: epoch %d", ErrRecordOutsideWindow, f.Epoch)
			}
		}
	}

	res := Result{Algorithm: in.Genesis.Algorithm, PublicDER: in.Genesis.PublicKey, Epoch: in.Genesis.Epoch}
	if n := len(in.Chain); n > 0 {
		head := in.Chain[n-1]
		res = Result{Algorithm: head.Fields.SuccessorAlg, PublicDER: head.Fields.SuccessorPub, Epoch: head.Fields.Epoch}
	}
	if store != nil {
		if err := store.SetLastAccepted(identity, res.Epoch); err != nil {
			return Result{}, err
		}
	}
	return res, nil
}

func verifyInclusion(rec succession.SuccessionRecord, ev InclusionEvidence, opts Options) error {
	leaf, err := succession.Commit(rec.Fields)
	if err != nil {
		return err
	}
	// Fail closed: when inclusion is required it must be anchored to a trusted,
	// signed tree head. Without the log's public key the STH RootHash is
	// attacker-controlled, so VerifyInclusion against it proves nothing — an
	// unsigned/forged head would otherwise be accepted. This mirrors the exceptional /
	// recovery paths (translog.VerifyLeafInclusion → ErrProofUntrusted) so no RP-facing
	// inclusion check has a no-key escape hatch.
	if len(opts.STHVerifyKeyDER) == 0 {
		return fmt.Errorf("%w: inclusion required but no trusted transparency-log key configured", ErrInclusionInvalid)
	}
	if err := translog.VerifySTH(opts.STHVerifyKeyDER, ev.STH); err != nil {
		return fmt.Errorf("%w: STH signature: %v", ErrInclusionInvalid, err)
	}
	if !translog.VerifyInclusion(leaf, ev.Index, ev.STH.TreeSize, ev.Proof, ev.STH.RootHash) {
		return ErrInclusionInvalid
	}
	if opts.PreCRQCBefore > 0 && classical[rec.Fields.PredecessorAlg] {
		if ev.STH.Timestamp >= opts.PreCRQCBefore {
			return fmt.Errorf("%w: timestamp %d >= %d", ErrPreCRQC, ev.STH.Timestamp, opts.PreCRQCBefore)
		}
	}
	return nil
}

// AcceptPresentedEpoch enforces the hybrid-overlap acceptance rule: the current
// head epoch is always acceptable; the immediate predecessor (head-1) is
// acceptable only while an overlap window is open; anything older, or the
// predecessor once the window closes, fails closed (r11 verification semantics).
func AcceptPresentedEpoch(head, presented uint64, overlapOpen bool) error {
	if presented == head {
		return nil
	}
	if overlapOpen && presented+1 == head {
		return nil
	}
	return fmt.Errorf("%w: presented epoch %d, head %d, overlapOpen=%v", ErrOverlapClosed, presented, head, overlapOpen)
}

type breakGlassEnvelope struct {
	Payload json.RawMessage `json:"payload"`
	Sig     []byte          `json:"sig"`
}

type breakGlassToken struct {
	IdentityID               string           `json:"identity_id"`
	TenantID                 string           `json:"tenant_id"`
	DeploymentScope          string           `json:"deployment_scope"`
	AssertedPredecessorEpoch uint64           `json:"asserted_predecessor_epoch"`
	TargetAlgorithm          crypto.Algorithm `json:"target_algorithm"`
	Nonce                    string           `json:"nonce"`
}

// verifyBreakGlass checks a record's break-glass authorization: an
// authority-signed token bound to this record's identity, tenant, predecessor
// epoch, and successor algorithm. It mirrors the signer's verification (single-use
// enforcement is the signer's responsibility).
func verifyBreakGlass(rec succession.SuccessionRecord, authorityDER []byte) error {
	if len(authorityDER) == 0 || len(rec.BreakGlassAuth) == 0 {
		return ErrStrengthRefusal
	}
	var env breakGlassEnvelope
	if err := json.Unmarshal(rec.BreakGlassAuth, &env); err != nil {
		return fmt.Errorf("%w: %v", ErrStrengthRefusal, err)
	}
	if err := crypto.VerifyMessage(authorityDER, env.Payload, env.Sig); err != nil {
		return fmt.Errorf("%w: authority signature: %v", ErrStrengthRefusal, err)
	}
	var t breakGlassToken
	if err := json.Unmarshal(env.Payload, &t); err != nil {
		return fmt.Errorf("%w: %v", ErrStrengthRefusal, err)
	}
	if t.IdentityID != rec.Fields.IdentityID || t.TenantID != rec.Fields.TenantID ||
		t.DeploymentScope != rec.Fields.DeploymentScope ||
		t.AssertedPredecessorEpoch != rec.Fields.PredecessorEpoch || t.TargetAlgorithm != rec.Fields.SuccessorAlg {
		return fmt.Errorf("%w: token binding mismatch", ErrStrengthRefusal)
	}
	return nil
}
