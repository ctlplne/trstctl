// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	coreorch "trstctl.com/trstctl/internal/orchestrator"
	eepqc "trstctl.com/trstctl/internal/pqc"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/signing"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/federation"
	pcaskem "trstctl.com/trstctl/internal/succession/kem"
	"trstctl.com/trstctl/internal/succession/recovery"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
	"trstctl.com/trstctl/internal/tenantview"
	"trstctl.com/trstctl/internal/translog"
)

type BreadthWorker struct {
	core *corestore.Store
	repo *pcasstore.Repo
	kem  editionseam.KEMCustody
	log  *events.Log
}

func NewBreadthWorker(core *corestore.Store, kem editionseam.KEMCustody, log *events.Log) *BreadthWorker {
	var repo *pcasstore.Repo
	if core != nil {
		repo = pcasstore.New(core)
	}
	return &BreadthWorker{core: core, repo: repo, kem: kem, log: log}
}

func (w *BreadthWorker) Deliver(ctx context.Context, m coreorch.Message) error {
	switch m.Destination {
	case KEMRewrapDestination:
		return w.handleKEMRewrap(ctx, m.TenantID, m.Payload)
	case RecoverySuccessorPrepareDestination:
		return w.handleRecoverySuccessorPrepare(ctx, m.TenantID, m.Payload)
	case RecoveryRequestDestination:
		return w.handleRecovery(ctx, m.TenantID, m.Payload)
	case FederationImportDestination:
		return w.handleFederationImport(ctx, m.TenantID, m.Payload)
	default:
		return fmt.Errorf("pcas breadth worker: unexpected destination %q", m.Destination)
	}
}

// breadthKind names one breadth family independent of the (configurable)
// destination string, so an operator-repointed pcas.*.outbox_topic still routes
// to the right handler (AUD-7).
type breadthKind string

const (
	breadthKEM             breadthKind = "kem"
	breadthRecovery        breadthKind = "recovery"
	breadthRecoveryPrepare breadthKind = "recovery_prepare"
	breadthFederation      breadthKind = "federation"
)

// DeliverKind routes by resolved family rather than by destination literal; the
// licensed handler resolves the family from the operator's configured topics.
func (w *BreadthWorker) DeliverKind(ctx context.Context, kind breadthKind, m coreorch.Message) error {
	switch kind {
	case breadthKEM:
		return w.handleKEMRewrap(ctx, m.TenantID, m.Payload)
	case breadthRecovery:
		return w.handleRecovery(ctx, m.TenantID, m.Payload)
	case breadthRecoveryPrepare:
		return w.handleRecoverySuccessorPrepare(ctx, m.TenantID, m.Payload)
	case breadthFederation:
		return w.handleFederationImport(ctx, m.TenantID, m.Payload)
	default:
		return fmt.Errorf("pcas breadth worker: unexpected kind %q (destination %q)", kind, m.Destination)
	}
}

type requestEnvelope[T any] struct {
	RequestID string `json:"request_id"`
	Request   T      `json:"request"`
}

type kemRewrapPayload struct {
	IdentityID          string   `json:"identity_id"`
	PredecessorHandle   string   `json:"predecessor_handle"`
	PredecessorEpoch    uint64   `json:"predecessor_epoch"`
	SuccessorSignHandle string   `json:"successor_sign_handle"`
	SuccessorKEMHandle  string   `json:"successor_kem_handle"`
	SigningAlgorithm    string   `json:"signing_algorithm"`
	KEMAlgorithm        string   `json:"kem_algorithm"`
	Stages              []string `json:"stages,omitempty"`
	// Authorization is the dual-control token for the signer's paired mint.
	Authorization json.RawMessage `json:"authorization,omitempty"`
	// Inventory snapshot and attestation carried from the accepted request.
	EmptyInventoryAttested bool   `json:"empty_inventory_attested,omitempty"`
	InventorySequence      uint64 `json:"inventory_sequence,omitempty"`
}

type recoveryPayload struct {
	IdentityID           string          `json:"identity_id"`
	DeploymentScope      string          `json:"deployment_scope,omitempty"`
	TargetAlgorithm      string          `json:"target_algorithm"`
	SuccessorHandle      string          `json:"successor_handle"`
	PredecessorEpoch     uint64          `json:"predecessor_epoch"`
	Epoch                uint64          `json:"epoch"`
	PredecessorAlgorithm string          `json:"predecessor_algorithm"`
	PredecessorPublicDER []byte          `json:"predecessor_public_der"`
	TrustRootDER         []byte          `json:"trust_root_der"`
	Authorization        json.RawMessage `json:"authorization"`
}

type recoveryPreparePayload struct {
	IdentityID      string `json:"identity_id"`
	Epoch           uint64 `json:"epoch"`
	Algorithm       string `json:"algorithm"`
	DeploymentScope string `json:"deployment_scope"`
}

// handleRecoverySuccessorPrepare creates one signer-held key under a deterministic
// tenant identity epoch handle, then appends a signed public receipt. The event
// ID is a first-writer fence; a lost reply reuses the same key and event.
func (w *BreadthWorker) handleRecoverySuccessorPrepare(ctx context.Context, tenantID string, payload []byte) error {
	var env requestEnvelope[recoveryPreparePayload]
	if err := json.Unmarshal(payload, &env); err != nil {
		return fmt.Errorf("pcas recovery prepare: decode payload: %w", err)
	}
	p := env.Request
	if env.RequestID == "" || p.IdentityID == "" || p.Epoch == 0 || p.Algorithm == "" || p.DeploymentScope == "" {
		return errors.New("pcas recovery prepare: incomplete request")
	}
	if w.log == nil || w.repo == nil || w.kem == nil {
		return errors.New("pcas recovery prepare: event log, policy store and signer are required")
	}
	anchor, found, err := w.repo.GetGenesis(ctx, tenantID, p.IdentityID)
	if err != nil {
		return err
	}
	if !found || anchor.Genesis.DeploymentScope != p.DeploymentScope {
		return errors.New("pcas recovery prepare: tenant identity genesis or scope mismatch")
	}
	highWater, err := w.highWater(ctx, tenantID, p.IdentityID)
	if err != nil {
		return err
	}
	if p.Epoch != highWater+1 {
		return errors.New("pcas recovery prepare: epoch is not next after current high-water")
	}
	// New preparations are held under the recovery handle (N0273); a receipt an
	// earlier binary recorded names the epoch handle and is read back there.
	handle := succession.TenantRecoveryKeyHandle(tenantID, p.IdentityID, p.Epoch)
	eventID := succession.RecoverySuccessorEventID(tenantID, p.IdentityID, p.Epoch)
	if prior, exists, err := w.log.EventByID(ctx, eventID); err != nil {
		return err
	} else if exists {
		return w.verifyPreparedSuccessorReadback(ctx, prior, tenantID, p.IdentityID,
			p.Epoch, p.Algorithm, p.DeploymentScope, "")
	}
	encodedReceipt, err := w.kem.PrepareRecoverySuccessor(ctx, signing.RecoveryPrepareRequest{
		TenantID: tenantID, IdentityID: p.IdentityID, Epoch: p.Epoch,
		Algorithm: crypto.Algorithm(p.Algorithm), DeploymentScope: p.DeploymentScope,
		RequestID: env.RequestID,
	})
	if err != nil {
		return fmt.Errorf("pcas recovery prepare: signer ceremony: %w", err)
	}
	var receipt succession.RecoverySuccessorPreparedV1
	if err := json.Unmarshal(encodedReceipt, &receipt); err != nil {
		return fmt.Errorf("pcas recovery prepare: decode signer receipt: %w", err)
	}
	if receipt.TenantID != tenantID || receipt.IdentityID != p.IdentityID || receipt.Epoch != p.Epoch ||
		receipt.Algorithm != p.Algorithm || receipt.Handle != handle ||
		receipt.DeploymentScope != p.DeploymentScope || receipt.RequestID != env.RequestID {
		return errors.New("pcas recovery prepare: signer receipt differs from request")
	}
	if err := succession.VerifyRecoverySuccessorPrepared(receipt); err != nil {
		return err
	}
	ev, err := succession.Encode(receipt)
	if err != nil {
		return err
	}
	ev.ID = eventID
	recorded, err := w.log.Append(ctx, ev)
	if err != nil {
		return fmt.Errorf("pcas recovery prepare: append public receipt: %w", err)
	}
	return w.verifyPreparedSuccessorReadback(ctx, recorded, tenantID, p.IdentityID,
		p.Epoch, p.Algorithm, p.DeploymentScope, handle)
}

func (w *BreadthWorker) verifyPreparedSuccessorReadback(ctx context.Context, ev events.Event,
	tenantID, identityID string, epoch uint64, algorithm, deploymentScope, handle string) error {
	if ev.TenantID != tenantID || ev.Type != succession.TypeRecoverySuccessorPrepared {
		return errors.New("pcas recovery prepare: event ID belongs to another tenant or command")
	}
	decoded, err := succession.Decode(ev)
	if err != nil {
		return err
	}
	receipt, ok := decoded.(succession.RecoverySuccessorPreparedV1)
	if handle == "" && ok {
		// A recorded receipt: either handle form it was prepared under.
		handle = receipt.Handle
	}
	if !ok || receipt.TenantID != tenantID || receipt.IdentityID != identityID ||
		receipt.Epoch != epoch || receipt.Algorithm != algorithm ||
		receipt.DeploymentScope != deploymentScope || receipt.Handle != handle ||
		!succession.IsRecoverySuccessorHandle(handle, tenantID, identityID, epoch) {
		return errors.New("pcas recovery prepare: existing receipt binds different key or scope")
	}
	if err := succession.VerifyRecoverySuccessorPrepared(receipt); err != nil {
		return err
	}
	remote, err := w.kem.SignerForHandle(ctx, handle)
	if err != nil {
		return fmt.Errorf("pcas recovery prepare: signer readback: %w", err)
	}
	if string(remote.Algorithm()) != algorithm || !bytes.Equal(remote.Public().DER, receipt.PublicKeyDER) {
		return errors.New("pcas recovery prepare: signer key differs from immutable receipt")
	}
	return nil
}

type federationImportPayload struct {
	ForeignDeploymentID  string            `json:"foreign_deployment_id"`
	LocalDeploymentID    string            `json:"local_deployment_id"`
	LocalAuthorityHandle string            `json:"local_authority_handle"`
	IdentityID           string            `json:"identity_id"`
	ForeignTrustRootDER  []byte            `json:"foreign_trust_root_der"`
	LocalBaseEpoch       uint64            `json:"local_base_epoch"`
	ForeignGenesis       json.RawMessage   `json:"foreign_genesis"`
	ForeignChain         []json.RawMessage `json:"foreign_chain,omitempty"`
}

func (w *BreadthWorker) handleKEMRewrap(ctx context.Context, tenantID string, payload []byte) error {
	if w.kem == nil {
		return errors.New("pcas KEM rewrap: no signer KEM custody configured")
	}
	var env requestEnvelope[kemRewrapPayload]
	if err := json.Unmarshal(payload, &env); err != nil {
		return fmt.Errorf("pcas KEM rewrap: decode payload: %w", err)
	}
	p := env.Request
	if len(p.Stages) == 0 {
		p.Stages = []string{"default"}
	}
	if err := succession.ValidateKEMRewrapStages(p.Stages); err != nil {
		return err
	}
	if p.IdentityID == "" || p.PredecessorHandle == "" || p.SuccessorSignHandle == "" || p.SuccessorKEMHandle == "" {
		return errors.New("pcas KEM rewrap: missing identity or signer handles")
	}
	if p.PredecessorEpoch >= math.MaxInt64 {
		return errors.New("pcas KEM rewrap: predecessor epoch exceeds signed storage range")
	}
	if p.PredecessorHandle != succession.TenantKeyHandle(tenantID, p.IdentityID, p.PredecessorEpoch) ||
		p.SuccessorSignHandle != succession.TenantKeyHandle(tenantID, p.IdentityID, p.PredecessorEpoch+1) ||
		p.SuccessorKEMHandle != succession.TenantKEMKeyHandle(tenantID, p.IdentityID, p.PredecessorEpoch+1) {
		return errors.New("pcas KEM rewrap: signer handles are not bound to tenant identity and epoch")
	}
	if env.RequestID == "" || w.log == nil || w.repo == nil {
		return errors.New("pcas KEM rewrap: request ID, event log and projection store are required")
	}
	bound, err := w.bindKEMRewrapRequest(ctx, tenantID, env.RequestID, p)
	if err != nil {
		return err
	}
	requestDigest := bound.digest
	if err := w.recordKEMRewrapRequest(ctx, tenantID, p.IdentityID, p.PredecessorEpoch,
		env.RequestID, bound, p.Stages, p.EmptyInventoryAttested); err != nil {
		return err
	}
	recordEventID := succession.KEMRewrapRecordEventID(tenantID, p.IdentityID, p.PredecessorEpoch+1)
	if prior, found, err := w.log.EventByID(ctx, recordEventID); err != nil {
		return err
	} else if found {
		if err := w.applyExistingKEMRewrap(ctx, prior, tenantID, p.IdentityID,
			p.PredecessorEpoch+1, env.RequestID, requestDigest, p.Stages); err != nil {
			return err
		}
		return w.rewrapDataKeys(ctx, tenantID, p, bound.inventory, env.RequestID, requestDigest)
	}
	// The signer derives the commitment and performs all three private-key
	// signatures behind its typed ceremony. No caller-chosen digest crosses the
	// socket, including when a prior paired key is resumed after a lost reply.
	encoded, err := w.kem.MintPairedKEM(ctx, signing.PairedKEMMintRequest{
		TenantID: tenantID, IdentityID: p.IdentityID, RequestID: env.RequestID,
		PredecessorEpoch: p.PredecessorEpoch, SigningAlgorithm: crypto.Algorithm(p.SigningAlgorithm),
		KEMAlgorithm:  eepqc.KEMAlgorithmToProto(crypto.Algorithm(p.KEMAlgorithm)),
		Authorization: append([]byte(nil), p.Authorization...),
	})
	if err != nil {
		return fmt.Errorf("pcas KEM rewrap: mint paired successor: %w", err)
	}
	var rec pcaskem.PairedRecord
	if err := json.Unmarshal(encoded, &rec); err != nil {
		return fmt.Errorf("pcas KEM rewrap: decode signer record: %w", err)
	}
	if err := pcaskem.VerifyPaired(rec); err != nil {
		return fmt.Errorf("pcas KEM rewrap: verify paired record: %w", err)
	}
	if err := w.proveSignerDecapsulation(ctx, p.SuccessorKEMHandle, p.KEMAlgorithm, rec.KEMPub); err != nil {
		return err
	}
	if err := w.recordKEMRewrap(ctx, tenantID, rec.Base.Fields, encoded, env.RequestID, requestDigest, p.Stages); err != nil {
		return err
	}
	return w.rewrapDataKeys(ctx, tenantID, p, bound.inventory, env.RequestID, requestDigest)
}

// kemRequestBinding is how one queued KEM re-wrap request is bound into its
// events: the schema version of the request event, the digest every later event
// of the request carries, the raw inventory position that bounds the re-wrap
// (used only here, never written to an event), and the value the request event
// carries for it.
type kemRequestBinding struct {
	version   int
	digest    []byte
	inventory uint64
	wire      uint64
}

// bindKEMRewrapRequest resolves the inventory snapshot of a queued request and
// picks the event form (C0543, M0067). The API queues the request with the
// tenant's keyed reference in inventory_sequence (schema version 2) or, for an
// empty inventory, without the field (version 1, unchanged). A request an older
// replica queued carries the raw position; for it the worker keeps a request
// event that older replica already recorded in its version 1 form and digest,
// and otherwise records the version 2 form, so a raw position is not written to
// a new event. Either way the raw position is used only to bound the re-wrap.
func (w *BreadthWorker) bindKEMRewrapRequest(ctx context.Context, tenantID, requestID string, p kemRewrapPayload) (kemRequestBinding, error) {
	requestJSON, err := json.Marshal(p)
	if err != nil {
		return kemRequestBinding{}, err
	}
	value := p.InventorySequence
	switch {
	case value == 0:
		return kemRequestBinding{version: succession.KEMRewrapRequestedSchemaV1,
			digest: succession.KEMRewrapRequestDigest(succession.KEMRewrapRequestedSchemaV1, requestJSON)}, nil
	case value >= uint64(tenantview.RefBase):
		raw, ok := projections.SequenceAt(tenantID, succession.TypeKEMRewrapRequested, succession.KEMRewrapRequestedSchemaV2, value)
		if !ok {
			return kemRequestBinding{}, errors.New("pcas KEM rewrap: inventory snapshot is not a stream reference of this tenant")
		}
		return kemRequestBinding{version: succession.KEMRewrapRequestedSchemaV2, inventory: raw, wire: value,
			digest: succession.KEMRewrapRequestDigest(succession.KEMRewrapRequestedSchemaV2, requestJSON)}, nil
	}
	raw, ok := projections.SequenceAt(tenantID, succession.TypeKEMRewrapRequested, succession.KEMRewrapRequestedSchemaV1, value)
	if !ok {
		return kemRequestBinding{}, errors.New("pcas KEM rewrap: inventory snapshot is not a valid stream position")
	}
	if prior, found, err := w.log.EventByID(ctx, succession.KEMRewrapRequestEventID(tenantID, requestID)); err != nil {
		return kemRequestBinding{}, err
	} else if found && prior.SchemaVersion <= succession.KEMRewrapRequestedSchemaV1 {
		return kemRequestBinding{version: succession.KEMRewrapRequestedSchemaV1, inventory: raw, wire: raw,
			digest: succession.KEMRewrapRequestDigest(succession.KEMRewrapRequestedSchemaV1, requestJSON)}, nil
	}
	ref := projections.EventSequenceRef(tenantID, raw)
	if ref == 0 {
		return kemRequestBinding{}, errors.New("pcas KEM rewrap: inventory snapshot cannot be referenced")
	}
	p.InventorySequence = ref
	canonical, err := json.Marshal(p)
	if err != nil {
		return kemRequestBinding{}, err
	}
	return kemRequestBinding{version: succession.KEMRewrapRequestedSchemaV2, inventory: raw, wire: ref,
		digest: succession.KEMRewrapRequestDigest(succession.KEMRewrapRequestedSchemaV2, canonical)}, nil
}

// kemRewrapPageSize is how many envelopes a re-wrap stage loads at once. A
// variable so a test can shrink it to cross page boundaries.
var kemRewrapPageSize = 256

// rewrapDataKeys is the data half of a KEM re-wrap (A16). For every stage the
// request named, each envelope registered at the predecessor epoch is moved to
// the successor epoch inside the signer (the data key never leaves custody),
// read back under the successor key, and recorded as a receipt bound to the
// request, both epochs and both ciphertext digests. A stage closes with a
// completion event over the fenced inventory; the retirement gate reads that
// receipt. Every step is first-writer fenced, so an outbox retry after a crash
// resumes where the previous attempt stopped.
//
// inventory is the raw inventory position that bounds the stage. The payload's
// own inventory_sequence is a reference and is never compared or used in SQL.
func (w *BreadthWorker) rewrapDataKeys(ctx context.Context, tenantID string, p kemRewrapPayload, inventory uint64, requestID string, requestDigest []byte) error {
	successorEpoch := p.PredecessorEpoch + 1
	predecessorKEM := succession.TenantKEMKeyHandle(tenantID, p.IdentityID, p.PredecessorEpoch)
	for _, stage := range p.Stages {
		if _, found, err := w.log.EventByID(ctx, succession.KEMRewrapStageCompletedEventID(tenantID, requestID, stage)); err != nil {
			return err
		} else if found {
			continue
		}
		// One bounded page of envelopes at a time: the stage never holds the
		// whole inventory's ciphertexts in memory (N0277). Only the receipt
		// IDs, a fixed few bytes per envelope, span the stage.
		var receipts []byte
		targetCount, after := 0, ""
		for {
			targets, err := w.repo.ListKEMDataKeysUpToPage(ctx, tenantID, p.IdentityID, p.PredecessorEpoch, stage, inventory, after, kemRewrapPageSize)
			if err != nil {
				return err
			}
			if len(targets) == 0 {
				break
			}
			through := targets[len(targets)-1].TargetRef
			rewrapped, err := w.repo.RewrappedKEMTargetRefs(ctx, tenantID, p.IdentityID, successorEpoch, stage, requestID, after, through)
			if err != nil {
				return err
			}
			for _, target := range targets {
				receiptID := succession.KEMDataKeyEventID(tenantID, p.IdentityID, successorEpoch, target.TargetRef, true)
				if !rewrapped[target.TargetRef] {
					if err := w.rewrapOneDataKey(ctx, tenantID, p, requestID, requestDigest, stage, predecessorKEM, target, receiptID); err != nil {
						return err
					}
				}
				receipts = append(receipts, []byte(receiptID)...)
			}
			targetCount += len(targets)
			after = through
			if len(targets) < kemRewrapPageSize {
				break
			}
		}
		if targetCount == 0 && !p.EmptyInventoryAttested {
			// Nothing registered and no attestation that nothing exists: the
			// stage stays key_ready rather than reading as migrated data.
			continue
		}
		completion, err := succession.Encode(succession.KEMRewrapStageCompletedV1{
			TenantID: tenantID, IdentityID: p.IdentityID, PredecessorEpoch: p.PredecessorEpoch, Epoch: successorEpoch,
			RequestID: requestID, RequestDigest: requestDigest, Stage: stage, TargetCount: targetCount,
			ReceiptsSHA256: crypto.SHA256Sum(receipts),
		})
		if err != nil {
			return err
		}
		completion.ID = succession.KEMRewrapStageCompletedEventID(tenantID, requestID, stage)
		recorded, err := w.appendOrRecover(ctx, completion)
		if err != nil {
			return fmt.Errorf("pcas KEM rewrap: record stage %q completion: %w", stage, err)
		}
		if err := w.repo.ApplyKEMRewrapStageCompletedEvent(ctx, recorded); err != nil {
			return err
		}
	}
	return nil
}

func (w *BreadthWorker) rewrapOneDataKey(ctx context.Context, tenantID string, p kemRewrapPayload, requestID string, requestDigest []byte,
	stage, predecessorKEM string, target pcasstore.KEMDataKey, receiptID string) error {
	if prior, found, err := w.log.EventByID(ctx, receiptID); err != nil {
		return err
	} else if found {
		// The receipt committed but its projection was lost: finish it.
		return w.repo.ApplyKEMDataKeyEvent(ctx, prior)
	}
	successorEpoch := p.PredecessorEpoch + 1
	predAAD := succession.KEMDataKeyAAD(p.IdentityID, p.PredecessorEpoch, target.TargetRef)
	succAAD := succession.KEMDataKeyAAD(p.IdentityID, successorEpoch, target.TargetRef)
	ct, wrapped, digest, err := w.kem.RewrapDataKey(ctx, predecessorKEM, p.SuccessorKEMHandle, target.KEMCiphertext, target.WrappedDEK, predAAD, succAAD)
	if err != nil {
		return fmt.Errorf("pcas KEM rewrap: signer re-wrap of %q: %w", target.TargetRef, err)
	}
	if !bytes.Equal(digest, target.DEKSHA256) {
		return fmt.Errorf("pcas KEM rewrap: %q opened to a data key other than the one registered", target.TargetRef)
	}
	// Independent readback: a second decapsulation under the successor key
	// alone must reproduce the same data key digest.
	readback, err := w.kem.VerifyDataKey(ctx, p.SuccessorKEMHandle, ct, wrapped, succAAD)
	if err != nil {
		return fmt.Errorf("pcas KEM rewrap: readback of %q under the successor key: %w", target.TargetRef, err)
	}
	if !bytes.Equal(readback, digest) {
		return fmt.Errorf("pcas KEM rewrap: readback of %q disagrees with the re-wrapped data key", target.TargetRef)
	}
	receipt, err := succession.Encode(succession.KEMDataKeyRewrappedV1{
		TenantID: tenantID, IdentityID: p.IdentityID, PredecessorEpoch: p.PredecessorEpoch, Epoch: successorEpoch,
		TargetRef: target.TargetRef, Stage: stage, RequestID: requestID, RequestDigest: requestDigest,
		PredecessorCiphertextSHA256: target.CiphertextSHA256, KEMCiphertext: ct, WrappedDEK: wrapped,
		DEKSHA256: digest, ReadbackDEKSHA256: readback,
	})
	if err != nil {
		return err
	}
	receipt.ID = receiptID
	recorded, err := w.appendOrRecover(ctx, receipt)
	if err != nil {
		return fmt.Errorf("pcas KEM rewrap: record receipt for %q: %w", target.TargetRef, err)
	}
	return w.repo.ApplyKEMDataKeyEvent(ctx, recorded)
}

// appendOrRecover appends a deterministic-id event, or returns the retained
// event when an earlier attempt already committed identical bytes.
func (w *BreadthWorker) appendOrRecover(ctx context.Context, ev events.Event) (events.Event, error) {
	if prior, found, err := w.log.EventByID(ctx, ev.ID); err != nil {
		return events.Event{}, err
	} else if found {
		if prior.TenantID != ev.TenantID || prior.Type != ev.Type || !bytes.Equal(prior.Data, ev.Data) {
			return events.Event{}, errors.New("event id belongs to another immutable event")
		}
		return prior, nil
	}
	recorded, err := w.log.Append(ctx, ev)
	if err != nil {
		return events.Event{}, err
	}
	if recorded.TenantID != ev.TenantID || recorded.Type != ev.Type || !bytes.Equal(recorded.Data, ev.Data) {
		return events.Event{}, errors.New("event id append collided with another immutable event")
	}
	return recorded, nil
}

func (w *BreadthWorker) proveSignerDecapsulation(ctx context.Context, handle, kemAlg string, pubDER []byte) error {
	ct, want, err := eepqc.Encapsulate(crypto.PublicKey{Algorithm: crypto.Algorithm(kemAlg), DER: pubDER})
	if err != nil {
		return fmt.Errorf("pcas KEM rewrap: encapsulate proof challenge: %w", err)
	}
	defer secret.Wipe(want)
	dek, err := crypto.RandomBytes(32)
	if err != nil {
		return fmt.Errorf("pcas KEM rewrap: generate possession challenge: %w", err)
	}
	defer secret.Wipe(dek)
	aad := []byte("trstctl/pcas/kem-possession/v1\x00" + handle)
	wrapped, err := crypto.KEMDataKeySeal(want, dek, aad)
	if err != nil {
		return fmt.Errorf("pcas KEM rewrap: seal possession challenge: %w", err)
	}
	got, err := w.kem.VerifyDataKey(ctx, handle, ct, wrapped, aad)
	if err != nil {
		return fmt.Errorf("pcas KEM rewrap: signer possession proof: %w", err)
	}
	if !bytes.Equal(got, crypto.SHA256Sum(dek)) {
		return errors.New("pcas KEM rewrap: signer possession proof mismatch")
	}
	return nil
}

func (w *BreadthWorker) handleRecovery(ctx context.Context, tenantID string, payload []byte) error {
	var env requestEnvelope[recoveryPayload]
	if err := json.Unmarshal(payload, &env); err != nil {
		return fmt.Errorf("pcas recovery: decode payload: %w", err)
	}
	p := env.Request
	if !succession.IsRecoverySuccessorHandle(p.SuccessorHandle, tenantID, p.IdentityID, p.Epoch) {
		return errors.New("pcas recovery: successor handle is not bound to tenant, identity and epoch")
	}
	if env.RequestID == "" || w.log == nil {
		return errors.New("pcas recovery: request id and event log are required")
	}
	requestBytes, err := json.Marshal(p)
	if err != nil {
		return err
	}
	requestDigest := crypto.SHA256Sum(requestBytes)
	recordEventID := succession.RecoveryRecordEventID(tenantID, p.IdentityID, p.Epoch)
	if prior, found, err := w.log.EventByID(ctx, recordEventID); err != nil {
		return err
	} else if found {
		return w.applyExistingRecovery(ctx, prior, tenantID, p.IdentityID, p.Epoch, env.RequestID, requestDigest)
	}
	if w.repo == nil {
		return errors.New("pcas recovery: recovery policy store unavailable")
	}
	policy, found, err := w.repo.GetRecoveryPolicy(ctx, tenantID, p.IdentityID)
	if err != nil {
		return fmt.Errorf("pcas recovery: read recovery policy: %w", err)
	}
	if !found {
		return errors.New("pcas recovery: recovery policy not configured for this tenant identity")
	}
	var configured []recovery.Approver
	if err := json.Unmarshal(policy.RosterJSON, &configured); err != nil {
		return fmt.Errorf("pcas recovery: decode configured roster: %w", err)
	}
	var auth recovery.RecoveryAuthorization
	if err := json.Unmarshal(p.Authorization, &auth); err != nil {
		return fmt.Errorf("pcas recovery: decode authorization: %w", err)
	}
	expected := recovery.Expected{IdentityID: p.IdentityID, TenantID: tenantID,
		Epoch: p.Epoch, SuccessorAlg: p.TargetAlgorithm, SuccessorPub: auth.Statement.SuccessorPub}
	if err := recovery.VerifyConfiguredPolicy(recovery.Policy{
		TrustRootDER: policy.TrustRootDER, Threshold: policy.Threshold, Roster: configured,
	}, p.TrustRootDER, auth, expected, p.DeploymentScope); err != nil {
		return fmt.Errorf("pcas recovery: configured policy refusal: %w", err)
	}
	preparedID := succession.RecoverySuccessorEventID(tenantID, p.IdentityID, p.Epoch)
	preparedEvent, preparedFound, err := w.log.EventByID(ctx, preparedID)
	if err != nil {
		return err
	}
	if !preparedFound {
		return errors.New("pcas recovery: successor has no immutable preparation receipt")
	}
	if err := w.verifyPreparedSuccessorReadback(ctx, preparedEvent, tenantID, p.IdentityID,
		p.Epoch, p.TargetAlgorithm, p.DeploymentScope, p.SuccessorHandle); err != nil {
		return err
	}
	anchor, found, err := w.repo.GetGenesis(ctx, tenantID, p.IdentityID)
	if err != nil {
		return err
	}
	if !found || anchor.Genesis.DeploymentScope != p.DeploymentScope {
		return errors.New("pcas recovery: genesis or deployment scope mismatch")
	}
	highWater, err := w.highWater(ctx, tenantID, p.IdentityID)
	if err != nil {
		return err
	}
	if p.PredecessorEpoch != highWater || p.Epoch != highWater+1 {
		return errors.New("pcas recovery: predecessor and successor epochs do not follow the current chain")
	}
	predecessorAlg, predecessorPub := string(anchor.Genesis.Algorithm), anchor.Genesis.PublicKey
	if highWater > 0 {
		rows, err := w.repo.FetchChain(ctx, tenantID, p.IdentityID)
		if err != nil {
			return err
		}
		if len(rows) == 0 || rows[len(rows)-1].Epoch != highWater {
			return errors.New("pcas recovery: current predecessor record is missing")
		}
		predecessorAlg, predecessorPub = rows[len(rows)-1].SuccessorAlg, rows[len(rows)-1].SuccessorPub
	}
	if p.PredecessorAlgorithm != predecessorAlg || !bytes.Equal(p.PredecessorPublicDER, predecessorPub) {
		return errors.New("pcas recovery: claimed predecessor differs from current tenant chain")
	}
	if w.kem == nil {
		return errors.New("pcas recovery: no signer custody configured")
	}
	successorRemote, err := w.kem.SignerForHandle(ctx, p.SuccessorHandle)
	if err != nil {
		return fmt.Errorf("pcas recovery: prepared successor absent from signer: %w", err)
	}
	if string(successorRemote.Algorithm()) != p.TargetAlgorithm ||
		!bytes.Equal(successorRemote.Public().DER, auth.Statement.SuccessorPub) {
		return errors.New("pcas recovery: prepared signer key differs from signed approval")
	}
	now := time.Now().UTC()
	fields := succession.CommitmentFields{
		DeploymentScope:   p.DeploymentScope,
		IdentityID:        p.IdentityID,
		TenantID:          tenantID,
		PredecessorEpoch:  p.PredecessorEpoch,
		Epoch:             p.Epoch,
		PredecessorAlg:    crypto.Algorithm(p.PredecessorAlgorithm),
		PredecessorPub:    p.PredecessorPublicDER,
		PolicyRef:         "pcas:recovery:" + env.RequestID,
		HashAlg:           succession.HashAlgSHA256,
		NotBefore:         now.Unix(),
		NotAfter:          now.Add(365 * 24 * time.Hour).Unix(),
		CommitmentVersion: 2,
		RecordType:        succession.RecordType("recovery"),
	}
	fieldsJSON, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	encoded, err := w.kem.MintRecovery(ctx, signing.RecoveryMintRequest{
		CommitmentFieldsJSON: fieldsJSON, AuthorizationJSON: p.Authorization,
		TrustRootPublicDER: p.TrustRootDER, HighWaterEpoch: highWater,
	})
	if err != nil {
		return fmt.Errorf("pcas recovery: signer ceremony: %w", err)
	}
	var rec recovery.RecoveryRecord
	if err := json.Unmarshal(encoded, &rec); err != nil {
		return fmt.Errorf("pcas recovery: decode signer record: %w", err)
	}
	if err := recovery.VerifyRecord(rec, p.TrustRootDER); err != nil {
		return fmt.Errorf("pcas recovery: signer record: %w", err)
	}
	source, err := succession.Encode(succession.RecoveryRecordedV1{
		TenantID: tenantID, IdentityID: p.IdentityID, Epoch: p.Epoch,
		RequestID: env.RequestID, RequestDigest: requestDigest,
		TrustRootDER: p.TrustRootDER, RecordJSON: encoded,
	})
	if err != nil {
		return err
	}
	source.ID = recordEventID
	recorded, err := w.log.Append(ctx, source)
	if err != nil {
		return fmt.Errorf("pcas recovery: append immutable record: %w", err)
	}
	return w.applyExistingRecovery(ctx, recorded, tenantID, p.IdentityID, p.Epoch, env.RequestID, requestDigest)
}

func (w *BreadthWorker) applyExistingRecovery(ctx context.Context, ev events.Event,
	tenantID, identityID string, epoch uint64, requestID string, requestDigest []byte) error {
	if ev.TenantID != tenantID || ev.Type != succession.TypeRecoveryRecorded ||
		ev.ID != succession.RecoveryRecordEventID(tenantID, identityID, epoch) {
		return errors.New("pcas recovery: first-writer event is not the requested tenant identity epoch")
	}
	decoded, err := succession.Decode(ev)
	if err != nil {
		return err
	}
	prior, ok := decoded.(succession.RecoveryRecordedV1)
	if !ok || prior.TenantID != tenantID || prior.IdentityID != identityID ||
		prior.Epoch != epoch || prior.RequestID != requestID ||
		!bytes.Equal(prior.RequestDigest, requestDigest) {
		return errors.New("pcas recovery: immutable record belongs to a different request")
	}
	if w.repo == nil {
		return errors.New("pcas recovery: projection store unavailable")
	}
	if err := w.repo.ApplyRecoveryRecordEvent(ctx, ev); err != nil {
		return err
	}
	return w.ensureRecoveryProof(ctx, tenantID, identityID, epoch, requestID)
}

// ensureRecoveryProof signs an RFC-6962 head over the indexed, per-identity
// recovery leaf projection. The leaf order is epoch order, so new recoveries
// extend rather than reorder the tree. The proof is a second immutable event;
// a crash after either append is recovered by the same outbox retry.
func (w *BreadthWorker) ensureRecoveryProof(ctx context.Context, tenantID, identityID string,
	epoch uint64, requestID string) error {
	if w.repo == nil || w.log == nil || w.kem == nil {
		return errors.New("pcas recovery proof: event log, store and signer are required")
	}
	proofID := succession.RecoveryProofEventID(tenantID, identityID, epoch)
	if prior, found, err := w.log.EventByID(ctx, proofID); err != nil {
		return err
	} else if found {
		return w.applyExistingRecoveryProof(ctx, prior, tenantID, identityID, epoch, requestID)
	}
	anchor, found, err := w.repo.GetGenesis(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("pcas recovery proof: tenant genesis is absent")
	}
	root, err := w.kem.SignerForHandle(ctx, succession.TenantRootHandle(tenantID))
	if err != nil {
		return fmt.Errorf("pcas recovery proof: isolated log signer: %w", err)
	}
	if !bytes.Equal(root.Public().DER, anchor.TrustRootPublicDER) {
		return errors.New("pcas recovery proof: isolated log signer differs from tenant genesis")
	}
	leaves, index, err := w.repo.RecoveryLogLeaves(ctx, tenantID, identityID, epoch)
	if err != nil {
		return err
	}
	log := translog.New(crypto.SignerFromDigestSigner(root))
	for _, leaf := range leaves {
		log.AppendLeaf(leaf) // N0285: Prove signs the head once, not once per prior leaf
	}
	proof, err := log.Prove(index)
	if err != nil {
		return err
	}
	encoded := translog.EncodeProof(proof)
	if err := translog.VerifyEncodedInclusion(leaves[index], encoded, root.Public().DER); err != nil {
		return fmt.Errorf("pcas recovery proof: signer head readback: %w", err)
	}
	source, err := succession.Encode(succession.RecoveryProofIssuedV1{
		TenantID: tenantID, IdentityID: identityID, Epoch: epoch, RequestID: requestID,
		RecordEventID:   succession.RecoveryRecordEventID(tenantID, identityID, epoch),
		LogPublicKeyDER: root.Public().DER, ProofBytes: encoded,
	})
	if err != nil {
		return err
	}
	source.ID = proofID
	recorded, err := w.log.Append(ctx, source)
	if err != nil {
		return fmt.Errorf("pcas recovery proof: append signed proof: %w", err)
	}
	return w.applyExistingRecoveryProof(ctx, recorded, tenantID, identityID, epoch, requestID)
}

func (w *BreadthWorker) applyExistingRecoveryProof(ctx context.Context, ev events.Event,
	tenantID, identityID string, epoch uint64, requestID string) error {
	if ev.TenantID != tenantID || ev.Type != succession.TypeRecoveryProofIssued ||
		ev.ID != succession.RecoveryProofEventID(tenantID, identityID, epoch) {
		return errors.New("pcas recovery proof: first-writer event is not this recovery")
	}
	decoded, err := succession.Decode(ev)
	if err != nil {
		return err
	}
	p, ok := decoded.(succession.RecoveryProofIssuedV1)
	if !ok || p.TenantID != tenantID || p.IdentityID != identityID ||
		p.Epoch != epoch || p.RequestID != requestID ||
		p.RecordEventID != succession.RecoveryRecordEventID(tenantID, identityID, epoch) {
		return errors.New("pcas recovery proof: immutable proof belongs to another request")
	}
	return w.repo.ApplyRecoveryProofEvent(ctx, ev)
}

func (w *BreadthWorker) handleFederationImport(ctx context.Context, tenantID string, payload []byte) error {
	if w.kem == nil || w.log == nil || w.repo == nil {
		return errors.New("pcas federation: signer custody, event log and store are required")
	}
	var env requestEnvelope[federationImportPayload]
	if err := json.Unmarshal(payload, &env); err != nil {
		return fmt.Errorf("pcas federation: decode payload: %w", err)
	}
	p := env.Request
	if env.RequestID == "" {
		return errors.New("pcas federation: request id is required")
	}
	if p.LocalAuthorityHandle != succession.TenantKeyHandle(tenantID, p.LocalDeploymentID, 0) {
		return errors.New("pcas federation: local authority handle is not tenant-bound")
	}
	localGenesis, found, err := w.repo.GetGenesis(ctx, tenantID, p.LocalDeploymentID)
	if err != nil {
		return err
	}
	if !found || localGenesis.Genesis.TenantID != tenantID ||
		localGenesis.Genesis.IdentityID != p.LocalDeploymentID {
		return errors.New("pcas federation: local authority has no tenant-bound genesis")
	}
	if err := succession.VerifyGenesis(localGenesis.TrustRootPublicDER, localGenesis.Genesis); err != nil {
		return fmt.Errorf("pcas federation: local authority genesis: %w", err)
	}
	canonical, err := json.Marshal(p)
	if err != nil {
		return err
	}
	requestDigest := crypto.SHA256Sum(canonical)
	eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("pcas.federation.bridge.v1\x00"+tenantID+"\x00"+env.RequestID)).String()
	applyPrior := func(ev events.Event) error {
		if ev.TenantID != tenantID || ev.Type != succession.TypeFederationBridgeImported {
			return errors.New("pcas federation: request id belongs to another event")
		}
		decoded, err := succession.Decode(ev)
		if err != nil {
			return err
		}
		prior, ok := decoded.(succession.FederationBridgeImportedV1)
		if !ok || prior.RequestID != env.RequestID ||
			!bytes.Equal(prior.RequestDigest, requestDigest) {
			return errors.New("pcas federation: request id belongs to another import")
		}
		return w.repo.ApplyFederationBridgeEvent(ctx, ev)
	}
	if prior, found, err := w.log.EventByID(ctx, eventID); err != nil {
		return err
	} else if found {
		return applyPrior(prior)
	}
	localRemote, err := w.kem.SignerForHandle(ctx, p.LocalAuthorityHandle)
	if err != nil {
		return fmt.Errorf("pcas federation: bind local authority handle: %w", err)
	}
	if !bytes.Equal(localRemote.Public().DER, localGenesis.Genesis.PublicKey) {
		return errors.New("pcas federation: isolated local authority key differs from tenant genesis")
	}
	localAuthority := crypto.SignerFromDigestSigner(localRemote)
	var genesis succession.GenesisRecord
	if err := json.Unmarshal(p.ForeignGenesis, &genesis); err != nil {
		return fmt.Errorf("pcas federation: decode foreign genesis: %w", err)
	}
	chain := make([]succession.SuccessionRecord, 0, len(p.ForeignChain))
	for _, raw := range p.ForeignChain {
		var rec succession.SuccessionRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return fmt.Errorf("pcas federation: decode foreign chain: %w", err)
		}
		chain = append(chain, rec)
	}
	result, err := federation.Import(localAuthority, p.LocalDeploymentID, p.ForeignTrustRootDER, genesis, chain, p.LocalBaseEpoch)
	if err != nil && !errors.Is(err, federation.ErrImportVerification) {
		return fmt.Errorf("pcas federation: import: %w", err)
	}
	if result.Bridge != nil {
		if result.Bridge.ForeignDeployment != p.ForeignDeploymentID ||
			result.Bridge.LocalDeployment != p.LocalDeploymentID ||
			result.Bridge.IdentityID != p.IdentityID ||
			result.Bridge.LocalBaseEpoch != p.LocalBaseEpoch {
			return errors.New("pcas federation: signed bridge does not match requested deployments or identity")
		}
		if err := federation.VerifyBridge(localRemote.Public().DER, nil, *result.Bridge, false); err != nil {
			return fmt.Errorf("pcas federation: signed bridge verification: %w", err)
		}
		bridgeJSON, err := json.Marshal(result.Bridge)
		if err != nil {
			return err
		}
		ev, err := succession.Encode(succession.FederationBridgeImportedV1{
			TenantID: tenantID, RequestID: env.RequestID, RequestDigest: requestDigest,
			ForeignDeploymentID: p.ForeignDeploymentID, LocalDeploymentID: p.LocalDeploymentID,
			IdentityID: p.IdentityID, ForeignTrustRootDER: p.ForeignTrustRootDER,
			LocalAuthorityPublicDER: localRemote.Public().DER,
			LocalBaseEpoch:          p.LocalBaseEpoch, Bridge: bridgeJSON,
		})
		if err != nil {
			return err
		}
		ev.ID = eventID
		recorded, err := w.log.Append(ctx, ev)
		if err != nil {
			return err
		}
		return applyPrior(recorded)
	}
	if result.Quarantine != nil {
		proofJSON, _ := json.Marshal(result.Quarantine)
		return w.repo.SaveFederationQuarantine(ctx, tenantID, pcasstore.FederationQuarantine{
			ForeignDeploymentID: p.ForeignDeploymentID,
			IdentityID:          p.IdentityID,
			Reason:              result.Quarantine.Reason,
			ProofJSON:           proofJSON,
		})
	}
	return err
}

func (w *BreadthWorker) recordKEMRewrapRequest(ctx context.Context, tenantID, identityID string,
	predecessorEpoch uint64, requestID string, bound kemRequestBinding, stages []string,
	emptyInventoryAttested bool) error {
	// The API records this same event when it accepts the request, including
	// the inventory snapshot and the empty-stage attestation; the worker's
	// replay check must encode the identical payload or every attested or
	// populated request is refused as "another immutable request".
	var requested succession.Payload = succession.KEMRewrapRequestedV1{
		TenantID: tenantID, IdentityID: identityID, PredecessorEpoch: predecessorEpoch,
		RequestID: requestID, RequestDigest: bound.digest, Stages: stages,
		InventorySequence: bound.wire, EmptyInventoryAttested: emptyInventoryAttested,
	}
	if bound.version == succession.KEMRewrapRequestedSchemaV2 {
		requested = succession.KEMRewrapRequestedV2{
			TenantID: tenantID, IdentityID: identityID, PredecessorEpoch: predecessorEpoch,
			RequestID: requestID, RequestDigest: bound.digest, Stages: stages,
			InventoryRef: bound.wire, EmptyInventoryAttested: emptyInventoryAttested,
		}
	}
	source, err := succession.Encode(requested)
	if err != nil {
		return err
	}
	source.ID = succession.KEMRewrapRequestEventID(tenantID, requestID)
	if prior, found, err := w.log.EventByID(ctx, source.ID); err != nil {
		return err
	} else if found {
		if prior.TenantID != tenantID || prior.Type != source.Type ||
			prior.SchemaVersion != source.SchemaVersion || !bytes.Equal(prior.Data, source.Data) {
			return errors.New("pcas KEM rewrap: request ID belongs to another immutable request")
		}
		return w.repo.ApplyKEMRewrapRequestedEvent(ctx, prior)
	}
	recorded, err := w.log.Append(ctx, source)
	if err != nil {
		return err
	}
	if recorded.TenantID != tenantID || recorded.Type != source.Type ||
		recorded.SchemaVersion != source.SchemaVersion || !bytes.Equal(recorded.Data, source.Data) {
		return errors.New("pcas KEM rewrap: request ID append collided with another immutable request")
	}
	return w.repo.ApplyKEMRewrapRequestedEvent(ctx, recorded)
}

func (w *BreadthWorker) recordKEMRewrap(ctx context.Context, tenantID string,
	fields succession.CommitmentFields, encoded []byte, requestID string, requestDigest []byte, stages []string) error {
	source, err := succession.Encode(succession.KEMRewrapRecordedV1{
		TenantID: tenantID, IdentityID: fields.IdentityID, Epoch: fields.Epoch,
		RequestID: requestID, RequestDigest: requestDigest, RecordJSON: encoded, Stages: stages,
	})
	if err != nil {
		return err
	}
	source.ID = succession.KEMRewrapRecordEventID(tenantID, fields.IdentityID, fields.Epoch)
	recorded, err := w.log.Append(ctx, source)
	if err != nil {
		return fmt.Errorf("pcas KEM rewrap: append immutable paired record: %w", err)
	}
	return w.applyExistingKEMRewrap(ctx, recorded, tenantID, fields.IdentityID, fields.Epoch, requestID, requestDigest, stages)
}

func (w *BreadthWorker) applyExistingKEMRewrap(ctx context.Context, ev events.Event,
	tenantID, identityID string, epoch uint64, requestID string, requestDigest []byte, stages []string) error {
	if ev.TenantID != tenantID || ev.Type != succession.TypeKEMRewrapRecorded ||
		ev.ID != succession.KEMRewrapRecordEventID(tenantID, identityID, epoch) {
		return errors.New("pcas KEM rewrap: first-writer event differs from tenant identity epoch")
	}
	decoded, err := succession.Decode(ev)
	if err != nil {
		return err
	}
	prior, ok := decoded.(succession.KEMRewrapRecordedV1)
	if !ok || prior.TenantID != tenantID || prior.IdentityID != identityID ||
		prior.Epoch != epoch || prior.RequestID != requestID ||
		!bytes.Equal(prior.RequestDigest, requestDigest) || len(prior.Stages) != len(stages) {
		return errors.New("pcas KEM rewrap: immutable paired record belongs to another request")
	}
	for i := range stages {
		if prior.Stages[i] != stages[i] {
			return errors.New("pcas KEM rewrap: immutable paired record has a different stage set")
		}
	}
	return w.repo.ApplyKEMRewrapRecordEvent(ctx, ev)
}

func (w *BreadthWorker) highWater(ctx context.Context, tenantID, identityID string) (uint64, error) {
	var epoch uint64
	if w.core == nil {
		return 0, nil
	}
	err := w.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT epoch FROM identity_algorithm_epoch
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1`, identityID).Scan(&epoch)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		return e
	})
	return epoch, err
}
