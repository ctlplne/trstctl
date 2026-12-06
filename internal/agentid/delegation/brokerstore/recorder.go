// SPDX-License-Identifier: BUSL-1.1

// Package brokerstore is the CONTROL-PLANE-ONLY datastore backing for the AGID-07b
// chain-bound issuance recorder: it persists the verified attestation binding + the
// issued-credential registry row + the AN-6 outbox publish intent in ONE RLS-scoped
// transaction, and refuses a REPLAY of the same attestation evidence via the AGID-02
// agent_attestation_bindings unique index (AGID-claim-9 / INV-A6).
//
// It lives in its OWN package, SEPARATE from the signer-linked `delegation` package,
// precisely so the isolated AN-4 signer (which imports delegation.NewSignerGate) never
// links a SQL driver or a message bus. The broker/control plane imports THIS package; the
// signer never does. It satisfies delegation.IssuanceBindingRecorder, so the
// BrokerPrecondition holds it behind that datastore-free interface.
//
// It writes raw per-tenant DML against tenant tables, so it opts into the AN-1
// tenant-filter rule with the //trstctl:repository marker.
//
//trstctl:repository
package brokerstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/agentid/delegation"
	agidstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventspec"
	corestore "trstctl.com/trstctl/internal/store"
)

type eventAppender interface {
	Append(context.Context, eventspec.Event) (eventspec.Event, error)
	EventByID(context.Context, string) (eventspec.Event, bool, error)
}

// Recorder persists chain-bound issuance bindings and refuses replays over the core
// store + AN-6 outbox. Construct it with New over the core store; a Recorder with a nil
// store is fail-closed (every persist refuses with delegation.ErrNoBindingStore).
type Recorder struct {
	core  *corestore.Store
	log   eventAppender
	clock func() time.Time
}

// Compile-time proof the recorder satisfies the datastore-free seam the precondition
// holds (so the signer-linked delegation package never needs to import this one).
var _ delegation.IssuanceBindingRecorder = (*Recorder)(nil)

// New builds a recorder over the core store (which the AGID-02 migrations extended with
// agent_attestation_bindings + agent_issuances + outbox). A nil core is permitted so the
// fail-closed default wiring (before AGID-INT-WIRE provisions a store) constructs a
// recorder that refuses every persist.
func New(core *corestore.Store) *Recorder {
	return &Recorder{core: core, clock: time.Now}
}

// WithClock overrides the recorder clock (for deterministic tests). It returns the
// recorder for chaining.
func (r *Recorder) WithClock(clock func() time.Time) *Recorder {
	if clock != nil {
		r.clock = clock
	}
	return r
}

// WithEventLog attaches the AN-2 log the recorder appends issuance/delegation facts to
// after the RLS read-model transaction commits. The database writes are idempotent, so if
// an append succeeds but the worker dies before acknowledging the outbox message, redelivery
// may append duplicate facts; the AGID projection fold collapses those duplicates by
// digest/credential id.
func (r *Recorder) WithEventLog(log eventAppender) *Recorder {
	r.log = log
	return r
}

// RecordIssuanceBinding persists the issuance registry row and the verified attestation
// binding, and appends the AN-6 outbox publish intent, in ONE RLS-scoped transaction
// (AN-1/AN-6). A duplicate attestation evidence digest is rejected by the UNIQUE index
// and surfaced as delegation.ErrAttestationReplay (AGID-claim-9 / INV-A6) — the transaction
// rolls back, so NO issuance row, NO binding, and NO outbox intent are written for a
// replay. It performs no key operation.
//
// When b.EvidenceDigest is empty (the chain-only fallback that required no attestation),
// the issuance row and the outbox intent are still written, but no attestation-binding
// row is (there is no evidence to bind or to replay-guard).
func (r *Recorder) RecordIssuanceBinding(ctx context.Context, b delegation.IssuanceBinding) error {
	if r == nil || r.core == nil {
		return delegation.ErrNoBindingStore
	}
	if b.TenantID == "" {
		return fmt.Errorf("brokerstore: RecordIssuanceBinding requires a tenant (AN-1)")
	}
	if b.IdempotencyKey == "" {
		return fmt.Errorf("brokerstore: RecordIssuanceBinding requires an idempotency key (AN-5)")
	}
	if b.CredentialID == "" {
		return fmt.Errorf("brokerstore: RecordIssuanceBinding requires a credential id")
	}
	records, err := projectedChainRecords(b)
	if err != nil {
		return err
	}
	verifiedAt := r.clock().Unix()
	err = r.core.WithTenant(ctx, b.TenantID, func(tx pgx.Tx) error {
		for _, rec := range records {
			if _, err := tx.Exec(ctx,
				`INSERT INTO agent_delegation_records
				   (tenant_id, record_digest, parent_digest, root_anchor, delegator_id, delegate_id,
				    depth_remaining, not_before, not_after, encoded, seq)
				 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6, $7, $8, $9, 0)
				 ON CONFLICT (tenant_id, record_digest) DO NOTHING`,
				rec.digest, nilIfEmptyBytes(rec.parentDigest), rec.rootAnchor, rec.delegatorID, rec.delegateID,
				int64(rec.depthRemaining), rec.notBefore, rec.notAfter, rec.encoded); err != nil {
				return fmt.Errorf("record delegation record: %w", err)
			}
		}

		// Issuance registry row (INV-A3): binds the verified chain + agent-stack + the
		// attestation reference. The tenant_id column is bound from the RLS session
		// setting so the row is always the caller's tenant.
		inserted, err := tx.Exec(ctx,
			`INSERT INTO agent_issuances
			   (tenant_id, issuance_id, credential_id, subject_id, chain_head_digest, chain_digest, agent_stack_digest,
			    task_envelope_digest, not_before, not_after, attestation_ref, credential_der, seq)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 0)
			 ON CONFLICT (tenant_id, credential_id) DO NOTHING`,
			b.IdempotencyKey, b.CredentialID, b.SubjectID, notNilBytes(b.ChainHeadDigest), notNilBytes(b.ChainDigest),
			notNilBytes(b.AgentStackDigest), nilIfEmptyBytes(b.TaskEnvelopeDigest),
			b.NotBefore, b.NotAfter, nilIfEmptyBytes(b.EvidenceDigest), nilIfEmptyBytes(b.CredentialDER))
		if err != nil {
			return fmt.Errorf("record issuance: %w", err)
		}
		if inserted.RowsAffected() == 0 {
			var priorReceipt, priorSubject string
			var priorChain, priorDER []byte
			if err := tx.QueryRow(ctx, `SELECT COALESCE(issuance_id, ''), subject_id, chain_digest, credential_der
				FROM agent_issuances WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
				AND credential_id = $1`, b.CredentialID).Scan(&priorReceipt, &priorSubject, &priorChain, &priorDER); err != nil {
				return fmt.Errorf("read existing issuance binding: %w", err)
			}
			if priorReceipt != b.IdempotencyKey || priorSubject != b.SubjectID ||
				!bytes.Equal(priorChain, notNilBytes(b.ChainDigest)) ||
				!bytes.Equal(priorDER, b.CredentialDER) {
				return fmt.Errorf("brokerstore: credential id already belongs to a different issuance binding")
			}
		}

		// Attestation binding (AGID-claim-9 / INV-A6): bound to the issuance it justified. The
		// evidence_digest UNIQUE index is what refuses a replay — a second issuance
		// presenting the same evidence violates it, and we surface ErrAttestationReplay.
		if len(b.EvidenceDigest) > 0 {
			bindingID := "attbind:" + b.CredentialID
			if err := insertAttestationBinding(ctx, tx, bindingID, b, verifiedAt); err != nil {
				return err
			}
		}

		// AN-6 outbox publish intent, SAME transaction (transactional outbox). The
		// idempotency key is carried so at-least-once delivery is exactly-once downstream.
		if _, err := tx.Exec(ctx,
			`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key)
			 SELECT current_setting('trstctl.tenant_id')::uuid, $1, $2, $3
			  WHERE NOT EXISTS (
			        SELECT 1 FROM outbox
			         WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			           AND destination = $1
			           AND idempotency_key = $3
			  )`,
			delegation.AttestationBindingDestination, notNilBytes(b.ChainDigest), b.IdempotencyKey); err != nil {
			return fmt.Errorf("enqueue attestation-binding outbox: %w", err)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, delegation.ErrAttestationReplay) {
			return delegation.ErrAttestationReplay
		}
		return fmt.Errorf("brokerstore: record issuance binding: %w", err)
	}
	if r.log != nil {
		if err := r.appendLedgerFacts(ctx, b, records); err != nil {
			return fmt.Errorf("brokerstore: append issuance ledger facts: %w", err)
		}
	}
	return nil
}

// ReserveIssuance appends agent.issuance.reserved under the issuance's one
// reservation ID before the signer is asked to mint. The append is the durable
// step: if the worker stops between the signer's mint and the record, the log
// still names the issuance and what the signer was given, and a later
// agent.issuance.recorded for the same issuance closes it. A deployment with
// no event log has nowhere to keep a reservation and proceeds as before.
func (r *Recorder) ReserveIssuance(ctx context.Context, tenantID, issuanceID, subjectID string, requestDigest []byte) error {
	if r == nil || r.core == nil {
		return delegation.ErrNoBindingStore
	}
	if tenantID == "" || issuanceID == "" || len(requestDigest) == 0 {
		return fmt.Errorf("brokerstore: ReserveIssuance requires a tenant, an issuance and a request digest")
	}
	if r.log == nil {
		return nil
	}
	id := delegation.IssuanceReservationEventID(tenantID, issuanceID)
	same := func(prior eventspec.Event) error {
		decoded, err := delegation.Decode(prior)
		if err != nil {
			return fmt.Errorf("brokerstore: read issuance reservation: %w", err)
		}
		reserved, ok := decoded.(delegation.IssuanceReservedV1)
		if !ok || prior.TenantID != tenantID || reserved.IssuanceID != issuanceID || reserved.SubjectID != subjectID ||
			!bytes.Equal(reserved.RequestDigest, requestDigest) {
			return fmt.Errorf("brokerstore: issuance is already reserved for a different request")
		}
		return nil
	}
	if prior, found, err := r.log.EventByID(ctx, id); err != nil {
		return fmt.Errorf("brokerstore: read issuance reservation: %w", err)
	} else if found {
		return same(prior)
	}
	ev, err := delegation.Encode(delegation.IssuanceReservedV1{
		TenantID: tenantID, IssuanceID: issuanceID, SubjectID: subjectID,
		RequestDigest: append([]byte(nil), requestDigest...), ReservedAt: r.clock().Unix(),
	})
	if err != nil {
		return err
	}
	ev.ID = id
	if _, err := r.log.Append(ctx, ev); err != nil {
		return fmt.Errorf("brokerstore: append issuance reservation: %w", err)
	}
	// Two workers may have raced: whichever reservation the log kept decides.
	kept, found, err := r.log.EventByID(ctx, id)
	if err != nil || !found {
		return fmt.Errorf("brokerstore: issuance reservation was not kept: %v", err)
	}
	return same(kept)
}

// RecordRefusal persists a signed refusal artifact durably and appends the
// agent.refusal.recorded fact (INV-A1's signed-refusal substrate). Before this
// existed the gate minted the artifact and the only production consumer threw it
// away (AUD-4): no event, no row, and a refused agent issuance was
// indistinguishable from any other error.
//
// The refusal id is a digest of the artifact bytes, and the insert is idempotent
// on it, so re-presenting the same refusal (a crash-retry) records once. The
// ledger fact is appended first so the row carries the ledger sequence; a
// deployment without an event log still keeps the durable row — a refusal
// recorded in one place beats one recorded nowhere.
func (r *Recorder) RecordRefusal(ctx context.Context, tenantID string, refusalRecord []byte) error {
	if r == nil || r.core == nil {
		return delegation.ErrNoBindingStore
	}
	if tenantID == "" {
		return fmt.Errorf("brokerstore: RecordRefusal requires a tenant (AN-1)")
	}
	art, err := delegation.DecodeRefusal(refusalRecord)
	if err != nil {
		return fmt.Errorf("brokerstore: decode refusal artifact: %w", err)
	}
	var seq uint64
	if r.log != nil {
		ev, err := delegation.Encode(delegation.RefusalRecordedV1{
			TenantID:      tenantID,
			SubjectID:     art.SubjectID,
			FailedCheck:   art.FailedCheck,
			RequestDigest: art.RequestDigest,
			Signature:     art.Signature,
		})
		if err != nil {
			return fmt.Errorf("brokerstore: encode refusal event: %w", err)
		}
		appended, err := r.log.Append(ctx, ev)
		if err != nil {
			return fmt.Errorf("brokerstore: append refusal event: %w", err)
		}
		seq = appended.Sequence
	}
	repo := agidstore.New(r.core)
	return repo.InsertRefusalRecord(ctx, tenantID, agidstore.RefusalRecord{
		RefusalID:     "refusal-" + hex.EncodeToString(crypto.SHA256Sum(refusalRecord)),
		SubjectID:     art.SubjectID,
		FailedCheck:   art.FailedCheck,
		RequestDigest: art.RequestDigest,
		Signature:     art.Signature,
		Seq:           seq,
	})
}

type projectedChainRecord struct {
	digest         []byte
	parentDigest   []byte
	rootAnchor     bool
	delegatorID    string
	delegateID     string
	depthRemaining uint32
	notBefore      int64
	notAfter       int64
	encoded        []byte
	event          delegation.DelegationRecordedV1
}

func projectedChainRecords(b delegation.IssuanceBinding) ([]projectedChainRecord, error) {
	if len(b.Chain) == 0 {
		return nil, nil
	}
	records := make([]projectedChainRecord, 0, len(b.Chain))
	var head []byte
	for _, env := range b.Chain {
		digest, err := env.Record.Digest(nil)
		if err != nil {
			return nil, fmt.Errorf("brokerstore: digest delegation record: %w", err)
		}
		encoded, err := json.Marshal(env)
		if err != nil {
			return nil, fmt.Errorf("brokerstore: encode delegation record: %w", err)
		}
		head = digest
		rec := projectedChainRecord{
			digest:         append([]byte(nil), digest...),
			parentDigest:   append([]byte(nil), env.Record.ParentDigest...),
			rootAnchor:     env.Record.RootAnchor,
			delegatorID:    env.Record.DelegatorID,
			delegateID:     env.Record.DelegateID,
			depthRemaining: env.Record.DepthRemaining,
			notBefore:      env.Record.Validity.NotBefore,
			notAfter:       env.Record.Validity.NotAfter,
			encoded:        encoded,
			event: delegation.DelegationRecordedV1{
				TenantID:       b.TenantID,
				RecordDigest:   append([]byte(nil), digest...),
				DelegatorID:    env.Record.DelegatorID,
				DelegateID:     env.Record.DelegateID,
				ParentDigest:   append([]byte(nil), env.Record.ParentDigest...),
				RootAnchor:     env.Record.RootAnchor,
				DepthRemaining: env.Record.DepthRemaining,
			},
		}
		records = append(records, rec)
	}
	if len(b.ChainHeadDigest) > 0 && !bytes.Equal(head, b.ChainHeadDigest) {
		return nil, fmt.Errorf("brokerstore: verified chain head digest does not match projected chain")
	}
	return records, nil
}

func insertAttestationBinding(ctx context.Context, tx pgx.Tx, bindingID string, b delegation.IssuanceBinding, verifiedAt int64) error {
	var existingCredential string
	err := tx.QueryRow(ctx,
		`SELECT credential_id
		   FROM agent_attestation_bindings
		  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
		    AND evidence_digest = $1`,
		b.EvidenceDigest).Scan(&existingCredential)
	if err == nil {
		if existingCredential == b.CredentialID {
			return nil
		}
		return delegation.ErrAttestationReplay
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("load attestation binding: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO agent_attestation_bindings
		   (tenant_id, binding_id, credential_id, evidence_digest, attestation_class, verified_at, seq)
		 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, 0)
		 ON CONFLICT (tenant_id, binding_id) DO NOTHING`,
		bindingID, b.CredentialID, b.EvidenceDigest, b.AttestationClass, verifiedAt); err != nil {
		if isUniqueViolation(err) {
			return delegation.ErrAttestationReplay
		}
		return fmt.Errorf("record attestation binding: %w", err)
	}
	return nil
}

func (r *Recorder) appendLedgerFacts(ctx context.Context, b delegation.IssuanceBinding, records []projectedChainRecord) error {
	for _, rec := range records {
		ev, err := delegation.Encode(rec.event)
		if err != nil {
			return err
		}
		if _, err := r.log.Append(ctx, ev); err != nil {
			return err
		}
	}
	issuance, err := delegation.Encode(delegation.IssuanceRecordedV1{
		TenantID:         b.TenantID,
		IssuanceID:       b.IdempotencyKey,
		CredentialID:     b.CredentialID,
		CredentialDigest: crypto.SHA256Sum([]byte(b.CredentialID)),
		SubjectID:        b.SubjectID,
		ChainDigest:      append([]byte(nil), b.ChainHeadDigest...),
	})
	if err != nil {
		return err
	}
	issuance.ID = delegation.IssuanceReceiptEventID(b.TenantID, b.IdempotencyKey)
	checkSource := func(source eventspec.Event) error {
		if source.TenantID != issuance.TenantID || source.Type != issuance.Type ||
			!bytes.Equal(source.Data, issuance.Data) {
			return fmt.Errorf("brokerstore: issuance receipt already belongs to a different credential")
		}
		return nil
	}
	if prior, found, err := r.log.EventByID(ctx, issuance.ID); err != nil {
		return err
	} else if found {
		return checkSource(prior)
	}
	if _, err := r.log.Append(ctx, issuance); err != nil {
		return err
	}
	readback, found, err := r.log.EventByID(ctx, issuance.ID)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("brokerstore: issuance receipt source is not durably readable")
	}
	return checkSource(readback)
}

// isUniqueViolation reports whether err is a PostgreSQL unique-constraint violation
// (SQLSTATE 23505) -- the evidence_digest UNIQUE index rejecting a replayed attestation.
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	return false
}

// notNilBytes returns a non-nil, possibly-empty slice so a NOT NULL bytea column accepts
// it (chain_head_digest / chain_digest / agent_stack_digest are NOT NULL).
func notNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// nilIfEmptyBytes maps an empty slice to nil so an optional bytea column stores SQL NULL
// (task_envelope_digest / attestation_ref are nullable).
func nilIfEmptyBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}
