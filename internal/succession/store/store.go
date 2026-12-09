// SPDX-License-Identifier: BUSL-1.1

// Package store is the tenant-scoped (RLS) persistence for PCAS: the durable
// succession-record chain and the serving copy of each identity's algorithm-epoch
// high-water. It layers on the core store through the feature-neutral
// WithExtraMigrations seam and the RLS-scoped Store.WithTenant transaction; it
// forks neither the core store nor its migration runner (AN-1, AN-9).
package store

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/delegation"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// MigrationsFS returns the PCAS succession DDL as a migration source for the core
// store's feature-neutral WithExtraMigrations seam. PCAS is a core family and
// both standard and core-only builds include these migrations.
func MigrationsFS() fs.FS { return migrationsFS }

// AuthorityProjectionOptions installs the same PCAS authority projections for
// the serving binary and for conformance runs against a protected source.
func AuthorityProjectionOptions(st *corestore.Store) []projections.Option {
	return []projections.Option{
		projections.WithEventProjection(NewDelegationProjection(st)),
		projections.WithEventProjection(NewRecoveryPolicyProjection(st)),
		projections.WithEventProjection(NewRecoveryRecordProjection(st)),
		projections.WithEventProjection(NewIssuerAuthorityProjection(st)),
		projections.WithEventProjection(NewFederationBridgeProjection(st)),
	}
}

// GenesisAnchor is public chain material projected from an immutable genesis
// event. No private key or signer authorization token enters PostgreSQL.
type GenesisAnchor struct {
	Genesis            succession.GenesisRecord
	TrustRootPublicDER []byte
	EventID            string
	RequestID          string
}

// GetGenesis loads one tenant's first-use anchor through the RLS boundary.
func (r *Repo) GetGenesis(ctx context.Context, tenantID, identityID string) (GenesisAnchor, bool, error) {
	var anchor GenesisAnchor
	var raw []byte
	var found bool
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT genesis_json, trust_root_public_der, event_id, request_id
			FROM pcas_genesis WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1`, identityID).
			Scan(&raw, &anchor.TrustRootPublicDER, &anchor.EventID, &anchor.RequestID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return json.Unmarshal(raw, &anchor.Genesis)
	})
	return anchor, found, err
}

// PutGenesis applies one immutable genesis event to the serving projection.
// A duplicate delivery may repeat the same event; a conflicting event cannot
// replace a tenant's established anchor.
func (r *Repo) PutGenesis(ctx context.Context, tenantID string, anchor GenesisAnchor) error {
	raw, err := json.Marshal(anchor.Genesis)
	if err != nil {
		return err
	}
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO pcas_genesis
			(tenant_id, identity_id, genesis_json, trust_root_public_der, event_id, request_id)
			VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, identity_id) DO NOTHING`,
			anchor.Genesis.IdentityID, raw, anchor.TrustRootPublicDER, anchor.EventID, anchor.RequestID)
		if err != nil {
			return err
		}
		var storedJSON []byte
		var storedRoot []byte
		var storedEvent string
		if err := tx.QueryRow(ctx, `SELECT genesis_json, trust_root_public_der, event_id FROM pcas_genesis
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1`, anchor.Genesis.IdentityID).
			Scan(&storedJSON, &storedRoot, &storedEvent); err != nil {
			return err
		}
		var stored succession.GenesisRecord
		if err := json.Unmarshal(storedJSON, &stored); err != nil {
			return err
		}
		if storedEvent != anchor.EventID || !equalGenesis(stored, anchor.Genesis) || !bytes.Equal(storedRoot, anchor.TrustRootPublicDER) {
			return errors.New("pcas genesis: conflicting immutable anchor")
		}
		return nil
	})
}

func equalGenesis(a, b succession.GenesisRecord) bool {
	return a.DeploymentScope == b.DeploymentScope && a.IdentityID == b.IdentityID &&
		a.TenantID == b.TenantID && a.Algorithm == b.Algorithm && a.Epoch == b.Epoch &&
		bytes.Equal(a.PublicKey, b.PublicKey) && bytes.Equal(a.TrustRootAtt, b.TrustRootAtt) &&
		bytes.Equal(a.SignerAttestation, b.SignerAttestation)
}

// ErrHighWaterRegression is returned by UpsertHighWater when the requested epoch
// is not strictly greater than the stored high-water (defense in depth; the
// signer floor is the authority, INV-3).
var ErrHighWaterRegression = errors.New("succession store: high-water cannot regress")

// Record is a durable succession-chain row (one per succession record). It holds
// public key material and the opaque encoded record only; no private keys (AN-8).
type Record struct {
	IdentityID       string
	Epoch            uint64
	PredecessorEpoch uint64
	PredecessorAlg   string
	SuccessorAlg     string
	SuccessorPub     []byte
	Encoded          []byte // opaque encoded dual-signed record (PCAS-04)
}

type DelegationScope struct {
	ScopeID           string
	ParentScopeID     string
	EpochFloor        uint64
	UpdatedAt         time.Time
	SignerReceiptJSON []byte
	SourceSequence    uint64
}

type RecoveryPolicy struct {
	IdentityID   string
	Threshold    int
	RosterJSON   json.RawMessage
	TrustRootDER []byte
	UpdatedAt    time.Time
}

type FederationBridge struct {
	ForeignDeploymentID string
	IdentityID          string
	ForeignTrustRootDER []byte
	LocalBaseEpoch      uint64
	BridgeJSON          json.RawMessage
	UpdatedAt           time.Time
}

type FederationQuarantine struct {
	ForeignDeploymentID string
	IdentityID          string
	Reason              string
	ProofJSON           json.RawMessage
	DetectedAt          time.Time
}

type RewrapJob struct {
	JobID            string
	IdentityID       string
	PredecessorEpoch uint64
	Stage            string
	TotalStages      int
	CompletedStages  int
	Status           string
	UpdatedAt        time.Time
	// DataKeys and DataKeysRewrapped are the stage's data receipt (A16): how
	// many envelopes the fenced predecessor epoch held in this stage and how
	// many successor envelopes were written and read back for this request.
	DataKeys            int
	DataKeysRewrapped   int
	DataReceiptSequence uint64
}

type EpochCheckpoint struct {
	IdentityID     string
	Epoch          uint64
	LogTreeSize    uint64
	LogRoot        []byte
	Signature      []byte
	CheckpointJSON json.RawMessage
	IssuedAt       time.Time
}

type Misissuance struct {
	IdentityID    string
	Epoch         uint64
	RecordADigest []byte
	RecordBDigest []byte
	SignerA       string
	SignerB       string
	ProofJSON     json.RawMessage
	DetectedAt    time.Time
}

type IssuerAuthority struct {
	IssuerID     string
	IdentityID   string
	CurrentEpoch uint64
	CAKeyHandle  string
	CACertDER    []byte
	UpdatedAt    time.Time
}

type RetirementPolicy struct {
	IdentityID            string
	PredecessorEpoch      uint64
	Threshold             int
	RosterJSON            json.RawMessage
	ValidityWindowSeconds uint64
	PredecessorHandle     string
	Status                string
	UpdatedAt             time.Time
}

// Repo is the tenant-scoped repository. Every method runs inside the core store's
// RLS-scoped transaction (Store.WithTenant), so row-level security confines all
// access to the caller's tenant (AN-1, PCAS-claim-7 / INV-5 RLS half).
type Repo struct {
	core *corestore.Store
}

// New returns a Repo over the core store.
func New(core *corestore.Store) *Repo { return &Repo{core: core} }

// AppendRecord inserts a succession record for tenantID. The tenant_id column is
// bound from the RLS session setting, so the row is always the caller's tenant
// (the RLS WITH CHECK enforces it).
func (r *Repo) AppendRecord(ctx context.Context, tenantID string, rec Record) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO succession_records
			   (tenant_id, identity_id, epoch, predecessor_epoch, predecessor_alg, successor_alg, successor_pub, record)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6, $7)`,
			rec.IdentityID, rec.Epoch, rec.PredecessorEpoch, rec.PredecessorAlg, rec.SuccessorAlg, rec.SuccessorPub, rec.Encoded)
		if err != nil {
			return fmt.Errorf("succession store: append record: %w", err)
		}
		return nil
	})
}

// FetchChain returns identityID's succession records ordered and complete by
// epoch ascending, scoped to tenantID by RLS.
func (r *Repo) FetchChain(ctx context.Context, tenantID, identityID string) ([]Record, error) {
	var out []Record
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT identity_id, epoch, predecessor_epoch, predecessor_alg, successor_alg, successor_pub, record
			   FROM succession_records
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1
			  ORDER BY epoch ASC`, identityID)
		if err != nil {
			return fmt.Errorf("succession store: fetch chain: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var rec Record
			if err := rows.Scan(&rec.IdentityID, &rec.Epoch, &rec.PredecessorEpoch, &rec.PredecessorAlg, &rec.SuccessorAlg, &rec.SuccessorPub, &rec.Encoded); err != nil {
				return fmt.Errorf("succession store: scan record: %w", err)
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *Repo) ListRecords(ctx context.Context, tenantID string) ([]Record, error) {
	var out []Record
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT identity_id, epoch, predecessor_epoch, predecessor_alg, successor_alg, successor_pub, record
			   FROM succession_records
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			  ORDER BY identity_id ASC, epoch ASC`)
		if err != nil {
			return fmt.Errorf("succession store: list records: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var rec Record
			if err := rows.Scan(&rec.IdentityID, &rec.Epoch, &rec.PredecessorEpoch, &rec.PredecessorAlg, &rec.SuccessorAlg, &rec.SuccessorPub, &rec.Encoded); err != nil {
				return fmt.Errorf("succession store: scan listed record: %w", err)
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *Repo) LatestRecord(ctx context.Context, tenantID, identityID string) (Record, bool, error) {
	var rec Record
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT identity_id, epoch, predecessor_epoch, predecessor_alg, successor_alg, successor_pub, record
			   FROM succession_records
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1
			  ORDER BY epoch DESC
			  LIMIT 1`, identityID).
			Scan(&rec.IdentityID, &rec.Epoch, &rec.PredecessorEpoch, &rec.PredecessorAlg, &rec.SuccessorAlg, &rec.SuccessorPub, &rec.Encoded)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("succession store: latest record: %w", e)
		}
		return nil
	})
	if err != nil {
		return Record{}, false, err
	}
	return rec, rec.IdentityID != "", nil
}

// UpsertHighWater advances the serving high-water for identityID to epoch. It is
// monotonic: an equal or lower epoch is rejected (ErrHighWaterRegression) and
// leaves the stored value unchanged.
func (r *Repo) UpsertHighWater(ctx context.Context, tenantID, identityID string, epoch uint64) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx,
			`INSERT INTO identity_algorithm_epoch (tenant_id, identity_id, epoch)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2)
			 ON CONFLICT (tenant_id, identity_id)
			 DO UPDATE SET epoch = EXCLUDED.epoch, updated_at = now()
			 WHERE identity_algorithm_epoch.epoch < EXCLUDED.epoch`,
			identityID, epoch)
		if err != nil {
			return fmt.Errorf("succession store: upsert high-water: %w", err)
		}
		if ct.RowsAffected() == 0 {
			return fmt.Errorf("%w: identity %q epoch %d", ErrHighWaterRegression, identityID, epoch)
		}
		return nil
	})
}

// GetHighWater returns the serving high-water epoch for identityID and whether a
// row exists, scoped to tenantID by RLS.
func (r *Repo) GetHighWater(ctx context.Context, tenantID, identityID string) (epoch uint64, found bool, err error) {
	err = r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT epoch FROM identity_algorithm_epoch
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1`, identityID).Scan(&epoch)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("succession store: get high-water: %w", e)
		}
		found = true
		return nil
	})
	return epoch, found, err
}

// ApplyDelegationReceipt projects only an already appended, signer-confirmed
// receipt. A conflicting parent or a signer floor below the serving floor is a
// custody divergence, never an ordinary update.
func (r *Repo) ApplyDelegationReceipt(ctx context.Context, tenantID string, sequence uint64, receipt delegation.Receipt) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return ApplyDelegationReceiptTx(ctx, tx, tenantID, sequence, receipt)
	})
}

// ApplyDelegationReceiptTx joins a full replay's transaction so reset and
// rebuild cannot leave a partially restored scope table.
func ApplyDelegationReceiptTx(ctx context.Context, tx pgx.Tx, tenantID string, sequence uint64, receipt delegation.Receipt) error {
	if receipt.TenantID != tenantID || receipt.AppliedFloor != receipt.EpochFloor {
		return errors.New("succession store: delegation receipt tenant or floor mismatch")
	}
	if receipt.AppliedFloor > delegation.MaxEpochFloor {
		return errors.New("succession store: delegation floor exceeds PostgreSQL bigint maximum")
	}
	if sequence == 0 || sequence > math.MaxInt64 {
		return errors.New("succession store: delegation event sequence is invalid")
	}
	if err := receipt.Verify(); err != nil {
		return fmt.Errorf("succession store: verify delegation receipt: %w", err)
	}
	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	ct, err := tx.Exec(ctx,
		`INSERT INTO pcas_delegation_scope (tenant_id, scope_id, parent_scope_id, epoch_floor, signer_receipt_json, source_sequence)
		 VALUES ($1, $2, $3, $4, $5, $6)
			 ON CONFLICT (tenant_id, scope_id) DO UPDATE
		 SET epoch_floor = EXCLUDED.epoch_floor,
		     signer_receipt_json = EXCLUDED.signer_receipt_json,
		     source_sequence = EXCLUDED.source_sequence, updated_at = now()
			 WHERE pcas_delegation_scope.parent_scope_id = EXCLUDED.parent_scope_id
		   AND pcas_delegation_scope.epoch_floor <= EXCLUDED.epoch_floor
		   AND pcas_delegation_scope.source_sequence <= EXCLUDED.source_sequence`,
		tenantID, receipt.ScopeID, receipt.AppliedParentScopeID, receipt.AppliedFloor, receiptJSON, int64(sequence))
	if err != nil {
		return err
	}
	if ct.RowsAffected() != 1 {
		var parent string
		var floor uint64
		var currentSequence uint64
		if err := tx.QueryRow(ctx, `SELECT parent_scope_id, epoch_floor, source_sequence
			FROM pcas_delegation_scope WHERE tenant_id = $1 AND scope_id = $2`, tenantID, receipt.ScopeID).
			Scan(&parent, &floor, &currentSequence); err == nil &&
			parent == receipt.AppliedParentScopeID && currentSequence > sequence && floor >= receipt.AppliedFloor {
			return nil // an older tail event arrived after the worker applied a newer receipt
		}
		return errors.New("succession store: signer delegation receipt conflicts with projected parent or floor")
	}
	return nil
}

func (r *Repo) ListDelegationScopes(ctx context.Context, tenantID string) ([]DelegationScope, error) {
	var out []DelegationScope
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT scope_id, parent_scope_id, epoch_floor, updated_at, signer_receipt_json, source_sequence
			   FROM pcas_delegation_scope
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			  ORDER BY scope_id ASC`)
		if err != nil {
			return fmt.Errorf("succession store: list delegation scopes: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var scope DelegationScope
			if err := rows.Scan(&scope.ScopeID, &scope.ParentScopeID, &scope.EpochFloor, &scope.UpdatedAt, &scope.SignerReceiptJSON, &scope.SourceSequence); err != nil {
				return fmt.Errorf("succession store: scan delegation scope: %w", err)
			}
			out = append(out, scope)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ApplyRecoveryPolicyEvent materializes an already durable source event. No
// caller may mutate recovery authority through a read-table-only write.
func (r *Repo) ApplyRecoveryPolicyEvent(ctx context.Context, ev eventspec.Event) error {
	return r.core.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		return ApplyRecoveryPolicyEventTx(ctx, tx, ev)
	})
}

func (r *Repo) GetRecoveryPolicy(ctx context.Context, tenantID, identityID string) (RecoveryPolicy, bool, error) {
	var policy RecoveryPolicy
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT identity_id, threshold, roster_json, trust_root_der, updated_at
			   FROM pcas_recovery_policy
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1
			    AND source_sequence > 0`, identityID).
			Scan(&policy.IdentityID, &policy.Threshold, &policy.RosterJSON, &policy.TrustRootDER, &policy.UpdatedAt)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("succession store: get recovery policy: %w", e)
		}
		return nil
	})
	if err != nil {
		return RecoveryPolicy{}, false, err
	}
	return policy, policy.IdentityID != "", nil
}

func (r *Repo) ApplyFederationBridgeEvent(ctx context.Context, ev eventspec.Event) error {
	return r.core.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		return ApplyFederationBridgeEventTx(ctx, tx, ev)
	})
}

// ListFederationBridges returns every imported federation bridge for the
// tenant. It is the read path AUD-9 found missing: bridges were persisted under
// RLS and then consulted by nothing — an operator could import a foreign trust
// root and never see which bridges exist or what they trust.
func (r *Repo) ListFederationBridges(ctx context.Context, tenantID string) ([]FederationBridge, error) {
	var out []FederationBridge
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT foreign_deployment_id, identity_id, foreign_trust_root_der, local_base_epoch, bridge_json, updated_at
			   FROM pcas_federation_bridge
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND source_sequence > 0
			  ORDER BY foreign_deployment_id ASC, identity_id ASC`)
		if err != nil {
			return fmt.Errorf("succession store: list federation bridges: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var b FederationBridge
			if err := rows.Scan(&b.ForeignDeploymentID, &b.IdentityID, &b.ForeignTrustRootDER, &b.LocalBaseEpoch, &b.BridgeJSON, &b.UpdatedAt); err != nil {
				return fmt.Errorf("succession store: scan federation bridge: %w", err)
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *Repo) SaveFederationQuarantine(ctx context.Context, tenantID string, q FederationQuarantine) error {
	proof := jsonPayload(q.ProofJSON, "{}")
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO pcas_federation_quarantine
			    (tenant_id, foreign_deployment_id, identity_id, reason, proof_json)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4::jsonb)`,
			q.ForeignDeploymentID, q.IdentityID, q.Reason, proof)
		if err != nil {
			return fmt.Errorf("succession store: save federation quarantine: %w", err)
		}
		return nil
	})
}

func (r *Repo) ListFederationQuarantine(ctx context.Context, tenantID string) ([]FederationQuarantine, error) {
	var out []FederationQuarantine
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT foreign_deployment_id, identity_id, reason, proof_json, detected_at
			   FROM pcas_federation_quarantine
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			  ORDER BY detected_at DESC`)
		if err != nil {
			return fmt.Errorf("succession store: list federation quarantine: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var q FederationQuarantine
			if err := rows.Scan(&q.ForeignDeploymentID, &q.IdentityID, &q.Reason, &q.ProofJSON, &q.DetectedAt); err != nil {
				return fmt.Errorf("succession store: scan federation quarantine: %w", err)
			}
			out = append(out, q)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *Repo) RewrapComplete(ctx context.Context, tenantID, identityID string, predecessorEpoch uint64) (bool, error) {
	var complete bool
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// Every stage must hold a data receipt, and no envelope may have joined
		// the predecessor epoch after the inventory snapshot the receipts cover
		// (A16): a late registration re-closes the gate until the next request.
		e := tx.QueryRow(ctx,
			`SELECT COALESCE(bool_and(j.status = 'complete' AND j.source_sequence > 0 AND
			    j.data_receipt_sequence > 0 AND j.request_digest IS NOT NULL), false)
			    AND NOT EXISTS (
			        SELECT 1 FROM pcas_kem_data_key k
			         WHERE k.tenant_id = current_setting('trstctl.tenant_id')::uuid
			           AND k.identity_id = $1 AND k.epoch = $2
			           AND k.source_sequence > (SELECT COALESCE(max(c.inventory_sequence), 0) FROM pcas_rewrap_job c
			                                     WHERE c.tenant_id = current_setting('trstctl.tenant_id')::uuid
			                                       AND c.identity_id = $1 AND c.predecessor_epoch = $2 AND c.status = 'complete'))
			   FROM pcas_rewrap_job j
			  WHERE j.tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND j.identity_id = $1
			    AND j.predecessor_epoch = $2`,
			identityID, predecessorEpoch).Scan(&complete)
		if e != nil {
			return fmt.Errorf("succession store: rewrap complete: %w", e)
		}
		return nil
	})
	return complete, err
}

func (r *Repo) ListRewrapJobs(ctx context.Context, tenantID, identityID string, predecessorEpoch uint64) ([]RewrapJob, error) {
	var out []RewrapJob
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT j.job_id, j.identity_id, j.predecessor_epoch, j.stage, j.total_stages, j.completed_stages, j.status, j.updated_at,
			        (SELECT count(*) FROM pcas_kem_data_key k
			          WHERE k.tenant_id = j.tenant_id AND k.identity_id = j.identity_id
			            AND k.epoch = j.predecessor_epoch AND k.stage = j.stage),
			        (SELECT count(*) FROM pcas_kem_data_key k
			          WHERE k.tenant_id = j.tenant_id AND k.identity_id = j.identity_id
			            AND k.epoch = j.predecessor_epoch + 1 AND k.stage = j.stage
			            AND k.rewrap_request_id = j.job_id AND k.readback_verified),
			        j.data_receipt_sequence
			   FROM pcas_rewrap_job j
			  WHERE j.tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND j.identity_id = $1
			    AND ($2::bigint = 0 OR j.predecessor_epoch = $2)
			  ORDER BY j.updated_at DESC, j.stage ASC`,
			identityID, predecessorEpoch)
		if err != nil {
			return fmt.Errorf("succession store: list rewrap jobs: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var job RewrapJob
			var receipt int64
			if err := rows.Scan(&job.JobID, &job.IdentityID, &job.PredecessorEpoch, &job.Stage, &job.TotalStages, &job.CompletedStages, &job.Status, &job.UpdatedAt,
				&job.DataKeys, &job.DataKeysRewrapped, &receipt); err != nil {
				return fmt.Errorf("succession store: scan rewrap job: %w", err)
			}
			if receipt > 0 {
				job.DataReceiptSequence = uint64(receipt)
			}
			out = append(out, job)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *Repo) SaveCheckpoint(ctx context.Context, tenantID string, cp EpochCheckpoint) error {
	checkpointJSON := jsonPayload(cp.CheckpointJSON, "{}")
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO pcas_epoch_checkpoint
			    (tenant_id, identity_id, epoch, log_tree_size, log_root, signature, checkpoint_json)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6::jsonb)
			 ON CONFLICT (tenant_id, identity_id, epoch)
			 DO UPDATE SET log_tree_size = EXCLUDED.log_tree_size,
			               log_root = EXCLUDED.log_root,
			               signature = EXCLUDED.signature,
			               checkpoint_json = EXCLUDED.checkpoint_json,
			               issued_at = now()`,
			cp.IdentityID, cp.Epoch, cp.LogTreeSize, cp.LogRoot, cp.Signature, checkpointJSON)
		if err != nil {
			return fmt.Errorf("succession store: save checkpoint: %w", err)
		}
		return nil
	})
}

func (r *Repo) LatestCheckpoint(ctx context.Context, tenantID, identityID string) (EpochCheckpoint, bool, error) {
	var cp EpochCheckpoint
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT identity_id, epoch, log_tree_size, log_root, signature, checkpoint_json, issued_at
			   FROM pcas_epoch_checkpoint
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1
			  ORDER BY epoch DESC
			  LIMIT 1`, identityID).
			Scan(&cp.IdentityID, &cp.Epoch, &cp.LogTreeSize, &cp.LogRoot, &cp.Signature, &cp.CheckpointJSON, &cp.IssuedAt)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("succession store: latest checkpoint: %w", e)
		}
		return nil
	})
	if err != nil {
		return EpochCheckpoint{}, false, err
	}
	return cp, cp.IdentityID != "", nil
}

func (r *Repo) SaveMisissuance(ctx context.Context, tenantID string, m Misissuance) error {
	proof := jsonPayload(m.ProofJSON, "{}")
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO pcas_misissuance
			    (tenant_id, identity_id, epoch, record_a_digest, record_b_digest, signer_a, signer_b, proof_json)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6, $7::jsonb)
			 ON CONFLICT (tenant_id, identity_id, epoch, record_a_digest, record_b_digest)
			 DO UPDATE SET signer_a = EXCLUDED.signer_a,
			               signer_b = EXCLUDED.signer_b,
			               proof_json = EXCLUDED.proof_json`,
			m.IdentityID, m.Epoch, m.RecordADigest, m.RecordBDigest, m.SignerA, m.SignerB, proof)
		if err != nil {
			return fmt.Errorf("succession store: save misissuance: %w", err)
		}
		return nil
	})
}

func (r *Repo) ListMisissuance(ctx context.Context, tenantID string) ([]Misissuance, error) {
	var out []Misissuance
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT identity_id, epoch, record_a_digest, record_b_digest, signer_a, signer_b, proof_json, detected_at
			   FROM pcas_misissuance
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			  ORDER BY detected_at DESC`)
		if err != nil {
			return fmt.Errorf("succession store: list misissuance: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var m Misissuance
			if err := rows.Scan(&m.IdentityID, &m.Epoch, &m.RecordADigest, &m.RecordBDigest, &m.SignerA, &m.SignerB, &m.ProofJSON, &m.DetectedAt); err != nil {
				return fmt.Errorf("succession store: scan misissuance: %w", err)
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ApplyIssuerAuthorityEvent materializes only a previously appended source
// event. It cannot create issuer authority from a direct serving-table write.
func (r *Repo) ApplyIssuerAuthorityEvent(ctx context.Context, ev eventspec.Event) error {
	return r.core.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		return ApplyIssuerAuthorityEventTx(ctx, tx, ev)
	})
}

func (r *Repo) GetIssuerAuthority(ctx context.Context, tenantID, issuerID string) (IssuerAuthority, bool, error) {
	var authority IssuerAuthority
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT issuer_id, identity_id, current_epoch, ca_key_handle, ca_cert_der, updated_at
			   FROM pcas_issuer_authority
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND issuer_id = $1
			    AND source_sequence > 0`, issuerID).
			Scan(&authority.IssuerID, &authority.IdentityID, &authority.CurrentEpoch, &authority.CAKeyHandle, &authority.CACertDER, &authority.UpdatedAt)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("succession store: get issuer authority: %w", e)
		}
		return nil
	})
	if err != nil {
		return IssuerAuthority{}, false, err
	}
	return authority, authority.IssuerID != "", nil
}

func (r *Repo) UpsertRetirementPolicy(ctx context.Context, tenantID string, policy RetirementPolicy) error {
	roster := jsonPayload(policy.RosterJSON, "[]")
	status := policy.Status
	if status == "" {
		status = "active"
	}
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO pcas_retirement_policy
			    (tenant_id, identity_id, predecessor_epoch, threshold, roster_json, validity_window_seconds, predecessor_handle, status)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4::jsonb, $5, $6, $7)
			 ON CONFLICT (tenant_id, identity_id, predecessor_epoch)
			 DO UPDATE SET threshold = EXCLUDED.threshold,
			               roster_json = EXCLUDED.roster_json,
			               validity_window_seconds = EXCLUDED.validity_window_seconds,
			               predecessor_handle = EXCLUDED.predecessor_handle,
			               status = EXCLUDED.status,
			               updated_at = now()`,
			policy.IdentityID, policy.PredecessorEpoch, policy.Threshold, roster, policy.ValidityWindowSeconds,
			policy.PredecessorHandle, status)
		if err != nil {
			return fmt.Errorf("succession store: upsert retirement policy: %w", err)
		}
		return nil
	})
}

func (r *Repo) ListRetirementPolicies(ctx context.Context, tenantID string, onlyActive bool) ([]RetirementPolicy, error) {
	var out []RetirementPolicy
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT identity_id, predecessor_epoch, threshold, roster_json, validity_window_seconds, predecessor_handle, status, updated_at
			   FROM pcas_retirement_policy
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND ($1::boolean = false OR status = 'active')
			  ORDER BY updated_at DESC`,
			onlyActive)
		if err != nil {
			return fmt.Errorf("succession store: list retirement policies: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var policy RetirementPolicy
			if err := rows.Scan(&policy.IdentityID, &policy.PredecessorEpoch, &policy.Threshold, &policy.RosterJSON,
				&policy.ValidityWindowSeconds, &policy.PredecessorHandle, &policy.Status, &policy.UpdatedAt); err != nil {
				return fmt.Errorf("succession store: scan retirement policy: %w", err)
			}
			out = append(out, policy)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *Repo) GetRetirementPolicy(ctx context.Context, tenantID, identityID string, predecessorEpoch uint64) (RetirementPolicy, bool, error) {
	var policy RetirementPolicy
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT identity_id, predecessor_epoch, threshold, roster_json, validity_window_seconds, predecessor_handle, status, updated_at
			   FROM pcas_retirement_policy
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND identity_id = $1
			    AND predecessor_epoch = $2`,
			identityID, predecessorEpoch).
			Scan(&policy.IdentityID, &policy.PredecessorEpoch, &policy.Threshold, &policy.RosterJSON,
				&policy.ValidityWindowSeconds, &policy.PredecessorHandle, &policy.Status, &policy.UpdatedAt)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("succession store: get retirement policy: %w", e)
		}
		return nil
	})
	if err != nil {
		return RetirementPolicy{}, false, err
	}
	return policy, policy.IdentityID != "", nil
}

func (r *Repo) MarkRetirementRetired(ctx context.Context, tenantID, identityID string, predecessorEpoch uint64) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`UPDATE pcas_retirement_policy
			    SET status = 'retired', updated_at = now()
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND identity_id = $1
			    AND predecessor_epoch = $2`,
			identityID, predecessorEpoch)
		if err != nil {
			return fmt.Errorf("succession store: mark retirement retired: %w", err)
		}
		return nil
	})
}

func jsonPayload(raw json.RawMessage, fallback string) string {
	if len(raw) == 0 || !json.Valid(raw) {
		return fallback
	}
	return string(raw)
}
