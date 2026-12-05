// SPDX-License-Identifier: BUSL-1.1

// Package store is the tenant-scoped (RLS) persistence for the AGID
// delegation/issuance lifecycle: the durable delegation tree, the issued-credential
// registry, the attestation bindings that justified issuances, the signed refusal
// artifacts, and the revocation directive + per-descendant jobs. It layers on the
// core store through the feature-neutral WithExtraMigrations seam and the
// RLS-scoped Store.WithTenant transaction; it forks neither the core store nor its
// migration runner (AN-1, AN-9). AGID DDL ships here as embedded migrations/*.sql
// and is registered only through the tagged ee_attach seam, so the core-only build
// applies zero AGID migrations.
//
// Scope (AGID-02): schema + repositories + read projections only. The signer's
// in-custody verification (AGID-04), minting, the cascade job execution / outbox
// enqueue (AGID-10), and the terminal-state transition / aggregate evidence
// (AGID-11) are NOT here. The revocation tables carry the SCHEMA + the read paths;
// AGID-10/11 write them.
//
// This package holds raw per-tenant DML against tenant tables, so it opts into the
// AN-1 tenant-filter rule with the //trstctl:repository marker: the tenantfilter
// analyzer actively verifies every query below constrains tenant_id in a
// WHERE/ON-CONFLICT/INSERT-column predicate.
//
//trstctl:repository
package store

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"

	corestore "trstctl.com/trstctl/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// MigrationsFS returns the AGID delegation DDL as a migration source for the core
// store's feature-neutral WithExtraMigrations seam. It is wired only through the
// tagged ee_attach seam; the core-only build never references it, so the core-only
// build applies zero AGID migrations (INV-A10 / acceptance criterion 5). The AGID
// DDL uses the reserved high version band (>= 910000) so it cannot collide with
// core or succession migration versions.
func MigrationsFS() fs.FS { return migrationsFS }

// ErrChainBroken is returned by FetchChain when the parent-hash edges do not form a
// single gapless chain root-to-leaf for the requested credential (a referenced
// parent record is missing, or the walk does not terminate at a root anchor). The
// store never returns a partial chain silently.
var ErrChainBroken = errors.New("agid store: delegation chain is broken (missing parent or no root anchor)")

// DelegationRecord is a durable delegation-tree row (one per delegation record). It
// mirrors internal/agentid/delegation.Record's persisted shape: the record digest (chain
// node id), the parent-hash edge (empty iff root-anchored), the parties, the
// remaining depth and validity window, and the opaque encoded record. It holds no
// private key material (AN-8); Encoded is the canonical bytes + delegator signature.
type DelegationRecord struct {
	RecordDigest   []byte
	ParentDigest   []byte // empty iff RootAnchor
	RootAnchor     bool
	DelegatorID    string
	DelegateID     string
	DepthRemaining uint32
	NotBefore      int64
	NotAfter       int64
	Encoded        []byte
	Seq            uint64 // determining ledger sequence (watermark ordering)
}

// Issuance is an issued-credential registry row. It binds the verified delegation
// chain (ChainHeadDigest = leaf record digest; ChainDigest = digest over the whole
// chain) and the agent-stack digest, with an optional task-envelope digest, a
// validity window, and the attestation binding that justified it (INV-A3/A4/A6).
type Issuance struct {
	CredentialID       string
	SubjectID          string
	ChainHeadDigest    []byte
	ChainDigest        []byte
	AgentStackDigest   []byte
	TaskEnvelopeDigest []byte // optional
	NotBefore          int64
	NotAfter           int64
	AttestationRef     []byte // optional
	Seq                uint64
}

// AttestationBinding is verified attestation evidence bound to the issuance it
// justified (§4.2). EvidenceDigest is unique per tenant so a replayed attestation
// cannot justify a second issuance (INV-A6 substrate).
type AttestationBinding struct {
	BindingID        string
	CredentialID     string
	EvidenceDigest   []byte
	AttestationClass string
	VerifiedAt       int64
	Seq              uint64
}

// RefusalRecord is a signed refusal artifact (INV-A1). It names the failed check
// and carries the signer's signature over the refusal; no private-key operation
// occurred for the refused request.
type RefusalRecord struct {
	RefusalID     string
	SubjectID     string
	FailedCheck   string
	RequestDigest []byte // optional
	Signature     []byte
	Seq           uint64
}

// RevocationDirective is a revocation directive against a subject and the
// determining watermark (the ledger sequence the descendant set was computed
// as-of). Terminal is advanced by AGID-11 when every job is evidenced (INV-A9).
type RevocationDirective struct {
	DirectiveID string
	SubjectID   string
	Reason      string
	Watermark   uint64
	Terminal    bool
	Seq         uint64
}

// RevocationJob is one descendant job of a cascade: the idempotency key (one
// recorded effect per key), the descendant credential, whether it is a follow-on
// (generated for a record committed after the watermark), and a reference to the
// signed per-job completion evidence (written by AGID-10/11). AGID-02 stores the
// schema + read path; the job execution / outbox enqueue is AGID-10.
type RevocationJob struct {
	DirectiveID    string
	IdempotencyKey string
	CredentialID   string
	FollowOn       bool
	CompletionRef  []byte // optional until AGID-10/11 records evidence
	Seq            uint64
}

// RootAnchor is a tenant-registered AGID delegation root. PublicDER is public
// key material (PKIX SubjectPublicKeyInfo DER), and AuthRef is the non-secret
// operator-provisioned label recorded with issued credentials rooted here.
// It is not independent proof of an authentication ceremony.
type RootAnchor struct {
	KeyID     string
	PublicDER []byte
	AuthRef   string
	CreatedAt time.Time
}

// Repo is the tenant-scoped repository. Every method runs inside the core store's
// RLS-scoped transaction (Store.WithTenant), so row-level security confines all
// access to the caller's tenant (AN-1). No method uses SystemPool for tenant data.
type Repo struct {
	core *corestore.Store
}

// New returns a Repo over the core store.
func New(core *corestore.Store) *Repo { return &Repo{core: core} }

// RegisterRootAnchor binds a tenant/key ID to its first public key and auth
// reference. An identical retry is safe, but replacing a trust root under the
// same ID would silently widen every chain that names it.
func (r *Repo) RegisterRootAnchor(ctx context.Context, tenantID string, anchor RootAnchor) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var inserted int
		err := tx.QueryRow(ctx,
			`INSERT INTO agent_root_anchors
			   (tenant_id, key_id, public_der, auth_ref)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3)
			 ON CONFLICT (tenant_id, key_id)
			 DO NOTHING RETURNING 1`,
			anchor.KeyID, anchor.PublicDER, anchor.AuthRef).Scan(&inserted)
		if err == nil {
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("agid store: register root anchor: %w", err)
		}
		var existingDER []byte
		var existingAuthRef string
		if err := tx.QueryRow(ctx,
			`SELECT public_der, auth_ref FROM agent_root_anchors
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND key_id = $1`, anchor.KeyID).Scan(&existingDER, &existingAuthRef); err != nil {
			return fmt.Errorf("agid store: read existing root anchor: %w", err)
		}
		if !bytes.Equal(existingDER, anchor.PublicDER) || existingAuthRef != anchor.AuthRef {
			return fmt.Errorf("agid store: root anchor key id already binds different trust material: %w", corestore.ErrIdempotencyConflict)
		}
		return nil
	})
}

// CheckRootAnchorFirstWriter protects pre-event legacy rows before a new
// immutable event is appended. A changed request must be refused before it can
// poison the source log with a tuple the existing tenant registry rejects.
// New registrations are fenced by the deterministic event ID itself.
func (r *Repo) CheckRootAnchorFirstWriter(ctx context.Context, tenantID string, anchor RootAnchor) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var existingDER []byte
		var existingAuthRef string
		err := tx.QueryRow(ctx, `SELECT public_der, auth_ref FROM agent_root_anchors
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND key_id = $1`, anchor.KeyID).
			Scan(&existingDER, &existingAuthRef)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("agid store: check root first writer: %w", err)
		}
		if !bytes.Equal(existingDER, anchor.PublicDER) || existingAuthRef != anchor.AuthRef {
			return fmt.Errorf("agid store: root anchor key id already binds different trust material: %w", corestore.ErrIdempotencyConflict)
		}
		return nil
	})
}

// ListRootAnchors returns the caller tenant's registered anchors ordered by key
// id for deterministic API responses and signer provisioning.
func (r *Repo) ListRootAnchors(ctx context.Context, tenantID string) ([]RootAnchor, error) {
	var out []RootAnchor
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT key_id, public_der, auth_ref, created_at
			   FROM agent_root_anchors
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			  ORDER BY key_id ASC`)
		if err != nil {
			return fmt.Errorf("agid store: list root anchors: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var a RootAnchor
			if err := rows.Scan(&a.KeyID, &a.PublicDER, &a.AuthRef, &a.CreatedAt); err != nil {
				return fmt.Errorf("agid store: scan root anchor: %w", err)
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// InsertDelegationRecord inserts a delegation-tree row for tenantID. The tenant_id
// column is bound from the RLS session setting, so the row is always the caller's
// tenant (the RLS WITH CHECK enforces it). parent_digest is stored NULL when the
// record is root-anchored so the linkage CHECK holds.
func (r *Repo) InsertDelegationRecord(ctx context.Context, tenantID string, rec DelegationRecord) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO agent_delegation_records
			   (tenant_id, record_digest, parent_digest, root_anchor, delegator_id, delegate_id,
			    depth_remaining, not_before, not_after, encoded, seq)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			rec.RecordDigest, nilIfEmpty(rec.ParentDigest), rec.RootAnchor, rec.DelegatorID, rec.DelegateID,
			rec.DepthRemaining, rec.NotBefore, rec.NotAfter, rec.Encoded, rec.Seq)
		if err != nil {
			return fmt.Errorf("agid store: insert delegation record: %w", err)
		}
		return nil
	})
}

// InsertIssuance inserts an issued-credential registry row for tenantID.
func (r *Repo) InsertIssuance(ctx context.Context, tenantID string, iss Issuance) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO agent_issuances
			   (tenant_id, credential_id, subject_id, chain_head_digest, chain_digest, agent_stack_digest,
			    task_envelope_digest, not_before, not_after, attestation_ref, seq)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			iss.CredentialID, iss.SubjectID, iss.ChainHeadDigest, iss.ChainDigest, iss.AgentStackDigest,
			nilIfEmpty(iss.TaskEnvelopeDigest), iss.NotBefore, iss.NotAfter, nilIfEmpty(iss.AttestationRef), iss.Seq)
		if err != nil {
			return fmt.Errorf("agid store: insert issuance: %w", err)
		}
		return nil
	})
}

// InsertAttestationBinding inserts a verified attestation binding for tenantID. A
// duplicate evidence_digest violates the unique index (INV-A6 replay-refused).
func (r *Repo) InsertAttestationBinding(ctx context.Context, tenantID string, ab AttestationBinding) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO agent_attestation_bindings
			   (tenant_id, binding_id, credential_id, evidence_digest, attestation_class, verified_at, seq)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6)`,
			ab.BindingID, ab.CredentialID, ab.EvidenceDigest, ab.AttestationClass, ab.VerifiedAt, ab.Seq)
		if err != nil {
			return fmt.Errorf("agid store: insert attestation binding: %w", err)
		}
		return nil
	})
}

// InsertRefusalRecord inserts a signed refusal artifact for tenantID (INV-A1).
// Idempotent on (tenant, refusal id): the brokerstore recorder derives the id
// from the artifact bytes, so a crash-retry re-presenting the same refusal
// records exactly once instead of erroring on the primary key.
func (r *Repo) InsertRefusalRecord(ctx context.Context, tenantID string, rr RefusalRecord) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO agent_refusal_records
			   (tenant_id, refusal_id, subject_id, failed_check, request_digest, signature, seq)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6)
			 ON CONFLICT (tenant_id, refusal_id) DO NOTHING`,
			rr.RefusalID, rr.SubjectID, rr.FailedCheck, nilIfEmpty(rr.RequestDigest), rr.Signature, rr.Seq)
		if err != nil {
			return fmt.Errorf("agid store: insert refusal record: %w", err)
		}
		return nil
	})
}

// InsertRevocationDirectiveWithJobs inserts a revocation directive together with its
// per-descendant jobs in a SINGLE RLS-scoped transaction (the transactional-outbox
// shape INV-A8 requires; AGID-10 drives the job execution). The directive carries
// the determining watermark. Every row is bound to the caller's tenant. It opens its
// own tenant transaction; callers that must also enqueue outbox rows in the SAME
// transaction (the AGID-10 cascade: directive+jobs ⊕ outbox atomically) use
// InsertRevocationDirectiveWithJobsTx on a transaction they already hold.
func (r *Repo) InsertRevocationDirectiveWithJobs(ctx context.Context, tenantID string, dir RevocationDirective, jobs []RevocationJob) error {
	return r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return InsertRevocationDirectiveWithJobsTx(ctx, tx, dir, jobs)
	})
}

// InsertRevocationDirectiveWithJobsTx inserts the directive and its per-descendant
// jobs on the caller's ALREADY-OPEN, RLS-scoped transaction. It is the seam the
// AGID-10 cascade uses to commit the directive projection AND the per-descendant
// outbox jobs in ONE database transaction (INV-A8): if the caller's tx also enqueues
// the outbox rows and a fault occurs between the two, neither commits. tenant_id is
// bound from the RLS session GUC the caller established with WithTenant, so every row
// is the caller's tenant. It performs no key operation.
func InsertRevocationDirectiveWithJobsTx(ctx context.Context, tx pgx.Tx, dir RevocationDirective, jobs []RevocationJob) error {
	if _, err := tx.Exec(ctx,
		`INSERT INTO agent_revocation_directives
		   (tenant_id, directive_id, subject_id, reason, watermark, terminal, seq)
		 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6)`,
		dir.DirectiveID, dir.SubjectID, dir.Reason, dir.Watermark, dir.Terminal, dir.Seq); err != nil {
		return fmt.Errorf("agid store: insert revocation directive: %w", err)
	}
	for _, j := range jobs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO agent_revocation_jobs
			   (tenant_id, directive_id, idempotency_key, credential_id, follow_on, completion_ref, seq)
			 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6)
			 ON CONFLICT (tenant_id, directive_id, idempotency_key) DO NOTHING`,
			dir.DirectiveID, j.IdempotencyKey, j.CredentialID, j.FollowOn, nilIfEmpty(j.CompletionRef), j.Seq); err != nil {
			return fmt.Errorf("agid store: insert revocation job %q: %w", j.IdempotencyKey, err)
		}
	}
	return nil
}

// FetchDelegationRecord returns one delegation record by digest, scoped to tenantID
// by RLS. found is false when no such record exists for the caller's tenant.
func (r *Repo) FetchDelegationRecord(ctx context.Context, tenantID string, recordDigest []byte) (rec DelegationRecord, found bool, err error) {
	err = r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		got, ok, e := scanRecord(ctx, tx, recordDigest)
		if e != nil {
			return e
		}
		rec, found = got, ok
		return nil
	})
	return rec, found, err
}

// FetchChain returns the delegation records for a credential ordered ROOT-TO-LEAF
// and gapless. It resolves the credential's chain-head record digest from
// agent_issuances, then walks parent_digest to the root anchor, reversing the walk
// so index 0 is the root. A missing parent or a walk that never reaches a root
// anchor is ErrChainBroken (the chain is never returned partial). Scoped to
// tenantID by RLS. found is false when the credential is not registered.
func (r *Repo) FetchChain(ctx context.Context, tenantID, credentialID string) (chain []DelegationRecord, found bool, err error) {
	err = r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var head []byte
		e := tx.QueryRow(ctx,
			`SELECT chain_head_digest FROM agent_issuances
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND credential_id = $1`, credentialID).Scan(&head)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil // found stays false
		}
		if e != nil {
			return fmt.Errorf("agid store: resolve chain head: %w", e)
		}
		found = true

		// Walk leaf -> root following parent_digest, guarding against cycles by
		// bounding the walk to the number of records visited.
		var leafToRoot []DelegationRecord
		cur := head
		seen := make(map[string]struct{})
		for cur != nil {
			if _, dup := seen[string(cur)]; dup {
				return fmt.Errorf("%w: cycle at digest", ErrChainBroken)
			}
			seen[string(cur)] = struct{}{}
			rec, ok, e := scanRecord(ctx, tx, cur)
			if e != nil {
				return e
			}
			if !ok {
				return fmt.Errorf("%w: missing record in chain", ErrChainBroken)
			}
			leafToRoot = append(leafToRoot, rec)
			if rec.RootAnchor {
				break // root reached: the chain is complete, so stop walking parents
			}
			if len(rec.ParentDigest) == 0 {
				// Not root-anchored yet no parent: the chain is broken.
				return fmt.Errorf("%w: non-root record without parent", ErrChainBroken)
			}
			cur = rec.ParentDigest
		}
		// Reverse to root-to-leaf.
		chain = make([]DelegationRecord, len(leafToRoot))
		for i := range leafToRoot {
			chain[len(leafToRoot)-1-i] = leafToRoot[i]
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return chain, found, nil
}

// FetchDescendantSet returns every issued credential whose delegation chain
// includes subjectID as of watermark: the subject appears as a delegator or
// delegate on some record with seq <= watermark, and the credential's chain head
// was recorded with seq <= watermark. The result is the set of credential ids (a
// credential appears at most once), ordered for determinism. Scoped to tenantID by
// RLS. This is the store-side read of the descendant-set projection (INV-A8); the
// authoritative fold is Projection.DescendantSet.
func (r *Repo) FetchDescendantSet(ctx context.Context, tenantID, subjectID string, watermark uint64) ([]string, error) {
	var out []string
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// Load every delegation record and every issuance visible up to the
		// watermark, tenant-scoped by the RLS predicate. The chain membership
		// (whether the subject sits on a credential's chain) is then decided by a
		// Go-side walk over the parent-hash edges — the same walk FetchChain uses —
		// so the semantics match the Projection fold exactly (a credential is a
		// descendant iff the subject appears as delegator or delegate on any record
		// of its chain). Both queries filter tenant_id in a WHERE predicate (AN-1).
		byDigest := make(map[string]DelegationRecord)
		drows, err := tx.Query(ctx,
			`SELECT record_digest, parent_digest, root_anchor, delegator_id, delegate_id,
			        depth_remaining, not_before, not_after, encoded, seq
			   FROM agent_delegation_records
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND seq <= $1`, watermark)
		if err != nil {
			return fmt.Errorf("agid store: load records for descendants: %w", err)
		}
		for drows.Next() {
			var rec DelegationRecord
			var parent []byte
			if err := drows.Scan(&rec.RecordDigest, &parent, &rec.RootAnchor, &rec.DelegatorID, &rec.DelegateID,
				&rec.DepthRemaining, &rec.NotBefore, &rec.NotAfter, &rec.Encoded, &rec.Seq); err != nil {
				drows.Close()
				return fmt.Errorf("agid store: scan record for descendants: %w", err)
			}
			rec.ParentDigest = parent
			byDigest[string(rec.RecordDigest)] = rec
		}
		if err := drows.Err(); err != nil {
			drows.Close()
			return err
		}
		drows.Close()

		type issRow struct {
			cred string
			head []byte
		}
		var issuances []issRow
		irows, err := tx.Query(ctx,
			`SELECT credential_id, chain_head_digest FROM agent_issuances
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND seq <= $1
			  ORDER BY credential_id ASC`, watermark)
		if err != nil {
			return fmt.Errorf("agid store: load issuances for descendants: %w", err)
		}
		for irows.Next() {
			var row issRow
			if err := irows.Scan(&row.cred, &row.head); err != nil {
				irows.Close()
				return fmt.Errorf("agid store: scan issuance for descendants: %w", err)
			}
			issuances = append(issuances, row)
		}
		if err := irows.Err(); err != nil {
			irows.Close()
			return err
		}
		irows.Close()

		for _, iss := range issuances {
			if chainContainsSubject(byDigest, iss.head, subjectID) {
				out = append(out, iss.cred)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// chainContainsSubject reports whether subjectID appears as a delegator or delegate
// on any record of the chain rooted at head, walking parent-hash edges through the
// byDigest map. A missing edge stops the walk (a broken chain simply cannot match
// beyond the break); cycles are bounded by the visited set. This is the in-memory
// twin of FetchChain's walk, kept identical so the store read and the Projection
// fold agree on chain membership.
func chainContainsSubject(byDigest map[string]DelegationRecord, head []byte, subjectID string) bool {
	cur := head
	seen := make(map[string]struct{})
	for len(cur) > 0 {
		if _, dup := seen[string(cur)]; dup {
			return false
		}
		seen[string(cur)] = struct{}{}
		rec, ok := byDigest[string(cur)]
		if !ok {
			return false
		}
		if rec.DelegatorID == subjectID || rec.DelegateID == subjectID {
			return true
		}
		if rec.RootAnchor || len(rec.ParentDigest) == 0 {
			return false
		}
		cur = rec.ParentDigest
	}
	return false
}

// scanRecord loads a single delegation record by digest inside an already-scoped
// transaction. It returns ok=false for a missing record. A NULL parent_digest reads
// back as an empty slice.
func scanRecord(ctx context.Context, tx pgx.Tx, recordDigest []byte) (DelegationRecord, bool, error) {
	var rec DelegationRecord
	var parent []byte
	e := tx.QueryRow(ctx,
		`SELECT record_digest, parent_digest, root_anchor, delegator_id, delegate_id,
		        depth_remaining, not_before, not_after, encoded, seq
		   FROM agent_delegation_records
		  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND record_digest = $1`, recordDigest).
		Scan(&rec.RecordDigest, &parent, &rec.RootAnchor, &rec.DelegatorID, &rec.DelegateID,
			&rec.DepthRemaining, &rec.NotBefore, &rec.NotAfter, &rec.Encoded, &rec.Seq)
	if errors.Is(e, pgx.ErrNoRows) {
		return DelegationRecord{}, false, nil
	}
	if e != nil {
		return DelegationRecord{}, false, fmt.Errorf("agid store: scan delegation record: %w", e)
	}
	rec.ParentDigest = parent
	return rec, true, nil
}

// nilIfEmpty maps an empty byte slice to nil so it stores as SQL NULL (rather than
// an empty-but-non-NULL bytea), keeping the linkage CHECK and the optional columns
// honest.
func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// ---------------------------------------------------------------------------
// AGID-10 cascade read paths + effect ledger. AGID-02 defined the revocation
// SCHEMA and the descendant-set read; AGID-10 adds the reads its cascade/executor
// need (the directive it recorded, the jobs it enqueued) and the durable
// recorded-effect ledger that makes job execution idempotent (AGID-claim-16/21 /
// INV-A8) with signed per-job completion evidence (INV-A9). These are AGID-10
// writes/reads over the AGID-02 tables plus agent_revocation_effects (910002).
// ---------------------------------------------------------------------------

// RevocationEffect is one durable recorded job effect: the target credential, the
// effect class that was performed, the executor identity, the completion time, and
// the SIGNED completion-evidence document (evidence body + signature + verifying
// public key). Exactly one row exists per (directive_id, idempotency_key) once an
// effect is recorded — the AN-5 idempotency substrate (AGID-claim-21). AGID-11's terminal
// gate reads these as the per-job proof set (INV-A9).
type RevocationEffect struct {
	DirectiveID    string
	IdempotencyKey string
	CredentialID   string
	EffectClass    string
	Executor       string
	CompletedAt    int64
	EvidenceBody   []byte
	EvidenceSig    []byte
	EvidencePub    []byte
	Seq            uint64
}

// FetchRevocationDirective returns the directive recorded for directiveID, scoped to
// tenantID by RLS. found is false when the caller's tenant has no such directive.
func (r *Repo) FetchRevocationDirective(ctx context.Context, tenantID, directiveID string) (dir RevocationDirective, found bool, err error) {
	err = r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var reason string
		var watermark, seq uint64
		var terminal bool
		var subject string
		e := tx.QueryRow(ctx,
			`SELECT subject_id, reason, watermark, terminal, seq
			   FROM agent_revocation_directives
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND directive_id = $1`, directiveID).
			Scan(&subject, &reason, &watermark, &terminal, &seq)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("agid store: fetch revocation directive: %w", e)
		}
		dir = RevocationDirective{
			DirectiveID: directiveID, SubjectID: subject, Reason: reason,
			Watermark: watermark, Terminal: terminal, Seq: seq,
		}
		found = true
		return nil
	})
	return dir, found, err
}

// FetchRevocationJobs returns every job enqueued under directiveID, ordered by
// idempotency key for determinism, scoped to tenantID by RLS. It is the read the
// cascade executor iterates to drive each descendant job.
func (r *Repo) FetchRevocationJobs(ctx context.Context, tenantID, directiveID string) ([]RevocationJob, error) {
	var out []RevocationJob
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT idempotency_key, credential_id, follow_on, completion_ref, seq
			   FROM agent_revocation_jobs
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND directive_id = $1
			  ORDER BY idempotency_key ASC`, directiveID)
		if err != nil {
			return fmt.Errorf("agid store: load revocation jobs: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var j RevocationJob
			var completion []byte
			if err := rows.Scan(&j.IdempotencyKey, &j.CredentialID, &j.FollowOn, &completion, &j.Seq); err != nil {
				return fmt.Errorf("agid store: scan revocation job: %w", err)
			}
			j.DirectiveID = directiveID
			j.CompletionRef = completion
			out = append(out, j)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RecordEffectIfAbsentTx records a job's effect + signed completion evidence on the
// caller's ALREADY-OPEN, RLS-scoped transaction, ONLY IF no effect for the same
// (directive_id, idempotency_key) already exists, and reports whether it inserted.
// This is the at-most-one-recorded-effect-per-key primitive (AGID-claim-21): a worker
// retrying a job at-least-once re-runs this, but the conditional insert collapses a
// redelivery whose effect already landed to a no-op (recorded=false), so the net
// effect is exactly-once. It also stamps the job's completion_ref so the AGID-11
// terminal gate can see the job is evidenced. tenant_id is bound from the RLS GUC.
func RecordEffectIfAbsentTx(ctx context.Context, tx pgx.Tx, eff RevocationEffect) (recorded bool, err error) {
	tag, err := tx.Exec(ctx,
		`INSERT INTO agent_revocation_effects
		   (tenant_id, directive_id, idempotency_key, credential_id, effect_class,
		    executor, completed_at, evidence_body, evidence_sig, evidence_pub, seq)
		 SELECT current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
		 WHERE NOT EXISTS (
		     SELECT 1 FROM agent_revocation_effects
		      WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
		        AND directive_id = $1 AND idempotency_key = $2
		 )`,
		eff.DirectiveID, eff.IdempotencyKey, eff.CredentialID, eff.EffectClass,
		eff.Executor, eff.CompletedAt, eff.EvidenceBody, eff.EvidenceSig, eff.EvidencePub, eff.Seq)
	if err != nil {
		return false, fmt.Errorf("agid store: record revocation effect: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	// Stamp the job's completion reference (a digest of the evidence body) so the
	// terminal gate reads the job as evidenced. Same transaction as the effect row.
	if _, err := tx.Exec(ctx,
		`UPDATE agent_revocation_jobs
		    SET completion_ref = $3
		  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
		    AND directive_id = $1 AND idempotency_key = $2`,
		eff.DirectiveID, eff.IdempotencyKey, nilIfEmpty(eff.EvidenceBody)); err != nil {
		return false, fmt.Errorf("agid store: stamp job completion ref: %w", err)
	}
	return true, nil
}

// FetchEffectTx is FetchEffect on the caller's tenant transaction.
func FetchEffectTx(ctx context.Context, tx pgx.Tx, directiveID, idempotencyKey string) (eff RevocationEffect, found bool, err error) {
	var completedAt int64
	e := tx.QueryRow(ctx,
		`SELECT credential_id, effect_class, executor, completed_at,
		        evidence_body, evidence_sig, evidence_pub, seq
		   FROM agent_revocation_effects
		  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
		    AND directive_id = $1 AND idempotency_key = $2`, directiveID, idempotencyKey).
		Scan(&eff.CredentialID, &eff.EffectClass, &eff.Executor, &completedAt,
			&eff.EvidenceBody, &eff.EvidenceSig, &eff.EvidencePub, &eff.Seq)
	if errors.Is(e, pgx.ErrNoRows) {
		return eff, false, nil
	}
	if e != nil {
		return eff, false, fmt.Errorf("agid store: fetch revocation effect: %w", e)
	}
	eff.DirectiveID = directiveID
	eff.IdempotencyKey = idempotencyKey
	eff.CompletedAt = completedAt
	return eff, true, nil
}

// FetchEffect returns the recorded effect for one (directive, idempotency_key),
// scoped to tenantID by RLS. found is false when no effect has been recorded yet.
func (r *Repo) FetchEffect(ctx context.Context, tenantID, directiveID, idempotencyKey string) (eff RevocationEffect, found bool, err error) {
	err = r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var completedAt int64
		e := tx.QueryRow(ctx,
			`SELECT credential_id, effect_class, executor, completed_at,
			        evidence_body, evidence_sig, evidence_pub, seq
			   FROM agent_revocation_effects
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND directive_id = $1 AND idempotency_key = $2`, directiveID, idempotencyKey).
			Scan(&eff.CredentialID, &eff.EffectClass, &eff.Executor, &completedAt,
				&eff.EvidenceBody, &eff.EvidenceSig, &eff.EvidencePub, &eff.Seq)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("agid store: fetch revocation effect: %w", e)
		}
		eff.DirectiveID = directiveID
		eff.IdempotencyKey = idempotencyKey
		eff.CompletedAt = completedAt
		found = true
		return nil
	})
	return eff, found, err
}

// CountEffects returns how many effects have been recorded under directiveID, scoped
// to tenantID by RLS. It is the terminal gate's completeness read: the cascade is
// evidenced when the effect count equals the job count (AGID-11 consumes this).
func (r *Repo) CountEffects(ctx context.Context, tenantID, directiveID string) (int, error) {
	var n int
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT count(*) FROM agent_revocation_effects
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND directive_id = $1`, directiveID).Scan(&n)
	})
	return n, err
}

// ---------------------------------------------------------------------------
// AGID-11 terminal-transition + incomplete-jobs + refuse-while-active read paths.
// AGID-02 defined the revocation SCHEMA and AGID-10 the effect ledger; AGID-11 adds
// (1) the idempotent terminal flip (marks the directive revoked-with-evidence and
// stamps terminal_at when every job is evidenced — INV-A9), (2) the incomplete-jobs
// projection query (jobs with no recorded effect — AGID-claim-22), and (3) the tiny reads
// the CONTROL-PLANE directive-backed revocation reader consults so the in-signer gate
// refuses issuance/renewal whose chain includes a subject under an active directive
// (AGID-claim-20). The reader lives in internal/agentid/revoke (NOT the signer-linked delegation
// package), so the signer closure links no SQL; it calls these reads over the AGID-02
// tables. All queries constrain tenant_id fail-closed (AN-1).
// ---------------------------------------------------------------------------

// DirectiveTiming carries the two timestamps the interval monitor (AGID-claim-23) needs:
// CreatedAt is when the directive row was recorded (the transition start reference),
// and TerminalAt is when the terminal revoked-with-evidence state was reached (0/NULL
// until it is). Both are Unix seconds. Terminal reports whether the directive has
// reached the terminal state at all.
type DirectiveTiming struct {
	DirectiveID string
	CreatedAt   int64
	TerminalAt  int64
	Terminal    bool
}

// MarkDirectiveTerminalTx flips the directive to the terminal revoked-with-evidence
// state on the caller's ALREADY-OPEN, RLS-scoped transaction and stamps terminal_at
// with terminalAt (Unix seconds), ONLY IF the directive is not already terminal, and
// reports whether it made the transition. It is idempotent: a second call after the
// flip landed is a no-op (transitioned=false), so a replay/retry of the terminal pass
// never re-stamps a different terminal_at or re-appends a duplicate transition. The
// caller (AGID-11 terminal.go) verifies every enqueued and follow-on job is evidenced
// BEFORE calling this, and appends the terminal ledger event + aggregate artifact in
// the same durable-first sequence (INV-A9). tenant_id is bound from the RLS GUC.
func MarkDirectiveTerminalTx(ctx context.Context, tx pgx.Tx, directiveID string, terminalAt int64) (transitioned bool, err error) {
	tag, err := tx.Exec(ctx,
		`UPDATE agent_revocation_directives
		    SET terminal = true, terminal_at = $2
		  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
		    AND directive_id = $1 AND terminal = false`,
		directiveID, terminalAt)
	if err != nil {
		return false, fmt.Errorf("agid store: mark directive terminal: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// FetchDirectiveTiming returns the directive's transition timing (created_at,
// terminal_at, terminal), scoped to tenantID by RLS. found is false when the caller's
// tenant has no such directive. The interval monitor reads this to decide whether the
// observed completion interval (terminal_at - created_at) exceeded the policy interval.
func (r *Repo) FetchDirectiveTiming(ctx context.Context, tenantID, directiveID string) (t DirectiveTiming, found bool, err error) {
	err = r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var createdAt int64
		var terminalAt *int64
		var terminal bool
		e := tx.QueryRow(ctx,
			`SELECT extract(epoch FROM created_at)::bigint, terminal_at, terminal
			   FROM agent_revocation_directives
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND directive_id = $1`, directiveID).
			Scan(&createdAt, &terminalAt, &terminal)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("agid store: fetch directive timing: %w", e)
		}
		t = DirectiveTiming{DirectiveID: directiveID, CreatedAt: createdAt, Terminal: terminal}
		if terminalAt != nil {
			t.TerminalAt = *terminalAt
		}
		found = true
		return nil
	})
	return t, found, err
}

// IncompleteJobs returns the jobs enqueued under directiveID for which NO signed
// completion effect has been recorded yet — the "did the kill finish?" projection
// query (AGID-claim-22). A job is incomplete iff it has no row in agent_revocation_effects
// for its (directive_id, idempotency_key). Ordered by idempotency key for
// determinism, scoped to tenantID by RLS. An empty result means every job is
// evidenced (the cascade is complete and eligible for the terminal transition).
func (r *Repo) IncompleteJobs(ctx context.Context, tenantID, directiveID string) ([]RevocationJob, error) {
	var out []RevocationJob
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT j.idempotency_key, j.credential_id, j.follow_on, j.completion_ref, j.seq
			   FROM agent_revocation_jobs j
			  WHERE j.tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND j.directive_id = $1
			    AND NOT EXISTS (
			        SELECT 1 FROM agent_revocation_effects e
			         WHERE e.tenant_id = current_setting('trstctl.tenant_id')::uuid
			           AND e.directive_id = j.directive_id
			           AND e.idempotency_key = j.idempotency_key
			    )
			  ORDER BY j.idempotency_key ASC`, directiveID)
		if err != nil {
			return fmt.Errorf("agid store: load incomplete jobs: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var j RevocationJob
			var completion []byte
			if err := rows.Scan(&j.IdempotencyKey, &j.CredentialID, &j.FollowOn, &completion, &j.Seq); err != nil {
				return fmt.Errorf("agid store: scan incomplete job: %w", err)
			}
			j.DirectiveID = directiveID
			j.CompletionRef = completion
			out = append(out, j)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RecordDigestUnderRevocationDirective detects a revoked party in an indexed hop,
// or a directive that names the hop's own record digest in hex (C0054).
// Terminal records remain effective: terminal only means the cascade has evidence.
func (r *Repo) RecordDigestUnderRevocationDirective(ctx context.Context, tenantID string, recordDigest []byte) (bool, error) {
	var active bool
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			     SELECT 1
			       FROM agent_delegation_records r
			       JOIN (SELECT tenant_id, subject_id FROM agent_revocation_directives
			             UNION
			             SELECT tenant_id, subject_id FROM agent_revocation_pending) d
			         ON d.tenant_id = r.tenant_id
			        AND (d.subject_id IN (r.delegator_id, r.delegate_id)
			             OR lower(d.subject_id) = encode(r.record_digest, 'hex'))
			      WHERE r.tenant_id = current_setting('trstctl.tenant_id')::uuid
			        AND r.record_digest = $1
			 )`, recordDigest).Scan(&active)
	})
	if err != nil {
		return false, fmt.Errorf("agid store: directive read: %w", err)
	}
	return active, nil
}

// SubjectHasRevocationDirective checks the signed subject independently of record
// projection timing. It stays true after cascade terminal and is tenant scoped by RLS.
// A pending marker written by the revoke API (C0284) counts the same as a directive,
// so issuance is refused as soon as the API accepts the revocation.
func (r *Repo) SubjectHasRevocationDirective(ctx context.Context, tenantID, subjectID string) (bool, error) {
	var active bool
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			     SELECT 1 FROM agent_revocation_directives
			      WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			        AND subject_id = $1
			     UNION ALL
			     SELECT 1 FROM agent_revocation_pending
			      WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			        AND subject_id = $1
			 )`, subjectID).Scan(&active)
	})
	if err != nil {
		return false, fmt.Errorf("agid store: subject directive read: %w", err)
	}
	return active, nil
}

// RevocationDirectiveIDsForSubjects returns the ids of the directives that name
// any of subjectIDs, tenant scoped by RLS. The issuance worker uses it to chase
// a credential recorded while a directive was being committed (C0284).
func (r *Repo) RevocationDirectiveIDsForSubjects(ctx context.Context, tenantID string, subjectIDs []string) ([]string, error) {
	if len(subjectIDs) == 0 {
		return nil, nil
	}
	var out []string
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT directive_id::text FROM agent_revocation_directives
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND subject_id = ANY($1)
			  ORDER BY directive_id`, subjectIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("agid store: directive ids for subjects: %w", err)
	}
	return out, nil
}

// RevokedSubjectRecords returns the existing signed envelopes in which a
// revoked subject was a party. The control plane derives their key fingerprints
// from the encoded envelopes; SQL never enters the isolated signer (AN-4).
type RevokedSubjectRecord struct {
	SubjectID   string
	DelegatorID string
	DelegateID  string
	Encoded     []byte
}

func (r *Repo) RevokedSubjectRecords(ctx context.Context, tenantID string) ([]RevokedSubjectRecord, error) {
	var out []RevokedSubjectRecord
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT DISTINCT d.subject_id, r.delegator_id, r.delegate_id, r.encoded
			   FROM (SELECT tenant_id, subject_id FROM agent_revocation_directives
			         UNION
			         SELECT tenant_id, subject_id FROM agent_revocation_pending) d
			   JOIN agent_delegation_records r
			     ON r.tenant_id = d.tenant_id
			    AND d.subject_id IN (r.delegator_id, r.delegate_id)
			  WHERE d.tenant_id = current_setting('trstctl.tenant_id')::uuid`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rec RevokedSubjectRecord
			if err := rows.Scan(&rec.SubjectID, &rec.DelegatorID, &rec.DelegateID, &rec.Encoded); err != nil {
				return err
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("agid store: revoked subject key read: %w", err)
	}
	return out, nil
}

// InsertPendingRevocationTx records, inside the caller's tenant transaction, that a
// revocation of subjectID was accepted but its cascade directive may not exist yet
// (C0284). The revoke API calls it in the same transaction as the outbox enqueue.
// It is idempotent on the directive id. The marker is permanent: it is never deleted,
// because revoking a subject is permanent and the gate answer must not change when
// the cascade later writes its own directive row.
func (r *Repo) InsertPendingRevocationTx(ctx context.Context, tx pgx.Tx, directiveID, subjectID, reason string) error {
	if directiveID == "" || subjectID == "" {
		return errors.New("agid store: pending revocation requires a directive id and subject")
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO agent_revocation_pending (tenant_id, directive_id, subject_id, reason)
		 VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3)
		 ON CONFLICT (tenant_id, directive_id) DO NOTHING`,
		directiveID, subjectID, reason); err != nil {
		return fmt.Errorf("agid store: insert pending revocation: %w", err)
	}
	return nil
}

// RecentRevocationDirectiveIDs returns up to limit directive ids created at or after
// since, newest first, tenant scoped by RLS. It includes terminal and zero-job
// directives: the periodic follow-on sweep (C0284) must keep covering them for the
// maximum credential lifetime.
func (r *Repo) RecentRevocationDirectiveIDs(ctx context.Context, tenantID string, since time.Time, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	var out []string
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT directive_id FROM agent_revocation_directives
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND created_at >= $1
			  ORDER BY created_at DESC, directive_id DESC
			  LIMIT $2`, since, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("agid store: recent revocation directives: %w", err)
	}
	return out, nil
}
