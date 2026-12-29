// SPDX-License-Identifier: BUSL-1.1

// Package background wires the PCAS scheduled mechanisms into the served binary:
// signed checkpoints, posture/misissuance monitors, and evidence-gated retirement.
package background

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/signing"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/kem"
	"trstctl.com/trstctl/internal/succession/monitor"
	"trstctl.com/trstctl/internal/succession/recovery"
	"trstctl.com/trstctl/internal/succession/retirement"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/translog"
)

type Options struct {
	Store  *corestore.Store
	Log    *events.Log
	Signer server.SignerProvider
	PCAS   config.PCAS
}

func NewWorkers(opts Options) []server.BackgroundWorker {
	var out []server.BackgroundWorker
	repo := pcasstore.New(opts.Store)
	if opts.PCAS.Checkpoints.Enabled {
		out = append(out, &checkpointWorker{
			store: opts.Store, repo: repo, log: opts.Log, signer: opts.Signer,
			interval: intervalOr(opts.PCAS.Checkpoints.Interval, time.Minute),
			handle:   opts.PCAS.Checkpoints.SigningKeyHandle,
			alg:      crypto.Algorithm(opts.PCAS.Checkpoints.SigningAlgorithm),
		})
	}
	if opts.PCAS.Monitors.Enabled {
		out = append(out, &misissuanceWorker{
			store: opts.Store, repo: repo, log: opts.Log,
			interval: intervalOr(opts.PCAS.Monitors.Interval, time.Minute),
		})
	}
	if opts.PCAS.Retirement.Enabled {
		out = append(out, &retirementWorker{
			store: opts.Store, repo: repo, log: opts.Log, signer: opts.Signer,
			interval:       intervalOr(opts.PCAS.Retirement.Interval, time.Minute),
			validityWindow: intervalOr(opts.PCAS.Retirement.ValidityWindow, 24*time.Hour),
		})
	}
	return out
}

func intervalOr(raw string, fallback time.Duration) time.Duration {
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// retryAfter is the longest wait after a pass that failed, however long the interval is.
const retryAfter = time.Minute

// repeat runs pass at once and then at every interval. A pass tries every tenant before it
// reports what failed. After a failed one, repeat waits a little and returns the error: the
// host counts it, logs it and starts the worker again.
func repeat(ctx context.Context, interval time.Duration, pass func(context.Context) error) error {
	for {
		failed := pass(ctx)
		wait := interval
		if failed != nil {
			wait = min(interval, retryAfter)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if failed != nil {
			return failed
		}
	}
}

// eachTenant does work for every tenant. What fails for one is reported after the others
// have had their turn.
func eachTenant(ctx context.Context, worker string, tenants []corestore.Tenant, work func(ctx context.Context, tenantID string) error) error {
	var failures corestore.RowFailures
	for _, tenant := range tenants {
		err := work(ctx, tenant.TenantID)
		if errors.Is(err, tenancy.ErrServiceUnavailable) {
			continue // a tenant out of service has its turn when it is back
		}
		if stop := failures.Keep(ctx, "tenant "+tenant.TenantID, err); stop != nil {
			return fmt.Errorf("%s: %w", worker, stop)
		}
	}
	if err := failures.Err(); err != nil {
		return fmt.Errorf("%s: %w", worker, err)
	}
	return nil
}

type checkpointWorker struct {
	store    *corestore.Store
	repo     *pcasstore.Repo
	log      *events.Log
	signer   server.SignerProvider
	interval time.Duration
	handle   string
	alg      crypto.Algorithm
}

func (w *checkpointWorker) Name() string { return "pcas.checkpoints" }

func (w *checkpointWorker) Run(ctx context.Context) error { return repeat(ctx, w.interval, w.runOnce) }

func (w *checkpointWorker) runOnce(ctx context.Context) error {
	if w.store == nil || w.repo == nil || w.signer == nil {
		return errors.New("pcas checkpoint worker: store and signer are required")
	}
	cpSigner, err := w.checkpointSigner(ctx)
	if err != nil {
		return err
	}
	tenants, err := w.store.ListTenants(ctx)
	if err != nil {
		return fmt.Errorf("pcas checkpoint worker: list tenants: %w", err)
	}
	return eachTenant(ctx, "pcas checkpoint worker", tenants, func(ctx context.Context, tenantID string) error {
		records, err := w.repo.ListRecords(ctx, tenantID)
		if err != nil {
			return err
		}
		// Bind the real head of the tenant's append-only transparency log into
		// every checkpoint minted this round (PCAS-claim-29). The log is rebuilt
		// deterministically from the persisted succession ledger (records are
		// returned in a stable identity,epoch order and, being append-only, are
		// never removed or reordered), so its Merkle root is a pure function of the
		// record set: stable across restarts, and divergent only when the record
		// set diverges. Two checkpoints that disagree on the log head at one tree
		// size therefore evidence equivocation — which the earlier synthesized
		// placeholder root could not. (PCAS-audit E-3b.)
		logHead, err := transparencyHead(records)
		if err != nil {
			return fmt.Errorf("transparency-log head: %w", err)
		}
		logTreeSize, err := checkpointTreeSize(logHead.TreeSize)
		if err != nil {
			return err
		}
		for _, rec := range latestByIdentity(records) {
			fields := recordFields(rec)
			issuedAt := time.Now().UTC()
			cp := succession.SignedEpochCheckpoint{
				DeploymentScope: fields.DeploymentScope,
				IdentityID:      rec.IdentityID,
				TenantID:        tenantID,
				Epoch:           rec.Epoch,
				Algorithm:       crypto.Algorithm(rec.SuccessorAlg),
				PublicKeyDER:    rec.SuccessorPub,
				LogTreeSize:     logTreeSize,
				LogRootHash:     logHead.RootHash,
				IssuedAt:        issuedAt.Unix(),
			}
			signed, err := succession.SignEpochCheckpoint(crypto.SignerFromDigestSigner(cpSigner), cp)
			if err != nil {
				return fmt.Errorf("sign checkpoint: %w", err)
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				return err
			}
			if err := w.repo.SaveCheckpoint(ctx, tenantID, pcasstore.EpochCheckpoint{
				IdentityID:     signed.IdentityID,
				Epoch:          signed.Epoch,
				LogTreeSize:    signed.LogTreeSize,
				LogRoot:        signed.LogRootHash,
				Signature:      signed.Signature,
				CheckpointJSON: raw,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (w *checkpointWorker) checkpointSigner(ctx context.Context) (*signing.RemoteSigner, error) {
	client := w.signer.Client()
	if client == nil {
		return nil, errors.New("pcas checkpoint worker: signer is not available")
	}
	rs, err := client.SignerForHandleWithPurpose(ctx, w.handle, signing.PurposeGeneric)
	if err == nil {
		return rs, nil
	}
	if status.Code(err) != codes.NotFound {
		return nil, fmt.Errorf("pcas checkpoint worker: inspect signer-held checkpoint key: %w", err)
	}
	rs, err = client.GenerateKeyHandle(ctx, w.alg, w.handle)
	if err != nil {
		return nil, fmt.Errorf("pcas checkpoint worker: provision signer-held checkpoint key: %w", err)
	}
	return rs, nil
}

type misissuanceWorker struct {
	store    *corestore.Store
	repo     *pcasstore.Repo
	log      *events.Log
	interval time.Duration
}

func (w *misissuanceWorker) Name() string { return "pcas.misissuance" }

func (w *misissuanceWorker) Run(ctx context.Context) error { return repeat(ctx, w.interval, w.runOnce) }

func (w *misissuanceWorker) runOnce(ctx context.Context) error {
	if w.store == nil || w.repo == nil {
		return errors.New("pcas misissuance worker: store is required")
	}
	tenants, err := w.store.ListTenants(ctx)
	if err != nil {
		return fmt.Errorf("pcas misissuance worker: list tenants: %w", err)
	}
	return eachTenant(ctx, "pcas misissuance worker", tenants, func(ctx context.Context, tenantID string) error {
		rows, err := w.repo.ListRecords(ctx, tenantID)
		if err != nil {
			return err
		}
		records := make([]succession.SuccessionRecord, 0, len(rows))
		for _, row := range rows {
			if rec, ok := decodeRecord(row.Encoded); ok {
				records = append(records, rec)
			} else if paired, ok := decodePaired(row.Encoded); ok {
				records = append(records, paired.Base)
			}
		}
		// A second record for an occupied epoch cannot be a row of the record
		// table (one row per identity and epoch); it is kept beside it, and
		// joins the scan here so the two are compared (N0271).
		conflicts, err := w.repo.ListRecordConflicts(ctx, tenantID)
		if err != nil {
			return err
		}
		for _, conflict := range conflicts {
			if rec, ok := decodeRecord(conflict.Encoded); ok {
				records = append(records, rec)
			} else if paired, ok := decodePaired(conflict.Encoded); ok {
				records = append(records, paired.Base)
			}
		}
		if len(records) < 2 {
			return nil
		}
		detections, err := monitor.New(map[string][]byte{}, nil).ScanAll(ctx, records)
		if err != nil {
			return err
		}
		for _, det := range detections {
			if err := w.saveDetection(ctx, tenantID, det); err != nil {
				return err
			}
		}
		return nil
	})
}

// saveDetection records one detected equivocation once.
func (w *misissuanceWorker) saveDetection(ctx context.Context, tenantID string, det monitor.Detection) error {
	a, err := succession.Commit(det.Proof.RecordA.Fields)
	if err != nil {
		return err
	}
	b, err := succession.Commit(det.Proof.RecordB.Fields)
	if err != nil {
		return err
	}
	if exists, err := w.misissuanceExists(ctx, tenantID, det.Proof.RecordA.Fields.IdentityID, det.Proof.RecordA.Fields.Epoch, a, b); err != nil || exists {
		return err
	}
	proof, err := json.Marshal(det.Proof)
	if err != nil {
		return err
	}
	if det.Event.Type != "" && w.log != nil {
		if _, err := w.log.Append(ctx, det.Event); err != nil {
			return fmt.Errorf("append event: %w", err)
		}
	}
	return w.repo.SaveMisissuance(ctx, tenantID, pcasstore.Misissuance{
		IdentityID:    det.Proof.RecordA.Fields.IdentityID,
		Epoch:         det.Proof.RecordA.Fields.Epoch,
		RecordADigest: a,
		RecordBDigest: b,
		SignerA:       det.SignerA,
		SignerB:       det.SignerB,
		ProofJSON:     proof,
	})
}

func (w *misissuanceWorker) misissuanceExists(ctx context.Context, tenantID, identityID string, epoch uint64, a, b []byte) (bool, error) {
	findings, err := w.repo.ListMisissuance(ctx, tenantID)
	if err != nil {
		return false, err
	}
	for _, f := range findings {
		if f.IdentityID == identityID && f.Epoch == epoch &&
			bytes.Equal(f.RecordADigest, a) && bytes.Equal(f.RecordBDigest, b) {
			return true, nil
		}
	}
	return false, nil
}

type retirementWorker struct {
	store          *corestore.Store
	repo           *pcasstore.Repo
	log            *events.Log
	signer         server.SignerProvider
	interval       time.Duration
	validityWindow time.Duration
	passMu         sync.Mutex
	evidence       map[string]*retirementEvidenceCheckpoint
}

func (w *retirementWorker) Name() string { return "pcas.retirement" }

// RunPass executes one complete retirement evaluation. The background loop
// retries failures; callers checking an exact refusal can inspect one pass.
func (w *retirementWorker) RunPass(ctx context.Context) error { return w.runOnce(ctx) }

func (w *retirementWorker) Run(ctx context.Context) error {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		if err := w.RunPass(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.ErrorContext(ctx, "pcas retirement pass incomplete; retrying at the configured interval", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (w *retirementWorker) runOnce(ctx context.Context) error {
	w.passMu.Lock()
	defer w.passMu.Unlock()
	if w.store == nil || w.repo == nil || w.log == nil || w.signer == nil {
		return errors.New("pcas retirement worker: store, ledger, and signer are required")
	}
	client := w.signer.Client()
	if client == nil {
		return errors.New("pcas retirement worker: signer is not available")
	}
	tenants, err := w.store.ListTenants(ctx)
	if err != nil {
		return fmt.Errorf("pcas retirement worker: list tenants: %w", err)
	}
	var failures []error
	if w.evidence == nil {
		w.evidence = make(map[string]*retirementEvidenceCheckpoint)
	}
	retained := make(map[string]*retirementEvidenceCheckpoint, len(tenants))
	for _, tenant := range tenants {
		cut, err := observeRetirementEvidenceCut(ctx, w.log)
		if err != nil {
			failures = append(failures, fmt.Errorf("pcas retirement worker: tenant %s: observe evidence: %w", tenant.TenantID, err))
			retained[tenant.TenantID] = w.evidence[tenant.TenantID]
			continue
		}
		// Include historical retired policies. Earlier builds could project
		// "retired" after deleting a legacy unscoped handle while the real
		// tenant-bound predecessor was still held by the signer. Recheck signer
		// custody after every cold start, not just while a policy is active.
		policies, err := w.repo.ListRetirementPolicies(ctx, tenant.TenantID, false)
		if err != nil {
			failures = append(failures, fmt.Errorf("pcas retirement worker: tenant %s: list policies: %w", tenant.TenantID, err))
			retained[tenant.TenantID] = w.evidence[tenant.TenantID]
			continue
		}
		evaluatedAt := time.Now().UTC()
		checkpoint, err := collectTenantRetirementEvidenceSince(ctx, w.log, tenant.TenantID, policies,
			w.validityWindow, evaluatedAt, cut, w.evidence[tenant.TenantID])
		if err != nil {
			failures = append(failures, fmt.Errorf("pcas retirement worker: tenant %s: %w", tenant.TenantID, err))
			retained[tenant.TenantID] = w.evidence[tenant.TenantID]
			continue
		}
		retained[tenant.TenantID] = checkpoint
		for _, policy := range policies {
			key := retirementEvidenceKey{policy.IdentityID, policy.PredecessorEpoch}
			if err := w.reconcileRetirementPolicy(ctx, client, tenant.TenantID, policy, checkpoint.view[key], evaluatedAt); err != nil && !errors.Is(err, retirement.ErrQuorumNotMet) {
				failures = append(failures, fmt.Errorf("pcas retirement worker: tenant %s identity %s epoch %d: %w",
					tenant.TenantID, policy.IdentityID, policy.PredecessorEpoch, err))
			}
		}
	}
	w.evidence = retained
	if len(failures) == 1 {
		return failures[0]
	}
	return errors.Join(failures...)
}

func (w *retirementWorker) reconcileRetirementPolicy(ctx context.Context, client *signing.Client,
	tenantID string, policy pcasstore.RetirementPolicy, evidence *retirementPolicyEvidence, evaluatedAt time.Time,
) error {
	if evidence == nil {
		return errors.New("retirement policy evidence is unavailable")
	}
	retirementRecorded := evidence.retired
	if policy.Status == "retired" && !retirementRecorded {
		return errors.New("retired policy has no matching tenant-bound retirement event")
	}
	if retirementRecorded {
		// A retirement event can commit before the status projection does.
		// Reconcile signer custody before projecting the final status.
		if policy.Status == "active" {
			if _, err := retirementPredecessorHandle(tenantID, policy); err != nil {
				return err
			}
		}
		handle := succession.TenantKeyHandle(tenantID, policy.IdentityID, policy.PredecessorEpoch)
		if err := ensureRetiredPredecessorAbsent(ctx, client, handle); err != nil {
			return fmt.Errorf("reconcile predecessor zeroization: %w", err)
		}
		if policy.Status == "active" {
			return w.repo.MarkRetirementRetired(ctx, tenantID, policy.IdentityID, policy.PredecessorEpoch)
		}
		return nil
	}
	if policy.Status != "active" {
		return fmt.Errorf("unknown policy status %q", policy.Status)
	}
	return w.evaluatePolicy(ctx, client, tenantID, policy, evidence.acks, evaluatedAt)
}

// The signer is the source of truth for key custody. A successful delete alone
// is insufficient because deletion is idempotent for an unknown handle, and a
// lost response can occur after the signer has already destroyed the key.
func ensureRetiredPredecessorAbsent(ctx context.Context, client *signing.Client, handle string) error {
	_, err := client.SignerForHandle(ctx, handle)
	if status.Code(err) == codes.NotFound {
		return nil
	}
	if err != nil {
		return err
	}
	if err := client.ZeroizeKey(ctx, handle); err != nil {
		return err
	}
	_, err = client.SignerForHandle(ctx, handle)
	if status.Code(err) == codes.NotFound {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("signer still holds predecessor key after zeroization")
}

func (w *retirementWorker) evaluatePolicy(ctx context.Context, client *signing.Client, tenantID string, policy pcasstore.RetirementPolicy,
	acks []retirement.SignedAck, evaluatedAt time.Time,
) error {
	roster, err := retirement.DecodeRoster(policy.RosterJSON)
	if err != nil {
		return err
	}
	if len(roster) == 0 {
		return nil
	}
	window := w.validityWindow
	if policy.ValidityWindowSeconds > 0 {
		d, err := validityWindowDuration(policy.ValidityWindowSeconds)
		if err != nil {
			return fmt.Errorf("pcas retirement worker: identity %s epoch %d: %w", policy.IdentityID, policy.PredecessorEpoch, err)
		}
		window = d
	}
	ctrl, err := retirement.New(retirement.Config{
		Roster: roster,
		Policy: retirement.QuorumPolicy{
			Threshold:      policy.Threshold,
			ValidityWindow: window,
		},
		Ledger: w.log,
	})
	if err != nil {
		return err
	}
	successorRec, found, err := successorForPredecessor(ctx, w.repo, tenantID, policy.IdentityID, policy.PredecessorEpoch)
	if err != nil || !found {
		return err
	}
	predecessorHandle, err := retirementPredecessorHandle(tenantID, policy)
	if err != nil {
		return err
	}
	_, err = retirement.NewWorker(ctrl).ExecuteVerifiedCutover(ctx, retirement.CutoverRequest{
		Target: retirement.Target{TenantID: tenantID, IdentityID: policy.IdentityID, Epoch: policy.PredecessorEpoch},
		Acks:   acks,
		Successor: retirement.Successor{
			Epoch:        successorRec.Epoch,
			Algorithm:    successorRec.SuccessorAlg,
			Class:        succession.PostureClassOf(crypto.Algorithm(successorRec.SuccessorAlg)),
			PublicKeyDER: successorRec.SuccessorPub,
		},
		RetiredAlg:    successorRec.PredecessorAlg,
		SuccessionRef: crypto.SHA256Sum(successorRec.Encoded),
		Predecessor: retirement.FuncPredecessor{
			ZeroizeFn: func(ctx context.Context, _ string) error { return client.ZeroizeKey(ctx, predecessorHandle) },
		},
		PreRetire: func(ctx context.Context) error {
			jobs, err := w.repo.ListRewrapJobs(ctx, tenantID, policy.IdentityID, policy.PredecessorEpoch)
			if err != nil {
				return err
			}
			if len(jobs) == 0 {
				var paired kem.PairedRecord
				if err := json.Unmarshal(successorRec.Encoded, &paired); err != nil {
					return fmt.Errorf("pcas retirement worker: decode successor record: %w", err)
				}
				if len(paired.KEMPub) > 0 || paired.KEMAlg != "" || len(paired.Binding) > 0 {
					if err := kem.VerifyPaired(paired); err != nil {
						return fmt.Errorf("pcas retirement worker: paired KEM proof: %w", err)
					}
					// No job is not proof of an empty ciphertext inventory. A KEM
					// predecessor needs an explicit, bound empty-inventory receipt.
					return kem.ErrRewrapIncomplete
				}
				return nil
			}
			complete, err := w.repo.RewrapComplete(ctx, tenantID, policy.IdentityID, policy.PredecessorEpoch)
			if err != nil {
				return err
			}
			if !complete {
				return kem.ErrRewrapIncomplete
			}
			return nil
		},
	}, evaluatedAt)
	if err != nil {
		return err
	}
	return w.repo.MarkRetirementRetired(ctx, tenantID, policy.IdentityID, policy.PredecessorEpoch)
}

func retirementPredecessorHandle(tenantID string, policy pcasstore.RetirementPolicy) (string, error) {
	bound := succession.TenantKeyHandle(tenantID, policy.IdentityID, policy.PredecessorEpoch)
	if policy.PredecessorHandle != "" && policy.PredecessorHandle != bound {
		return "", fmt.Errorf("pcas retirement worker: predecessor handle is not bound to tenant identity epoch")
	}
	return bound, nil
}

func latestByIdentity(records []pcasstore.Record) []pcasstore.Record {
	byID := map[string]pcasstore.Record{}
	for _, rec := range records {
		if cur, ok := byID[rec.IdentityID]; !ok || rec.Epoch > cur.Epoch {
			byID[rec.IdentityID] = rec
		}
	}
	out := make([]pcasstore.Record, 0, len(byID))
	for _, rec := range byID {
		out = append(out, rec)
	}
	return out
}

func successorForPredecessor(ctx context.Context, repo *pcasstore.Repo, tenantID, identityID string, predecessorEpoch uint64) (pcasstore.Record, bool, error) {
	records, err := repo.FetchChain(ctx, tenantID, identityID)
	if err != nil {
		return pcasstore.Record{}, false, err
	}
	for _, rec := range records {
		if rec.PredecessorEpoch == predecessorEpoch {
			return rec, true, nil
		}
	}
	return pcasstore.Record{}, false, nil
}

// transparencyHead rebuilds a tenant's append-only transparency log from its
// persisted succession records and returns the log head. The records must be
// supplied in the stable order the ledger returns them (identity, then epoch);
// each record's stored canonical encoding is one append-only leaf. The head is a
// pure, deterministic function of the record set — identical across processes,
// machines, and restarts for the same records, and different whenever the record
// set differs — which is what lets two checkpoints' bound heads evidence
// equivocation (PCAS-claim-29). The log is unsigned here because it is used only to
// derive the Merkle root; the checkpoint that carries the root is itself signed.
func transparencyHead(records []pcasstore.Record) (translog.STH, error) {
	tlog := translog.New(nil)
	for _, rec := range records {
		tlog.AppendLeaf(rec.Encoded) // N0285: one head at the end, not one per leaf
	}
	return tlog.Head()
}

// checkpointTreeSize carries a transparency-log tree size from the translog
// package's Go int into the uint64 the signed checkpoint binds. A tree size is a
// leaf count and is never negative in practice; the guard makes that provable at
// the conversion and fails the checkpoint round closed rather than signing a
// wrapped, astronomically large tree size that no verifier could reconcile with
// the log it can rebuild (PCAS-claim-29).
func checkpointTreeSize(treeSize int) (uint64, error) {
	if treeSize < 0 {
		return 0, fmt.Errorf("transparency-log tree size %d is negative", treeSize)
	}
	return uint64(treeSize), nil
}

// maxValidityWindowSeconds is the largest whole-second window representable as a
// time.Duration, which counts nanoseconds in a signed 64-bit integer:
// math.MaxInt64 nanoseconds divided by 1e9 nanoseconds per second (~292 years).
const maxValidityWindowSeconds uint64 = math.MaxInt64 / 1_000_000_000

// validityWindowDuration converts a retirement policy's persisted validity
// window — stored and carried on the API as a uint64 second count — into a
// time.Duration. Windows beyond maxValidityWindowSeconds are not representable,
// so the worker rejects them instead of wrapping into a negative duration, which
// would silently treat every relying-party attestation as already expired and
// stall the quorum.
func validityWindowDuration(seconds uint64) (time.Duration, error) {
	if seconds > maxValidityWindowSeconds {
		return 0, fmt.Errorf("validity window of %d seconds exceeds the maximum representable window of %d seconds", seconds, maxValidityWindowSeconds)
	}
	return time.Duration(seconds) * time.Second, nil
}

func recordFields(rec pcasstore.Record) succession.CommitmentFields {
	if decoded, ok := decodeRecord(rec.Encoded); ok {
		return decoded.Fields
	}
	if paired, ok := decodePaired(rec.Encoded); ok {
		return paired.Base.Fields
	}
	if recovered, ok := decodeRecovery(rec.Encoded); ok {
		return recovered.Fields
	}
	return succession.CommitmentFields{
		IdentityID:       rec.IdentityID,
		Epoch:            rec.Epoch,
		PredecessorEpoch: rec.PredecessorEpoch,
		PredecessorAlg:   crypto.Algorithm(rec.PredecessorAlg),
		SuccessorAlg:     crypto.Algorithm(rec.SuccessorAlg),
		SuccessorPub:     rec.SuccessorPub,
	}
}

func decodeRecord(raw []byte) (succession.SuccessionRecord, bool) {
	var rec succession.SuccessionRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Fields.IdentityID == "" {
		return succession.SuccessionRecord{}, false
	}
	return rec, true
}

func decodePaired(raw []byte) (kem.PairedRecord, bool) {
	var rec kem.PairedRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Base.Fields.IdentityID == "" {
		return kem.PairedRecord{}, false
	}
	return rec, true
}

func decodeRecovery(raw []byte) (recovery.RecoveryRecord, bool) {
	var rec recovery.RecoveryRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Fields.IdentityID == "" {
		return recovery.RecoveryRecord{}, false
	}
	return rec, true
}
