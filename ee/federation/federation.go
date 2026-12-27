// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package federation imports a peer cluster's trstctl event log into the local
// event log, then projects the imported events into the local read model. The
// target cluster's local JetStream remains the source of truth after failover.
package federation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const (
	DefaultInterval = time.Second
	DefaultRPO      = 5 * time.Second
	DefaultRTO      = 30 * time.Second
)

// Peer is one source cluster this cluster imports from.
type Peer struct {
	ID            string
	Region        string
	SourceNATSURL string
	SourceLog     *events.Log
	OwnsSourceLog bool
	// source replaces SourceLog as the reader in tests.
	source peerSource
	// Tenants, when set, is every tenant this peer may supply events for
	// (C0124). An event for another tenant is passed over, never imported.
	Tenants []string
}

// peerSource is the part of a peer's event log the import reads.
type peerSource interface {
	ReplayPassingSealed(ctx context.Context, from, through uint64, fn func(events.Event) error, sealed func(events.SealedEvent) error) error
}

func (p Peer) reader() peerSource {
	if p.source != nil {
		return p.source
	}
	return p.SourceLog
}

// DefaultHoldRetry is how often a held tenant's passed-over events are tried
// again.
const DefaultHoldRetry = 30 * time.Second

// peerHead is a peer log that can say how far it goes.
type peerHead interface {
	LastSequence(ctx context.Context) (uint64, error)
}

// Config is the resolved federation configuration. Server.Run fills SourceLog for
// URL-configured peers before constructing the worker; tests may inject SourceLog
// directly.
type Config struct {
	Enabled   bool
	ClusterID string
	Region    string
	Interval  time.Duration
	RPO       time.Duration
	RTO       time.Duration
	// HoldRetry is how often a held tenant is tried again; zero means
	// DefaultHoldRetry.
	HoldRetry time.Duration
	Peers     []Peer
}

// CheckpointStore is the durable peer-cursor store. store.Store implements it.
type CheckpointStore interface {
	EnsureFederationCheckpoint(ctx context.Context, peerID string) error
	FederationCheckpoint(ctx context.Context, peerID string) (uint64, error)
	AdvanceFederationCheckpoint(ctx context.Context, peerID string, seq uint64) error
	// Per-tenant holds (C0428): a source tenant whose events cannot be read is
	// passed over from a recorded sequence instead of stopping the peer.
	FederationTenantHolds(ctx context.Context, peerID string) ([]store.FederationTenantHold, error)
	HoldFederationTenant(ctx context.Context, peerID, tenantID string, resumeSeq uint64, cause string) error
	AdvanceFederationTenantHold(ctx context.Context, peerID, tenantID string, resumeSeq uint64) error
	ReleaseFederationTenantHold(ctx context.Context, peerID, tenantID string) error
	// An imported event's external work belongs to the cluster that recorded
	// it: boot recovery here must never queue it again.
	AdvanceOutboxReconciliationCheckpoint(ctx context.Context, seq uint64) error
}

// Worker continuously imports source events from configured peers.
type Worker struct {
	dstLog      *events.Log
	projector   *projections.Projector
	checkpoints CheckpointStore
	cfg         Config
	// refused counts peer events passed over by a peer's tenant list.
	refused atomic.Uint64
	logger  *slog.Logger

	statusMu sync.Mutex
	stalls   map[string]PeerStall
	// holds is each peer's held tenants as of its last pass; holdTried is
	// when a held tenant's catch-up was last attempted.
	holds     map[string][]store.FederationTenantHold
	holdTried map[string]time.Time
	// behind is how many source events each peer had beyond the cursor at its
	// last pass, and since when it has had any; checked is the preflight.
	behind map[string]peerLag
	seen   map[string]bool
}

type peerLag struct {
	events uint64
	since  time.Time
}

// Behind reports how many source events are not on this cluster yet, summed
// over the peers, and for how long the oldest such backlog has lasted.
func (w *Worker) Behind() (uint64, time.Duration) {
	if w == nil {
		return 0, 0
	}
	w.statusMu.Lock()
	defer w.statusMu.Unlock()
	var total uint64
	var longest time.Duration
	for _, lag := range w.behind {
		total += lag.events
		if lag.events > 0 {
			longest = max(longest, time.Since(lag.since))
		}
	}
	return total, longest
}

func (w *Worker) noteLag(ctx context.Context, peer Peer) {
	head, ok := peer.reader().(peerHead)
	if !ok {
		return
	}
	last, err := head.LastSequence(ctx)
	if err != nil {
		return // the stall says why the peer cannot be read
	}
	at, err := w.checkpoints.FederationCheckpoint(ctx, peer.ID)
	if err != nil {
		return
	}
	w.statusMu.Lock()
	defer w.statusMu.Unlock()
	if w.behind == nil {
		w.behind = map[string]peerLag{}
	}
	lag := w.behind[peer.ID]
	if lag.events == 0 {
		lag.since = time.Now()
	}
	lag.events = 0
	if last > at {
		lag.events = last - at
	}
	w.behind[peer.ID] = lag
}

// nameProtectedTenants reads what waits at the peer before the first import of
// this process and names every organization whose events cannot be opened
// here, so an operator learns it before relying on this cluster.
func (w *Worker) nameProtectedTenants(ctx context.Context, peer Peer, checkpoint uint64) error {
	w.statusMu.Lock()
	done := w.seen[peer.ID]
	w.statusMu.Unlock()
	if done {
		return nil
	}
	protected := map[string]uint64{}
	err := peer.reader().ReplayPassingSealed(ctx, checkpoint+1, 0, func(events.Event) error { return nil },
		func(sealed events.SealedEvent) error {
			if _, found := protected[sealed.TenantID]; !found {
				protected[sealed.TenantID] = sealed.Sequence
			}
			return nil
		})
	if err != nil {
		return err
	}
	for tenantID, seq := range protected {
		if w.logger != nil {
			w.logger.Warn("federation cannot carry an organization with field protection",
				slog.String("peer_id", peer.ID), slog.String("tenant_id", tenantID), slog.Uint64("from_source_sequence", seq),
				slog.String("reason", "its events are sealed with a key that only the source cluster holds; nothing of it from that sequence on will be imported"))
		}
	}
	w.statusMu.Lock()
	if w.seen == nil {
		w.seen = map[string]bool{}
	}
	w.seen[peer.ID] = true
	w.statusMu.Unlock()
	return nil
}

// PeerStall describes a peer whose import cannot move past one source event
// (C0428). Events after Sequence from that peer are not on this cluster.
type PeerStall struct {
	PeerID string
	// Sequence is the first source sequence that could not be imported.
	Sequence uint64
	// Cause is "sealed_event" when the source stores that event under a
	// tenant's event-protection key this cluster cannot open, else "import".
	Cause string
	Since time.Time
	// RPOBreached reports that the stall has lasted longer than the
	// configured recovery point objective.
	RPOBreached bool
	Detail      string
}

// Stalls returns the peers that are currently stalled, in configuration order.
func (w *Worker) Stalls() []PeerStall {
	if w == nil {
		return nil
	}
	w.statusMu.Lock()
	defer w.statusMu.Unlock()
	out := make([]PeerStall, 0, len(w.stalls))
	for _, peer := range w.cfg.Peers {
		if stall, ok := w.stalls[peer.ID]; ok {
			stall.RPOBreached = time.Since(stall.Since) > w.cfg.RPO
			out = append(out, stall)
		}
	}
	return out
}

// HeldTenants lists the source tenants each peer's import is passing over, as
// of that peer's last pass (C0428). Nothing of a held tenant at or after its
// ResumeSeq is on this cluster.
func (w *Worker) HeldTenants() []store.FederationTenantHold {
	if w == nil {
		return nil
	}
	w.statusMu.Lock()
	defer w.statusMu.Unlock()
	var out []store.FederationTenantHold
	for _, peer := range w.cfg.Peers {
		out = append(out, w.holds[peer.ID]...)
	}
	return out
}

// HeldTenantCount implements server.FederationHoldReporter.
func (w *Worker) HeldTenantCount() int { return len(w.HeldTenants()) }

// StallCounts implements server.FederationStallReporter: the number of
// stalled peers and how many of them have outlasted the recovery point
// objective (C0428).
func (w *Worker) StallCounts() (stalled, rpoBreached int) {
	for _, stall := range w.Stalls() {
		stalled++
		if stall.RPOBreached {
			rpoBreached++
		}
	}
	return stalled, rpoBreached
}

// noteStall records a failed pass. It logs at error level when the stall is
// new and when it first outlasts the recovery point objective, not on every
// retry.
func (w *Worker) noteStall(peer Peer, checkpoint uint64, err error) {
	cause := "import"
	if errors.Is(err, events.ErrEventProtectionUnavailable) {
		cause = "sealed_event"
	}
	w.statusMu.Lock()
	if w.stalls == nil {
		w.stalls = map[string]PeerStall{}
	}
	prior, had := w.stalls[peer.ID]
	stall := PeerStall{PeerID: peer.ID, Sequence: checkpoint + 1, Cause: cause, Since: time.Now(), Detail: err.Error()}
	if had && prior.Sequence == stall.Sequence {
		stall.Since = prior.Since
		stall.RPOBreached = prior.RPOBreached
	}
	breached := time.Since(stall.Since) > w.cfg.RPO
	announce := !had || prior.Sequence != stall.Sequence || (breached && !stall.RPOBreached)
	stall.RPOBreached = breached
	w.stalls[peer.ID] = stall
	w.statusMu.Unlock()
	if !announce || w.logger == nil {
		return
	}
	hint := "the event after the checkpoint was refused on import or projection"
	if cause == "sealed_event" {
		hint = "a source tenant uses event-field protection; this cluster cannot open its sealed events, so this peer's import is stopped for every tenant"
	}
	w.logger.Error("federation peer import is stalled",
		slog.String("peer_id", peer.ID), slog.Uint64("after_source_sequence", checkpoint),
		slog.String("cause", cause), slog.Bool("rpo_breached", breached),
		slog.String("meaning", hint), slog.String("error", err.Error()))
}

func (w *Worker) clearStall(peerID string) {
	w.statusMu.Lock()
	delete(w.stalls, peerID)
	w.statusMu.Unlock()
}

// Option customizes a Worker.
type Option func(*Worker)

func WithLogger(logger *slog.Logger) Option {
	return func(w *Worker) { w.logger = logger }
}

// New validates cfg, initializes peer checkpoint rows, and returns a worker. A
// disabled config returns nil, nil so callers can keep the served path fail-closed
// until explicitly enabled.
func New(ctx context.Context, dstLog *events.Log, projector *projections.Projector, checkpoints CheckpointStore, cfg Config, opts ...Option) (*Worker, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if dstLog == nil {
		return nil, errors.New("federation: destination event log is required")
	}
	if projector == nil {
		return nil, errors.New("federation: projector is required")
	}
	if checkpoints == nil {
		return nil, errors.New("federation: checkpoint store is required")
	}
	if cfg.ClusterID == "" {
		return nil, errors.New("federation: cluster_id is required")
	}
	if len(cfg.Peers) == 0 {
		return nil, errors.New("federation: at least one peer is required")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.RPO <= 0 {
		cfg.RPO = DefaultRPO
	}
	if cfg.RTO <= 0 {
		cfg.RTO = DefaultRTO
	}
	if cfg.HoldRetry <= 0 {
		cfg.HoldRetry = DefaultHoldRetry
	}
	for _, peer := range cfg.Peers {
		if peer.ID == "" {
			return nil, errors.New("federation: peer id is required")
		}
		if peer.ID == cfg.ClusterID {
			return nil, fmt.Errorf("federation: peer %q must not be this cluster", peer.ID)
		}
		if peer.source == nil && peer.SourceLog == nil {
			return nil, fmt.Errorf("federation: peer %q source log is required", peer.ID)
		}
		if err := checkpoints.EnsureFederationCheckpoint(ctx, peer.ID); err != nil {
			return nil, err
		}
	}
	w := &Worker{dstLog: dstLog, projector: projector, checkpoints: checkpoints, cfg: cfg}
	for _, opt := range opts {
		opt(w)
	}
	return w, nil
}

// Run imports peers immediately, then on the configured interval until ctx ends.
func (w *Worker) Run(ctx context.Context) error {
	if w == nil {
		return nil
	}
	if err := w.RunOnce(ctx); err != nil {
		return err
	}
	t := time.NewTicker(w.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := w.RunOnce(ctx); err != nil {
				return err
			}
		}
	}
}

// RunOnce imports and projects all currently available peer events.
func (w *Worker) RunOnce(ctx context.Context) error {
	if w == nil {
		return nil
	}
	// C0428: every peer gets its pass. One peer that cannot move must not
	// starve the peers configured after it.
	var errs []error
	for _, peer := range w.cfg.Peers {
		if err := w.replicatePeer(ctx, peer); err != nil {
			if ctx.Err() != nil {
				return err
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// errStillSealed ends a held tenant's catch-up at the first of its events
// that still cannot be opened.
var errStillSealed = errors.New("federation: the held tenant's events are still sealed")

func (w *Worker) replicatePeer(ctx context.Context, peer Peer) error {
	checkpoint, err := w.checkpoints.FederationCheckpoint(ctx, peer.ID)
	if err != nil {
		return err
	}
	w.noteLag(ctx, peer)
	defer w.noteLag(ctx, peer)
	if err := w.nameProtectedTenants(ctx, peer, checkpoint); err != nil {
		if ctx.Err() == nil {
			w.noteStall(peer, checkpoint, err)
		}
		return err
	}
	held, err := w.resumeHeldTenants(ctx, peer, checkpoint)
	if err != nil {
		if ctx.Err() == nil {
			w.noteStall(peer, checkpoint, err)
		}
		return err
	}
	allowed := func(tenantID string) bool {
		return len(peer.Tenants) == 0 || slices.Contains(peer.Tenants, tenantID)
	}
	advance := func(seq uint64) error {
		return w.checkpoints.AdvanceFederationCheckpoint(ctx, peer.ID, seq)
	}
	imported, refused, passed := 0, 0, 0
	err = peer.reader().ReplayPassingSealed(ctx, checkpoint+1, 0, func(source events.Event) error {
		sourceSeq := source.Sequence
		if !allowed(source.TenantID) {
			// C0124: the peer has no authority for this tenant here. Its
			// event is passed over and the cursor moves on, so one such
			// event does not stall the peer's own tenants.
			if err := advance(sourceSeq); err != nil {
				return err
			}
			refused++
			w.refused.Add(1)
			return nil
		}
		if _, isHeld := held[source.TenantID]; isHeld {
			// C0428: an earlier event of this tenant was not imported, so a
			// later one must not be applied over the gap. The tenant's hold
			// already names where its import resumes.
			if err := advance(sourceSeq); err != nil {
				return err
			}
			passed++
			return nil
		}
		if err := w.importAndProject(ctx, peer, source); err != nil {
			return err
		}
		// Federation can prove that this imported event was applied, but it cannot
		// prove that every earlier LOCAL stream sequence was applied. Only the
		// ordered tail owns that contiguous checkpoint; advancing it here could leap
		// over a poison event and falsely clear projection readiness.
		if err := advance(sourceSeq); err != nil {
			return err
		}
		imported++
		return nil
	}, func(sealed events.SealedEvent) error {
		if !allowed(sealed.TenantID) {
			if err := advance(sealed.Sequence); err != nil {
				return err
			}
			refused++
			w.refused.Add(1)
			return nil
		}
		if _, isHeld := held[sealed.TenantID]; !isHeld {
			// C0428: this cluster holds no key for the tenant's sealed
			// events. The hold is recorded before the cursor moves, so a
			// crash between the two finds the same event and the same hold.
			if err := w.checkpoints.HoldFederationTenant(ctx, peer.ID, sealed.TenantID, sealed.Sequence, holdCauseSealed); err != nil {
				return err
			}
			held[sealed.TenantID] = struct{}{}
			if w.logger != nil {
				w.logger.Error("federation tenant import is held",
					slog.String("peer_id", peer.ID), slog.String("tenant_id", sealed.TenantID),
					slog.Uint64("resume_source_sequence", sealed.Sequence), slog.String("cause", holdCauseSealed),
					slog.String("meaning", "the source tenant uses event-field protection and this cluster cannot open its events; nothing of this tenant from that sequence on is imported, and every other tenant of the peer carries on"))
			}
		}
		if err := advance(sealed.Sequence); err != nil {
			return err
		}
		passed++
		return nil
	})
	w.refreshHolds(ctx, peer)
	if err != nil {
		if ctx.Err() == nil {
			at, cerr := w.checkpoints.FederationCheckpoint(ctx, peer.ID)
			if cerr != nil {
				at = checkpoint
			}
			w.noteStall(peer, at, err)
		}
		return err
	}
	w.clearStall(peer.ID)
	if refused > 0 {
		if w.logger != nil {
			w.logger.Warn("federation peer events outside its tenant list were not imported",
				slog.String("peer_id", peer.ID), slog.String("peer_region", peer.Region), slog.Int("events", refused))
		}
	}
	if passed > 0 && w.logger != nil {
		w.logger.Warn("federation events of held tenants were not imported",
			slog.String("peer_id", peer.ID), slog.String("peer_region", peer.Region), slog.Int("events", passed), slog.Int("held_tenants", len(held)))
	}
	if imported > 0 && w.logger != nil {
		w.logger.Info("federation peer import applied",
			slog.String("peer_id", peer.ID), slog.String("peer_region", peer.Region), slog.Int("events", imported))
	}
	return nil
}

const holdCauseSealed = "sealed_event"

func (w *Worker) importAndProject(ctx context.Context, peer Peer, source events.Event) error {
	local, err := w.dstLog.Import(ctx, source)
	if err != nil {
		return fmt.Errorf("federation: import peer %q seq %d: %w", peer.ID, source.Sequence, err)
	}
	if err := w.projector.ApplyImported(ctx, local); err != nil {
		return fmt.Errorf("federation: project peer %q seq %d: %w", peer.ID, source.Sequence, err)
	}
	return w.checkpoints.AdvanceOutboxReconciliationCheckpoint(ctx, local.Sequence)
}

// resumeHeldTenants returns the tenants the coming pass must pass over. A held
// tenant whose retry is due is tried first: its events from the hold's resume
// point up to the peer cursor are imported in order, the resume point moving
// with each one, and the hold is released when none is left. The first event
// that still cannot be opened ends the attempt and the tenant stays held.
func (w *Worker) resumeHeldTenants(ctx context.Context, peer Peer, checkpoint uint64) (map[string]struct{}, error) {
	holds, err := w.checkpoints.FederationTenantHolds(ctx, peer.ID)
	if err != nil {
		return nil, err
	}
	held := make(map[string]struct{}, len(holds))
	for _, hold := range holds {
		if w.holdRetryDue(hold) && hold.ResumeSeq <= checkpoint {
			err := w.catchUpHeldTenant(ctx, peer, hold, checkpoint)
			if err == nil {
				if err := w.checkpoints.ReleaseFederationTenantHold(ctx, peer.ID, hold.TenantID); err != nil {
					return nil, err
				}
				if w.logger != nil {
					w.logger.Info("federation tenant hold released; its passed-over events are imported",
						slog.String("peer_id", peer.ID), slog.String("tenant_id", hold.TenantID))
				}
				continue
			}
			if ctx.Err() != nil {
				return nil, err
			}
			if !errors.Is(err, errStillSealed) && w.logger != nil {
				w.logger.Warn("federation held tenant could not be caught up; it stays held",
					slog.String("peer_id", peer.ID), slog.String("tenant_id", hold.TenantID), slog.String("error", err.Error()))
			}
		}
		held[hold.TenantID] = struct{}{}
	}
	return held, nil
}

func (w *Worker) holdRetryDue(hold store.FederationTenantHold) bool {
	key := hold.PeerID + "\x00" + hold.TenantID
	w.statusMu.Lock()
	defer w.statusMu.Unlock()
	if w.holdTried == nil {
		w.holdTried = map[string]time.Time{}
	}
	if last, tried := w.holdTried[key]; tried && time.Since(last) < w.cfg.HoldRetry {
		return false
	}
	w.holdTried[key] = time.Now()
	return true
}

func (w *Worker) catchUpHeldTenant(ctx context.Context, peer Peer, hold store.FederationTenantHold, checkpoint uint64) error {
	return peer.reader().ReplayPassingSealed(ctx, hold.ResumeSeq, checkpoint, func(source events.Event) error {
		if source.TenantID != hold.TenantID {
			return nil
		}
		if err := w.importAndProject(ctx, peer, source); err != nil {
			return err
		}
		return w.checkpoints.AdvanceFederationTenantHold(ctx, peer.ID, hold.TenantID, source.Sequence+1)
	}, func(sealed events.SealedEvent) error {
		if sealed.TenantID != hold.TenantID {
			return nil
		}
		return errStillSealed
	})
}

// refreshHolds re-reads the peer's holds for HeldTenants. A failed read keeps
// the last known list.
func (w *Worker) refreshHolds(ctx context.Context, peer Peer) {
	holds, err := w.checkpoints.FederationTenantHolds(ctx, peer.ID)
	if err != nil {
		return
	}
	w.statusMu.Lock()
	if w.holds == nil {
		w.holds = map[string][]store.FederationTenantHold{}
	}
	w.holds[peer.ID] = holds
	w.statusMu.Unlock()
}

// RefusedEvents reports how many peer events this worker passed over because
// their tenant was outside the supplying peer's tenant list.
func (w *Worker) RefusedEvents() uint64 { return w.refused.Load() }

// Close releases any source logs this worker opened from configuration.
func (w *Worker) Close() error {
	if w == nil {
		return nil
	}
	var errs []error
	for _, peer := range w.cfg.Peers {
		if peer.OwnsSourceLog && peer.SourceLog != nil {
			if err := peer.SourceLog.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close federation peer %q: %w", peer.ID, err))
			}
		}
	}
	return errors.Join(errs...)
}
