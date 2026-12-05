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
	// Tenants, when set, is every tenant this peer may supply events for
	// (C0124). An event for another tenant is passed over, never imported.
	Tenants []string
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
	Peers     []Peer
}

// CheckpointStore is the durable peer-cursor store. store.Store implements it.
type CheckpointStore interface {
	EnsureFederationCheckpoint(ctx context.Context, peerID string) error
	FederationCheckpoint(ctx context.Context, peerID string) (uint64, error)
	AdvanceFederationCheckpoint(ctx context.Context, peerID string, seq uint64) error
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
	for _, peer := range cfg.Peers {
		if peer.ID == "" {
			return nil, errors.New("federation: peer id is required")
		}
		if peer.ID == cfg.ClusterID {
			return nil, fmt.Errorf("federation: peer %q must not be this cluster", peer.ID)
		}
		if peer.SourceLog == nil {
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

func (w *Worker) replicatePeer(ctx context.Context, peer Peer) error {
	checkpoint, err := w.checkpoints.FederationCheckpoint(ctx, peer.ID)
	if err != nil {
		return err
	}
	imported, refused := 0, 0
	err = peer.SourceLog.Replay(ctx, checkpoint+1, func(source events.Event) error {
		sourceSeq := source.Sequence
		if len(peer.Tenants) > 0 && !slices.Contains(peer.Tenants, source.TenantID) {
			// C0124: the peer has no authority for this tenant here. Its
			// event is passed over and the cursor moves on, so one such
			// event does not stall the peer's own tenants.
			if err := w.checkpoints.AdvanceFederationCheckpoint(ctx, peer.ID, sourceSeq); err != nil {
				return err
			}
			refused++
			w.refused.Add(1)
			return nil
		}
		local, err := w.dstLog.Import(ctx, source)
		if err != nil {
			return fmt.Errorf("federation: import peer %q seq %d: %w", peer.ID, sourceSeq, err)
		}
		if err := w.projector.Apply(ctx, local); err != nil {
			return fmt.Errorf("federation: project peer %q seq %d: %w", peer.ID, sourceSeq, err)
		}
		// Federation can prove that this imported event was applied, but it cannot
		// prove that every earlier LOCAL stream sequence was applied. Only the
		// ordered tail owns that contiguous checkpoint; advancing it here could leap
		// over a poison event and falsely clear projection readiness.
		if err := w.checkpoints.AdvanceFederationCheckpoint(ctx, peer.ID, sourceSeq); err != nil {
			return err
		}
		imported++
		return nil
	})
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
	if imported > 0 && w.logger != nil {
		w.logger.Info("federation peer import applied",
			slog.String("peer_id", peer.ID), slog.String("peer_region", peer.Region), slog.Int("events", imported))
	}
	return nil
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
