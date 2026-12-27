// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// A catch-up runs while somebody waits, for example for a list of revocations.
// What it has to know about the older history it keeps in memory, so that the
// next one reads only the newer events. The memory holds while the retained
// history is only appended to, the read model does not go back, and the same
// organizations are stopped. Otherwise everything is read again.
//
// Only the catch-up uses it, one at a time under the projection lock.

// Why a catch-up read the whole history again.
const (
	RereadHistoryReplaced    = "history_replaced"
	RereadReadModelOlder     = "read_model_older"
	RereadQuarantineChanged  = "quarantine_changed"
	RereadQuarantineResolved = "quarantine_resolved"
)

type catchUpMemory struct {
	stamp      events.HistoryStamp
	head       uint64
	checkpoint uint64
	markers    map[string]store.ProjectionTenantQuarantine
	resolved   map[string]map[uint64]bool
	secret     *secretSyncLifecycleAuthority
	dynamic    *dynamicSecretLifecycleAuthority
}

// completeReadModelReport bounds reading how far a catch-up got.
const completeReadModelReport = 2 * time.Second

var errNewQuarantineResolution = errors.New("projections: a quarantine was resolved")

// OnCatchUpReread reports each time a catch-up could not use what an earlier one
// kept, and why.
func (p *Projector) OnCatchUpReread(observe func(reason string)) { p.catchUpReread = observe }

func (p *Projector) quarantineMarkers(ctx context.Context) (map[string]store.ProjectionTenantQuarantine, error) {
	rows, err := p.store.ListProjectionTenantQuarantines(ctx)
	if err != nil {
		return nil, err
	}
	markers := make(map[string]store.ProjectionTenantQuarantine, len(rows))
	for _, row := range rows {
		markers[row.TenantID] = row
	}
	return markers, nil
}

// stale names what makes m unusable for a catch-up to head, or returns "".
func (m *catchUpMemory) stale(stamp events.HistoryStamp, head, checkpoint uint64,
	markers map[string]store.ProjectionTenantQuarantine,
) string {
	switch {
	case !stamp.Extends(m.stamp) || head < m.head:
		return RereadHistoryReplaced
	case checkpoint < m.checkpoint:
		return RereadReadModelOlder
	case !maps.Equal(markers, m.markers):
		return RereadQuarantineChanged
	}
	return ""
}

// released reports whether an organization that was stopped is no longer stopped
// at the same record, so that events left out then are due now.
func (m *catchUpMemory) released(markers map[string]store.ProjectionTenantQuarantine) bool {
	for tenantID, marker := range m.markers {
		if markers[tenantID] != marker {
			return true
		}
	}
	return false
}

// extend classifies the events after what m covers, through head.
func (m *catchUpMemory) extend(ctx context.Context, log *events.Log, head uint64, quarantine *tenantPoisonQuarantine) error {
	quarantine.resolved, quarantine.resolutionsLoaded = m.resolved, true
	classifiers := []*retainedLifecycleClassifier{m.secret.classifier, m.dynamic.classifier}
	for _, classifier := range classifiers {
		for tenantID, blocked := range classifier.blocked {
			if blocked {
				quarantine.known[tenantID] = true
			}
		}
	}
	if head == m.head {
		return nil
	}
	err := replayProjectionThrough(ctx, log, m.head+1, head, func(event events.Event) error {
		if event.Type == EventProjectionTenantQuarantineResolved {
			return errNewQuarantineResolution
		}
		for _, classifier := range classifiers {
			if err := classifier.visit(ctx, quarantine, event); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, classifier := range classifiers {
		if err := classifier.finish(ctx, quarantine); err != nil {
			return err
		}
	}
	m.secret.head, m.dynamic.head, m.head = head, head, head
	return m.secret.confineTargetOrder(ctx, quarantine)
}

// lifecyclesThrough classifies the retained lifecycles through head: from what
// an earlier catch-up kept and the newer events, or else from all of them. The
// result is kept for the next one.
func (p *Projector) lifecyclesThrough(ctx context.Context, log *events.Log, head, checkpoint uint64,
	quarantine *tenantPoisonQuarantine,
) (_ *catchUpMemory, err error) {
	stamp, err := log.HistoryStamp(ctx)
	if err != nil {
		return nil, fmt.Errorf("projections: identify the retained history: %w", err)
	}
	markers, err := p.quarantineMarkers(ctx)
	if err != nil {
		return nil, err
	}
	kept := p.catchUpKept
	p.catchUpKept = nil // a failed pass leaves nothing half read behind
	defer func() {
		// Without the memory nothing says that the attached views still fit.
		if err != nil && kept != nil {
			p.extensionsFoldedThrough.Store(0)
		}
	}()
	if kept != nil {
		reason := kept.stale(stamp, head, checkpoint, markers)
		if reason == "" {
			err = kept.extend(ctx, log, head, quarantine)
			switch {
			case err == nil:
				kept.stamp, kept.checkpoint = stamp, checkpoint
				p.catchUpKept = kept
				return kept, nil
			case !errors.Is(err, errNewQuarantineResolution):
				return nil, fmt.Errorf("projections: classify newer lifecycles: %w", err)
			}
			reason = RereadQuarantineResolved
			*quarantine = *newTenantPoisonQuarantine(p.store)
		}
		// The attached views left out what the classification left out.
		if reason != RereadQuarantineChanged || kept.released(markers) {
			p.extensionsFoldedThrough.Store(0)
		}
		if p.catchUpReread != nil {
			p.catchUpReread(reason)
		}
	}
	read := &catchUpMemory{stamp: stamp, head: head, checkpoint: checkpoint, markers: markers}
	if read.secret, err = classifySecretSyncLifecycleThrough(ctx, log, head, quarantine); err != nil {
		return nil, fmt.Errorf("projections: classify catch-up secret-sync lifecycle: %w", err)
	}
	if read.dynamic, err = classifyDynamicSecretLifecycleThrough(ctx, log, head, quarantine); err != nil {
		return nil, fmt.Errorf("projections: classify catch-up dynamic-secret lifecycle: %w", err)
	}
	read.resolved = quarantine.resolved
	p.catchUpKept = read
	return read, nil
}

// catchUpNothingNew finishes a catch-up without reading any history when nothing
// happened since the last one. It reports false when there is work, or when it
// cannot be sure.
func (p *Projector) catchUpNothingNew(ctx context.Context, log *events.Log) (bool, error) {
	kept := p.catchUpKept
	if kept == nil {
		return false, nil
	}
	done := false
	err := log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		checkpoint, err := p.store.ProjectionCheckpoint(readCtx)
		if err != nil {
			return err
		}
		head, err := log.LastSequence(readCtx)
		if err != nil || head != kept.head || checkpoint != head {
			return err
		}
		stamp, err := log.HistoryStamp(readCtx)
		if err != nil {
			return err
		}
		markers, err := p.quarantineMarkers(readCtx)
		if err != nil || kept.stale(stamp, head, checkpoint, markers) != "" {
			return err
		}
		if len(p.eventProjections) > 0 && p.extensionsFoldedThrough.Load() != head {
			return nil
		}
		if reached, err := p.store.ProjectionRecoveryCursorsReached(readCtx, head); err != nil || !reached {
			return err
		}
		if rebuild, err := p.store.ConnectorRollbackProjectionNeedsRebuild(readCtx); err != nil || rebuild {
			return err
		}
		if fill, err := p.store.CertificateIssuanceReceiptsNeedBackfill(readCtx); err != nil || fill {
			return err
		}
		if !p.allowSecretSyncRecoveryBootstrap {
			if err := p.store.RequireSecretSyncReceiverRecoveryAuthorized(readCtx); err != nil {
				return fmt.Errorf("projections: secret-sync recovery readiness: %w", err)
			}
		}
		quarantine := newTenantPoisonQuarantine(p.store)
		if err := kept.extend(readCtx, log, head, quarantine); err != nil {
			return err
		}
		done = true
		return p.checkSecretSyncTerminalRows(readCtx, kept.secret, quarantine, true, false)
	})
	return done, err
}

// CompleteReadModel brings the read model to the end of the event log and reports
// how far it got. An older release that is started on the same data afterwards
// reads only what lies behind the checkpoint.
func (p *Projector) CompleteReadModel(ctx context.Context, log *events.Log) (through, end uint64, err error) {
	err = p.ProjectCatchUp(ctx, log)
	// The bound of ctx may be what ended the catch-up; the answer is still due.
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), completeReadModelReport)
	defer cancel()
	through, checkpointErr := p.store.ProjectionCheckpoint(readCtx)
	end, endErr := log.LastSequence(readCtx)
	return through, end, errors.Join(err, checkpointErr, endErr)
}

// ApplyUnprojected projects one tenant's events of the given types above the
// projection checkpoint. It is what a catch-up would do for a decision that
// depends on them alone, without reading anybody else's history.
func (p *Projector) ApplyUnprojected(ctx context.Context, log *events.Log, tenantID string, types ...string) error {
	return log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		from, err := p.store.ProjectionCheckpoint(readCtx)
		if err != nil {
			return err
		}
		head, err := log.LastSequence(readCtx)
		if err != nil || from >= head {
			return err
		}
		var newer []events.Event
		if err := log.ReplayTenantTailThrough(readCtx, tenantID, from+1, head, types, func(e events.Event) error {
			newer = append(newer, e)
			return nil
		}); err != nil {
			return err
		}
		for _, event := range newer {
			if err := p.Apply(readCtx, event); err != nil {
				return fmt.Errorf("projections: project %s: %w", event.Type, err)
			}
		}
		return nil
	})
}
