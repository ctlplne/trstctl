// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// feedRebuild reads queued audit feed batches again. One audit service serves a
// whole reconciliation, so the history is inspected once and not once a batch.
type feedRebuild struct{ current, recorded *audit.Service }

func (o *Orchestrator) newFeedRebuild(log *events.Log) feedRebuild {
	options := []audit.Option{audit.WithCheckpoints(o.store), audit.WithPrivacyErasures(o.store)}
	return feedRebuild{
		current:  audit.NewService(log, nil, options...),
		recorded: audit.NewService(log, nil, append(options, audit.WithRecordedSealedValues())...),
	}
}

// records returns the batch's range. A batch queued before audit views withheld
// sealed values was hashed over them, and is rebuilt as it was hashed.
func (r feedRebuild) records(ctx context.Context, tenantID string, queued projections.AuditFeedBatchQueued) ([]audit.Record, string, error) {
	query := audit.Query{TenantID: tenantID, AfterSequence: queued.StartSequence - 1,
		AsOfSequence: queued.EndSequence, ExcludeTypePrefixes: audit.FeedProgressTypePrefixes(),
		Limit: queued.RecordCount}
	records, seed, err := r.current.SearchWithSeed(ctx, query)
	if err != nil || queuedBatchMatches(queued, records, seed) {
		return records, seed, err
	}
	if records, seed, err = r.recorded.SearchWithSeed(ctx, query); err != nil || queuedBatchMatches(queued, records, seed) {
		return records, seed, err
	}
	// A batch queued by an earlier release left out every record about feeds.
	query.ExcludeTypePrefixes = []string{"audit.feed."}
	records, seed, err = r.current.SearchWithSeed(ctx, query)
	if err != nil || queuedBatchMatches(queued, records, seed) {
		return records, seed, err
	}
	return r.recorded.SearchWithSeed(ctx, query)
}

func queuedBatchMatches(queued projections.AuditFeedBatchQueued, records []audit.Record, seed string) bool {
	return seed == queued.PrevHash && len(records) == queued.RecordCount && len(records) > 0 &&
		records[0].Sequence == queued.StartSequence &&
		records[len(records)-1].Sequence == queued.EndSequence &&
		records[len(records)-1].Hash == queued.ChainHead
}
