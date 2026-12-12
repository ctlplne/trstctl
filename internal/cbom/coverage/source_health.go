// SPDX-License-Identifier: BUSL-1.1

package coverage

import (
	"fmt"
	"time"
)

// Source gap kinds are shared with the discovery coverage API.
const (
	GapNeverRun     = "source_never_run"
	GapFailed       = "source_failed"
	GapStale        = "source_stale"
	GapTimeConflict = "source_time_conflict"
)

// When every source has a gap, prefer a clock conflict, then an old
// observation, then a failed run over a source that has never run.
const (
	priorityNeverRun = iota + 1
	priorityFailed
	priorityStale
	priorityTimeConflict
)

// SourceGap is a gap for a configured source. One successful source can
// establish class visibility without establishing coverage of its peers.
type SourceGap struct {
	Kind       string
	SourceKind string
	Name       string
	Reason     string
	Action     string
	priority   int
}

type classifiedSource struct {
	state SourceState
	gap   SourceGap
}

func classifySource(now time.Time, s SourceState, e Envelope) SourceGap {
	gap := SourceGap{SourceKind: e.Kind, Name: s.Name}
	switch {
	case s.LastCompletedAt != nil && s.LastCompletedAt.After(now):
		gap.Kind = GapTimeConflict
		gap.priority = priorityTimeConflict
		gap.Reason = fmt.Sprintf("the completion time for %q is in the future (%s)", s.Name, s.LastCompletedAt.UTC().Format(time.RFC3339))
		gap.Action = "check the reporting clock and run the source again"
	case s.LastRunStatus != "" && s.LastRunStatus != RunSucceeded:
		gap.Kind = GapFailed
		gap.priority = priorityFailed
		gap.Reason = fmt.Sprintf("last run of %q finished %q, not %q", s.Name, s.LastRunStatus, RunSucceeded)
		gap.Action = fmt.Sprintf("fix and re-run discovery source %q", s.Name)
	case s.LastRunStatus == "" || s.LastCompletedAt == nil:
		gap.Kind = GapNeverRun
		gap.priority = priorityNeverRun
		gap.Reason = fmt.Sprintf("source %q is configured but has never completed a run", s.Name)
		gap.Action = fmt.Sprintf("run discovery source %q", s.Name)
	case now.Sub(*s.LastCompletedAt) > e.Freshness:
		gap.Kind = GapStale
		gap.priority = priorityStale
		gap.Reason = fmt.Sprintf("last successful run of %q completed %s, older than the %s freshness window", s.Name, s.LastCompletedAt.UTC().Format(time.RFC3339), e.Freshness)
		gap.Action = fmt.Sprintf("re-run discovery source %q", s.Name)
	default:
		return SourceGap{}
	}
	if (gap.Kind == GapFailed || gap.Kind == GapTimeConflict) && s.LastSucceededAt != nil && !s.LastSucceededAt.After(now) {
		gap.Reason += fmt.Sprintf(". Last successful run completed at %s", s.LastSucceededAt.UTC().Format(time.RFC3339))
	}
	return gap
}
