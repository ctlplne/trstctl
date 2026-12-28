// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strconv"

	"trstctl.com/trstctl/internal/store"
)

const (
	ctMonitoringDefaultPollSeconds = 300
	ctMonitoringMinPollSeconds     = 60
	ctMonitoringMaxPollSeconds     = 7 * 24 * 60 * 60
)

func ctPollScheduleName(source store.DiscoverySource) string { return source.Name + " polling" }

// ensureCTPolling gives a certificate transparency source its own schedule, so that saving
// the watchlist is all it takes to have the logs read. An interval that is not named keeps
// the one the source has, a paused one included.
func (a *API) ensureCTPolling(ctx context.Context, tenantID string, source store.DiscoverySource, seconds int) error {
	current, err := a.store.GetDiscoveryScheduleByName(ctx, tenantID, ctPollScheduleName(source))
	switch {
	case err == nil && (seconds == 0 || seconds == current.IntervalSeconds):
		return nil
	case err == nil:
		current.IntervalSeconds = seconds
	case store.IsNotFound(err):
		if seconds == 0 {
			seconds = ctMonitoringDefaultPollSeconds
		}
		current = store.DiscoverySchedule{SourceID: source.ID, Name: ctPollScheduleName(source), IntervalSeconds: seconds, Enabled: true}
	default:
		return err
	}
	_, err = a.orch.UpsertDiscoverySchedule(ctx, tenantID, current)
	return err
}

// pollNewCTSource gives a certificate transparency source that was saved with the other
// discovery sources its schedule too: the logs are read without a second step.
func (a *API) pollNewCTSource(ctx context.Context, tenantID string, source store.DiscoverySource) error {
	if source.Kind != "ct_log" {
		return nil
	}
	return a.ensureCTPolling(ctx, tenantID, source, 0)
}

func checkCTPollInterval(seconds int) error {
	if seconds != 0 && (seconds < ctMonitoringMinPollSeconds || seconds > ctMonitoringMaxPollSeconds) {
		return errStatus(http.StatusBadRequest, "poll_interval_seconds must be between "+strconv.Itoa(ctMonitoringMinPollSeconds)+
			" and "+strconv.Itoa(ctMonitoringMaxPollSeconds))
	}
	return nil
}
