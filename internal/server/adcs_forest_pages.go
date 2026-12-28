// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/agent/relay"
)

// ADCSForestPageRecorder records one checked page of a forest read. The licensed
// forest migration supplies it.
type ADCSForestPageRecorder func(ctx context.Context, tenantID string, intent relay.ADCSForestReadIntent, report relay.ADCSForestReport) error

// recordADCSForestPage checks a relay's page against the queued one: the exact
// relay, the same read, and certificates of the authorities that were asked.
func (a *agentService) recordADCSForestPage(ctx context.Context, tenantID, agentName string, jobPayload []byte, reportJSON string) error {
	if a.adcsForestPages == nil {
		return errors.New("server: a forest read needs the migration across forests, which this installation does not have")
	}
	var intent relay.ADCSForestReadIntent
	if err := decodeStrictJSON(jobPayload, &intent); err != nil {
		return fmt.Errorf("server: decode durable forest read: %w", err)
	}
	if intent.RequiredAgentID == "" || intent.RequiredAgentID != agentRowID(tenantID, agentName) {
		return errors.New("server: a forest read result requires the exact selected relay")
	}
	if len(reportJSON) > maxStructuredSyncReportBytes {
		return fmt.Errorf("server: forest report exceeds the %d-byte bound", maxStructuredSyncReportBytes)
	}
	var report relay.ADCSForestReport
	if err := decodeStrictJSON([]byte(reportJSON), &report); err != nil {
		return fmt.Errorf("server: decode forest report: %w", err)
	}
	if err := relay.ValidateADCSForestReport(intent, report); err != nil {
		return err
	}
	return a.adcsForestPages(ctx, tenantID, intent, report)
}
