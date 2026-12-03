// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

// TestC0303ChannelTestRefusesOversizeText proves a channel test cannot carry
// free text beyond the subject and detail caps to a shared sink.
func TestC0303ChannelTestRefusesOversizeText(t *testing.T) {
	handler := New(nil, orchestrator.NewMemoryIdempotency(), nil, WithInsecureHeaderResolver(), WithNotificationChannels("slack"))
	body := `{"subject":"s","detail":"` + strings.Repeat("x", notificationTestDetailMax+1) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/notification-channels/slack/test", bytes.NewBufferString(body))
	req.Header.Set("X-Tenant-ID", "11111111-1111-4111-8111-111111111111")
	req.Header.Set("X-Subject", "operator-a")
	req.Header.Set("X-Roles", "admin")
	req.Header.Set("Idempotency-Key", "c0303-oversize")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversize channel test = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

// TestC0303OperatorCatalogChannelIsReportedAsSharedSink proves the resolver
// tells the handler when a test targets the deployment-wide operator channel,
// which is the case that gets the tenant and principal label.
func TestC0303OperatorCatalogChannelIsReportedAsSharedSink(t *testing.T) {
	a := New(nil, nil, nil, WithNotificationChannels("slack"))
	ch, shared, err := a.notificationChannelForTestSource(context.Background(), "11111111-1111-4111-8111-111111111111", "slack")
	if err != nil || !shared || ch.ID != "slack" {
		t.Fatalf("operator channel = %+v shared=%v err=%v", ch, shared, err)
	}
}
