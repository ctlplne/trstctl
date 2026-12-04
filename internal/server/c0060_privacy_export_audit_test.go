// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

// TestC0060SubjectExportIsAudited proves each export appends one
// privacy.subject.exported event that names the caller and the tenant-bound
// subject reference but never the raw subject.
func TestC0060SubjectExportIsAudited(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "c0060-reader@example.test", "privacy:read")
	const subject = "c0060-data-subject@example.test"
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/privacy/subject-exports", token, "", map[string]string{"subject": subject})
	if status != http.StatusOK {
		t.Fatalf("export: %d %s", status, body)
	}
	var found []events.Event
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		if e.TenantID == h.tenant && e.Type == "privacy.subject.exported" {
			found = append(found, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 {
		t.Fatalf("export audit events = %d, want 1", len(found))
	}
	data := string(found[0].Data)
	if strings.Contains(data, subject) || !strings.Contains(data, "c0060-reader@example.test") || !strings.Contains(data, "subject_ref") {
		t.Fatalf("export audit payload = %s", data)
	}
}
