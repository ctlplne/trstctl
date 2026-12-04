// SPDX-License-Identifier: BUSL-1.1
package events

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// TestN0188ErasureCoversEveryTenantSpelling: an event stored under an
// upper-case spelling of the tenant's UUID still loses the erased subject.
func TestN0188ErasureCoversEveryTenantSpelling(t *testing.T) {
	ctx := context.Background()
	const (
		tenantID = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
		subject  = "alice@example.com"
	)
	log, err := openRewriteLog(t, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("Open embedded: %v", err)
	}
	defer func() { _ = log.Close() }()
	for id, tenant := range map[string]string{"canonical": tenantID, "upper": strings.ToUpper(tenantID)} {
		if _, err := log.Append(ctx, Event{
			ID: "n0188-" + id, Type: "owner.created", TenantID: tenant,
			Data: []byte(`{"subject":"alice@example.com"}`),
		}); err != nil {
			t.Fatalf("Append %s: %v", id, err)
		}
	}
	if err := log.PseudonymizeSubject(ctx, tenantID, subject, rewriteProofOptions(t)...); err != nil {
		t.Fatalf("PseudonymizeSubject: %v", err)
	}
	seen := 0
	if err := log.Replay(ctx, 0, func(e Event) error {
		if strings.HasPrefix(e.ID, "n0188-") {
			seen++
			if bytes.Contains(e.Data, []byte(subject)) {
				t.Errorf("event %s (tenant %s) still holds the erased subject", e.ID, e.TenantID)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if seen != 2 {
		t.Fatalf("replayed %d fixture events, want 2", seen)
	}
}
