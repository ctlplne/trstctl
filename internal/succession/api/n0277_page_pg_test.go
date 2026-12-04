// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	succapi "trstctl.com/trstctl/internal/succession/api"
)

// N0277: the data-key list is keyset-paged, so one call never materializes
// the whole epoch inventory, and the pages cover every envelope exactly once.
func TestN0277KEMDataKeyListIsPaged(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	svc := succapi.NewService(cs, nil, orchestrator.NewOutbox(cs))
	const identity = "spiffe://qa.local/n0277-paging"
	const total = 7
	if err := cs.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for i := 0; i < total; i++ {
			if _, err := tx.Exec(ctx, `INSERT INTO pcas_kem_data_key
				(tenant_id, identity_id, epoch, target_ref, stage, kem_ciphertext, wrapped_dek, dek_sha256, ciphertext_sha256, source_sequence)
				VALUES (current_setting('trstctl.tenant_id')::uuid, $1, 1, $2, 'default', '\x01', '\x02', '\x03', '\x04', $3)`,
				identity, fmt.Sprintf("t%02d", i), i+1); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var seen []string
	after := ""
	pages := 0
	for {
		page, err := svc.ListKEMDataKeys(ctx, tenantA, identity, 1, "", after, 3)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Items) > 3 {
			t.Fatalf("page of %d exceeds the limit", len(page.Items))
		}
		for _, it := range page.Items {
			seen = append(seen, it.TargetRef)
		}
		pages++
		if page.NextAfter == "" {
			break
		}
		after = page.NextAfter
	}
	if pages != 3 || len(seen) != total {
		t.Fatalf("pages=%d seen=%v", pages, seen)
	}
	for i, ref := range seen {
		if ref != fmt.Sprintf("t%02d", i) {
			t.Fatalf("order/coverage wrong at %d: %v", i, seen)
		}
	}
}
