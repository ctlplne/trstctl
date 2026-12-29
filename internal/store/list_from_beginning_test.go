// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"
)

// An empty "after" ID means the beginning of the list, with and without a time.
func TestDeliveryAndRotationListsTakeAnEmptyAfterID(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	now := time.Now()
	for name, list := range map[string]func() error{
		"receipts by ID": func() error { _, err := st.ListConnectorDeliveryReceiptsPage(ctx, tenantA, "", "", 10); return err },
		"newest receipts": func() error {
			_, err := st.ListConnectorDeliveryReceiptsNewestPage(ctx, tenantA, "", "", "", nil, 10)
			return err
		},
		"newest receipts before a time": func() error {
			_, err := st.ListConnectorDeliveryReceiptsNewestPage(ctx, tenantA, "", "", "", &now, 10)
			return err
		},
		"receipts needing attention": func() error {
			_, err := st.ListConnectorDeliveryAttentionPage(ctx, tenantA, "", &now, 10)
			return err
		},
		"rotation runs": func() error { _, err := st.ListRotationRunsPage(ctx, tenantA, "", "", 10); return err },
		"rotation runs needing attention": func() error {
			_, err := st.ListRotationRunAttentionPage(ctx, tenantA, "", 10)
			return err
		},
	} {
		if err := list(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
