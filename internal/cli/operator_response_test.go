// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestOperatorResponsesBindExactReceiptAndIdempotencyKey(t *testing.T) {
	for _, tc := range []struct {
		path string
		args []string
		body string
	}{
		{"/api/v1/notifications/notice-1/accept", []string{"notifications", "accept", "notice-1"}, ""},
		{"/api/v1/notifications/notice-2/handoff", []string{"notifications", "handoff", "notice-2"}, ""},
		{"/api/v1/connectors/deliveries/delivery-3/retry", []string{"connectors", "deliveries", "retry", "delivery-3", "-f", "-"}, `{"identity_id":"orders-3","target_id":"third","target_revision":"rev-3","fingerprint":"abc","attempt":1}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var got capture
			srv := mockServer(t, http.StatusAccepted, `{"status":"queued"}`, &got)
			env := cli.Env{Server: srv.URL, Token: "fixture", Tenant: "tenant-a", HTTPClient: srv.Client()}
			args := append([]string{"--idempotency-key", "reviewed-attempt-1"}, tc.args...)
			code, _, stderr := run(t, args, env, tc.body)
			if code != 0 || got.Method != http.MethodPost || got.Path != tc.path || string(got.Body) != tc.body || got.Header.Get("Idempotency-Key") != "reviewed-attempt-1" {
				t.Fatalf("exit=%d %s, %s %s body=%q key=%q", code, stderr, got.Method, got.Path, got.Body, got.Header.Get("Idempotency-Key"))
			}
		})
	}
}
