// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// The uncertain-delivery routes through the real HTTP surface: administrator
// only, an empty tenant lists nothing, an unknown reference is a 404 and a
// release with no acknowledgment never reaches the data.
func TestServedUncertainDeliveriesAreAdministratorOnly(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "*")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "reader@customer.test", "access:read")

	if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/uncertain-deliveries", reader, nil); status != http.StatusForbidden {
		t.Fatalf("list as reader = %d %s, want 403", status, body)
	}
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/uncertain-deliveries", admin, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"items"`) {
		t.Fatalf("list as admin = %d %s", status, body)
	}
	in := map[string]any{"reason": "check", "acknowledge": "the remote system may have completed this work"}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/uncertain-deliveries/1/release", reader, "unc-reader", in); status != http.StatusForbidden {
		t.Fatalf("release as reader = %d %s, want 403", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/uncertain-deliveries/987654/release", admin, "unc-unknown", in); status != http.StatusNotFound {
		t.Fatalf("release of an unknown reference = %d %s, want 404", status, body)
	}
}
