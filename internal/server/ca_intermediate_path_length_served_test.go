// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// Blind trial 7: an intermediate ceremony under a root with max_path_len 0
// collected its approvals and then failed at execution, destroying the
// ceremony's key. The path-length constraint is checked when the ceremony is
// previewed and opened, before anyone approves or any key is made.
func TestServedIntermediateUnderAnExhaustedRootIsRefusedBeforeApprovals(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	scopes := []string{"issuers:write", "issuers:read", "certs:issue"}
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "path-operator", scopes)
	approver := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "path-approver", scopes)
	rootSpec := map[string]any{
		"common_name": "leaf-only root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"path.example.test"}, "extended_key_usages": []string{"serverAuth"},
		"signature_algorithm": "ecdsa-p256",
	}
	ceremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "path-root-ceremony")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "path-root-approval")
	root := createRootCA(t, h, operator, ceremony.ID, rootSpec, "path-root-create")

	intermediate := map[string]any{
		"common_name": "would-be intermediate", "max_path_len": 0, "ttl_seconds": int64((90 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"path.example.test"}, "extended_key_usages": []string{"serverAuth"},
		"signature_algorithm": "ecdsa-p256",
	}
	body := map[string]any{"operation": "create_intermediate", "parent_id": root.ID, "threshold": 1, "spec": intermediate}
	for _, path := range []string{"/api/v1/ca/ceremonies/preview", "/api/v1/ca/ceremonies"} {
		code, raw := doBearer(t, h.ts, http.MethodPost, path, operator, "path-intermediate-"+strings.TrimPrefix(path, "/api/v1/ca/"), body)
		if code/100 == 2 || !strings.Contains(string(raw), "max_path_len 0") {
			t.Fatalf("%s for an intermediate under an exhausted root = %d %s; want a refusal naming max_path_len", path, code, raw)
		}
	}
}
