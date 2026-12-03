// SPDX-License-Identifier: BUSL-1.1

package operator

import (
	"context"
	"net/http/httptest"
	"testing"
)

// TestN0212FailingSecretSyncDoesNotStarveLaterSyncs pins that a failing
// TrstctlSecretSync records its error and the pass still reconciles the
// resources that sort after it.
func TestN0212FailingSecretSyncDoesNotStarveLaterSyncs(t *testing.T) {
	f := newFakeCluster()
	bad := secretSyncObjectFixture("aaa-bad")
	bad["spec"].(map[string]any)["target"] = map[string]any{"name": "aaa-target", "type": "Opaque"}
	bad["spec"].(map[string]any)["data"] = []any{
		map[string]any{"key": "password", "remoteRef": map[string]any{"name": "missing/ref"}},
	}
	f.secretSyncs = []map[string]any{bad, secretSyncObjectFixture("payments-db")}
	f.deployments["payments-api"] = liveReloadDeployment("payments-api")
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	r := reconcilerForCluster(srv)
	r.secretResolver = mapSecretResolver{"sync/source": []byte("v1"), "sync/api-key": []byte("k1")}
	actions, err := r.ReconcileSecretSyncNamespace(context.Background(), "trstctl-system")
	if err == nil {
		t.Fatal("the failing resource's error was swallowed")
	}
	if actions["payments-db"] != ActionCreate {
		t.Fatalf("later resource action = %q, want %q (starved by the failing one)", actions["payments-db"], ActionCreate)
	}
}
