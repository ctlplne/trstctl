// SPDX-License-Identifier: BUSL-1.1

package reconcile_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/reconcile"
)

// TestN0229HostileVaultDirectoryFanOutIsBudgeted pins that a server answering
// every LIST with only directory names ends the observation after a bounded
// number of requests.
func TestN0229HostileVaultDirectoryFanOutIsBudgeted(t *testing.T) {
	var lists atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if lists.Add(1) > 20000 {
			http.Error(w, "runaway", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// Two sub-directories per level for 14 levels: 2^14 LISTs, far past
		// the depth cap's reach but well inside what a hostile tree can ask.
		if strings.Count(r.URL.Path, "/") >= 4+14 {
			_, _ = w.Write([]byte(`{"data":{"keys":[]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"keys":["a/","b/"]}}`))
	}))
	defer ts.Close()
	tokenFile := filepath.Join(t.TempDir(), "vault-token")
	if err := os.WriteFile(tokenFile, []byte("lab-double-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rt, err := reconcile.NewRuntime(reconcile.RuntimeConfig{VaultSources: []reconcile.VaultSourceConfig{{
		AuthorityID: "vault-hostile", Address: ts.URL, TokenFile: tokenFile, KVMounts: []string{"secret"}, AllowInsecureLoopback: true,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Reducers.Observe(context.Background(), "vault-hostile", "11111111-1111-1111-1111-111111111111"); err == nil {
		t.Fatal("observation of an unbounded directory tree succeeded")
	}
	if got := lists.Load(); got > 5000 {
		t.Fatalf("observation issued %d requests; want a bounded count", got)
	}
}
