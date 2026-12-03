// SPDX-License-Identifier: BUSL-1.1

package operator

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestN0211OmittedImageUsesTheOperatorApprovedDigest pins that a control
// plane that omits spec.image deploys the operator's digest-pinned image, and
// that a tag-only default is refused.
func TestN0211OmittedImageUsesTheOperatorApprovedDigest(t *testing.T) {
	f := newFakeCluster()
	f.tcps = []map[string]any{tcpObject("prod", 1, "")}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	r := reconcilerForCluster(srv)
	pinned := "ghcr.io/ctlplne/trstctl@sha256:" + strings.Repeat("b", 64)
	if err := r.ConfigureControlPlaneImage("ghcr.io/ctlplne/trstctl:latest"); err == nil {
		t.Fatal("a tag-only default image was accepted")
	}
	if err := r.ConfigureControlPlaneImage(pinned); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReconcileNamespace(context.Background(), "trstctl-system"); err != nil {
		t.Fatal(err)
	}
	if len(f.created) != 1 {
		t.Fatalf("created Deployments = %d, want 1", len(f.created))
	}
	if got := deploymentImage(t, f.created[0]); got != pinned {
		t.Fatalf("created Deployment image = %q, want %q", got, pinned)
	}
}
