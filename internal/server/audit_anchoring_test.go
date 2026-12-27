// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/editionseam"
)

// The served status route answers a core build with "unlicensed" and the
// tenant's (empty) series, and a licensed build without a served TSA with the
// reason it is off.
func TestServedAuditAnchoringStatus(t *testing.T) {
	ts, token, _ := newAuditExportHarness(t)
	code, body := doBearer(t, ts, http.MethodGet, "/api/v1/audit/anchors", token, "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/audit/anchors = %d: %s", code, body)
	}
	var status api.AuditAnchoringStatus
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatal(err)
	}
	if status.State != "unlicensed" || status.AnchorCount != 0 || len(status.Anchors) != 0 || !strings.Contains(status.Verification, "--anchor-cadence") {
		t.Fatalf("core anchoring status = %+v", status)
	}
	for _, instruction := range []string{"trstctl-cli audit verify --artifact", "--audit-jwks", "--tsa-root", "--anchor-cadence"} {
		if !strings.Contains(status.Verification, instruction) {
			t.Errorf("anchoring guidance lacks %q in %q", instruction, status.Verification)
		}
	}
	if code, _ := doBearer(t, ts, http.MethodGet, "/api/v1/audit/anchors?limit=0", token, "", nil); code != http.StatusBadRequest {
		t.Fatalf("limit=0 = %d", code)
	}

	ctx := context.Background()
	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	var gotDeps editionseam.AuditComplianceDeps
	srv, err := Build(ctx, Deps{Store: st, Log: log, AuditAnchorInterval: time.Hour,
		AuditComplianceFactory: func(d editionseam.AuditComplianceDeps) editionseam.AuditComplianceRuntime {
			gotDeps = d
			return editionseam.AuditComplianceRuntime{}
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	if gotDeps.AnchorInterval != 0 || gotDeps.Tenants == nil {
		t.Fatalf("licensed deps without a served TSA = interval %v, tenants %v", gotDeps.AnchorInterval, gotDeps.Tenants)
	}
	if got := srv.auditAnchoringStatus(); got.State != "off" || !strings.Contains(got.Detail, "protocols.tsa") {
		t.Fatalf("licensed status without a TSA = %+v", got)
	}
}

// A147: without a cadence or a served timestamp authority the status says why
// anchoring is off, and a build without the anchoring says it is unlicensed.
func TestAuditAnchorCadenceSaysWhyItIsOff(t *testing.T) {
	for name, tc := range map[string]struct {
		deps Deps
		why  string
	}{
		"zero cadence": {Deps{AuditAnchorInterval: 0, Protocols: config.Protocols{TSA: config.ProtocolToggle{Enabled: true}}}, "audit.anchor_interval is 0s"},
		"no TSA":       {Deps{AuditAnchorInterval: time.Hour}, "protocols.tsa is not enabled"},
	} {
		if interval, reason := auditAnchorCadence(tc.deps); interval != 0 || !strings.Contains(reason, tc.why) {
			t.Fatalf("%s: interval %v, reason %q", name, interval, reason)
		}
	}
	if interval, _ := auditAnchorCadence(Deps{AuditAnchorInterval: time.Hour, Protocols: config.Protocols{TSA: config.ProtocolToggle{Enabled: true}}}); interval != time.Hour {
		t.Fatalf("a served TSA and a cadence give interval %v", interval)
	}
	if got := (&Server{}).auditAnchoringStatus(); got.State != "unlicensed" {
		t.Fatalf("core build status = %+v", got)
	}
}
