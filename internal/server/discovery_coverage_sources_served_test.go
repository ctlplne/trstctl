// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// Two regions can observe the same class. A working source in one region
// must not hide a failed refresh in another. The provider outcomes here
// enter through the orchestrator and its normal event projections.
func TestServedCoverageKeepsEachSourceVisible(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read")
	source := func(name string) string {
		t.Helper()
		s, err := h.srv.orch.UpsertDiscoverySource(ctx, h.tenant, store.DiscoverySource{Name: name, Kind: "cloud_kms_key", Config: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	record := func(id, status string) time.Time {
		t.Helper()
		run, err := h.srv.orch.QueueDiscoveryRun(ctx, h.tenant, store.DiscoveryRun{SourceID: id, RequestedBy: "region-inventory"})
		if err != nil {
			t.Fatal(err)
		}
		if err = h.srv.orch.StartDiscoveryRun(ctx, h.tenant, run.ID); err != nil {
			t.Fatal(err)
		}
		result := store.DiscoveryRun{ID: run.ID, Status: status, Targets: 1}
		if status == "failed" {
			result.Failed = 1
			result.Error = "private-provider-message"
		}
		if err = h.srv.orch.CompleteDiscoveryRun(ctx, h.tenant, result); err != nil {
			t.Fatal(err)
		}
		saved, err := h.store.GetDiscoveryRun(ctx, h.tenant, run.ID)
		if err != nil || saved.CompletedAt == nil {
			t.Fatalf("missing run completion: %v", err)
		}
		return saved.CompletedAt.UTC()
	}
	read := func(token, filter string) api.DiscoveryCoverageResponse {
		t.Helper()
		code, b := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/coverage?"+filter, token, nil)
		var reply api.DiscoveryCoverageResponse
		if code != http.StatusOK || json.Unmarshal(b, &reply) != nil || strings.Contains(string(b), "private-provider-message") {
			t.Fatalf("coverage HTTP %d with invalid or private details", code)
		}
		return reply
	}
	const byClass = "class=cloud-kms-key"
	west, east := source("kms-west"), source("kms-east")
	record(east, "succeeded")
	last := record(west, "succeeded")
	record(west, "failed")
	source("kms-north")
	for _, filter := range []string{byClass, "source_kind=cloud_kms_key"} {
		reply := read(tok, filter)
		if len(reply.Classes) != 1 || reply.Observed != 1 || len(reply.Classes[0].ObservedBy) != 1 || reply.Classes[0].ObservedBy[0] != "kms-east" {
			t.Fatalf("wrong class attribution: %+v", reply.Classes)
		}
		gaps := map[string]api.DiscoveryUnknown{}
		for _, u := range reply.Unknowns {
			if strings.HasPrefix(u.Subject, "kms-") {
				if gaps[u.Subject].Kind != "" || u.Action == "" {
					t.Fatalf("repeated or unactionable source: %+v", u)
				}
				gaps[u.Subject] = u
			}
		}
		if len(gaps) != 2 || gaps["kms-west"].Kind != "source_failed" || !strings.Contains(gaps["kms-west"].Detail, last.Format(time.RFC3339)) || gaps["kms-north"].Kind != "source_never_run" {
			t.Fatalf("one healthy region hid a failed or unobserved region: class=%+v gaps=%+v", reply.Classes[0], gaps)
		}
	}
	other := uuid.NewString()
	registerServedTenantID(t, h, other, "Separate coverage tenant")
	otherTok := seedScopedToken(t, h.store, other, "discovery:read")
	for _, rep := range []api.DiscoveryCoverageResponse{read(tok, "source_kind=manual"), read(tok, "class=ssh-host-key"), read(otherTok, byClass)} {
		for _, u := range rep.Unknowns {
			if strings.HasPrefix(u.Subject, "kms-") {
				t.Fatalf("out-of-scope source %+v", u)
			}
		}
	}
	record(west, "succeeded")
	recovered := read(tok, byClass)
	if len(recovered.Classes) != 1 || len(recovered.Classes[0].ObservedBy) != 2 {
		t.Fatal("recovered source missing")
	}
	for _, u := range recovered.Unknowns {
		if u.Subject == "kms-west" {
			t.Fatal("failure persisted after a successful run")
		}
	}
}
