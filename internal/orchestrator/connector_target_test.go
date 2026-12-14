// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestBindIdentityDeploymentTargetProjectsRoutingAttributes(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))

	owner, err := orch.CreateOwner(ctx, tenantA, "workload", "journey-owner", "")
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	identity, err := orch.CreateIdentity(ctx, tenantA, store.Identity{
		Kind: store.KindX509Certificate, Name: "journey.example.test", OwnerID: owner.ID,
		Attributes: json.RawMessage(`{"environment":"prod"}`),
	})
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	target, err := orch.UpsertDeploymentTarget(ctx, tenantA, store.DeploymentTarget{
		Name: "edge/prod/payments", Type: "nginx", Config: json.RawMessage(`{"endpoint":"https://management.example.test","credential_ref":"secret://connectors/nginx"}`),
	})
	if err != nil {
		t.Fatalf("UpsertDeploymentTarget: %v", err)
	}
	bound, err := orch.BindIdentityDeploymentTarget(ctx, tenantA, identity.ID, target)
	if err != nil {
		t.Fatalf("BindIdentityDeploymentTarget: %v", err)
	}

	var attrs map[string]string
	if err := json.Unmarshal(bound.Attributes, &attrs); err != nil {
		t.Fatalf("decode attributes: %v (%s)", err, bound.Attributes)
	}
	for key, want := range map[string]string{
		"environment":          "prod",
		"connector":            "nginx",
		"deployment_connector": "nginx",
		"target":               "edge/prod/payments",
		"deployment_target":    "edge/prod/payments",
		"deployment_target_id": target.ID,
	} {
		if attrs[key] != want {
			t.Fatalf("attrs[%s] = %q, want %q in %s", key, attrs[key], want, bound.Attributes)
		}
	}
	if route := attrs["deployment_route"]; route != "" {
		t.Fatalf("management endpoint leaked into deployment_route: %q in %s", route, bound.Attributes)
	}
	if err := orch.Transition(ctx, tenantA, identity.ID, orchestrator.StateIssued, "issue after connector target binding"); err != nil {
		t.Fatalf("Transition issued after binding: %v", err)
	}
}

// Exercise both orders of a lifecycle producer racing with target removal.
// Reconciliation must not dispatch a withdrawn intent or recover a rejected one.
func TestTargetRemovalOrdersLifecycleDeployment(t *testing.T) {
	for _, before := range []bool{false, true} {
		name := "delete-first"
		if before {
			name = "deploy-first"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			db, log := newStore(t), openLog(t)
			const identityID = "44444444-4444-4444-8444-44444444a079"
			seedLifecycleIdentity(t, db, tenantA, identityID, orchestrator.StateIssued)
			ob := orchestrator.NewOutbox(db)
			orch := orchestrator.NewOrchestrator(log, db, ob)
			target, err := orch.UpsertDeploymentTarget(ctx, tenantA, store.DeploymentTarget{Name: "retiring", Type: "nginx", Config: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			payload, err := json.Marshal(map[string]string{"target_id": target.ID, "target_revision": target.RevisionID, "connector": target.Type, "identity_id": identityID})
			if err != nil {
				t.Fatal(err)
			}
			deploy := func() error {
				return orch.TransitionWithSideEffectPayload(ctx, tenantA, identityID, orchestrator.StateDeployed, "deploy to registered target", payload)
			}
			var original int64
			if before {
				if err := deploy(); err != nil {
					t.Fatal(err)
				}
				jobs, err := ob.Pending(ctx, tenantA)
				if err != nil || len(jobs) != 1 || jobs[0].Destination != "connector.deploy" || jobs[0].Status != "pending" {
					t.Fatalf("before removal expected one deploy, got %d err=%v", len(jobs), err)
				}
				original = jobs[0].ID
			}
			if err := orch.DeleteDeploymentTarget(ctx, tenantA, target.ID); err != nil {
				t.Fatal(err)
			}
			if !before {
				if err := deploy(); !store.IsNotFound(err) {
					t.Fatalf("deployment after removal: %v, want target not found", err)
				}
			}
			var deployments int
			if err := log.Replay(ctx, 1, func(ev events.Event) error {
				if ev.TenantID == tenantA && ev.Type == "identity.deployed" {
					deployments++
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			want := 0
			if before {
				want = 1
			}
			if deployments != want {
				t.Fatalf("durable deployment events=%d, want %d", deployments, want)
			}
			restarted := orchestrator.NewOrchestrator(log, db, ob)
			if _, err := restarted.ReconcileOutbox(ctx, log); err != nil {
				t.Fatal(err)
			}
			if before {
				row, err := ob.Get(ctx, tenantA, original)
				if err != nil || row.Status != store.OutboxStatusCancelled || row.Attempts != 0 {
					t.Fatalf("original job after replay: status=%s attempts=%d error=%v", row.Status, row.Attempts, err)
				}
				receipt, err := db.GetConnectorDeliveryReceiptForOutbox(ctx, tenantA, original)
				if err != nil || receipt.Status != "cancelled" || receipt.IdentityID == nil || *receipt.IdentityID != identityID {
					t.Fatalf("lost cancellation after replay: status=%s error=%v", receipt.Status, err)
				}
			}
			called := false
			attempted, err := ob.DispatchOneScoped(ctx, orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { called = true; return nil }), orchestrator.DestinationScope{IncludePrefixes: []string{"connector.deploy"}})
			if attempted || called || err != nil {
				t.Fatalf("deployment dispatch after deletion: attempted=%v called=%v error=%v", attempted, called, err)
			}
			if jobs, err := ob.Pending(ctx, tenantA); err != nil || len(jobs) != 0 {
				t.Fatalf("after reconciliation found %d pending jobs: %v", len(jobs), err)
			}
		})
	}
}
