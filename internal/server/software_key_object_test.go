// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A certificate keeps the object it was bound to when its destination is changed.
// A permission for the object that the destination names now does not reach it.
func TestThePermissionOfOneObjectDoesNotOpenAnother(t *testing.T) {
	f := newF5Lab(t, nil, f5Active)
	svc, ok := f.h.srv.agentServiceForTest()
	if !ok {
		t.Fatal("no agent service")
	}
	operator := events.ContextWithActor(t.Context(), events.Actor{Subject: "alex"})
	config := func(object string) json.RawMessage {
		return json.RawMessage(`{"endpoint":"https://netscaler.example.com","username":"trstctl","password_ref":"secret://connectors/ns","object":"` + object + `","required_agent_id":"` + agentRowID(f.h.tenant, f.h.agent) + `"}`)
	}
	destination, err := f.h.srv.orch.UpsertDeploymentTarget(operator, f.h.tenant, store.DeploymentTarget{Name: "adc", Type: "netscaler", Config: config("payroll-certkey"), Enabled: true, EnabledSet: true})
	if err != nil {
		t.Fatal(err)
	}
	// A certificate is bound to the destination, and later the destination names another object.
	owner, err := f.h.srv.orch.CreateOwner(operator, f.h.tenant, string(store.OwnerTeam), "Payroll", "payroll@example.test")
	if err != nil {
		t.Fatal(err)
	}
	ident, err := f.h.srv.orch.CreateIdentity(operator, f.h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "payroll.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.srv.orch.BindIdentityDeploymentTarget(operator, f.h.tenant, ident.ID, destination); err != nil {
		t.Fatal(err)
	}
	if destination, err = f.h.srv.orch.UpsertDeploymentTarget(operator, f.h.tenant, store.DeploymentTarget{ID: destination.ID, Name: "adc", Type: "netscaler", Config: config("lab-certkey"), Enabled: true, EnabledSet: true}); err != nil {
		t.Fatal(err)
	}
	if ident, err = f.h.store.GetIdentity(t.Context(), f.h.tenant, ident.ID); err != nil {
		t.Fatal(err)
	}
	// This is where a renewal and a deployment read the object from.
	_, bound := deploymentRoutingAttrs(ident.Attributes)
	t.Logf("after the destination names %q, the work of the certificate still names %q", orchestrator.DeploymentRoute(destination), bound)
	if err := f.h.store.WithTenant(t.Context(), f.h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE deployment_targets SET software_key_allowed_by = 'alex', software_key_approved_by = 'sam', software_key_reason = 'the lab certkey',
			software_key_allowed_at = now(), software_key_address_sha256 = $3 WHERE tenant_id = $1 AND id = $2`, f.h.tenant, destination.ID, store.TargetKeyAddress(destination))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(RelayDeployIntent{Connector: "netscaler", Target: bound, TargetID: destination.ID, Revision: destination.RevisionID, TargetConfig: destination.Config})
	if err != nil {
		t.Fatal(err)
	}
	out, err := svc.withSoftwareKeyPermission(t.Context(), store.AgentJob{TenantID: f.h.tenant, Destination: "connector.deploy", Payload: payload}, payload)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Target  string `json:"target"`
		Allowed bool   `json:"software_key_allowed"`
		Object  string `json:"software_key_object"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	t.Logf("approved for the object %q; the job changes %q; software key allowed: %t", orchestrator.DeploymentRoute(destination), got.Target, got.Allowed)
	if got.Allowed && got.Target != orchestrator.DeploymentRoute(destination) {
		t.Errorf("the permission for %q lets the job put a software key on %q", orchestrator.DeploymentRoute(destination), got.Target)
	}
	if got.Object != orchestrator.DeploymentRoute(destination) {
		t.Errorf("the job does not say which object the permission is for: %q", got.Object)
	}
	// A delivery that the control plane makes itself gets none either, and its
	// refusal names both objects.
	dispatch, err := f.h.srv.issuanceDispatch()
	if err != nil {
		t.Fatal(err)
	}
	delivery := connector.DeployPayload{TenantID: f.h.tenant, TargetID: destination.ID, Connector: "netscaler", Target: bound}
	if err := dispatch.controlPlaneDeliveryKey(t.Context(), &delivery); err != nil || delivery.SoftwareKeyAllowed || delivery.SoftwareKeyObject != "lab-certkey" {
		t.Errorf("control plane delivery = %t %q, %v", delivery.SoftwareKeyAllowed, delivery.SoftwareKeyObject, err)
	}
	// Only the matching object AND the matching device may use the
	// permission. A diagnostic object name cannot stand in for either.
	for _, tc := range []struct {
		name, object string
		config       json.RawMessage
		allowed      bool
	}{
		{"approved object without settings", "lab-certkey", nil, false},
		{"same device, different object", bound, destination.Config, false},
		{"approved device and object", "lab-certkey", destination.Config, true},
	} {
		p := connector.DeployPayload{TenantID: f.h.tenant, TargetID: destination.ID, Connector: "netscaler",
			Target: tc.object, TargetConfig: tc.config, SoftwareKeyAllowed: true, SoftwareKeyObject: "stale"}
		if err := dispatch.controlPlaneDeliveryKey(t.Context(), &p); err != nil || p.SoftwareKeyAllowed != tc.allowed || p.SoftwareKeyObject == "stale" {
			t.Errorf("%s: allowed=%t, object=%q, err=%v", tc.name, p.SoftwareKeyAllowed, p.SoftwareKeyObject, err)
		}
	}
}
