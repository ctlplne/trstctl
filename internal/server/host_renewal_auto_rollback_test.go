// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A host-generated renewal learns its fingerprint after the CA signs the
// host's request. The receiver has to match that certificate to the job and to the
// previous verified delivery before asking the same host to restore its files.
func TestHostRenewalAutomaticRollbackAfterFailedVerification(t *testing.T) {
	for _, tc := range []struct {
		name                                   string
		optIn, prior, editTarget, wantRollback bool
	}{
		{name: "enabled", optIn: true, prior: true, wantRollback: true},
		{name: "disabled", prior: true},
		{name: "no_predecessor", optIn: true},
		{name: "target_edited_while_leased", optIn: true, prior: true, editTarget: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h := newRoleHarness(t, []string{mtls.AgentRoleHost}, agentJobKindEndpointRenew, "connector.rollback")
			agent := registeredRoleAgentID(t, h)
			const name = "rotation.example.test"
			owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, string(store.OwnerTeam), "Operations", "ops@example.test")
			if err != nil {
				t.Fatal(err)
			}
			identity, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{
				Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID,
			})
			if err != nil {
				t.Fatal(err)
			}
			config, err := json.Marshal(map[string]any{
				"executor": "agent", "cert_path": "/site/edge.crt", "key_path": "/site/edge.key",
				"verify_address": name + ":443", "verify_server_name": name,
				"required_agent_id": agent, "required_agent_role": mtls.AgentRoleHost,
				"auto_rollback_on_verify_failure": tc.optIn,
			})
			if err != nil {
				t.Fatal(err)
			}
			target, err := h.srv.orch.UpsertDeploymentTarget(ctx, h.tenant, store.DeploymentTarget{
				Name: "renewal-edge", Type: "nginx", Config: config, Enabled: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			intent := RelayDeployIntent{Connector: target.Type, Target: target.Name, TargetID: target.ID,
				IdentityID: identity.ID, TargetConfig: config, Revision: target.RevisionID, VerifyAddress: name + ":443", VerifyServerName: name,
				SubjectCommonName: name, SubjectDNSNames: []string{name}}
			deliver := func(key, outcome string) string {
				t.Helper()
				payload, err := json.Marshal(intent)
				if err != nil {
					t.Fatal(err)
				}
				if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
					_, err := h.srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{
						TenantID: h.tenant, Destination: agentJobKindEndpointRenew, IdempotencyKey: key,
						Payload: payload, RequiredAgentRole: mtls.AgentRoleHost, RequiredAgentID: agent,
					})
					return err
				}); err != nil {
					t.Fatal(err)
				}
				job := claimOneRenewal(t, ctx, h)
				f := hostRotationResultFixture{h: h, job: job, fingerprint: signHostRotationFixtureJob(t, h, job)}
				if tc.editTarget && outcome == transport.JobOutcomeVerifyFailed {
					var updated map[string]any
					if err := json.Unmarshal(config, &updated); err != nil {
						t.Fatal(err)
					}
					updated["cert_path"] = "/site/another.crt"
					target.Config, err = json.Marshal(updated)
					if err != nil {
						t.Fatal(err)
					}
					changed, err := h.srv.orch.UpsertDeploymentTarget(ctx, h.tenant, target)
					if err != nil || changed.RevisionID == intent.Revision {
						t.Fatalf("target change did not produce a new revision: %v", err)
					}
				}
				if r, err := h.client.ReportJobResult(ctx, f.report(t, outcome)); err != nil || !r.Accepted {
					t.Fatalf("signed %s: %v %v", outcome, r, err)
				}
				return f.fingerprint
			}
			var previous string
			if tc.prior {
				previous = deliver("original", transport.JobOutcomeVerified)
				cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, previous)
				if err != nil {
					t.Fatal(err)
				}
				intent.PredecessorCertificateID = cert.ID
			}
			successor := deliver("replacement", transport.JobOutcomeVerifyFailed)
			evidence, found, err := h.store.SettledHostDeployEvidence(ctx, h.tenant, target.ID)
			if err != nil || !found || evidence.AgentID != agent || evidence.IdentityID != identity.ID ||
				evidence.Fingerprint != successor || evidence.PredecessorFingerprint != previous {
				t.Fatalf("renewal evidence %+v found=%t err=%v", evidence, found, err)
			}
			jobs, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"connector.rollback"}, Limit: 2})
			if err != nil {
				t.Fatal(err)
			}
			if !tc.wantRollback {
				if len(jobs.Jobs) != 0 {
					t.Fatal("unrequested or unprovable restore")
				}
				return
			}
			if len(jobs.Jobs) != 1 {
				t.Fatalf("got %d automatic rollback jobs after failed host renewal, want exactly one", len(jobs.Jobs))
			}
			var restore relay.RollbackIntent
			if err := json.Unmarshal(jobs.Jobs[0].Payload, &restore); err != nil {
				t.Fatal(err)
			}
			if restore.TargetID != target.ID || restore.IdentityID != identity.ID || restore.SuccessorFingerprint != successor ||
				restore.PredecessorFingerprint != previous || restore.RequiredAgentID != agent {
				t.Fatal("restore was not bound to this host, identity, target and certificate pair")
			}
		})
	}
}
