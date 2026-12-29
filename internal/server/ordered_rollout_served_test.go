// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// rolloutLab is a served host whose certificate is renewed through an order.
type rolloutLab struct {
	*healingHost
	firewall store.DeploymentTarget
	rollout  string
	// order is the request that saved the rollout.
	order map[string]any
}

func newRolloutLab(t *testing.T, name string, withFirewall bool) *rolloutLab {
	t.Helper()
	return newRolloutLabWithOverlap(t, name, withFirewall, 0)
}

func newRolloutLabWithOverlap(t *testing.T, name string, withFirewall bool, overlapHours int) *rolloutLab {
	t.Helper()
	return newRolloutLabWith(t, name, withFirewall, overlapHours, nil)
}

// newRolloutLabWith builds the lab with more of the control plane set, and saves the
// order as decide sends it, where another person has to approve it.
func newRolloutLabWith(t *testing.T, name string, withFirewall bool, overlapHours int,
	decide func(*servedHarness, func() (int, []byte)) (int, []byte), options ...func(*Deps),
) *rolloutLab {
	t.Helper()
	auditKey, err := jose.GenerateRSASigningKey("audit-export")
	if err != nil {
		t.Fatal(err)
	}
	options = append(options, func(d *Deps) { d.AuditSigningKey = auditKey })
	lab := &rolloutLab{healingHost: newHealingHost(t, name, "720h", nil, options...)}
	lab.issueFirst()
	ctx := t.Context()
	stages := []map[string]any{{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}}
	if withFirewall {
		// A destination that holds certificates beside each other. What it is made of
		// is the business of its own implementation; the order does not know.
		config, err := json.Marshal(map[string]any{"executor": "agent", "cert_path": filepath.Join(lab.root, "fw.crt"),
			"key_path": filepath.Join(lab.root, "fw.key"), "required_agent_id": agentRowID(lab.tenant, lab.agent),
			"required_agent_role": mtls.AgentRoleHost})
		if err != nil {
			t.Fatal(err)
		}
		lab.firewall, err = lab.srv.orch.UpsertDeploymentTarget(ctx, lab.tenant, store.DeploymentTarget{Name: "fw/edge", Type: "nginx", Config: config, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		stages = append([]map[string]any{{"mode": "beside", "destinations": []map[string]any{{"target_id": lab.firewall.ID, "copy_key": true}}}}, stages...)
	}
	request := map[string]any{"name": "shop behind the firewall", "identity_id": lab.identityID, "stages": stages, "overlap_hours": overlapHours}
	if decide != nil {
		request["reason"] = "the firewall inspects this server"
	}
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollouts/preview", lab.token, "preview-"+name, request)
	if code != http.StatusOK || !strings.Contains(string(body), "private key is made at") {
		t.Fatalf("preview = %d %s", code, body)
	}
	create := func() (int, []byte) {
		return secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollouts", lab.token, "create-"+name, request)
	}
	if decide == nil {
		code, body = create()
	} else {
		code, body = decide(lab.servedHarness, create)
	}
	if code != http.StatusCreated {
		t.Fatalf("create = %d %s", code, body)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}
	lab.rollout, lab.order = created.ID, request
	return lab
}

func (l *rolloutLab) sweep() {
	l.t.Helper()
	if err := l.srv.RunOrderedRolloutsOnce(l.t.Context()); err != nil {
		l.t.Fatalf("sweep: %v", err)
	}
}

func (l *rolloutLab) run() orderedrollout.Run {
	l.t.Helper()
	rows, err := l.store.ListOrderedRolloutRuns(l.t.Context(), l.tenant, l.rollout, false, 1)
	if err != nil || len(rows) != 1 {
		l.t.Fatalf("runs = %d, %v", len(rows), err)
	}
	var run orderedrollout.Run
	if err := json.Unmarshal(rows[0].State, &run); err != nil {
		l.t.Fatal(err)
	}
	return run
}

// start renews the certificate and waits for the run that takes the renewal.
func (l *rolloutLab) start(label string) {
	l.t.Helper()
	code, body := secretsReqKey(l.t, l.servedHarness, http.MethodPost, "/api/v1/ordered-rollouts/"+l.rollout+"/runs", l.token,
		"start-"+label, map[string]any{"reason": label})
	if code != http.StatusAccepted && code != http.StatusOK {
		l.t.Fatalf("start = %d %s", code, body)
	}
	for range 600 {
		if _, err := l.srv.outbox.DispatchOneScoped(l.t.Context(), l.srv.obHandler, rolloutRenewScope()); err != nil {
			l.t.Fatal(err)
		}
		rows, err := l.store.ListOrderedRolloutRuns(l.t.Context(), l.tenant, l.rollout, true, 1)
		if err != nil {
			l.t.Fatal(err)
		}
		if len(rows) == 1 {
			return
		}
		pauseBriefly()
	}
	l.t.Fatalf("no run started; identity %s", l.status())
}

// answer claims the queued rollout jobs as the agent and answers each with what
// say returns, over the served channel and with a signed receipt.
func (l *rolloutLab) answer(say func(kind string, payload []byte) orderedrollout.Report) []string {
	l.t.Helper()
	claimed, err := l.client.ClaimJobs(l.t.Context(), &transport.ClaimJobsRequest{
		Kinds: []string{orderedrollout.JobOffer, orderedrollout.JobStep, orderedrollout.JobObserve}, Limit: 16, LeaseSeconds: 60})
	if err != nil {
		l.t.Fatal(err)
	}
	var done []string
	for _, job := range claimed.Jobs {
		var queued struct {
			Ref    orderedrollout.JobRef `json:"ref"`
			Forget bool                  `json:"forget"`
		}
		if err := json.Unmarshal(job.Payload, &queued); err != nil {
			l.t.Fatal(err)
		}
		report := say(job.Kind, job.Payload)
		report.Ref = queued.Ref
		detail, err := json.Marshal(report)
		if err != nil {
			l.t.Fatal(err)
		}
		resp, err := l.client.ReportJobResult(l.t.Context(), l.report(l.t, job.JobID, job.Attempt, transport.JobOutcomeExecuted, string(detail), ""))
		if err != nil || !resp.Accepted {
			l.t.Fatalf("report of %s %s = %v, %v", job.Kind, queued.Ref.Phase, resp, err)
		}
		name := job.Kind + " " + string(queued.Ref.Phase) + " " + l.short(queued.Ref.DestinationID)
		if queued.Forget {
			name = "forget " + l.short(queued.Ref.DestinationID)
		}
		done = append(done, name)
	}
	slices.Sort(done)
	return done
}

func (l *rolloutLab) short(targetID string) string {
	switch targetID {
	case l.target.ID:
		return "web"
	case l.firewall.ID:
		return "fw"
	}
	return ""
}

// agree answers every job as a destination would whose phase succeeded.
func (l *rolloutLab) agree(kind string, payload []byte) orderedrollout.Report {
	switch kind {
	case orderedrollout.JobOffer:
		return orderedrollout.Report{Offer: json.RawMessage(`{"one_time":"public"}`)}
	case orderedrollout.JobObserve:
		return orderedrollout.Report{Probe: &orderedrollout.Probe{Fingerprint: l.served()}}
	}
	var step orderedrollout.StepPayload
	if err := json.Unmarshal(payload, &step); err != nil {
		l.t.Fatal(err)
	}
	return orderedrollout.Report{Answer: &orderedrollout.Answer{Units: []orderedrollout.Unit{{ID: step.Target.TargetID,
		Name: step.Target.TargetName, Kind: "server", State: orderedrollout.UnitDone}}}}
}

// until sweeps and answers until the run is at a step or ended, and returns the
// jobs that were done in order.
func (l *rolloutLab) until(step orderedrollout.Step, say func(string, []byte) orderedrollout.Report) []string {
	l.t.Helper()
	var all []string
	for range 40 {
		l.sweep()
		run := l.run()
		if run.Step == step && (!step.Over() || run.Cleaned) || run.Status == orderedrollout.StatusStopped {
			return all
		}
		all = append(all, l.answer(say)...)
	}
	run := l.run()
	l.t.Fatalf("stuck at %s %s %q; done %v", run.Step, run.Status, run.Why, all)
	return nil
}

// The real host agent of today runs the whole order for one server: it keeps its
// key while the certificate is held, and installs at the switch.
func TestServedOrderedRolloutWithTheHostAgent(t *testing.T) {
	lab := newRolloutLab(t, "ordered-host.test", false)
	old := lab.served()
	jobs := lab.hostJobs()
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.agree)
	lab.sweep()
	if lab.hostJobs() != jobs+1 {
		t.Fatalf("host jobs = %d, want one renewal of the key home", lab.hostJobs()-jobs)
	}
	lab.pass("the certificate is held")
	run := lab.run()
	if run.New == nil {
		t.Fatalf("no certificate recorded: %s %q", run.Step, run.Why)
	}
	lab.sweep()
	lab.pass("the switch")
	if got := lab.served(); got == old || got != lab.run().New.Fingerprint {
		t.Fatalf("serving %s; old %s, new %s", got, old, lab.run().New.Fingerprint)
	}
	lab.until(orderedrollout.StepDone, lab.agree)
	if run = lab.run(); run.Step != orderedrollout.StepDone || lab.status() != "deployed" {
		t.Fatalf("%s %s %q, identity %s", run.Step, run.Status, run.Why, lab.status())
	}
}

// A simulated key home sends a sealed copy for the firewall: the whole order runs,
// and the sealed bytes are in no event and are deleted after use.
func TestServedOrderedRolloutKeepsTheOrderAndDropsTheSealedCopy(t *testing.T) {
	lab := newRolloutLab(t, "ordered-copy.test", true)
	const marker = "SEALEDBYTESMARKER0123456789"
	// No way of installing this certificate passes the order by.
	for _, destination := range []string{"connector.deploy", "connector.rollback", agentJobKindEndpointRenew} {
		err := lab.store.WithTenant(t.Context(), lab.tenant, func(tx pgx.Tx) error {
			_, err := lab.srv.outbox.EnqueueIfAbsent(t.Context(), tx, orchestrator.Entry{TenantID: lab.tenant, Destination: destination,
				IdempotencyKey: "beside-" + destination, Payload: []byte(`{"identity_id":"` + lab.identityID + `"}`)})
			return err
		})
		if !errors.Is(err, orchestrator.ErrOrderedRolloutOnly) {
			t.Fatalf("%s beside the rollout = %v", destination, err)
		}
	}
	lab.start("first")
	first := lab.until(orderedrollout.StepKey, lab.agree)
	lab.sweep()
	claimed, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim the renewal: %v, %v", claimed, err)
	}
	job := claimed.Jobs[0]
	var intent RelayDeployIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		t.Fatal(err)
	}
	if intent.Rollout == nil || len(intent.Rollout.Recipients) != 1 || intent.Rollout.Recipients[0].DestinationID != lab.firewall.ID {
		t.Fatalf("rollout block = %+v", intent.Rollout)
	}
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: intent.SubjectCommonName, DNSNames: intent.SubjectDNSNames}, signer)
	if err != nil {
		t.Fatal(err)
	}
	request := &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: csr,
		KeyCopies: []transport.SealedKeyCopy{{DestinationID: lab.firewall.ID, AgentID: intent.Rollout.Recipients[0].AgentID,
			Sealed: json.RawMessage(`{"sealed":"` + marker + `"}`)}}}
	if _, err := lab.client.SignJobCSR(t.Context(), request); !transport.RolloutHeld(err) {
		t.Fatalf("sign before the switch = %v, want held", err)
	}
	var sealedAdd bool
	order := lab.until(orderedrollout.StepSwitch, func(kind string, payload []byte) orderedrollout.Report {
		var step orderedrollout.StepPayload
		if kind == orderedrollout.JobStep && json.Unmarshal(payload, &step) == nil && step.Ref.Phase == orderedrollout.PhaseAdd {
			sealedAdd = strings.Contains(string(step.SealedKey), marker) && step.Request.New != nil && len(step.Request.New.ChainPEM) > 0
		}
		return lab.agree(kind, payload)
	})
	if !sealedAdd {
		t.Fatalf("the add step carried no sealed copy and chain; done %v", order)
	}
	lab.sweep()
	claimed, err = lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 || claimed.Jobs[0].JobID != job.JobID {
		t.Fatalf("the held job was not offered again: %v, %v; run %+v", claimed, err, lab.run().Jobs)
	}
	request.JobID, request.Attempt = claimed.Jobs[0].JobID, claimed.Jobs[0].Attempt
	signed, err := lab.client.SignJobCSR(t.Context(), request)
	if err != nil || signed.Fingerprint != lab.run().New.Fingerprint {
		t.Fatalf("sign at the switch = %+v, %v; want the recorded certificate", signed, err)
	}

	// Nothing that is kept for good holds the sealed bytes.
	found := 0
	if err := lab.servedHarness.log.Replay(t.Context(), 0, func(e events.Event) error {
		if bytes.Contains(e.Data, []byte(marker)) {
			t.Errorf("event %s holds the sealed bytes", e.Type)
		}
		if e.Type == projections.EventOrderedRolloutKeyCopy {
			found++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if found != 1 {
		t.Fatalf("%d records of a copy, want 1", found)
	}
	kept := 0
	if err := lab.store.WithTenant(t.Context(), lab.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT count(*) FROM ordered_rollout_sealed_copies WHERE tenant_id = $1`, lab.tenant).Scan(&kept)
	}); err != nil {
		t.Fatal(err)
	}
	if kept != 0 {
		t.Fatalf("%d sealed copies kept after the firewall confirmed them", kept)
	}

	// The key home gives up: the run stops, and taking it back restores the firewall.
	if _, err := lab.client.ReportJobResult(t.Context(), lab.report(t, request.JobID, request.Attempt, transport.JobOutcomeFailed, "the reload failed", "")); err != nil {
		t.Fatal(err)
	}
	lab.sweep()
	run := lab.run()
	if run.Status != orderedrollout.StatusStopped || run.Step != orderedrollout.StepSwitch {
		t.Fatalf("after a failed switch: %s %s %q", run.Step, run.Status, run.Why)
	}
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodGet, "/api/v1/ordered-rollout-runs/"+run.ID+"/record", lab.token, "", nil)
	var record struct {
		Record    json.RawMessage `json:"record"`
		Signature string          `json:"signature"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &record) != nil || record.Signature == "" {
		t.Fatalf("record = %d %s", code, body)
	}
	raw, err := lab.srv.audit.PublicVerificationJWKS()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jose.ParseJWKSet(raw)
	if err != nil {
		t.Fatal(err)
	}
	if signed, err := keys.VerifyArtifact(record.Signature, jose.ArtifactOrderedRolloutRecord); err != nil || !bytes.Contains(signed, []byte(run.ID)) {
		t.Fatalf("the record does not verify: %v", err)
	}
	code, body = secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/take-back", lab.token, "take-back", map[string]any{"reason": "the reload failed"})
	if code != http.StatusOK {
		t.Fatalf("take back = %d %s", code, body)
	}
	undone := append(lab.until(orderedrollout.StepUndone, lab.agree), lab.answer(lab.agree)...)
	if !slices.Contains(undone, "rollout.step undo fw") || !slices.Contains(undone, "forget web") || !slices.Contains(undone, "forget fw") {
		t.Fatalf("taking back did %v", undone)
	}
	lab.sweep()
	saved, err := lab.store.GetOrderedRollout(t.Context(), lab.tenant, lab.rollout)
	if err != nil || saved.HeldWhy == "" || lab.status() != "renewal_failed" {
		t.Fatalf("held %q, identity %s, %v", saved.HeldWhy, lab.status(), err)
	}
	if !slices.Contains(first, "rollout.offer offer fw") || slices.Index(first, "rollout.offer offer fw") < slices.Index(first, "rollout.step check web") {
		t.Fatalf("the key home is asked before a one-time key is: %v", first)
	}
}

// Two people who set up an order for the same certificate in the same moment get
// one order, and nothing stops the read model on a second one.
func TestServedOneCertificateHasOneOrderedRollout(t *testing.T) {
	lab := newRolloutLab(t, "ordered-once.test", false)
	ctx := t.Context()
	end := func(id, key string) (int, []byte) {
		return secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollouts/"+id+"/end", lab.token, key, map[string]any{"reason": "again"})
	}
	if code, body := end(lab.rollout, "end-first"); code != http.StatusOK {
		t.Fatalf("end = %d %s", code, body)
	}
	request := map[string]any{"name": "at once", "identity_id": lab.identityID, "overlap_hours": 0,
		"stages": []map[string]any{{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}}}
	codes := make([]int, 6)
	var together sync.WaitGroup
	for i := range codes {
		together.Go(func() {
			codes[i], _ = secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollouts", lab.token, fmt.Sprintf("at-once-%d", i), request)
		})
	}
	together.Wait()
	slices.Sort(codes)
	// The limiter may turn some of them away before that.
	if codes[0] != http.StatusCreated || codes[1] < http.StatusConflict || codes[len(codes)-1] >= http.StatusInternalServerError {
		t.Fatalf("answers = %v, want one 201 and the rest refused", codes)
	}
	saved := map[string]bool{}
	if err := lab.servedHarness.log.Replay(ctx, 0, func(e events.Event) error {
		var v projections.OrderedRolloutSaved
		if e.Type == projections.EventOrderedRolloutSaved && json.Unmarshal(e.Data, &v) == nil {
			saved[v.ID] = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(saved) != 2 { // the ended one and the new one
		t.Fatalf("%d orders are recorded, want 2", len(saved))
	}

	first, found, err := lab.store.OrderedRolloutForIdentity(ctx, lab.tenant, lab.identityID)
	if err != nil || !found {
		t.Fatalf("order of the certificate: %v, %v", found, err)
	}
	second := first
	second.ID = "a-second-order"
	now := time.Now().UTC()
	run := store.OrderedRolloutRun{ID: "run-1", RolloutID: first.ID, IdentityID: lab.identityID, Step: "check", Status: "running",
		Sequence: 1, Plan: first.Plan, State: json.RawMessage(`{}`), StartedAt: now, ChangedAt: now}
	other := run
	other.ID = "run-2"
	if err := lab.store.WithTenant(ctx, lab.tenant, func(tx pgx.Tx) error {
		return errors.Join(lab.store.ApplyOrderedRolloutSavedTx(ctx, tx, lab.tenant, second, 1<<40),
			lab.store.ApplyOrderedRolloutRunTx(ctx, tx, lab.tenant, run, nil, 1<<40+1),
			lab.store.ApplyOrderedRolloutRunTx(ctx, tx, lab.tenant, other, nil, 1<<40+2))
	}); err != nil {
		t.Fatalf("a second order or run in the record stops the read model: %v", err)
	}
	if _, err := lab.store.GetOrderedRollout(ctx, lab.tenant, second.ID); !store.IsNotFound(err) {
		t.Fatalf("the second order = %v, want not found", err)
	}
	if rows, err := lab.store.ListOrderedRolloutRuns(ctx, lab.tenant, first.ID, false, 10); err != nil || len(rows) != 1 || rows[0].ID != "run-1" {
		t.Fatalf("runs = %+v, %v; want the first alone", rows, err)
	}
}
