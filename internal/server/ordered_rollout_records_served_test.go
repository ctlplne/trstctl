// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

type heldDetail struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	ReplacedByID   string `json:"replaced_by_id"`
	CustodySummary string `json:"custody_summary"`
	Holders        []struct {
		DestinationID string    `json:"destination_id"`
		State         string    `json:"state"`
		Since         time.Time `json:"since"`
	} `json:"holders"`
	KeyCopies []struct {
		RunID         string `json:"run_id"`
		DestinationID string `json:"destination_id"`
		AgentID       string `json:"agent_id"`
	} `json:"key_copies"`
	RolloutRuns []struct {
		RunID string `json:"run_id"`
		As    string `json:"as"`
	} `json:"rollout_runs"`
}

// certificate reads the detail of the certificate with a fingerprint.
func (l *rolloutLab) certificate(fingerprint string) heldDetail {
	l.t.Helper()
	code, body := secretsReqKey(l.t, l.servedHarness, http.MethodGet, "/api/v1/certificates/by-fingerprint?sha256="+fingerprint, l.reader(), "", nil)
	var out heldDetail
	if code != http.StatusOK || json.Unmarshal(body, &out) != nil {
		l.t.Fatalf("certificate = %d %s", code, body)
	}
	return out
}

func (l *rolloutLab) reader() string {
	return seedScopedToken(l.t, l.store, l.tenant, "certs:read", "connectors:read")
}

func (d heldDetail) at(destination string) string {
	for _, h := range d.Holders {
		if h.DestinationID == destination {
			return h.State
		}
	}
	return ""
}

// seeing answers as agree does, and says what each unit holds after the phase.
func (l *rolloutLab) seeing(old, next string) func(string, []byte) orderedrollout.Report {
	return func(kind string, payload []byte) orderedrollout.Report {
		report := l.agree(kind, payload)
		var step orderedrollout.StepPayload
		if kind != orderedrollout.JobStep || json.Unmarshal(payload, &step) != nil {
			return report
		}
		active := []string{old}
		beside := step.Target.TargetID == l.firewall.ID
		switch step.Ref.Phase {
		case orderedrollout.PhaseAdd:
			active = []string{old, next}
		case orderedrollout.PhaseSwitch, orderedrollout.PhaseObserve:
			if active = []string{next}; beside {
				active = []string{old, next}
			}
		case orderedrollout.PhaseRemove:
			active = []string{next}
		}
		report.Answer.Units[0].Active = active
		return report
	}
}

// signHeld is the key home of a run with a firewall: it asks for the certificate with
// one sealed copy, and is told that the certificate is held.
func (l *rolloutLab) signHeld(sealed string) *transport.SignJobCSRRequest {
	l.t.Helper()
	l.sweep()
	claimed, err := l.client.ClaimJobs(l.t.Context(), &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		l.t.Fatalf("claim the renewal: %v, %v", claimed, err)
	}
	var intent RelayDeployIntent
	if err := json.Unmarshal(claimed.Jobs[0].Payload, &intent); err != nil {
		l.t.Fatal(err)
	}
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		l.t.Fatal(err)
	}
	defer signer.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: intent.SubjectCommonName, DNSNames: intent.SubjectDNSNames}, signer)
	if err != nil {
		l.t.Fatal(err)
	}
	request := &transport.SignJobCSRRequest{JobID: claimed.Jobs[0].JobID, Attempt: claimed.Jobs[0].Attempt, CSRDER: csr,
		KeyCopies: []transport.SealedKeyCopy{{DestinationID: l.firewall.ID, AgentID: intent.Rollout.Recipients[0].AgentID,
			Sealed: json.RawMessage(sealed)}}}
	if _, err := l.client.SignJobCSR(l.t.Context(), request); !transport.RolloutHeld(err) {
		l.t.Fatalf("sign before the switch = %v, want held", err)
	}
	return request
}

// After a take-back the old certificate is in service again. The inventory, renewal
// planning, the expiry alerts and the certificate's own page all say so, and the new
// certificate is nobody's successor in service.
func TestServedOrderedRolloutTakeBackIsInTheRecords(t *testing.T) {
	lab := newRolloutLabWithOverlap(t, "ordered-back.test", false, 24)
	ctx := t.Context()
	old := lab.served()
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.agree)
	lab.sweep()
	lab.pass("the certificate is held")
	lab.sweep()
	lab.pass("the switch")
	next := lab.run().New.Fingerprint
	lab.until(orderedrollout.StepOverlap, lab.seeing(old, next))
	if got := lab.certificate(next); got.at(lab.target.ID) != "active" || len(got.RolloutRuns) != 1 || got.RolloutRuns[0].As != "new" {
		t.Errorf("the new certificate before the take-back: %+v", got)
	}
	run := lab.run()
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/take-back", lab.token, "back", map[string]any{"reason": "clients complain"})
	if code != http.StatusOK {
		t.Fatalf("take back = %d %s", code, body)
	}
	lab.until(orderedrollout.StepUndone, lab.seeing(old, next))
	lab.sweep()
	if run = lab.run(); run.Step != orderedrollout.StepUndone || !strings.Contains(run.Next, "not revoked") {
		t.Errorf("run = %s %s, next %q", run.Step, run.Status, run.Next)
	}

	served, found, err := lab.store.LatestDeployedCertificateFingerprintForIdentity(ctx, lab.tenant, lab.identityID)
	if err != nil || !found || served != old {
		t.Errorf("the inventory says %s is in service, want the old %s (%v)", served, old, err)
	}
	ends := func(fingerprint string) (bool, store.Certificate) {
		t.Helper()
		certificate, err := lab.store.GetCertificateByFingerprint(ctx, lab.tenant, fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		var out bool
		if err := lab.store.WithTenant(ctx, lab.tenant, func(tx pgx.Tx) error {
			var err error
			out, err = lab.store.CertificateEndsInServiceTx(ctx, tx, certificate)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out, certificate
	}
	oldEnds, oldCert := ends(old)
	newEnds, newCert := ends(next)
	if oldCert.Status != "active" {
		t.Errorf("the certificate that was put back is %s in the inventory", oldCert.Status)
	}
	sameAfterRebuild(t, lab.srv, lab.store, lab.servedHarness.log, lab.tenant)
	if !oldEnds || newEnds || newCert.Status != "superseded" || newCert.RevokedAt != nil {
		t.Errorf("old ends in service %v; new ends %v, status %s, revoked %v", oldEnds, newEnds, newCert.Status, newCert.RevokedAt)
	}
	report, err := lab.store.CertificateReport(ctx, lab.tenant, time.Now(), 24*time.Hour)
	if err != nil || !slices.ContainsFunc(report, func(r store.CertificateReportRow) bool { return r.Serial == oldCert.Serial }) ||
		slices.ContainsFunc(report, func(r store.CertificateReportRow) bool { return r.Serial == newCert.Serial }) {
		t.Errorf("the report of certificates in use: %+v (%v)", report, err)
	}
	later := oldCert.NotAfter.Add(-time.Hour)
	candidates, err := lab.store.ListRenewalIdentityCandidates(ctx, lab.tenant, later.Add(30*24*time.Hour), later)
	if err != nil || len(candidates) != 1 || candidates[0].Certificate.Fingerprint != old {
		t.Errorf("renewal planning looks at %d certificates, want the old one alone (%v)", len(candidates), err)
	}
	if got := lab.certificate(old); got.at(lab.target.ID) != "active" || got.ReplacedByID != "" {
		t.Errorf("the old certificate after the take-back: %+v", got)
	}
	if got := lab.certificate(next); got.at(lab.target.ID) != "" {
		t.Errorf("the new certificate after the take-back: %+v", got)
	}
}

// Where a certificate is, where a copy of its key went, and the list of what a
// destination holds, say the same.
func TestServedOrderedRolloutShowsEveryPlaceAndCopy(t *testing.T) {
	lab := newRolloutLab(t, "ordered-places.test", true)
	old := lab.served()
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.seeing(old, ""))
	lab.sweep()
	lab.signHeld(`{"sealed":"x"}`)
	next := lab.run().New.Fingerprint
	// Before the copy was sent anywhere, the key is where it was made.
	if got := lab.certificate(next); len(got.KeyCopies) != 0 || strings.Contains(got.CustodySummary, "copy") {
		t.Errorf("before the copy went out: %+v", got)
	}
	lab.until(orderedrollout.StepSwitch, lab.seeing(old, next))
	got := lab.certificate(next)
	if got.at(lab.firewall.ID) != "beside" || got.at(lab.target.ID) != "" || len(got.KeyCopies) != 1 ||
		got.KeyCopies[0].DestinationID != lab.firewall.ID || got.KeyCopies[0].RunID != lab.run().ID || got.KeyCopies[0].AgentID == "" ||
		!strings.Contains(got.CustodySummary, "2 places") {
		t.Errorf("the new certificate with the firewall holding it: %+v", got)
	}
	if was := lab.certificate(old); was.at(lab.firewall.ID) != "beside" || was.at(lab.target.ID) != "active" {
		t.Errorf("the old certificate: %+v", was)
	}
	held := func(destination string) []string {
		t.Helper()
		code, body := secretsReqKey(t, lab.servedHarness, http.MethodGet, "/api/v1/certificates?held_by="+destination, lab.reader(), "", nil)
		var list struct {
			Items []struct {
				Fingerprint    string `json:"fingerprint"`
				CustodySummary string `json:"custody_summary"`
			} `json:"items"`
			Total int `json:"total"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &list) != nil || list.Total != len(list.Items) {
			t.Fatalf("held by = %d %s", code, body)
		}
		var out []string
		for _, item := range list.Items {
			out = append(out, item.Fingerprint)
			if item.Fingerprint == next && !strings.Contains(item.CustodySummary, "2 places") {
				t.Errorf("the list says %q", item.CustodySummary)
			}
		}
		slices.Sort(out)
		return out
	}
	both := []string{old, next}
	slices.Sort(both)
	if fw, web := held(lab.firewall.ID), held(lab.target.ID); !slices.Equal(fw, both) || !slices.Equal(web, []string{old}) {
		t.Errorf("held by firewall %v, web %v", fw, web)
	}

	auditor := seedScopedToken(t, lab.store, lab.tenant, "risk:read", "discovery:read", "certs:read", "connectors:read")
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodGet, "/api/v1/cbom/export/cyclonedx", auditor, "", nil)
	var export struct {
		BOM json.RawMessage `json:"bom"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &export) != nil {
		t.Fatalf("export = %d %s", code, body)
	}
	for _, want := range []string{"private-key:" + next, "(made here)", "destination fw/edge (copy)", "destination fw/edge, fw/edge"} {
		if !strings.Contains(string(export.BOM), want) {
			t.Errorf("the CBOM does not say %q", want)
		}
	}
}
