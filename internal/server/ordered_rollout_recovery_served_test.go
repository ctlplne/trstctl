// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// sealedCopiesKept counts the sealed bytes that wait for their destination.
func (l *rolloutLab) sealedCopiesKept() (n int) {
	l.t.Helper()
	if err := l.store.WithTenant(l.t.Context(), l.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(l.t.Context(), `SELECT count(*) FROM ordered_rollout_sealed_copies WHERE tenant_id = $1`, l.tenant).Scan(&n)
	}); err != nil {
		l.t.Fatal(err)
	}
	return n
}

// nowhere looks for the marker of a sealed copy in every table of the database, the
// history, the server log and everything that a person can download about the run.
func (l *rolloutLab) nowhere(marker, when string) {
	t := l.t
	t.Helper()
	ctx := t.Context()
	rows, err := l.store.SystemPool().Query(ctx, `SELECT quote_ident(schemaname) || '.' || quote_ident(tablename) FROM pg_tables
		WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) < 100 {
		t.Fatalf("%d tables: %v", len(tables), err)
	}
	for _, table := range tables {
		var found int
		// A byte column reads as hexadecimal digits.
		if err := l.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM `+table+` AS t WHERE strpos(t::text, $1) > 0 OR strpos(t::text, $2) > 0`,
			marker, hex.EncodeToString([]byte(marker))).Scan(&found); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if found != 0 {
			t.Errorf("%s: the sealed bytes are in %s", when, table)
		}
	}
	if l.logContains(t, marker) {
		t.Errorf("%s: the sealed bytes are in the history", when)
	}
	if strings.Contains(l.log.String(), marker) {
		t.Errorf("%s: the sealed bytes are in the server log", when)
	}
	run := "/api/v1/ordered-rollout-runs/" + l.run().ID
	auditor := seedScopedToken(t, l.store, l.tenant, "certs:read", "connectors:read", "audit:read", "audit:export", "risk:read", "discovery:read")
	for _, path := range []string{run, run + "/record", "/api/v1/audit/events", "/api/v1/audit/export", "/api/v1/certificates", "/api/v1/cbom/export/cyclonedx"} {
		_, body := secretsReqKey(t, l.servedHarness, http.MethodGet, path, auditor, "", nil)
		if bytes.Contains(body, []byte(marker)) || bytes.Contains(body, []byte(hex.EncodeToString([]byte(marker)))) {
			t.Errorf("%s: the sealed bytes are in %s", when, path)
		}
	}
}

// Rebuilding the read model in the middle of a run changes nothing about it, and a run
// whose sealed copies a restore lost ends before anything serves the new certificate.
func TestServedOrderedRolloutRebuildAndRestoreInTheMiddle(t *testing.T) {
	const marker = "SEALEDBYTESMARKER987654321"
	lab := newRolloutLab(t, "ordered-rebuild.test", true)
	ctx := t.Context()
	old := lab.served()
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.seeing(old, ""))
	lab.signHeld(`{"sealed":"` + marker + `"}`)
	if lab.sealedCopiesKept() != 1 {
		t.Fatalf("%d sealed copies kept", lab.sealedCopiesKept())
	}
	lab.nowhere(marker, "while the copy waits")
	next := lab.run().New.Fingerprint
	before := lab.certificate(next)
	read := func() string {
		rows, err := lab.store.ListOrderedRolloutRuns(ctx, lab.tenant, lab.rollout, false, 1)
		if err != nil || len(rows) != 1 {
			t.Fatalf("runs: %v", err)
		}
		units, err := lab.store.ListOrderedRolloutUnits(ctx, lab.tenant, rows[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal([]any{rows[0].Step, rows[0].Sequence, json.RawMessage(rows[0].State), units})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	was := read()
	if err := lab.srv.proj.Rebuild(ctx, lab.servedHarness.log); err != nil {
		t.Fatalf("rebuild in the middle of a run: %v", err)
	}
	if now := read(); now != was {
		t.Fatalf("the run after a rebuild:\n%s\nwas:\n%s", now, was)
	}
	if after := lab.certificate(next); len(after.Holders) != len(before.Holders) {
		t.Errorf("places after a rebuild %+v, before %+v", after.Holders, before.Holders)
	}

	// A restore loses the sealed copies: the run that has changed no server ends, and the
	// certificate renews again by itself, with a new key.
	if err := lab.store.DeleteOrderedRolloutSealedCopies(ctx, lab.tenant, lab.run().ID, ""); err != nil {
		t.Fatal(err)
	}
	lab.until(orderedrollout.StepEnded, lab.seeing(old, next))
	lab.sweep()
	if run := lab.run(); run.Step != orderedrollout.StepEnded || !strings.Contains(run.Why, "restore") || lab.served() != old || lab.status() != "renewing" {
		t.Fatalf("after a lost copy: %s %q, identity %s", run.Step, run.Why, lab.status())
	}
	lab.nowhere(marker, "after the run")
}

// Erasing the person who left a unit out takes their reason out of the run and the
// history, and the record of the run still verifies.
func TestServedOrderedRolloutErasesTheReasonOfAPersonWhoLeft(t *testing.T) {
	const subject, reason = "leaver@example.test", "REASONOFTHELEAVER: leaver@example.test takes it out"
	h := newHistoryHarness(t, Deps{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "privacy-admin", "*")
	ctx := events.ContextWithActor(t.Context(), events.Actor{Subject: subject})
	const identity, firewall, web = "5a5a5a5a-0000-4000-8000-000000000001", "5a5a5a5a-0000-4000-8000-000000000002", "5a5a5a5a-0000-4000-8000-000000000003"
	plan := orderedrollout.Plan{ID: "5a5a5a5a-0000-4000-8000-000000000004", Revision: 1, Name: "shop", IdentityID: identity, KeyHome: web,
		Stages: []orderedrollout.Stage{
			{Mode: orderedrollout.ModeBeside, Destinations: []orderedrollout.Target{{TargetID: firewall, TargetName: "fw/edge", Copy: true}}},
			{Mode: orderedrollout.ModeServe, Destinations: []orderedrollout.Target{{TargetID: web, TargetName: "web"}}},
		}}
	run := orderedrollout.Start(plan, "5a5a5a5a-0000-4000-8000-000000000005", "schedule", orderedrollout.Certificate{Fingerprint: "old"}, false, time.Now().UTC())
	run.Jobs[orderedrollout.JobKey(firewall, orderedrollout.PhaseCheck)].Units = []orderedrollout.Unit{{ID: "PA-1", Name: "PA-1", State: orderedrollout.UnitWaiting}}
	if err := h.srv.orch.StartOrderedRolloutRun(ctx, h.tenant, plan, run, subject); err != nil {
		t.Fatal(err)
	}
	left, err := h.srv.orch.ApplyOrderedRollout(ctx, h.tenant, run.ID, subject, orderedrollout.Input{Kind: orderedrollout.InputLeaveOut,
		DestinationID: firewall, UnitID: "PA-1", Reason: reason})
	if err != nil || len(left.LeftOut) != 1 {
		t.Fatalf("leave out: %+v, %v", left.LeftOut, err)
	}
	if !h.logContains(t, "REASONOFTHELEAVER") {
		t.Fatal("the reason was not recorded")
	}
	erasure := reviewedErasure(t, h.ts, admin, map[string]string{"subject": subject, "reason": "they left"})
	code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/privacy/subject-erasures", admin, "erase-leaver", erasure)
	if code != http.StatusCreated {
		t.Fatalf("erase = %d %s", code, body)
	}
	for _, kept := range []string{"REASONOFTHELEAVER", subject} {
		if h.logContains(t, kept) {
			t.Errorf("the history still says %q", kept)
		}
		rows, err := h.store.ListOrderedRolloutRuns(t.Context(), h.tenant, plan.ID, false, 1)
		if err != nil || len(rows) != 1 {
			t.Fatalf("runs: %v", err)
		}
		if strings.Contains(string(rows[0].State), kept) {
			t.Errorf("the run still holds %q: %s", kept, rows[0].State)
		}
	}
	code, body = secretsReqKey(t, h, http.MethodGet, "/api/v1/ordered-rollout-runs/"+run.ID+"/record", admin, "", nil)
	var record struct {
		Signature string `json:"signature"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &record) != nil {
		t.Fatalf("record = %d %s", code, body)
	}
	raw, err := h.srv.audit.PublicVerificationJWKS()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jose.ParseJWKSet(raw)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := keys.VerifyArtifact(record.Signature, jose.ArtifactOrderedRolloutRecord)
	if err != nil {
		t.Fatalf("the record does not verify after the erasure: %v", err)
	}
	if strings.Contains(string(signed), "REASONOFTHELEAVER") || strings.Contains(string(signed), subject) {
		t.Errorf("the record still names them: %s", signed)
	}
}
