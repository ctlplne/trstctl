// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/orchestrator"
)

type ticketBridgeFixture struct {
	mu                      sync.Mutex
	state                   cbom.TicketReading
	conflict                bool
	reads, patches, commits int
}

func (f *ticketBridgeFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != "/changes" || r.URL.Query().Get("ticket_id") != f.state.TicketID || r.URL.Query().Get("case_id") != f.state.CaseID || r.Header.Get("Authorization") != "Bearer ticket-fixture" {
		w.WriteHeader(403)
		return
	}
	switch r.Method {
	case http.MethodGet:
		f.reads++
		w.Header().Set("ETag", fmt.Sprintf("%q", f.state.Report.Revision))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f.state)
	case http.MethodPatch:
		f.patches++
		var update cbom.TicketUpdate
		id := r.Header.Get("Idempotency-Key")
		if json.NewDecoder(r.Body).Decode(&update) != nil || id == "" || update.TenantID != f.state.TenantID || update.CaseID != f.state.CaseID || update.System != f.state.System || update.TicketID != f.state.TicketID || update.ApplicationID != f.state.ApplicationID {
			w.WriteHeader(400)
			return
		}
		if f.conflict {
			f.state.Report.Assignee = "other-operator"
			f.state.Report.Revision = "conflicting-edit"
			f.state.Report.ReportedAt = time.Now().UTC()
			f.conflict = false
		}
		if r.Header.Get("If-Match") != fmt.Sprintf("%q", f.state.Report.Revision) || update.Revision != f.state.Report.Revision {
			w.WriteHeader(412)
			return
		}
		switch update.Action {
		case "reopen":
			f.state.Report.Status = "open"
		case "reassign":
			f.state.Report.Assignee = update.Assignee
		default:
			w.WriteHeader(400)
			return
		}
		f.commits++
		f.state.Report.Revision = fmt.Sprintf("assigned-%d", f.commits)
		f.state.Report.ReportedAt = time.Now().UTC()
		f.state.LastOperation = id
		f.state.LastAction = update.Action
		f.state.ScopeDigest = update.ScopeDigest
		if f.commits == 1 {
			// The bridge saved the update. Its acknowledgment never reached the caller.
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(405)
	}
}

func TestServedApplicationTicketSyncSurvivesInterruption(t *testing.T) {
	const apiPath = "/api/v1/cbom/application"
	const path = apiPath + "/tickets"
	signer, err := jose.GenerateRSASigningKey("ticket-review")
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := signer.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	bridge := &ticketBridgeFixture{}
	sink := httptest.NewTLSServer(bridge)
	defer sink.Close()
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.AuditSigningKey = signer
		d.ApplicationTickets = []config.ApplicationTicketBinding{{TenantID: servedTestTenant, ApplicationID: "commerce", System: "operations", Endpoint: sink.URL + "/changes", Enabled: true, TokenRef: "secret://ticket/lab", AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}}}
	})
	tickets := h.srv.applicationTickets
	factory := tickets.clientFor
	tickets.clientFor = func(b config.ApplicationTicketBinding) (*http.Client, error) {
		c, err := factory(b)
		if err != nil {
			return nil, err
		}
		c.Transport.(*http.Transport).TLSClientConfig.RootCAs = sink.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		return c, nil
	}
	read := []string{"owners:read", "identities:read", "certs:read", "connectors:read", "risk:read"}
	writer := append(append([]string{}, read...), "owners:write", "identities:write", "incidents:write")
	token := seedScopedToken(t, h.store, h.tenant, append(writer, "secrets:write", string(authz.PrivateEgress))...)
	code, _ := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", token, map[string]any{"name": "ticket/lab", "value": "ticket-fixture"})
	if code != 201 {
		t.Fatalf("configure bridge %d", code)
	}
	now := time.Now().UTC().Add(-time.Minute)
	plan := &cbom.ServiceChange{System: "operations", TicketID: "CHG-42", Reason: "Rotate payments", WindowStart: now.Add(-time.Hour), WindowEnd: now.Add(time.Hour), DueAt: now.Add(2 * time.Hour)}
	plan.Report = &cbom.TicketReport{Revision: "initial", Assignee: "old-team", Status: "closed", ReportedAt: now, ValidUntil: now.Add(time.Hour)}
	svc := cbom.CatalogService{Service: "payments", Environment: "prod", OwnerID: "new-team", BusinessImpact: "Orders cannot settle", Certificates: []cbom.CatalogCertificate{{IdentityID: uuid.NewString(), Direction: "replace"}}, Change: plan}
	cat := cbom.ApplicationCatalog{Version: 1, ApplicationID: "commerce", TenantID: h.tenant, Source: "registry", Revision: "first", Complete: true, ObservedAt: now, ValidUntil: now.Add(time.Hour), Services: []cbom.CatalogService{svc}}
	save := func(previous string) string {
		t.Helper()
		data, err := json.Marshal(cat)
		if err != nil {
			t.Fatal(err)
		}
		endpoint := apiPath + "/reviews?catalog_sha256=" + url.QueryEscape("sha256:"+crypto.SHA256Hex(data))
		if previous != "" {
			endpoint += "&previous_review_id=" + previous
		}
		code, body := secretsReqKey(t, h, http.MethodPost, endpoint, token, "ticket-save-"+cat.Revision, cat)
		var receipt servedCatalogReceipt
		if code != 200 || json.Unmarshal(body, &receipt) != nil || receipt.ReviewID == "" {
			t.Fatalf("save review HTTP %d", code)
		}
		return receipt.ReviewID
	}
	first := save("")
	original, err := json.Marshal(cat)
	if err != nil {
		t.Fatal(err)
	}
	current := func(review, action string) cbom.TicketSelection {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodGet, apiPath+"?application_id=commerce", token, nil)
		var estate servedCatalogEstate
		if code != 200 || json.Unmarshal(body, &estate) != nil || estate.Active != review || estate.Comparison == nil || len(estate.Comparison.Services) != 1 || estate.Comparison.State != "open" {
			t.Fatalf("missing open inventory after sync HTTP %d, active %s want %s", code, estate.Active, review)
		}
		item := estate.Comparison.Services[0].Change
		if item == nil || item.Action != action {
			t.Fatalf("action %v want %s", item, action)
		}
		return cbom.TicketSelection{ApplicationID: cat.ApplicationID, CaseID: item.CaseID, ReviewID: review, Action: action, ScopeDigest: item.ScopeSHA256}
	}
	request := current(first, "reopen")
	bridge.state = cbom.TicketReading{TenantID: h.tenant, ApplicationID: cat.ApplicationID, TicketID: plan.TicketID, System: plan.System, CaseID: request.CaseID, Report: *plan.Report}
	noPrivate := seedScopedToken(t, h.store, h.tenant, writer...)
	if code, _ := secretsReqKey(t, h, http.MethodPost, path, noPrivate, "ticket-private", request); code != 403 {
		t.Fatalf("no private grant HTTP %d", code)
	}
	queue := func(k string, sel cbom.TicketSelection) string {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, path, token, k, sel)
		var queued api.ApplicationTicketStatus
		if status != 202 || json.Unmarshal(raw, &queued) != nil || queued.Status != "queued" || queued.RequestID == "" || queued.Selection != sel {
			t.Fatalf("queue %s HTTP %d", sel.Action, status)
		}
		return queued.RequestID
	}
	status := func(id string) api.ApplicationTicketStatus {
		t.Helper()
		code, raw := secretsReq(t, h, http.MethodGet, path+"?request_id="+id, token, nil)
		var out api.ApplicationTicketStatus
		if code != 200 || json.Unmarshal(raw, &out) != nil || out.RequestID != id {
			t.Fatalf("status HTTP %d", code)
		}
		return out
	}
	drain := func() {
		t.Helper()
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	observed := func(id string) string {
		t.Helper()
		out := status(id)
		if out.Status != "observed" || out.ResultReviewID == "" || out.CatalogDigest != "sha256:"+crypto.SHA256Hex([]byte(out.CatalogFile)) {
			t.Fatalf("missing readback, status %s attempts %d", out.Status, out.Attempts)
		}
		if err := cbom.DecodeApplicationCatalog([]byte(out.CatalogFile), &cat); err != nil {
			t.Fatal(err)
		}
		if cat.Revision != "ticket-sync-"+id || !cat.ValidUntil.Equal(now.Add(time.Hour)) || !cat.ObservedAt.Equal(now) {
			t.Fatal("ticket read refreshed other evidence")
		}
		return out.ResultReviewID
	}
	one := queue("ticket-lost", request)
	drain()
	interrupted := status(one)
	if interrupted.Status == "observed" || interrupted.ResultReviewID != "" || interrupted.Status == "delivered" {
		t.Fatal("lost response treated as a receipt")
	}
	current(first, "reopen")
	forceNotificationOutboxPending(t, h, one)
	drain()
	second := observed(one)
	checkSignedTicketReview(t, h, token, original, pinned, status(one))
	if queue("ticket-lost", request) != one {
		t.Fatal("retry created a new ticket command")
	}
	forceNotificationOutboxPending(t, h, one)
	drain()
	checkEffects := func(patches, commits int) {
		t.Helper()
		bridge.mu.Lock()
		defer bridge.mu.Unlock()
		if bridge.patches != patches || bridge.commits != commits || bridge.reads < 2 {
			t.Fatalf("GET=%d PATCH=%d effects=%d, expected %d patches %d effects", bridge.reads, bridge.patches, bridge.commits, patches, commits)
		}
	}
	checkEffects(1, 1)
	if code, _ := secretsReqKey(t, h, http.MethodPost, path, token, "ticket-stale", request); code != 409 {
		t.Fatalf("stale review returned HTTP %d", code)
	}
	reassign := current(second, "reassign")
	bridge.mu.Lock()
	bridge.conflict = true
	bridge.mu.Unlock()
	failed := queue("competing", reassign)
	drain()
	if status(failed).Status != "conflict" {
		t.Fatal("competing operator change went unreported")
	}
	current(second, "reassign")
	checkEffects(2, 1)
	refresh := reassign
	refresh.Action = "refresh"
	readID := queue("read-assignment", refresh)
	drain()
	third := observed(readID)
	if cat.Services[0].Change.Report.Assignee != "other-operator" {
		t.Fatal("refresh missed competing edit")
	}
	move := current(third, "reassign")
	moved := queue("move", move)
	// A failure during staging must prevent the append. Apply this
	// trigger only to ticket receipts in the disposable test database.
	const clearFault = `DROP TRIGGER IF EXISTS test_ticket_review_fault ON application_catalog_reviews; DROP FUNCTION IF EXISTS test_ticket_review_fault()`
	_, err = h.store.SystemPool().Exec(t.Context(), `CREATE FUNCTION test_ticket_review_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'ticket review interrupted'; END $$;
        CREATE TRIGGER test_ticket_review_fault BEFORE INSERT ON application_catalog_reviews FOR EACH ROW WHEN (NEW.reviewer LIKE 'ticket-sync:%') EXECUTE FUNCTION test_ticket_review_fault()`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = h.store.SystemPool().Exec(t.Context(), clearFault) }()
	drain()
	if _, found, err := h.log.EventByID(t.Context(), orchestrator.TicketResultID(moved)); err != nil || found {
		t.Fatalf("failed staging published a result, found=%v err=%v", found, err)
	}
	if got := status(moved); got.Status == "observed" || got.ResultReviewID != "" {
		t.Fatal("failed staging became a receipt")
	}
	checkEffects(3, 2)
	current(third, "reassign")
	// Fail the commit itself on the next attempt. The original PATCH
	// must still be the only update even when the read model rolls back.
	if _, err := h.store.SystemPool().Exec(t.Context(), `DROP TRIGGER test_ticket_review_fault ON application_catalog_reviews;
        CREATE CONSTRAINT TRIGGER test_ticket_review_fault AFTER INSERT ON application_catalog_reviews DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.reviewer LIKE 'ticket-sync:%') EXECUTE FUNCTION test_ticket_review_fault()`); err != nil {
		t.Fatal(err)
	}
	forceNotificationOutboxPending(t, h, moved)
	drain()
	if _, found, err := h.log.EventByID(t.Context(), orchestrator.TicketResultID(moved)); err != nil || !found {
		t.Fatalf("expected durable result before SQL interruption, found=%v err=%v", found, err)
	}
	if got := status(moved); got.Status != "recovery_required" || got.ResultReviewID != "" || got.CatalogFile != "" {
		t.Fatalf("reported a saved inventory revision before its transaction committed, status %s", got.Status)
	}
	current(third, "reassign")
	if _, err := h.store.SystemPool().Exec(t.Context(), clearFault); err != nil {
		t.Fatal(err)
	}
	forceNotificationOutboxPending(t, h, moved)
	drain()
	fourth := observed(moved)
	checkSignedTicketReview(t, h, token, []byte(status(readID).CatalogFile), pinned, status(moved))
	if cat.Services[0].Change.Report.Assignee != "new-team" {
		t.Fatal("ticket assignment missing from active catalog")
	}
	checkEffects(3, 2)
	review := current(fourth, "review")
	bridge.mu.Lock()
	bridge.state.Report.Approval = &cbom.ChangeDecision{ID: "board42", By: "operations", Decision: "approved", At: now, ScopeSHA256: review.ScopeDigest}
	bridge.state.Report.Revision = "board"
	bridge.state.Report.ReportedAt = time.Now().UTC()
	bridge.mu.Unlock()
	review.Action = "refresh"
	poll := queue("read-approval", review)
	drain()
	fifth := observed(poll)
	if d := cat.Services[0].Change.Report.Approval; d == nil || d.ScopeSHA256 != request.ScopeDigest {
		t.Fatal("lost external decision")
	}
	last := current(fifth, "review")
	if last.CaseID != request.CaseID {
		t.Fatal("handoff created a second case")
	}
	superseded := queue("old-snapshot", last)
	cat.Revision = "handoff"
	cat.Services[0].OwnerID = "replacement"
	final := save(fifth)
	drain()
	if status(superseded).Status != "superseded" {
		t.Fatal("stale command mutated a newer inventory")
	}
	current(final, "reassign")
	checkEffects(3, 2)
	other := "22222222-2222-2222-2222-222222222222"
	registerServedTenantID(t, h, other, "Other inventory")
	otherToken := seedScopedToken(t, h.store, other, read...)
	if code, _ := secretsReq(t, h, http.MethodGet, path+"?request_id="+one, otherToken, nil); code != 404 {
		t.Fatalf("other tenant receipt HTTP %d", code)
	}
	t.Log("one case, acknowledgment lost, two retries, one concurrent edit preserved, reassigned, external approval observed, no automatic closure")
}

func checkSignedTicketReview(t *testing.T, h *servedHarness, token string, original, pinned []byte, receipt api.ApplicationTicketStatus) {
	t.Helper()
	path := estateURL + "/export?application_id=commerce&review_id=" + url.QueryEscape(receipt.ResultReviewID)
	code, raw := secretsReq(t, h, http.MethodGet, path, token, nil)
	if code != http.StatusOK {
		t.Fatalf("ticket export HTTP %d", code)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	args := []string{"cbom", "verify-application", "--export", write("export", raw), "--catalog", write("current", []byte(receipt.CatalogFile)), "--previous-catalog", write("previous", original), "--audit-jwks", write("trusted", pinned)}
	var stdout, stderr bytes.Buffer
	if exit := cli.Run(t.Context(), args, cli.Env{}, bytes.NewReader(nil), &stdout, &stderr); exit != 3 {
		t.Fatalf("expected signed but incomplete application, exit %d %s", exit, stderr.String())
	}
	var result struct {
		Review     string                 `json:"review_id"`
		Previous   string                 `json:"previous_review_id"`
		Digest     string                 `json:"catalog_sha256"`
		Checked    bool                   `json:"previous_file_verified"`
		Comparison cbom.CatalogComparison `json:"comparison"`
	}
	if json.Unmarshal(stdout.Bytes(), &result) != nil || result.Review != receipt.ResultReviewID || result.Previous != receipt.Selection.ReviewID || result.Digest != receipt.CatalogDigest || !result.Checked || result.Comparison.State != "open" || len(result.Comparison.Services) != 1 {
		t.Fatal("offline review lost the service, ticket revision or original approval")
	}
	c := result.Comparison.Services[0].Change
	if c == nil || c.CaseID != receipt.Selection.CaseID || c.ScopeSHA256 != receipt.Selection.ScopeDigest || c.Plan.Report == nil || c.Plan.Report.Status != "open" {
		t.Fatal("signed application did not preserve the observed ticket")
	}
}
