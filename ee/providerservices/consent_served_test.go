// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	_ "trstctl.com/trstctl/ee" // register the licensed event privacy catalog
	"trstctl.com/trstctl/ee/docsys/docsystest"
	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/ee/providerservices"
	"trstctl.com/trstctl/ee/psa/psatest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func setConsent(t *testing.T, h *servedHarness, tenant, class, mode, key string) {
	t.Helper()
	actor := seedScopedTokenSubject(t, h.store, tenant, "customer@example.test", "provider-permissions:write")
	code, body := doBearer(t, h.ts, http.MethodPut, "/api/v1/tenant/provider-permissions", actor, key,
		map[string]any{"operations": map[string]string{class: mode}})
	var view struct {
		Operations map[string]string `json:"operations"`
		Claimed    bool              `json:"claimed"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &view) != nil || !view.Claimed || view.Operations[class] != mode {
		t.Fatalf("customer permission %s=%s returned %d, claimed=%v modes=%v", class, mode, code, view.Claimed, view.Operations)
	}
	t.Logf("customer %s: %s=%s status=%d", tenant, class, mode, code)
}

func drainConsent(t *testing.T, h *servedHarness) {
	t.Helper()
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Reopen the same waiting deliveries without spending a minute per fixture.
// Only the synthetic receiver's retry time changes. No business state changes.
func retryLicensedDelivery(t *testing.T, h *servedHarness, tenant, destination string) {
	t.Helper()
	result, err := h.store.SystemPool().Exec(t.Context(), `UPDATE outbox SET next_attempt_at = now()
        WHERE tenant_id = $1 AND destination = $2 AND status = 'pending' AND attempts = 0 AND last_error = $3`,
		tenant, destination, orchestrator.ProviderLicenseWaitClass)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatalf("expected one license wait for %s: %d (%v)", destination, result.RowsAffected(), err)
	}
}

func TestServedProviderConsentExportAfterLicenseWait(t *testing.T) {
	ctx := t.Context()
	const other = "826c4404-201a-4b65-8615-92997758a830"
	const clientID = "6c1a3e1e-58e3-4d1b-9f0e-3b8f5a0c2d71"
	cw := psatest.NewConnectWise("control", clientID, t.Name()+"-public", t.Name()+"-private")
	t.Cleanup(cw.Close)
	cw.AddCompany(psatest.CWCompany{ID: 101, Identifier: "ALPHA", Name: "Alpha"})
	cw.AddCompany(psatest.CWCompany{ID: 202, Identifier: "BETA", Name: "Beta"})
	cw.AddCompany(psatest.CWCompany{ID: 303, Identifier: "GAMMA", Name: "Gamma"})
	cw.AddBoard("Support", ">Closed")
	itg := docsystest.NewITGlue(t.Name())
	t.Cleanup(itg.Close)
	itg.AddOrganization(11)
	itg.AddOrganization(22)
	itg.AddOrganization(44)
	itg.AddType(33, "name", "certificates", "next-expiry", "certificate-count", "trstctl-link")
	var licensed atomic.Bool
	licensed.Store(true)
	h := newServedHarness(t, config.Protocols{}, func(d *testDeps) {
		d.Writable = licensed.Load
		d.BillingSync = config.ProviderBillingSync{Targets: []config.ProviderBillingTarget{
			{ID: "cw", Type: "connectwise", Endpoint: cw.URL(), AllowInsecureLoopback: true, ConnectWise: &config.ConnectWiseBillingTarget{
				CompanyID: "control", ClientID: clientID, PublicKeyRef: writeServedCredentialFile(t, "pub", t.Name()+"-public"),
				PrivateKeyRef: writeServedCredentialFile(t, "priv", t.Name()+"-private"), AgreementType: "Support", Products: map[string]string{"agents": "agent"},
				Tickets: &config.ConnectWiseTickets{Board: "Support", ClosedStatus: ">Closed"}}},
			{ID: "itg", Type: "itglue", Endpoint: itg.URL(), AllowInsecureLoopback: true, ITGlue: &config.ITGlueTarget{
				APIKeyRef: writeServedCredentialFile(t, "itg", t.Name()), FlexibleAssetTypeID: 33,
				Traits:     config.ITGlueTraits{Title: "name", Inventory: "certificates", NextExpiry: "next-expiry", Count: "certificate-count", Link: "trstctl-link"},
				ConsoleURL: "https://console.example.test"}},
		}}
	})
	registerServedTenant(t, h, "Alpha")
	registerServedTenantID(t, h, other, "Beta")
	runtime := provider.NewAuthorityRuntime(h.store, h.log)
	bind := func(tenant, target, company string) {
		t.Helper()
		_, err := runtime.Mutations.Append(ctx, "bind-"+tenant+"-"+target, provider.EventTenantBillingCompanySet, tenant,
			provider.AuthorityEvent{BillingCompany: &provider.BillingCompany{TenantID: tenant, TargetID: target, ExternalCompanyID: company, MappedBy: "setup"}, EffectiveAt: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
	}
	bind(h.tenant, "cw", "101")
	bind(other, "cw", "202")
	bind(h.tenant, "itg", "11")
	bind(other, "itg", "22")
	bucket := time.Now().UTC().Truncate(10 * time.Minute)
	const alert = "identity.renewal_failed:shared"
	queue := func(tenant, company, ref string, when time.Time) {
		t.Helper()
		subject := alert
		if ref == "while-refused" {
			subject += "-second"
		}
		op, err := h.orch.QueuePSATicketAlert(ctx, tenant, providerservices.PSATicketAlert{TargetID: "cw", AlertKey: subject,
			Kind: notify.KindRenewalFailed, ExternalCompanyID: company, Summary: "Renewal failed", Note: "Check service", AlertRef: ref})
		if err != nil || op != store.PSATicketOpOpen {
			t.Fatalf("open ticket: %q, %v", op, err)
		}
		if ok, err := h.orch.QueueDocRecord(ctx, tenant, "itg", when); err != nil || !ok {
			t.Fatalf("queue document: %v, %v", ok, err)
		}
	}
	for _, tenant := range []string{h.tenant, other} {
		setConsent(t, h, tenant, "export", "allow", "enable")
		addDocCertificate(t, h, tenant, "api.example.test", bucket.Add(24*time.Hour))
	}
	queue(h.tenant, "101", "first", bucket)
	queue(other, "202", "first", bucket)
	licensed.Store(false)
	drainConsent(t, h)
	if requests, _, _ := cw.Counts(); requests != 0 {
		t.Fatal("ticket sent without a current license")
	}
	if requests, _, _ := itg.Counts(); requests != 0 {
		t.Fatal("inventory sent without a current license")
	}
	setConsent(t, h, h.tenant, "export", "refuse", "withdraw")
	licensed.Store(true)
	for _, tenant := range []string{h.tenant, other} {
		retryLicensedDelivery(t, h, tenant, orchestrator.DestinationPSATicket)
		retryLicensedDelivery(t, h, tenant, orchestrator.DestinationDocRecord)
	}
	drainConsent(t, h)
	tickets, docs := cw.Tickets(), itg.Assets()
	ticket, ok, err := h.store.PSATicketFor(ctx, h.tenant, "cw", alert)
	if !ok || err != nil {
		t.Fatal("missing A ticket status", err)
	}
	doc, ok, err := h.store.DocRecordFor(ctx, h.tenant, "itg")
	if !ok || err != nil {
		t.Fatal("missing A document status", err)
	}
	t.Logf("after withdrawal and license reinstatement: external tickets=%d assets=%d A ticket=%s A inventory=%s", len(tickets), len(docs), ticket.Status, doc.Status)
	if len(tickets) != 1 || tickets[0].CompanyID != 202 || ticket.Status != store.PSATicketFailed || !strings.Contains(ticket.Reason, "export") {
		t.Errorf("only B should receive a ticket and A should have an export refusal")
	}
	if len(docs) != 1 || docs[0].OrgID != 22 || doc.Status != store.DocRecordFailed || !strings.Contains(doc.Reason, "export") {
		t.Errorf("only B should receive documentation and A should have an export refusal")
	}
	if t.Failed() {
		return
	}
	setConsent(t, h, h.tenant, "export", "allow", "restore")
	drainConsent(t, h)
	if len(cw.Tickets()) != 1 || len(itg.Assets()) != 1 {
		t.Fatal("restoring consent replayed refused work")
	}
	queue(h.tenant, "101", "withdraw-reallow", bucket.Add(30*time.Minute))
	setConsent(t, h, h.tenant, "export", "refuse", "withdraw-again")
	setConsent(t, h, h.tenant, "export", "allow", "reapprove")
	drainConsent(t, h)
	if len(cw.Tickets()) != 1 || len(itg.Assets()) != 1 {
		t.Fatal("a new export permission revived a canceled ticket or document")
	}
	queue(h.tenant, "101", "new", bucket.Add(time.Hour))
	setConsent(t, h, h.tenant, "read", "refuse", "unrelated-change")
	drainConsent(t, h)
	ticket, _, err = h.store.PSATicketFor(ctx, h.tenant, "cw", alert)
	if err != nil || ticket.Status != store.PSATicketOpen || ticket.Generation != 3 || len(cw.Tickets()) != 2 {
		t.Fatalf("new ticket after restoration status=%s generation=%d err=%v", ticket.Status, ticket.Generation, err)
	}
	doc, _, err = h.store.DocRecordFor(ctx, h.tenant, "itg")
	if err != nil || doc.Status != store.DocRecordSynced || len(itg.Assets()) != 2 {
		t.Fatalf("new sync after restoration status=%s err=%v", doc.Status, err)
	}

	// Existing remote tickets must not receive a new note or resolution
	// when the customer withdraws export before dispatch.
	if op, err := h.orch.QueuePSATicketAlert(ctx, h.tenant, providerservices.PSATicketAlert{TargetID: "cw", AlertKey: alert,
		Kind: notify.KindRenewalFailed, ExternalCompanyID: "101", Summary: "Renewal failed", Note: "Follow up", AlertRef: "continued"}); err != nil || op != store.PSATicketOpUpdate {
		t.Fatalf("queue ticket note: %q, %v", op, err)
	}
	setConsent(t, h, h.tenant, "export", "refuse", "deny-note")
	requests, _, _ := cw.Counts()
	drainConsent(t, h)
	ticket, _, err = h.store.PSATicketFor(ctx, h.tenant, "cw", alert)
	if got, _, _ := cw.Counts(); got != requests || err != nil || ticket.Status != store.PSATicketOpen || !strings.Contains(ticket.Reason, "export") {
		t.Fatal("a refused ticket note must leave the remote ticket untouched and record why")
	}
	setConsent(t, h, h.tenant, "export", "allow", "restore-close")
	if ok, err := h.orch.QueuePSATicketClose(ctx, h.tenant, "cw", alert, 3, "recovered"); err != nil || !ok {
		t.Fatal("queue ticket resolution", err)
	}
	setConsent(t, h, h.tenant, "export", "refuse", "deny-close")
	drainConsent(t, h)
	ticket, _, err = h.store.PSATicketFor(ctx, h.tenant, "cw", alert)
	if got, _, _ := cw.Counts(); got != requests || err != nil || ticket.Status != store.PSATicketFailed || !strings.Contains(ticket.Reason, "export") {
		t.Fatal("a refused ticket resolution must make no vendor request and record why")
	}

	// Work accepted under the unclaimed default loses that authority when
	// the customer claims its account. A subsequent opt-in permits new work.
	const third = "22e2b6ec-0310-4c54-b827-03467d98da58"
	registerServedTenantID(t, h, third, "Gamma")
	bind(third, "cw", "303")
	bind(third, "itg", "44")
	addDocCertificate(t, h, third, "gamma.example.test", bucket.Add(48*time.Hour))
	modes, claimed, err := h.store.EffectiveProviderPermissions(ctx, third)
	if err != nil || claimed || modes["export"] != "allow" {
		t.Fatal("expected unclaimed setup defaults", err)
	}
	queue(third, "303", "setup", bucket)
	setConsent(t, h, third, "read", "allow", "claim")
	setConsent(t, h, third, "export", "allow", "opt-in")
	if ok, err := h.orch.QueueDocRecord(ctx, third, "itg", bucket); err != nil || ok {
		t.Errorf("same document interval must replay the original request after a policy change, queued=%v err=%v", ok, err)
	}
	if _, err := h.orch.QueueDocRecord(ctx, third, "itg", bucket.Add(time.Nanosecond)); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Errorf("a different instant sharing the interval key must still conflict, err=%v", err)
	}
	drainConsent(t, h)
	if len(cw.Tickets()) != 2 || len(itg.Assets()) != 2 {
		t.Error("a later opt-in revived work queued under unclaimed defaults")
	}

	setConsent(t, h, third, "export", "refuse", "disable-export")
	queue(third, "303", "while-refused", bucket.Add(10*time.Minute))
	setConsent(t, h, third, "export", "allow", "enable-export")
	drainConsent(t, h)
	if len(cw.Tickets()) != 2 || len(itg.Assets()) != 2 {
		t.Error("authorized a ticket or document originally queued while refused")
	}

	// Two workers take different source cuts. Force the older cut to arrive
	// second and make sure only the winning request determines authority.
	next := bucket.Add(20 * time.Minute)
	setConsent(t, h, third, "export", "refuse", "before-competing-sweeps")
	old := h.orch
	sampled, release := make(chan struct{}), make(chan struct{})
	old.LastSequence = func(ctx context.Context) (uint64, error) {
		position, err := h.log.LastSequence(ctx)
		close(sampled)
		select {
		case <-release:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
		return position, err
	}
	type result struct {
		queued bool
		err    error
	}
	replay := make(chan result, 1)
	go func() {
		ok, err := old.QueueDocRecord(ctx, third, "itg", next)
		replay <- result{ok, err}
	}()
	select {
	case <-sampled:
	case <-time.After(10 * time.Second):
		t.Fatal("first sweep never sampled the source")
	}
	setConsent(t, h, third, "export", "allow", "winning-sweep")
	ok, err = h.orch.QueueDocRecord(ctx, third, "itg", next)
	close(release)
	second := <-replay
	if err != nil || !ok || second.queued || second.err != nil {
		t.Errorf("concurrent sweeps must queue exactly once, first=%v/%v duplicate=%v/%v", ok, err, second.queued, second.err)
	}
	drainConsent(t, h)
	if len(itg.Assets()) != 3 {
		t.Error("a new documentation interval must recover under the current opt-in")
	}

	legacy := bucket.Add(30 * time.Minute)
	raw, err := json.Marshal(orchestrator.DocRecordRequest{TargetID: "itg", Bucket: legacy})
	if err != nil {
		t.Fatal(err)
	}
	err = h.store.WithTenant(ctx, third, func(tx pgx.Tx) error {
		_, err := h.srv.Outbox().EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: third, Destination: orchestrator.DestinationDocRecord, IdempotencyKey: orchestrator.DocRecordKey("itg", legacy), Payload: raw,
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.orch.QueueDocRecord(ctx, third, "itg", legacy); ok || err != nil {
		t.Errorf("older payload without a cutoff must be replayable, got %v %v", ok, err)
	}
}
