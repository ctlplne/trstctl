// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// brokenEstate is one installation in the states that an operator asks about.
type brokenEstate struct {
	h                         *roleHarness
	admin, reader             string
	refused, renewal, expired string
	gone, offTarget           string
}

func newBrokenEstate(t *testing.T) *brokenEstate {
	t.Helper()
	h, _, refused := servedHostRevocationFixtureWith(t, func(d *Deps) {
		withMCPWriteToolsEnabled()(d)
		d.AIRateMax = 10000
	})
	ctx := t.Context()
	e := &brokenEstate{h: h, refused: refused}
	e.admin = seedScopedTokenSubject(t, h.store, h.tenant, "estate-admin", "*")

	// A host refuses a first installation.
	job := claimOneRenewal(t, ctx, h)
	key, err := crypto.GenerateHostSubjectKey("mail.revocation.test", []string{"mail.revocation.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	if _, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER}); err != nil {
		t.Fatal(err)
	}
	detail := transport.JoinHostDetail(transport.RenewInstallRefusedWrite, []string{"the path is outside the allowed roots"})
	if result, err := h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, detail, "")); err != nil || !result.Accepted {
		t.Fatalf("failure report: result=%v err=%v", result, err)
	}

	// Its notice cannot be delivered.
	box := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(1))
	refuse := orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error {
		return errors.New("the mail relay refused the message")
	})
	for i := 0; i < 20; i++ {
		delivered, err := box.DispatchOneScoped(ctx, refuse, orchestrator.DestinationScope{IncludePrefixes: []string{"notification."}})
		if err != nil {
			t.Fatal(err)
		}
		if !delivered {
			break
		}
	}

	// A renewal fails. The orchestrator takes the identity through the states of one.
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "Renewal team", "renewal@example.test")
	if err != nil {
		t.Fatal(err)
	}
	renewal, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "renewal.revocation.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.renewal = renewal.ID
	for _, to := range []orchestrator.State{orchestrator.StateIssued, orchestrator.StateDeployed, orchestrator.StateRenewing, orchestrator.StateRenewalFailed} {
		if err := h.srv.orch.Transition(ctx, h.tenant, renewal.ID, to, "the CA did not answer"); err != nil {
			t.Fatal(err)
		}
	}

	// A certificate has ended, and nobody answers for it.
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	der, err := crypto.SelfSignedCACert(signer, "Ended Long Ago", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/certificates", e.admin, "import-ended",
		map[string]any{"pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
	var made struct{ ID string }
	if status >= 300 || json.Unmarshal(raw, &made) != nil {
		t.Fatalf("import: %d %s", status, raw)
	}
	e.expired = made.ID
	time.Sleep(3 * time.Second)

	// One host is offline, and the host of a destination is gone.
	e.gone = uuid.NewString()
	for _, a := range []store.Agent{
		{ID: uuid.NewString(), TenantID: h.tenant, Name: "offline host", Status: "offline", Roles: []string{"host"}},
		{ID: e.gone, TenantID: h.tenant, Name: "removed host", Status: "active", Roles: []string{"host"}},
	} {
		if err := h.store.UpsertAgent(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	config, err := json.Marshal(map[string]any{"executor": "agent", "required_agent_id": e.gone, "required_agent_role": "host",
		"cert_path": "/gone/tls.crt", "key_path": "/gone/tls.key"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := h.srv.orch.UpsertDeploymentTarget(ctx, h.tenant, store.DeploymentTarget{Name: "gone/web", Type: "nginx", Config: config, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	e.offTarget = target.ID
	if _, err := h.srv.orch.OffboardAgent(ctx, h.tenant, e.gone, "the machine was removed"); err != nil {
		t.Fatal(err)
	}

	var scopes []string
	for _, permission := range authz.KnownPermissions() {
		if strings.HasSuffix(permission, ":read") {
			scopes = append(scopes, permission)
		}
	}
	e.reader, _ = makeAssistantKey(t, h.servedHarness, e.admin, "sweep", scopes...)
	return e
}

// apiAddressInWords finds an address of the API in the words of an answer, where a reason
// belongs. The sentence that says which route was read is the one exception.
var (
	apiReadSentence   = regexp.MustCompile(`^Read [A-Z]+ /api/[^ ]+\.`)
	apiAddressInWords = regexp.MustCompile(`/api/v1/`)
)

var featureOff = regexp.MustCompile(`is not (configured|enabled|licensed|set up)|are not configured`)

// Every read tool of the catalog answers in a broken installation: no server error, no answer
// that the assistant's own filter refuses, and no address of the API where a reason belongs.
func TestServedEveryAssistantReadToolAnswersInABrokenInstallation(t *testing.T) {
	e := newBrokenEstate(t)
	h := e.h
	status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools?set=all&schemas=true", e.reader, "", nil)
	var listing struct {
		Tools        []string                   `json:"tools"`
		Impact       map[string]string          `json:"impact"`
		InputSchemas map[string]json.RawMessage `json:"input_schemas"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &listing) != nil || len(listing.Tools) < 100 {
		t.Fatalf("tool list: %d, %d tools", status, len(listing.Tools))
	}

	// Every ID that exists is tried wherever a tool asks for one.
	ids := []string{e.refused, e.renewal, e.expired, e.offTarget, e.gone, "email", "trstctl-issuing-ca", uuid.NewString()}
	for _, path := range []string{"/api/v1/identities", "/api/v1/certificates", "/api/v1/owners", "/api/v1/agents",
		"/api/v1/notifications", "/api/v1/connectors/targets", "/api/v1/connectors/deliveries", "/api/v1/profiles", "/api/v1/approval-requests"} {
		var page struct{ Items []struct{ ID string } }
		if status, raw := doBearer(t, h.ts, http.MethodGet, path+"?limit=3", e.admin, "", nil); status == http.StatusOK {
			_ = json.Unmarshal(raw, &page)
		}
		for _, item := range page.Items {
			if item.ID != "" && !slices.Contains(ids, item.ID) {
				ids = append(ids, item.ID)
			}
		}
	}

	calls, answered := 0, 0
	problems := map[string]string{}
	call := func(tool string, args map[string]any) {
		calls++
		status, raw := aiReq(t, h.servedHarness, http.MethodPost, "/api/v1/mcp/tools/"+tool, e.reader, args)
		sent, _ := json.Marshal(args)
		report := func(what string) {
			if problems[tool] == "" {
				problems[tool] = what + " with " + string(sent) + ": " + strconv.Itoa(status) + " " + string(raw[:min(len(raw), 400)])
			}
		}
		// A feature that this installation does not have says so; that is an answer.
		if (status == http.StatusNotImplemented || status == http.StatusServiceUnavailable) && featureOff.Match(raw) {
			return
		}
		if status >= 500 {
			report("a server error")
			return
		}
		var answer struct {
			Text     string              `json:"text"`
			Detail   string              `json:"detail"`
			Findings []mcpserver.Finding `json:"findings"`
		}
		if json.Unmarshal(raw, &answer) != nil {
			report("no JSON")
			return
		}
		words := []string{apiReadSentence.ReplaceAllString(answer.Text, ""), answer.Detail}
		for _, f := range answer.Findings {
			words = append(words, f.Summary)
		}
		if apiAddressInWords.MatchString(strings.Join(words, "\n")) {
			report("an address of the API")
		}
		if status == http.StatusOK {
			answered++
		}
	}
	for _, tool := range listing.Tools {
		if listing.Impact[tool] != string(mcpserver.Read) {
			continue
		}
		var schema struct {
			Properties map[string]struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"properties"`
		}
		_ = json.Unmarshal(listing.InputSchemas[tool], &schema)
		call(tool, map[string]any{})
		for param := range schema.Properties["path_params"].Properties {
			for _, id := range ids {
				call(tool, map[string]any{"path_params": map[string]string{param: id}})
			}
		}
		if _, subject := schema.Properties["subject"]; subject {
			for _, id := range append([]string{"mail.revocation.test"}, ids...) {
				call(tool, map[string]any{"subject": id})
			}
		}
	}
	t.Logf("%d calls, %d answered", calls, answered)
	for _, tool := range slices.Sorted(maps.Keys(problems)) {
		t.Errorf("%s: %s", tool, problems[tool])
	}
}

// The same estate counts the same by the assistant, the API, the command line and the reads
// that the console draws its pages from.
func TestServedFailuresAndGapsCountTheSameByEveryWayIn(t *testing.T) {
	e := newBrokenEstate(t)
	h := e.h
	api := func(path string, into any) {
		t.Helper()
		status, raw := doBearer(t, h.ts, http.MethodGet, path, e.admin, "", nil)
		if status != http.StatusOK || json.Unmarshal(raw, into) != nil {
			t.Fatalf("%s: %d %s", path, status, raw)
		}
	}
	command := func(into any, args ...string) {
		t.Helper()
		var out, errs bytes.Buffer
		env := cli.Env{Server: h.ts.URL, Token: e.admin, Tenant: h.tenant, HTTPClient: h.ts.Client()}
		if code := cli.Run(t.Context(), args, env, io.LimitReader(nil, 0), &out, &errs); code != 0 || json.Unmarshal(out.Bytes(), into) != nil {
			t.Fatalf("%v: %d %s", args, code, errs.String())
		}
	}
	type attention struct {
		DeliveriesFailed *int              `json:"deliveries_failed"`
		RenewalsFailed   *int              `json:"renewals_failed"`
		Refused          []json.RawMessage `json:"installations_refused"`
	}
	var home, typed attention
	api("/api/v1/home/attention", &home) // Home in the console draws from this read.
	command(&typed, "home", "attention")
	answer, raw := callMCPTool(t, h.servedHarness, e.reader, "rest_get_certificate_health", nil)
	said := func(name string) string { return attributeOfAny(answer, "home", name) }
	for name, counts := range map[string][2]int{
		"deliveries_failed":     {*home.DeliveriesFailed, *typed.DeliveriesFailed},
		"renewals_failed":       {*home.RenewalsFailed, *typed.RenewalsFailed},
		"installations_refused": {len(home.Refused), len(typed.Refused)},
	} {
		if counts[0] != counts[1] || said(name) != strconv.Itoa(counts[0]) {
			t.Errorf("%s: console %d, command line %d, assistant %q", name, counts[0], counts[1], said(name))
		}
	}
	if len(home.Refused) != 1 || *home.RenewalsFailed != 1 {
		t.Errorf("the estate is not in the states it was put into: %+v", home)
	}

	type dashboard struct {
		Summary      map[string]any `json:"summary"`
		WithoutOwner int            `json:"without_owner"`
	}
	var health, healthTyped dashboard
	api("/api/v1/certificates/health", &health) // The console's overview draws from this read.
	command(&healthTyped, "certificates", "health")
	for _, name := range []string{"total", "active", "expired", "revoked", "expiring_30d"} {
		served, _ := health.Summary[name].(float64)
		by, _ := healthTyped.Summary[name].(float64)
		if served != by || attributeOfAny(answer, "", name) != strconv.Itoa(int(served)) {
			t.Errorf("certificates %s: API %v, command line %v, assistant %q: %s", name, served, by, attributeOfAny(answer, "", name), raw)
		}
	}
	if expired, _ := health.Summary["expired"].(float64); expired != 1 {
		t.Errorf("expired = %v", expired)
	}

	var queue, queueTyped struct {
		Total int `json:"records_total"`
	}
	var attribution struct {
		Summary map[string]int `json:"summary"`
	}
	api("/api/v1/owners/unowned", &queue)
	command(&queueTyped, "owners", "unowned")
	api("/api/v1/ownership/attribution", &attribution) // The ownership page draws from this read.
	unowned, raw := callMCPTool(t, h.servedHarness, e.reader, "rest_list_unowned_identities", nil)
	if queue.Total == 0 || queue.Total != queueTyped.Total || queue.Total != attribution.Summary["orphaned"] ||
		!strings.Contains(unowned.Text, strconv.Itoa(queue.Total)+" records have no owner") {
		t.Errorf("without owner: API %d, command line %d, console %d, assistant %s", queue.Total, queueTyped.Total, attribution.Summary["orphaned"], raw)
	}

	// The notice that could not be delivered says why.
	var dead struct{ Items []struct{ ID string } }
	api("/api/v1/notifications?status=dead", &dead)
	if len(dead.Items) == 0 {
		t.Fatal("no notification is undelivered")
	}
	var recorded struct {
		LastError string `json:"last_error"`
	}
	api("/api/v1/notifications/"+dead.Items[0].ID, &recorded)
	notice, raw := callMCPTool(t, h.servedHarness, e.reader, "rest_get_notification", map[string]any{"path_params": map[string]any{"id": dead.Items[0].ID}})
	if recorded.LastError == "" || attributeOfAny(notice, "notification", "failure_reason") != recorded.LastError {
		t.Errorf("why the notification failed: %s", raw)
	}

	// An access key does not decide what an assistant asks for, and is told who does.
	writer, _ := makeAssistantKey(t, h.servedHarness, e.admin, "estate-writer", "owners:read", "owners:write")
	status, proposal := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_create_owner", writer, "propose-owner",
		map[string]any{"body": map[string]any{"kind": "team", "name": "Night shift", "email": "night@example.test"}})
	var proposed mcpWriteResult
	if status != http.StatusAccepted || json.Unmarshal(proposal, &proposed) != nil {
		t.Fatalf("proposal: %d %s", status, proposal)
	}
	keyHolder := seedScopedTokenSubject(t, h.store, h.tenant, "estate-key", "access:write")
	row := servedApprovalRow(t, h.servedHarness, keyHolder, proposed.ApprovalRequestID)
	status, refusal := doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+proposed.ApprovalRequestID+"/approvals", keyHolder, "key-decides",
		map[string]any{"intent_digest": row.Digest})
	if status != http.StatusForbidden || !strings.Contains(string(refusal), "sign in to the console, a person decides here") {
		t.Errorf("approval by access key = %d %s", status, refusal)
	}
}
