// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const heldDetail = "dual control: approval_required:secret:apps/x request_id=7a1f-0001 intent_digest=sha256:abc: this exact secret change awaits distinct approval"

func TestApprovalRefusalNamesWhatWaitsForWhomAndNextStep(t *testing.T) {
	t.Parallel()
	msg := (&Error{StatusCode: http.StatusForbidden, Detail: heldDetail}).Error()
	for _, want := range []string{"7a1f-0001", "second person", "run apply again"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	if plain := (&Error{StatusCode: http.StatusForbidden, Detail: "forbidden"}).Error(); strings.Contains(plain, "approve") {
		t.Errorf("an ordinary 403 reads as an approval wait: %q", plain)
	}
}

// approvalServer holds the first PUT with a 403 until the request leaves the
// pending list, then accepts the repeat, and records every idempotency key.
type approvalServer struct {
	mu       sync.Mutex
	keys     []string
	polls    int
	approveN int // polls that still list the request as pending
	deny     bool
}

func (a *approvalServer) handler(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.Method + " " + r.URL.Path {
	case "GET /api/v1/approval-requests":
		a.polls++
		if a.polls <= a.approveN {
			_, _ = w.Write([]byte(`{"items":[{"id":"7a1f-0001"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
	case "PUT /api/v1/secrets/store/apps/x":
		a.keys = append(a.keys, r.Header.Get("Idempotency-Key"))
		if len(a.keys) == 1 || a.deny {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"detail":` + jsonString(heldDetail) + `}`))
			return
		}
		_, _ = w.Write([]byte(`{"name":"apps/x","version":2}`))
	default:
		http.NotFound(w, r)
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func newWaitingClient(t *testing.T, a *approvalServer, wait time.Duration) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(a.handler))
	t.Cleanup(srv.Close)
	c, err := NewClient(ClientConfig{Endpoint: srv.URL, Token: "tok", HTTPClient: srv.Client(), ApprovalWait: wait})
	if err != nil {
		t.Fatal(err)
	}
	c.approvalPoll = time.Millisecond
	return c
}

func TestApprovalWaitRepeatsTheChangeWithTheSameIdempotencyKey(t *testing.T) {
	t.Parallel()
	a := &approvalServer{approveN: 2}
	c := newWaitingClient(t, a, 10*time.Second)
	if _, err := c.RotateSecret(t.Context(), "apps/x", "v2", "tf-key-1"); err != nil {
		t.Fatalf("RotateSecret after approval: %v", err)
	}
	if len(a.keys) != 2 || a.keys[0] != "tf-key-1" || a.keys[1] != "tf-key-1" {
		t.Fatalf("idempotency keys = %v, want the same key twice", a.keys)
	}
}

func TestApprovalWaitEndsAtTheLimitWithTheRequestID(t *testing.T) {
	t.Parallel()
	a := &approvalServer{approveN: 1 << 30}
	c := newWaitingClient(t, a, 20*time.Millisecond)
	_, err := c.RotateSecret(t.Context(), "apps/x", "v2", "tf-key-1")
	if err == nil || !strings.Contains(err.Error(), "7a1f-0001") || !strings.Contains(err.Error(), "run apply again") {
		t.Fatalf("error = %v, want the request id and the next step", err)
	}
	if len(a.keys) != 1 {
		t.Fatalf("the change was sent %d times while it waited", len(a.keys))
	}
}

func TestApprovalWaitStopsWhenTheRequestIsDecidedAgainstTheChange(t *testing.T) {
	t.Parallel()
	a := &approvalServer{deny: true}
	c := newWaitingClient(t, a, 10*time.Second)
	_, err := c.RotateSecret(t.Context(), "apps/x", "v2", "tf-key-1")
	if err == nil || !strings.Contains(err.Error(), "nothing was applied") {
		t.Fatalf("error = %v", err)
	}
	if len(a.keys) != 2 {
		t.Fatalf("sent %d times, want one try and one repeat", len(a.keys))
	}
}

func TestNoApprovalWaitFailsAtOnce(t *testing.T) {
	t.Parallel()
	a := &approvalServer{}
	c := newWaitingClient(t, a, 0)
	if _, err := c.RotateSecret(t.Context(), "apps/x", "v2", "tf-key-1"); err == nil {
		t.Fatal("expected the approval wait error")
	}
	if a.polls != 0 || len(a.keys) != 1 {
		t.Fatalf("polls=%d sends=%d, want 0 and 1", a.polls, len(a.keys))
	}
}

func TestCreateProfileReportsAHeldChange(t *testing.T) {
	t.Parallel()
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"approval_id":"ap-9","state":"awaiting_approval","resource":"profile:web"}`))
	}))
	t.Cleanup(srv.Close)
	c, _ := NewClient(ClientConfig{Endpoint: srv.URL, HTTPClient: srv.Client()})
	got, pending, err := c.CreateProfile(t.Context(), "web", json.RawMessage(`{"max_validity":"1h"}`), 3, "k")
	if err != nil || pending == nil || pending.ApprovalID != "ap-9" || got.ID != "" {
		t.Fatalf("got=%+v pending=%+v err=%v", got, pending, err)
	}
	if body["expected_active_version"] != float64(3) {
		t.Fatalf("expected_active_version = %v, want 3", body["expected_active_version"])
	}
}

func TestGetActiveProfileFindsByNameAndReportsMissing(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"id":"a","name":"web","version":4,"active":true,"spec":{"max_validity":"72h"}}]}`))
	}))
	t.Cleanup(srv.Close)
	c, _ := NewClient(ClientConfig{Endpoint: srv.URL, HTTPClient: srv.Client()})
	got, err := c.GetActiveProfile(t.Context(), "web")
	if err != nil || got.Version != 4 {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if _, err := c.GetActiveProfile(t.Context(), "other"); !maybeNotFound(err) {
		t.Fatalf("missing profile error = %v, want a 404", err)
	}
}

func TestProfileSpecDriftIsDetectedFromTheActiveVersion(t *testing.T) {
	t.Parallel()
	written := types.StringValue(`{"max_validity": "24h", "allowed_ekus": ["serverAuth"]}`)
	same := []byte(`{"allowed_ekus":["serverAuth"],"max_validity":"24h"}`)
	other := []byte(`{"allowed_ekus":["serverAuth"],"max_validity":"72h"}`)
	if !specUnchanged(written, nil, same) {
		t.Error("a reordered, respaced spec shows as drift")
	}
	if specUnchanged(written, nil, other) {
		t.Error("a new version with another max_validity does not show as drift")
	}
	// The server adds defaults to what it stores: the digest taken at the last
	// apply keeps that from showing as drift, while a later change still does.
	withDefaults := []byte(`{"allowed_ekus":["serverAuth"],"max_validity":"24h","path_len":0}`)
	digest := digestValue(withDefaults)
	if !specUnchanged(written, digest, withDefaults) {
		t.Error("server defaults show as drift")
	}
	if specUnchanged(written, digest, []byte(`{"allowed_ekus":["serverAuth"],"max_validity":"72h","path_len":0}`)) {
		t.Error("a change next to server defaults does not show as drift")
	}
}

func TestEquivalentJSONKeepsStateWhenOnlyFormattingDiffers(t *testing.T) {
	t.Parallel()
	run := func(state, config string) types.String {
		resp := &planmodifier.StringResponse{PlanValue: types.StringValue(config)}
		keepEquivalentJSON().PlanModifyString(t.Context(), planmodifier.StringRequest{
			StateValue: types.StringValue(state), ConfigValue: types.StringValue(config), PlanValue: types.StringValue(config),
		}, resp)
		return resp.PlanValue
	}
	if got := run(`{"a":1,"b":2}`, "{\n \"b\": 2, \"a\": 1\n}"); got.ValueString() != `{"a":1,"b":2}` {
		t.Errorf("equivalent JSON planned %q", got.ValueString())
	}
	if got := run(`{"a":1}`, `{"a":2}`); got.ValueString() != `{"a":2}` {
		t.Errorf("changed JSON planned %q", got.ValueString())
	}
}

func TestFindOwnersFollowsPagesAndMatchesNameAndKind(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") == "" {
			_, _ = w.Write([]byte(`{"items":[{"id":"1","kind":"team","name":"sre"},{"id":"2","kind":"user","name":"sre"}],"next_cursor":"c2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"id":"3","kind":"team","name":"sre-two"}]}`))
	}))
	t.Cleanup(srv.Close)
	c, _ := NewClient(ClientConfig{Endpoint: srv.URL, HTTPClient: srv.Client()})
	all, err := c.FindOwners(t.Context(), "sre", "")
	if err != nil || len(all) != 2 {
		t.Fatalf("all=%v err=%v", all, err)
	}
	teams, err := c.FindOwners(t.Context(), "sre", "team")
	if err != nil || len(teams) != 1 || teams[0].ID != "1" {
		t.Fatalf("teams=%v err=%v", teams, err)
	}
}

func TestApprovalWaitConfigAcceptsDurationsOnly(t *testing.T) {
	t.Parallel()
	if d, err := parseApprovalWait("10m"); err != nil || d != 10*time.Minute {
		t.Fatalf("10m = %v, %v", d, err)
	}
	if d, err := parseApprovalWait(""); err != nil || d != 0 {
		t.Fatalf("empty = %v, %v", d, err)
	}
	for _, bad := range []string{"soon", "-5m", "10"} {
		if _, err := parseApprovalWait(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestProviderDeclaresEveryResourceAndDataSource(t *testing.T) {
	t.Parallel()
	p := New("test")()
	var resources, sources []string
	for _, f := range p.Resources(t.Context()) {
		var resp resource.MetadataResponse
		f().Metadata(t.Context(), resource.MetadataRequest{ProviderTypeName: "trstctl"}, &resp)
		resources = append(resources, resp.TypeName)
	}
	for _, f := range p.DataSources(t.Context()) {
		var resp datasource.MetadataResponse
		f().Metadata(t.Context(), datasource.MetadataRequest{ProviderTypeName: "trstctl"}, &resp)
		sources = append(sources, resp.TypeName)
	}
	wantResources := "trstctl_profile trstctl_pki_certificate trstctl_secret trstctl_owner trstctl_notification_channel trstctl_access_role " +
		"trstctl_deployment_target trstctl_endpoint trstctl_discovery_segment trstctl_discovery_source trstctl_notification_routing_policy"
	if got := strings.Join(resources, " "); got != wantResources {
		t.Errorf("resources = %q", got)
	}
	if got := strings.Join(sources, " "); got != "trstctl_owner trstctl_profile trstctl_certificate_authority trstctl_agent trstctl_deployment_target trstctl_endpoint_certificate" {
		t.Errorf("data sources = %q", got)
	}
}

func TestBusyServerAnswerIsRepeatedWithTheSameKey(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		n := len(keys)
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":"too many in-flight requests from this client"}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	c, _ := NewClient(ClientConfig{Endpoint: srv.URL, HTTPClient: srv.Client()})
	c.retryBase = time.Millisecond
	if err := c.DeleteAccessRole(t.Context(), "r", "tf-key"); err != nil {
		t.Fatalf("DeleteAccessRole: %v", err)
	}
	if len(keys) != 2 || keys[0] != "tf-key" || keys[1] != "tf-key" {
		t.Fatalf("keys = %v, want the same key twice", keys)
	}
}

// readProfile refreshes the resource against a server whose active version is
// the given one, starting from state that holds the spec written at version 1.
func readProfile(t *testing.T, activeVersion int, activeSpec string) profileResourceModel {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/profiles" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"id":"p-` + strconv.Itoa(activeVersion) + `","name":"web","version":` + strconv.Itoa(activeVersion) + `,"active":true,"created_by":"console","spec":` + activeSpec + `}]}`))
	}))
	t.Cleanup(srv.Close)
	client, err := NewClient(ClientConfig{Endpoint: srv.URL, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	res := &profileResource{client: client}
	written := profileResourceModel{
		ID: types.StringValue("p-1"), Name: types.StringValue("web"), SpecJSON: types.StringValue(`{"max_validity":"24h"}`),
		Version: types.Int64Value(1), Active: types.BoolValue(true), CreatedBy: types.StringValue("tf"), IdempotencyKey: types.StringValue("seed"),
	}
	if _, _, err := res.refresh(t.Context(), &written, nil); err != nil {
		t.Fatal(err)
	}
	return written
}

func TestProfileReadShowsAVersionSavedOutsideTerraform(t *testing.T) {
	t.Parallel()
	got := readProfile(t, 2, `{"max_validity":"72h"}`)
	if got.Version.ValueInt64() != 2 || got.CreatedBy.ValueString() != "console" {
		t.Errorf("version=%d created_by=%q, want the active version 2 from the console", got.Version.ValueInt64(), got.CreatedBy.ValueString())
	}
	if !sameJSON([]byte(got.SpecJSON.ValueString()), []byte(`{"max_validity":"72h"}`)) {
		t.Errorf("spec_json = %s, want the active spec so plan shows the difference", got.SpecJSON.ValueString())
	}
}

func TestProfileReadKeepsTheConfiguredSpecWhenNothingChanged(t *testing.T) {
	t.Parallel()
	got := readProfile(t, 1, `{ "max_validity": "24h" }`)
	if got.SpecJSON.ValueString() != `{"max_validity":"24h"}` {
		t.Errorf("spec_json = %s, want the text from state", got.SpecJSON.ValueString())
	}
}

// Somebody sets an owner back to what it was before the last apply. The next apply makes the
// same change from the same state again, and the server must not answer it with the old result.
func TestRepairingTheSameDriftAgainIsANewCall(t *testing.T) {
	first, err := newCallKey("owner", "update", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := newCallKey("owner", "update", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("two applies share the idempotency key %s", first)
	}
}
