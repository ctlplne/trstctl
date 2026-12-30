// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestApprovalRequestsListReadsOnlyGenuinePendingRequests(t *testing.T) {
	var captured capture
	srv := mockServer(t, http.StatusOK, `{"items":[]}`, &captured)
	env := cli.Env{Server: srv.URL, Token: "approver-token", Tenant: "tenant-1", HTTPClient: srv.Client()}

	code, _, stderr := run(t, []string{"approval-requests", "list", "--status", "pending", "--limit", "100", "--cursor", "next-page"}, env, "")
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, stderr)
	}
	if captured.Method != http.MethodGet || captured.Path != "/api/v1/approval-requests" {
		t.Fatalf("request = %s %s, want GET /api/v1/approval-requests", captured.Method, captured.Path)
	}
	if captured.Query != (url.Values{
		"status": []string{"pending"}, "limit": []string{"100"}, "cursor": []string{"next-page"},
	}).Encode() {
		t.Fatalf("query = %q, want paginated pending queue query", captured.Query)
	}
	if len(captured.Body) != 0 || captured.Header.Get("Idempotency-Key") != "" {
		t.Fatalf("read-only approval request list sent mutation material: body=%q idempotency=%q", captured.Body, captured.Header.Get("Idempotency-Key"))
	}
}

func TestApprovalRequestsDenyBindsExactRequestDigestAndReason(t *testing.T) {
	var captured capture
	srv := mockServer(t, http.StatusOK, `{"id":"019fec49-6641-7131-ae7f-17f7ea4b5e0e","status":"denied","approval_count":0,"required_approvals":2}`, &captured)
	env := cli.Env{Server: srv.URL, HTTPClient: srv.Client()}

	requestID := "019fec49-6641-7131-ae7f-17f7ea4b5e0e"
	intentDigest := "sha256:8ec59a9c"
	code, _, stderr := run(t, []string{"approval-requests", "deny", requestID, intentDigest, "unsafe rollout window"}, env, "")
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, stderr)
	}
	if captured.Method != http.MethodPost || captured.Path != "/api/v1/approval-requests/"+requestID+"/denials" {
		t.Fatalf("request = %s %s, want exact denial route", captured.Method, captured.Path)
	}
	var body map[string]string
	if err := json.Unmarshal(captured.Body, &body); err != nil {
		t.Fatalf("decode request body: %v", err)
	}
	if len(body) != 2 || body["intent_digest"] != intentDigest || body["reason"] != "unsafe rollout window" {
		t.Fatalf("body = %#v, want exact digest and denial reason", body)
	}
	if captured.Header.Get("Idempotency-Key") == "" {
		t.Fatal("denial mutation did not send an Idempotency-Key")
	}
}

func TestApprovalRequestsApproveBindsExactRequestIDAndIntentDigest(t *testing.T) {
	var captured capture
	srv := mockServer(t, http.StatusOK, `{"id":"019fec49-6641-7131-ae7f-17f7ea4b5e0e","status":"pending","approval_count":1,"required_approvals":2}`, &captured)
	env := cli.Env{Server: srv.URL, HTTPClient: srv.Client()}

	requestID := "019fec49-6641-7131-ae7f-17f7ea4b5e0e"
	intentDigest := "sha256:8ec59a9c"
	code, _, stderr := run(t, []string{"approval-requests", "approve", requestID, intentDigest}, env, "")
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, stderr)
	}
	if captured.Method != http.MethodPost || captured.Path != "/api/v1/approval-requests/"+requestID+"/approvals" {
		t.Fatalf("request = %s %s, want exact approval-request route", captured.Method, captured.Path)
	}
	var body map[string]string
	if err := json.Unmarshal(captured.Body, &body); err != nil {
		t.Fatalf("decode request body: %v", err)
	}
	if len(body) != 1 || body["intent_digest"] != intentDigest {
		t.Fatalf("body = %#v, want only exact intent_digest", body)
	}
	if captured.Header.Get("Idempotency-Key") == "" {
		t.Fatal("approval mutation did not send an Idempotency-Key")
	}
}

func approvalWaitingServer(t *testing.T, keys *[]string, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*keys = append(*keys, r.Header.Get("Idempotency-Key"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

const waitingProblem = `{"status":403,"detail":"dual control: awaits 1 distinct approval","code":"approval_required:secret","approval_request_id":"r1","approval_status":"pending"}`

func TestApprovalWaitingCommandKeepsItsKeyUntilItIsDone(t *testing.T) {
	var keys []string
	srv := approvalWaitingServer(t, &keys, http.StatusForbidden, waitingProblem)
	dir := t.TempDir()
	env := cli.Env{Server: srv.URL, Token: "t", Tenant: "tenant-1", HTTPClient: srv.Client(), ConfigDir: dir}
	args := []string{"approval-requests", "deny", "r1", "sha256:aa", "no"}

	_, _, first := run(t, args, env, "")
	if !strings.Contains(first, "run the same command again") {
		t.Fatalf("hint missing: %s", first)
	}
	_, _, second := run(t, args, env, "")
	if len(keys) != 2 || keys[0] == "" || keys[0] != keys[1] {
		t.Fatalf("keys = %v, want the first key reused", keys)
	}
	if !strings.Contains(second, "Using the Idempotency-Key of the first attempt") {
		t.Fatalf("the reuse was not announced: %s", second)
	}
	info, err := os.Stat(filepath.Join(dir, "approval-keys.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("memory file = (%v, %v), want mode 0600", info, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "approval-keys.json")) // #nosec G304 -- the test's own folder (CWE-22)
	for _, secret := range []string{"sha256:aa", "tenant-1"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("memory file holds %q: %s", secret, raw)
		}
	}

	otherArgs := []string{"approval-requests", "deny", "r1", "sha256:aa", "another reason"}
	run(t, otherArgs, env, "")
	if keys[2] == keys[0] {
		t.Fatal("another command reused the key")
	}

	run(t, append([]string{"--idempotency-key", "mine"}, args...), env, "")
	if keys[3] != "mine" {
		t.Fatalf("explicit key = %q, want mine", keys[3])
	}
}

func TestApprovalMemoryEndsWithSuccessDenialOrOption(t *testing.T) {
	args := []string{"approval-requests", "deny", "r1", "sha256:aa", "no"}
	var keys []string
	dir := t.TempDir()
	envFor := func(srv *httptest.Server) cli.Env {
		return cli.Env{Server: srv.URL, Token: "t", HTTPClient: srv.Client(), ConfigDir: dir}
	}
	waiting := approvalWaitingServer(t, &keys, http.StatusForbidden, waitingProblem)
	run(t, args, envFor(waiting), "")

	// The entry belongs to the server that was asked.
	other := approvalWaitingServer(t, &keys, http.StatusForbidden, waitingProblem)
	run(t, args, envFor(other), "")
	if keys[1] == keys[0] {
		t.Fatal("the key of a command on another server was reused")
	}

	for name, answer := range map[string]struct {
		status int
		body   string
	}{
		"done":    {http.StatusOK, `{}`},
		"denied":  {http.StatusForbidden, `{"code":"approval_denied","approval_request_id":"r1","approval_status":"denied"}`},
		"expired": {http.StatusForbidden, `{"code":"approval_required:secret","approval_request_id":"r1","approval_status":"expired"}`},
	} {
		status, body := http.StatusForbidden, waitingProblem
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			keys = append(keys, r.Header.Get("Idempotency-Key"))
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(srv.Close)
		env := envFor(srv)
		run(t, args, env, "")
		status, body = answer.status, answer.body
		run(t, args, env, "") // reuses the key and ends the command
		reused := keys[len(keys)-1] == keys[len(keys)-2]
		run(t, args, env, "")
		if !reused || keys[len(keys)-1] == keys[len(keys)-2] {
			t.Fatalf("%s: reused=%v, then the key must be fresh: %v", name, reused, keys)
		}
	}

	off := envFor(waiting)
	off.NoKeyMemory = true
	run(t, args, off, "")
	run(t, args, off, "")
	if keys[len(keys)-1] == keys[len(keys)-2] {
		t.Fatal("the memory was used although it is switched off")
	}

	broken := envFor(waiting)
	broken.ConfigDir = filepath.Join(dir, "file")
	if err := os.WriteFile(broken.ConfigDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := run(t, args, broken, "")
	if code != 1 || !strings.Contains(stderr, "warning: could not remember") {
		t.Fatalf("unwritable folder = (%d, %s), want a warning and the refusal's exit code", code, stderr)
	}
}

// While one key holds the approval, the server refuses another. The refused key must not
// replace the one that the CLI remembers.
func TestApprovalAlreadyGrantedKeepsTheRememberedKey(t *testing.T) {
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		if keys[len(keys)-1] == keys[0] {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, waitingProblem)
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"status":409,"code":"approval_already_granted","approval_request_id":"r1","approval_status":"approved"}`)
	}))
	t.Cleanup(srv.Close)
	env := cli.Env{Server: srv.URL, Token: "t", HTTPClient: srv.Client(), ConfigDir: t.TempDir()}
	args := []string{"approval-requests", "deny", "r1", "sha256:aa", "no"}
	run(t, args, env, "")
	run(t, append([]string{"--idempotency-key", "wrong"}, args...), env, "")
	run(t, args, env, "")
	if len(keys) != 3 || keys[1] != "wrong" || keys[2] != keys[0] {
		t.Fatalf("keys = %v, want the first key again after the refused one", keys)
	}
}

// Withdrawing takes only the request's ID; the server decides whose request it is.
func TestApprovalRequestsWithdrawPostsTheWithdrawal(t *testing.T) {
	var captured capture
	srv := mockServer(t, http.StatusOK, `{"id":"r1","status":"superseded","ended_reason":"withdrawn_by_requester"}`, &captured)
	env := cli.Env{Server: srv.URL, Token: "requester-token", Tenant: "tenant-1", HTTPClient: srv.Client(), ConfigDir: t.TempDir()}

	code, _, stderr := run(t, []string{"approval-requests", "withdraw", "r1"}, env, "")
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, stderr)
	}
	if captured.Method != http.MethodPost || captured.Path != "/api/v1/approval-requests/r1/withdrawals" {
		t.Fatalf("request = %s %s, want POST /api/v1/approval-requests/r1/withdrawals", captured.Method, captured.Path)
	}
	if captured.Header.Get("Idempotency-Key") == "" {
		t.Fatal("a withdrawal is a mutation and carries an Idempotency-Key")
	}
}

// One command asks for the certificate of a key: the flags become the request.
func TestCodeSigningKeysIssueCertificateSendsTheRequest(t *testing.T) {
	var captured capture
	srv := mockServer(t, http.StatusOK, `{"key_id":"release-key"}`, &captured)
	env := cli.Env{Server: srv.URL, Token: "operator-token", Tenant: "tenant-1", HTTPClient: srv.Client(), ConfigDir: t.TempDir()}

	code, _, stderr := run(t, []string{"code-signing", "keys", "issue-certificate", "release-key", "--ca", "ca-1", "--profile", "release", "--ttl", "90d"}, env, "")
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, stderr)
	}
	if captured.Method != http.MethodPost || captured.Path != "/api/v1/code-signing/keys/release-key/certificate-issuances" {
		t.Fatalf("request = %s %s", captured.Method, captured.Path)
	}
	var body map[string]any
	if err := json.Unmarshal(captured.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body["ca_id"] != "ca-1" || body["profile_name"] != "release" || body["ttl_seconds"] != float64(90*86400) || captured.Query != "" {
		t.Fatalf("body = %v query = %q", body, captured.Query)
	}
	if code, _, stderr := run(t, []string{"code-signing", "keys", "issue-certificate", "release-key", "--profile", "release"}, env, ""); code == 0 || !strings.Contains(stderr, "requires --ca") {
		t.Fatalf("without --ca: exit %d, stderr %q; want it to name the missing flag", code, stderr)
	}
	if code, _, stderr := run(t, []string{"code-signing", "keys", "issue-certificate", "release-key", "--ca", "c", "--profile", "p", "--ttl", "soon"}, env, ""); code == 0 || !strings.Contains(stderr, "--ttl") {
		t.Fatalf("with a bad --ttl: exit %d, stderr %q", code, stderr)
	}
}

// A command that waited for an approval forgets its key once the request was withdrawn, so that
// asking again makes a new request instead of repeating the withdrawn one.
func TestApprovalMemoryForgetsAKeyWhoseRequestWasWithdrawn(t *testing.T) {
	var captured capture
	body := `{"detail":"codesign: approval_required:codesign:abc request_id=r1 intent_digest=sha256:x: approval request r1 (sha256:x) was withdrawn by its requester","status":403}`
	srv := mockServer(t, http.StatusForbidden, body, &captured)
	dir := t.TempDir()
	env := cli.Env{Server: srv.URL, Token: "t", Tenant: "tenant-1", HTTPClient: srv.Client(), ConfigDir: dir}

	_, _, stderr := run(t, []string{"code-signing", "keys", "disable", "release-key", "--reason", "x"}, env, "")
	if !strings.Contains(stderr, "ended") || strings.Contains(stderr, "second person must approve") {
		t.Fatalf("stderr = %q; want the hint that the request ended", stderr)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "approval-keys.json")); err == nil && strings.Contains(string(raw), "key") { // #nosec G304 -- the test's own temp directory (CWE-22)
		t.Fatalf("the key of the withdrawn request is still remembered: %s", raw)
	}
}

const certificateSetWaiting = `{"status":403,"code":"certificate_approval_required","detail":"Revoking 3 certificates needs a second person. dual control: approval request r1 awaits 1 distinct approval(s)","approval_request_id":"r1","approval_status":"pending","certificate_count":3}`

func TestCertificatesBulkRevokeWaitingForASecondPersonKeepsItsKey(t *testing.T) {
	var keys []string
	srv := approvalWaitingServer(t, &keys, http.StatusForbidden, certificateSetWaiting)
	dir := t.TempDir()
	env := cli.Env{Server: srv.URL, Token: "t", Tenant: "tenant-1", HTTPClient: srv.Client(), ConfigDir: dir}
	args := []string{"--force", "certificates", "bulk-revoke", "-f", "-"}
	body := `{"certificate_ids":["11111111-1111-1111-1111-111111111111"],"reason":"keyCompromise"}`

	code, _, first := run(t, args, env, body)
	if code == 0 || !strings.Contains(first, "run the same command again") {
		t.Fatalf("exit %d, hint missing: %s", code, first)
	}
	_, _, second := run(t, args, env, body)
	if len(keys) != 2 || keys[0] == "" || keys[0] != keys[1] {
		t.Fatalf("keys = %v, want the key of the first attempt on the second", keys)
	}
	if !strings.Contains(second, "Using the Idempotency-Key of the first attempt") {
		t.Fatalf("the reuse was not announced: %s", second)
	}
}

const certificateSoloWaiting = `{"status":403,"code":"certificate_approval_required","detail":"Review the request and use --single-operator=true to approve it alone.","approval_request_id":"r1","approval_status":"pending","may_approve_alone":true}`

func TestPendingCertificateApprovalRespectsSoloGuidance(t *testing.T) {
	var keys []string
	srv := approvalWaitingServer(t, &keys, http.StatusForbidden, certificateSoloWaiting)
	env := cli.Env{Server: srv.URL, Token: "t", Tenant: "tenant-1", HTTPClient: srv.Client(), ConfigDir: t.TempDir()}
	args := []string{"--force", "certificates", "bulk-revoke", "-f", "-"}
	body := `{"certificate_ids":["11111111-1111-1111-1111-111111111111"],"reason":"keyCompromise"}`
	for i := 0; i < 2; i++ {
		code, _, message := run(t, args, env, body)
		if code == 0 || !strings.Contains(message, "--single-operator=true") || strings.Contains(message, "second person") || !strings.Contains(message, "run the same command again") {
			t.Fatalf("run %d: exit %d: %s", i, code, message)
		}
	}
	if len(keys) != 2 || keys[0] == "" || keys[0] != keys[1] {
		t.Fatalf("pending operation was retried with different keys: %v", keys)
	}
}
