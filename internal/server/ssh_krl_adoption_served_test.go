// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/sshkrl"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/projections"
	sshca "trstctl.com/trstctl/internal/protocols/ssh"
	"trstctl.com/trstctl/internal/store"
)

// hostKRLChecks stands in for one relying host's sshd: the KRL is checked by
// stock ssh-keygen where it is installed, so the served artifact must be a
// list OpenSSH reads.
type hostKRLChecks struct{ target string }

func (c hostKRLChecks) ActiveKRLPath(context.Context, string) (string, error) { return c.target, nil }
func (c hostKRLChecks) ValidateKRL(ctx context.Context, path string) error {
	if keygen, err := exec.LookPath("ssh-keygen"); err == nil {
		if out, err := exec.CommandContext(ctx, keygen, "-Q", "-l", "-f", path).CombinedOutput(); err != nil { // #nosec G204 -- fixed ssh-keygen argv over a test-owned temp path
			return errors.New(string(out))
		}
		return nil
	}
	data, err := os.ReadFile(path) // #nosec G304 -- test-owned KRL path under t.TempDir
	if err != nil {
		return err
	}
	_, err = sshkrl.ParseRevocations(data)
	return err
}
func (hostKRLChecks) ValidateSSHD(context.Context, string) error { return nil }
func (hostKRLChecks) Reload(context.Context) error               { return nil }
func (hostKRLChecks) Health(context.Context) error               { return nil }

// relyingHost is a host whose RevokedKeys file holds installed.
func relyingHost(t *testing.T, installed []byte) sshkrl.Config {
	t.Helper()
	dir := t.TempDir()
	target := filepath.Join(dir, "revoked_keys")
	if err := os.WriteFile(target, installed, 0o600); err != nil { // #nosec G703 -- target is a fixed name under t.TempDir, not request-derived
		t.Fatal(err)
	}
	return sshkrl.Config{TargetPath: target, SSHDConfigPath: filepath.Join(dir, "sshd_config"),
		RollbackDir: filepath.Join(dir, "rollbacks"), Checks: hostKRLChecks{target: target}, SkipReloadOnUnchanged: true}
}

func servedKRL(t *testing.T, h *servedHarness) []byte {
	t.Helper()
	resp, err := h.ts.Client().Get(h.ts.URL + "/ssh/krl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ssh/krl = %d %s", resp.StatusCode, data)
	}
	return data
}

// adoptKRL adopts as the one operator of a tenant with no second admin: it
// repeats the list's SHA-256 as the typed confirmation (C0463).
func adoptKRL(t *testing.T, h *servedHarness, token, key string, krl []byte) (int, []byte) {
	t.Helper()
	return adoptKRLQuery(t, h, token, key, "confirm_sha256="+crypto.SHA256Hex(krl), krl)
}

func adoptKRLQuery(t *testing.T, h *servedHarness, token, key, query string, krl []byte) (int, []byte) {
	t.Helper()
	target := h.ts.URL + "/api/v1/ssh/krl/adoptions"
	if query != "" {
		target += "?" + query
	}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(krl))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Idempotency-Key", key)
	resp, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

type krlAdoptionResult struct {
	Parts          int  `json:"parts"`
	AlreadyCarried bool `json:"already_carried"`
	Carried        struct {
		SerialRanges int `json:"serial_ranges"`
		KeyIDs       int `json:"key_ids"`
		ScopedToCA   int `json:"scoped_to_ca"`
	} `json:"carried"`
	PredecessorVersion uint64 `json:"predecessor_version"`
	KRL                struct {
		KRLVersion   uint64 `json:"krl_version"`
		RevokedCount int    `json:"revoked_count"`
	} `json:"krl"`
}

// A110: a host moves from its predecessor control plane's KRL lineage to a
// replacement's only after the replacement carries every predecessor
// revocation and has moved its version past the predecessor's. Before the
// adoption the host keeps its list; after it the host takes the new list, a
// stock ssh-keygen reads it, and a cold replay of the log serves it unchanged.
func TestServedSSHKRLAdoptionCarriesAPredecessorLineage(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{SSH: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}})
	token := seedScopedToken(t, h.store, h.tenant, "certs:write", "certs:read", "ssh:krl.adopt")

	// C0463: certs:write alone no longer adopts a KRL.
	writer := seedScopedToken(t, h.store, h.tenant, "certs:write", "certs:read")
	if status, _ := adoptKRL(t, h, writer, "c0463-writer", sshca.NewKRL().DistributeKRL(1)); status != http.StatusForbidden {
		t.Fatalf("a certs:write-only token adopted a KRL: status %d, want 403", status)
	}

	// The predecessor control plane's list as a host installed it: its own
	// count (40), two adjacent serials, and a PAM key ID.
	old := sshca.NewKRL()
	old.RevokeSerial(1001)
	old.RevokeSerial(1002)
	old.RevokeKeyID("pam:predecessor")
	predecessor := old.DistributeKRL(40)
	host := relyingHost(t, predecessor)

	// This control plane has its own revocation and its own, lower, count.
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/ssh/certificates/revoke", token, "a110-own", map[string]any{"serial": 7}); status != http.StatusOK {
		t.Fatalf("revoke = %d %s", status, body)
	}
	if _, err := sshkrl.Apply(t.Context(), host, servedKRL(t, h), crypto.SHA256Hex(servedKRL(t, h))); !errors.Is(err, sshkrl.ErrNotNewer) {
		t.Fatalf("host took the replacement list before adoption: %v", err)
	}

	status, body := adoptKRL(t, h, token, "a110-adopt-1", predecessor)
	var adopted krlAdoptionResult
	if status != http.StatusOK || json.Unmarshal(body, &adopted) != nil || adopted.Parts != 1 || adopted.AlreadyCarried ||
		adopted.Carried.SerialRanges != 1 || adopted.Carried.KeyIDs != 1 || adopted.PredecessorVersion != 40 || adopted.KRL.KRLVersion <= 40 {
		t.Fatalf("adopt = %d %s", status, body)
	}
	if status, replay := adoptKRL(t, h, token, "a110-adopt-1", predecessor); status != http.StatusOK || !bytes.Equal(replay, body) {
		t.Fatalf("idempotent replay = %d %s", status, replay)
	}
	status, body = adoptKRL(t, h, token, "a110-adopt-again", predecessor)
	var again krlAdoptionResult
	if status != http.StatusOK || json.Unmarshal(body, &again) != nil || !again.AlreadyCarried || again.Parts != 0 || again.KRL.KRLVersion != adopted.KRL.KRLVersion {
		t.Fatalf("adopting a carried list again = %d %s", status, body)
	}

	served := servedKRL(t, h)
	result, err := sshkrl.Apply(t.Context(), host, served, crypto.SHA256Hex(served))
	if err != nil || !result.Changed || result.PreviousVersion != 40 || result.Version != adopted.KRL.KRLVersion {
		t.Fatalf("host refused the adopted list: %+v %v", result, err)
	}
	installed, err := sshkrl.ParseRevocations(served)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{predecessor, sshca.NewKRL().DistributeKRL(0)} {
		have, err := sshkrl.ParseRevocations(want)
		if err != nil {
			t.Fatal(err)
		}
		if drop := installed.Dropped(have); !drop.Empty() {
			t.Fatalf("the served list drops predecessor revocations: %+v", drop)
		}
	}
	own := sshca.NewKRL()
	own.RevokeSerial(7)
	if have, _ := sshkrl.ParseRevocations(own.DistributeKRL(1)); !func() bool { d := installed.Dropped(have); return d.Empty() }() {
		t.Fatal("the served list lost this control plane's own revocation")
	}

	// An operator's own CA-scoped list (written by stock ssh-keygen) is carried
	// under the CA it names (C0463), so a host holding it also takes the
	// served list and no other CA's certificates are revoked by it.
	scoped, err := os.ReadFile(filepath.Join("..", "agent", "sshkrl", "testdata", "ssh-keygen-ca-scoped.krl"))
	if err != nil {
		t.Fatal(err)
	}
	status, body = adoptKRL(t, h, token, "a110-adopt-scoped", scoped)
	var kept krlAdoptionResult
	if status != http.StatusOK || json.Unmarshal(body, &kept) != nil || kept.Carried.ScopedToCA != 3 || kept.Carried.SerialRanges != 0 || kept.Carried.KeyIDs != 0 || kept.Parts != 1 {
		t.Fatalf("adopt CA-scoped list = %d %s", status, body)
	}
	served = servedKRL(t, h)
	wantScoped, err := sshkrl.ParseRevocations(scoped)
	if err != nil {
		t.Fatal(err)
	}
	afterScoped, err := sshkrl.ParseRevocations(served)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := afterScoped.Carried(), wantScoped.Carried(); len(got.Scoped) != 1 || len(want.Scoped) != 1 ||
		!bytes.Equal(got.Scoped[0].CAKey, want.Scoped[0].CAKey) || got.ScopedEntries() != 3 ||
		len(got.Serials) != len(installed.Carried().Serials) || len(got.KeyIDs) != len(installed.Carried().KeyIDs) {
		t.Fatalf("the CA-scoped entries were not kept under their CA alone: scoped=%d any-CA serial ranges %d key IDs %d", got.ScopedEntries(), len(got.Serials), len(got.KeyIDs))
	}
	if _, err := sshkrl.Apply(t.Context(), relyingHost(t, scoped), served, crypto.SHA256Hex(served)); err != nil {
		t.Fatalf("host holding the operator list refused the served list: %v", err)
	}

	// A cold replay of the log serves the same list.
	restored, err := newSSHProtocol(h.srv.protocols.ssh.ca, h.tenant, h.srv.protocols.ssh.guard, h.srv)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.restoreRevocations(context.Background(), h.log); err != nil {
		t.Fatalf("cold replay: %v", err)
	}
	if !bytes.Equal(restored.KRLBytes(), served) {
		t.Fatal("cold replay served a different KRL")
	}

	// Refusals record nothing.
	versionBefore := restored.KRLVersion()
	for name, krl := range map[string][]byte{
		"not a KRL":     []byte("revoked serials: 1, 2, 3"),
		"key not a key": badKeyKRL(),
	} {
		if status, body := adoptKRL(t, h, token, "a110-refuse-"+name, krl); status != http.StatusUnprocessableEntity {
			t.Fatalf("%s: adopt = %d %s", name, status, body)
		}
	}
	if status, body := adoptKRL(t, h, token, "a110-empty", nil); status != http.StatusBadRequest {
		t.Fatalf("empty body: adopt = %d %s", status, body)
	}
	if v := h.srv.protocols.ssh.KRLVersion(); v != versionBefore {
		t.Fatalf("a refused adoption moved the KRL version %d -> %d", versionBefore, v)
	}
}

// badKeyKRL is a list that revokes an "explicit key" which is not an SSH key.
func badKeyKRL() []byte {
	k := sshca.NewKRL()
	k.RevokeKey([]byte("not a public key"))
	return k.DistributeKRL(2)
}

// C0463: an adopted revocation is permanent. One operator adopts alone only
// in a tenant with no second admin, and only by repeating the list's SHA-256.
func TestC0463ASoleOperatorAdoptsOnlyOnATypedConfirmation(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{SSH: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}})
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "ssh:krl.adopt")
	old := sshca.NewKRL()
	old.RevokeSerial(41)
	predecessor := old.DistributeKRL(9)
	sum := crypto.SHA256Hex(predecessor)

	for name, query := range map[string]string{"none": "", "wrong": "confirm_sha256=" + strings.Repeat("0", 64), "approval": "approval_request_id=11111111-1111-4111-8111-111111111111"} {
		status, body := adoptKRLQuery(t, h, token, "c0463-sole-"+name, query, predecessor)
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "confirm_sha256") {
			t.Fatalf("adoption with %s confirmation = %d %s, want 422 naming confirm_sha256", name, status, body)
		}
	}
	if h.hasEvent(t, eventSSHKRLAdopted) || h.hasEvent(t, projections.EventSSHKRLAdoptionAuthorized) {
		t.Fatal("a refused adoption recorded an event")
	}
	status, body := adoptKRLQuery(t, h, token, "c0463-sole-ok", "confirm_sha256="+strings.ToUpper(sum), predecessor)
	var adopted struct {
		Status       string `json:"status"`
		SoleOperator bool   `json:"sole_operator"`
		Parts        int    `json:"parts"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &adopted) != nil || adopted.Status != "adopted" || !adopted.SoleOperator || adopted.Parts != 1 {
		t.Fatalf("confirmed sole-operator adoption = %d %s", status, body)
	}
	if !h.hasEvent(t, projections.EventSSHKRLAdoptionAuthorized) {
		t.Fatal("the sole-operator adoption left no authorization event to audit")
	}
}

// C0463: with two admins, the first call opens an approval request and
// records nothing; the requester cannot approve it; after the second admin
// approves, the call that names the request adopts, once.
func TestC0463ASecondAdminApprovesAnAdoption(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{SSH: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}})
	for _, subject := range []string{"ada@ops.example", "grace@ops.example"} {
		if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant, store.TenantMember{
			Subject: subject, DisplayName: subject, Roles: []string{"admin"}, Source: "test",
		}); err != nil {
			t.Fatal(err)
		}
	}
	scopes := []string{"certs:read", "certs:issue", "ssh:krl.adopt"}
	ada := seedScopedTokenSubject(t, h.store, h.tenant, "ada@ops.example", scopes...)
	grace := seedScopedTokenSubject(t, h.store, h.tenant, "grace@ops.example", scopes...)
	issuer := seedScopedTokenSubject(t, h.store, h.tenant, "ivan@ops.example", "certs:read", "certs:issue")

	old := sshca.NewKRL()
	old.RevokeSerial(52)
	old.RevokeKeyID("pam:old")
	predecessor := old.DistributeKRL(12)
	sum := crypto.SHA256Hex(predecessor)

	// A typed confirmation does not replace the second admin.
	if status, body := adoptKRLQuery(t, h, ada, "c0463-two-confirm", "confirm_sha256="+sum, predecessor); status != http.StatusUnprocessableEntity {
		t.Fatalf("one of two admins adopted alone on a confirmation: %d %s", status, body)
	}
	type view struct {
		Status               string `json:"status"`
		SoleOperator         bool   `json:"sole_operator"`
		Parts                int    `json:"parts"`
		AlreadyCarried       bool   `json:"already_carried"`
		ApprovalRequestID    string `json:"approval_request_id"`
		ApprovalIntentDigest string `json:"approval_intent_digest"`
		RequiredApprovals    int    `json:"required_approvals"`
	}
	status, body := adoptKRLQuery(t, h, ada, "c0463-two-open", "", predecessor)
	var pending view
	if status != http.StatusOK || json.Unmarshal(body, &pending) != nil || pending.Status != "pending_approval" ||
		pending.ApprovalRequestID == "" || pending.ApprovalIntentDigest == "" || pending.RequiredApprovals != 1 || pending.Parts != 0 {
		t.Fatalf("first call = %d %s, want a pending approval request", status, body)
	}
	if h.hasEvent(t, eventSSHKRLAdopted) || h.hasEvent(t, projections.EventSSHKRLAdoptionAuthorized) {
		t.Fatal("an unapproved adoption recorded an event")
	}
	named := "approval_request_id=" + pending.ApprovalRequestID
	status, body = adoptKRLQuery(t, h, ada, "c0463-two-early", named, predecessor)
	var early view
	if status != http.StatusOK || json.Unmarshal(body, &early) != nil || early.Status != "pending_approval" || h.hasEvent(t, eventSSHKRLAdopted) {
		t.Fatalf("adoption before approval = %d %s, want still pending and nothing recorded", status, body)
	}

	approve := "/api/v1/approval-requests/" + pending.ApprovalRequestID + "/approvals"
	decision := map[string]any{"intent_digest": pending.ApprovalIntentDigest, "reason": "checked the list"}
	if status, body := secretsReqKey(t, h, http.MethodPost, approve, ada, "c0463-self", decision); status < 400 {
		t.Fatalf("the requester approved their own adoption: %d %s", status, body)
	}
	// Issuing certificates is not the right to make revocations permanent.
	if status, body := secretsReqKey(t, h, http.MethodPost, approve, issuer, "c0463-issuer", decision); status != http.StatusForbidden {
		t.Fatalf("a reviewer without ssh:krl.adopt approved an adoption: %d %s", status, body)
	}
	// Another admin's approval of this list does not let a third party adopt.
	if status, body := secretsReqKey(t, h, http.MethodPost, approve, grace, "c0463-grace", decision); status != http.StatusOK {
		t.Fatalf("second admin approval = %d %s", status, body)
	}
	if status, body := adoptKRLQuery(t, h, grace, "c0463-two-other", named, predecessor); status < 400 {
		t.Fatalf("the approver adopted under the requester's approval: %d %s", status, body)
	}
	other := sshca.NewKRL()
	other.RevokeSerial(53)
	if status, body := adoptKRLQuery(t, h, ada, "c0463-two-otherlist", named, other.DistributeKRL(13)); status < 400 {
		t.Fatalf("an approval of one list adopted another: %d %s", status, body)
	}

	status, body = adoptKRLQuery(t, h, ada, "c0463-two-adopt", named, predecessor)
	var adopted view
	if status != http.StatusOK || json.Unmarshal(body, &adopted) != nil || adopted.Status != "adopted" || adopted.SoleOperator || adopted.Parts != 1 {
		t.Fatalf("approved adoption = %d %s", status, body)
	}
	if !h.hasEvent(t, projections.EventSSHKRLAdoptionAuthorized) {
		t.Fatal("the approved adoption left no authorization event")
	}
	request, err := h.store.GetOperationApproval(t.Context(), h.tenant, pending.ApprovalRequestID)
	if err != nil || request.Status != store.ApprovalStatusConsumed {
		t.Fatalf("approval after adoption = %+v err=%v, want consumed", request.Status, err)
	}
	status, body = adoptKRLQuery(t, h, ada, "c0463-two-again", named, predecessor)
	var again view
	if status != http.StatusOK || json.Unmarshal(body, &again) != nil || !again.AlreadyCarried || again.Parts != 0 {
		t.Fatalf("adopting the carried list again = %d %s", status, body)
	}
}
