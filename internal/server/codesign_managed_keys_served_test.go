// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A signing key from its birth to its end, with two-person control and no key in any
// configuration: made through the API, certified, used by a pipeline bound to it,
// exchanged, and declared stolen. Every answer says what a pipeline can rely on.
func TestServedCodeSigningKeyMadeExchangedAndRevoked(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnablePolicyGate = true
		d.RequireApproval, d.RequiredApprovals = true, 1
		d.LicensedProjectionOptions = append(d.LicensedProjectionOptions,
			projections.WithProtectedStagedDigest(protectedStageDigestFromKey(d.KEK)))
		generate, bind := signerCodeSigningKeys(d.Signer.Client())
		d.CodeSigning = CodeSigningConfig{Keys: codeSigningKeyMap{}, GenerateKey: generate, BindKey: bind, TransparencyOff: true}
	})
	startServedExternalCADispatcher(t, h)
	ctx := t.Context()
	f := codeSigningApprovalFixture{h: h, approver: seedServedAPIToken(t, ctx, h.store, h.tenant, "security-approver",
		[]string{string(authz.CertsIssue), string(authz.CertsRevoke), string(authz.KeysApprove)})}
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "release-operator", []string{string(authz.KeysRead),
		string(authz.KeysWrite), string(authz.CertsRead), string(authz.CertsIssue), string(authz.CertsRevoke), string(authz.IdentitiesWrite),
		string(authz.IssuersWrite), string(authz.ProfilesRead), string(authz.AccessWrite)})

	_, inter := newEnrollmentHierarchy(t, h, "codeSigning")
	spec, err := json.Marshal(map[string]any{
		"managed_ca_id": inter.ID, "allowed_protocols": []string{"est"}, "allowed_ekus": []string{"codeSigning"},
		"allowed_subject_names": []string{"Example Publisher"}, "max_validity": "2160h",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.CreateProfileVersion(ctx, store.ProfileRecord{TenantID: h.tenant, Name: "publisher", Spec: spec}); err != nil {
		t.Fatal(err)
	}

	// approved repeats one command after each approval it waits for.
	approved := func(method, path, token, idem string, body any) (int, []byte, int) {
		t.Helper()
		status, out := doBearer(t, h.ts, method, path, token, idem, body)
		approvals := 0
		for ; status == http.StatusForbidden && approvals < 4; approvals++ {
			t.Logf("%s waits: %s", path, out)
			f.decide(t, "approvals", map[string]string{})
			status, out = doBearer(t, h.ts, method, path, token, idem, body)
		}
		return status, out, approvals
	}
	keys := func() map[string]api.CodeSigningKeyStatus {
		t.Helper()
		status, out := doBearer(t, h.ts, http.MethodGet, "/api/v1/code-signing/keys", operator, "", nil)
		var list api.CodeSigningKeyList
		if status != http.StatusOK || json.Unmarshal(out, &list) != nil {
			t.Fatalf("list keys: HTTP %d %s", status, out)
		}
		byID := map[string]api.CodeSigningKeyStatus{}
		for _, key := range list.Items {
			byID[key.KeyID] = key
		}
		return byID
	}
	code := func(out []byte) string {
		var answer struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(out, &answer)
		return answer.Code
	}
	noRequestWaits := func(what string) {
		t.Helper()
		if pending, err := h.store.ListOperationApprovals(ctx, h.tenant, store.ApprovalStatusPending, 10); err != nil || len(pending) != 0 {
			t.Fatalf("%s asked for %d approvals (%v)", what, len(pending), err)
		}
	}

	status, out, approvals := approved(http.MethodPost, "/api/v1/code-signing/keys", operator, "make-1", map[string]any{"key_id": "release-1"})
	if status != http.StatusCreated || approvals != 1 {
		t.Fatalf("make a key: HTTP %d after %d approvals %s", status, approvals, out)
	}
	if key := keys()["release-1"]; key.State != "active" || key.Source != "api" || key.Location != "signer" {
		t.Fatalf("the new key = %+v", key)
	}
	if status, out, _ := approved(http.MethodPost, "/api/v1/code-signing/keys/release-1/certificate-issuances", operator, "cert-1",
		map[string]any{"ca_id": inter.ID, "profile_name": "publisher"}); status != http.StatusOK {
		t.Fatalf("certify the new key: HTTP %d %s", status, out)
	}

	// A name that is no key is answered before anybody is asked.
	pipeline := createServedToken(t, h.ts, operator, "release-operator", []string{"keys:sign:release-1", "keys:sign:release-2", "certs:read"})
	sign := func(token, key, idem, name string) (int, []byte) {
		t.Helper()
		return doBearer(t, h.ts, http.MethodPost, "/api/v1/code-signing/sign", token, idem, map[string]any{
			"key_id": key, "artifact_type": "file", "artifact_name": name, "digest": crypto.SHA256Sum([]byte(name))})
	}
	if status, out := sign(operator, "no-such-key", "unknown-1", "a.bin"); status != http.StatusNotFound {
		t.Fatalf("sign with an unknown key: HTTP %d %s", status, out)
	}
	noRequestWaits("an unknown key")

	// A token bound to keys signs with those and no other.
	if status, out := sign(pipeline, "other-key", "bound-1", "b.bin"); status != http.StatusForbidden || !strings.Contains(string(out), "signs only with") {
		t.Fatalf("a bound token signing with another key: HTTP %d %s", status, out)
	}
	if status, out := doBearer(t, h.ts, http.MethodPost, "/api/v1/code-signing/keyless/preview", pipeline, "", map[string]any{
		"artifact_type": "file", "digest": crypto.SHA256Sum([]byte("k")), "identity_method": "github_oidc",
		"identity_payload": []byte("x")}); status != http.StatusForbidden {
		t.Fatalf("a bound token signing keyless: HTTP %d %s", status, out)
	}
	noRequestWaits("a refused binding")

	// A withdrawn request has a code of its own.
	if status, out := sign(pipeline, "release-1", "withdrawn-1", "nightly.bin"); status != http.StatusForbidden || code(out) != api.CodeSigningApprovalCode {
		t.Fatalf("a waiting request: HTTP %d %s", status, out)
	}
	waiting, err := h.store.ListOperationApprovals(ctx, h.tenant, store.ApprovalStatusPending, 10)
	if err != nil || len(waiting) != 1 {
		t.Fatalf("pending = %d, %v", len(waiting), err)
	}
	if status, out := doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+waiting[0].ID+"/withdrawals", operator, "withdraw-1", nil); status != http.StatusOK {
		t.Fatalf("withdraw: HTTP %d %s", status, out)
	}
	if status, out := sign(pipeline, "release-1", "withdrawn-1", "nightly.bin"); status != http.StatusForbidden || code(out) != api.ApprovalWithdrawnCode {
		t.Fatalf("a withdrawn request: HTTP %d %s; want the code %s", status, out, api.ApprovalWithdrawnCode)
	}

	// The record says what was signed, with which certificate and who approved.
	status, out = sign(pipeline, "release-1", "release-2.0", "agent-2.0.bin")
	if status != http.StatusForbidden {
		t.Fatalf("unapproved sign: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{})
	status, out = sign(pipeline, "release-1", "release-2.0", "agent-2.0.bin")
	var signed api.CodeSigningResponse
	if status != http.StatusOK || json.Unmarshal(out, &signed) != nil || signed.ArtifactName != "agent-2.0.bin" || signed.CertificateSerial == "" {
		t.Fatalf("approved sign: HTTP %d %s", status, out)
	}
	status, out = doBearer(t, h.ts, http.MethodGet, "/api/v1/code-signing/identities", pipeline, "", nil)
	var records api.CodeSigningIdentityList
	if status != http.StatusOK || json.Unmarshal(out, &records) != nil || len(records.Items) != 1 {
		t.Fatalf("the pipeline's own records: HTTP %d %s", status, out)
	}
	if got := records.Items[0]; got.ArtifactName != "agent-2.0.bin" || got.CertificateSerial != signed.CertificateSerial ||
		got.RequestedBy != "release-operator" || len(got.ApprovedBy) != 1 || got.ApprovedBy[0] != "security-approver" {
		t.Fatalf("signing record = %+v", got)
	}
	audited := false
	if err := h.log.Replay(ctx, 0, auditedSignature("agent-2.0.bin", signed.CertificateSerial, "security-approver", &audited)); err != nil || !audited {
		t.Fatalf("no codesign.signed event names the artifact, the certificate and the approver (%v)", err)
	}

	// Exchange: the new key gets its certificate, the old one closes and keeps verifying.
	status, out, approvals = approved(http.MethodPost, "/api/v1/code-signing/keys/release-1/exchange", operator, "exchange-1",
		map[string]any{"new_key_id": "release-2", "reason": "yearly", "ca_id": inter.ID, "profile_name": "publisher"})
	if status != http.StatusOK || approvals != 2 {
		t.Fatalf("exchange: HTTP %d after %d approvals %s", status, approvals, out)
	}
	now := keys()
	if old := now["release-1"]; old.State != "retired" || old.ReplacedBy != "release-2" || old.CertificateSubject == "" {
		t.Fatalf("the old key = %+v", old)
	}
	if next := now["release-2"]; next.State != "active" || next.Replaces != "release-1" || next.CertificateSubject != "CN=Example Publisher" {
		t.Fatalf("the new key = %+v", next)
	}
	if status, out := sign(operator, "release-1", "after-exchange", "c.bin"); status != http.StatusConflict || code(out) != api.CodeSigningKeyRetiredCode {
		t.Fatalf("sign with the exchanged key: HTTP %d %s", status, out)
	}
	noRequestWaits("an exchanged key")

	// Declared stolen: the key says so everywhere, and only what can work is offered.
	var certificateID string
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT id::text FROM certificates WHERE tenant_id = $1 AND fingerprint = $2`,
		h.tenant, now["release-2"].CertificateFingerprint).Scan(&certificateID); err != nil {
		t.Fatal(err)
	}
	if status, out, _ := approved(http.MethodPost, "/api/v1/certificates/bulk-revoke", operator, "revoke-1",
		map[string]any{"certificate_ids": []string{certificateID}, "reason": "keyCompromise"}); status != http.StatusOK {
		t.Fatalf("revoke: HTTP %d %s", status, out)
	}
	stolen := keys()["release-2"]
	if stolen.State != "revoked" || !stolen.Compromised || stolen.CertificateRevokedAt == nil || stolen.CertificateRevocationReason != "keyCompromise" {
		t.Fatalf("the stolen key = %+v", stolen)
	}
	status, out = sign(operator, "release-2", "after-revoke", "d.bin")
	if status != http.StatusConflict || code(out) != api.CodeSigningCertificateRevoked || !strings.Contains(string(out), "exchange") ||
		strings.Contains(string(out), "Get a new certificate") {
		t.Fatalf("sign with a stolen key: HTTP %d %s", status, out)
	}
	status, out = doBearer(t, h.ts, http.MethodPost, "/api/v1/code-signing/keys/release-2/certificate-issuances", operator, "cert-2",
		map[string]any{"ca_id": inter.ID, "profile_name": "publisher"})
	if status != http.StatusConflict || code(out) != api.CodeSigningKeyCompromised {
		t.Fatalf("a new certificate for a stolen key: HTTP %d %s", status, out)
	}
	noRequestWaits("a stolen key")
}

// auditedSignature looks for the signing event that names all three facts.
func auditedSignature(artifact, serial, approver string, found *bool) func(events.Event) error {
	return func(ev events.Event) error {
		if ev.Type == "codesign.signed" && strings.Contains(string(ev.Data), `"artifact_name":"`+artifact+`"`) &&
			strings.Contains(string(ev.Data), `"certificate_serial":"`+serial+`"`) && strings.Contains(string(ev.Data), approver) {
			*found = true
		}
		return nil
	}
}
