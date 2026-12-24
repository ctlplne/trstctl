// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

func (f codeSigningApprovalFixture) keyAdmin(t *testing.T, path, idem, reason string) (int, []byte) {
	t.Helper()
	return doBearer(t, f.h.ts, http.MethodPost, "/api/v1/code-signing/keys/release-key/"+path, f.signer, idem, map[string]string{"reason": reason})
}

func (f codeSigningApprovalFixture) listKeys(t *testing.T) api.CodeSigningKeyStatus {
	t.Helper()
	status, out := doBearer(t, f.h.ts, http.MethodGet, "/api/v1/code-signing/keys", f.signer, "", nil)
	var list api.CodeSigningKeyList
	if status != http.StatusOK || json.Unmarshal(out, &list) != nil || len(list.Items) != 1 {
		t.Fatalf("list keys: HTTP %d %s", status, out)
	}
	return list.Items[0]
}

// A key that is switched off refuses to sign before anybody is asked to
// approve, and signs again once it is switched on. With two-person control
// each switch waits for a second member's approval of that exact change.
func TestServedCodeSigningKeyDisableAndEnable(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	key := f.listKeys(t)
	if key.KeyID != "release-key" || key.State != "active" || key.Location != "signer" || key.Algorithm == "" ||
		key.CertificateSubject == "" || key.CertificateIssuer == "" || key.CertificateFingerprint == "" || key.CertificateNotAfter == nil {
		t.Fatalf("listed key = %+v; want an active signer key with its certificate", key)
	}

	if status, out := f.keyAdmin(t, "disable", "off-1", "moving to a new key"); status != http.StatusForbidden {
		t.Fatalf("disable before approval: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{})
	if status, out := f.keyAdmin(t, "disable", "off-1", "moving to a new key"); status != http.StatusOK {
		t.Fatalf("disable after approval: HTTP %d %s", status, out)
	}
	if key = f.listKeys(t); key.State != "disabled" || key.DisabledReason != "moving to a new key" || key.DisabledBy == "" {
		t.Fatalf("listed key after disable = %+v", key)
	}

	status, out := f.sign(t)
	var refusal map[string]any
	if json.Unmarshal(out, &refusal) != nil || status != http.StatusConflict || refusal["code"] != api.CodeSigningKeyDisabled {
		t.Fatalf("sign with a switched-off key: HTTP %d %s; want 409 %s", status, out, api.CodeSigningKeyDisabled)
	}
	if !strings.Contains(string(out), "moving to a new key") {
		t.Fatalf("the refusal does not say why: %s", out)
	}
	if pending, err := f.h.store.ListOperationApprovals(t.Context(), f.h.tenant, "pending", 10); err != nil || len(pending) != 0 {
		t.Fatalf("a refused signing asked for %d approvals (%v)", len(pending), err)
	}

	if status, out := f.keyAdmin(t, "enable", "on-1", "the new key is not ready"); status != http.StatusForbidden {
		t.Fatalf("enable before approval: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{})
	if status, out := f.keyAdmin(t, "enable", "on-1", "the new key is not ready"); status != http.StatusOK {
		t.Fatalf("enable after approval: HTTP %d %s", status, out)
	}
	if key = f.listKeys(t); key.State != "active" {
		t.Fatalf("listed key after enable = %+v", key)
	}
	if status, out := f.sign(t); status != http.StatusForbidden || strings.Contains(string(out), api.CodeSigningKeyDisabled) {
		t.Fatalf("sign after enable: HTTP %d %s; want to wait for its own approval", status, out)
	}
}

// A key that was switched off after its signing was approved refuses the
// signing when it is asked again; the worker makes the same check when it signs.
func TestServedCodeSigningKeySwitchedOffAfterApprovalRefusesTheApprovedSigning(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	if status, out := f.sign(t); status != http.StatusForbidden {
		t.Fatalf("unapproved sign: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{})
	if err := f.h.srv.codeSign.refuseUnusableKey(t.Context(), f.h.tenant, "release-key"); err != nil {
		t.Fatalf("a key that is on refused: %v", err)
	}
	if status, out := f.keyAdmin(t, "disable", "off-2", "leaked"); status != http.StatusForbidden {
		t.Fatalf("disable before approval: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{})
	if status, out := f.keyAdmin(t, "disable", "off-2", "leaked"); status != http.StatusOK {
		t.Fatalf("disable: HTTP %d %s", status, out)
	}
	if status, out := f.sign(t); status != http.StatusConflict || !strings.Contains(string(out), api.CodeSigningKeyDisabled) {
		t.Fatalf("the approved signing after the key was switched off: HTTP %d %s; want a refusal that names the switch", status, out)
	}
}
