// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// A signing key gets its certificate from one of the tenant's own CAs with one command. With
// two-person control the command is repeated after each of two approvals, the key's and the CA's,
// and whatever is repeated, one certificate comes out of it.
func TestServedCodeSigningKeyGetsItsCertificateFromACAWithOneCommand(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	_, inter := newEnrollmentHierarchy(t, f.h, "codeSigning")
	spec, err := json.Marshal(map[string]any{
		"managed_ca_id": inter.ID, "allowed_protocols": []string{"est"}, "allowed_ekus": []string{"codeSigning"},
		"allowed_subject_names": []string{"Example Publisher"}, "max_validity": "2160h", "default_validity": "720h",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.store.CreateProfileVersion(t.Context(), store.ProfileRecord{TenantID: f.h.tenant, Name: "publisher", Spec: spec}); err != nil {
		t.Fatal(err)
	}
	operator := seedServedAPIToken(t, t.Context(), f.h.store, f.h.tenant, "release-operator",
		[]string{string(authz.KeysRead), string(authz.KeysWrite), string(authz.CertsIssue), string(authz.IssuersWrite), string(authz.ProfilesRead)})
	issue := func(idem string) (int, []byte) {
		t.Helper()
		return doBearer(t, f.h.ts, http.MethodPost, "/api/v1/code-signing/keys/release-key/certificate-issuances", operator, idem,
			map[string]any{"ca_id": inter.ID, "profile_name": "publisher"})
	}
	approvals := 0
	status, out := issue("one-command")
	for ; status == http.StatusForbidden && approvals < 4; approvals++ {
		f.decide(t, "approvals", map[string]string{})
		status, out = issue("one-command")
	}
	var got api.CodeSigningKeyCertificate
	if status != http.StatusOK || json.Unmarshal(out, &got) != nil {
		t.Fatalf("after %d approvals: HTTP %d %s", approvals, status, out)
	}
	if approvals != 2 {
		t.Errorf("the command needed %d approvals, want the key's and the CA's", approvals)
	}
	info, err := certinfo.Inspect(f.keyLeaf(t))
	if err != nil {
		t.Fatal(err)
	}
	if info.SHA256Fingerprint != got.LeafFingerprint || info.Issuer != "CN=Device issuing intermediate" || info.Subject != "CN=Example Publisher" {
		t.Fatalf("the key now signs with %s from %s (%s); the answer names %s", info.Subject, info.Issuer, info.SHA256Fingerprint, got.LeafFingerprint)
	}
	if life := info.NotAfter.Sub(info.NotBefore); life < 719*time.Hour || life > 722*time.Hour {
		t.Errorf("the certificate lives %s, want the profile's default of 720 hours", life)
	}

	// The same command again changes nothing.
	status, out = issue("one-command")
	var again api.CodeSigningKeyCertificate
	if status != http.StatusOK || json.Unmarshal(out, &again) != nil || again.LeafFingerprint != got.LeafFingerprint {
		t.Fatalf("the repeated command: HTTP %d %s", status, out)
	}
	issued := 0
	if err := f.h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM certificates WHERE tenant_id = $1 AND subject = 'CN=Example Publisher'`,
		f.h.tenant).Scan(&issued); err != nil || issued != 1 {
		t.Fatalf("the inventory holds %d certificates for the publisher, %v; want one", issued, err)
	}

	// A switched-off key gets no certificate, and nobody is asked.
	f.switchKey(t, "disable", "off-issue", "leaked")
	if status, out := issue("after-switch-off"); status != http.StatusConflict {
		t.Fatalf("a certificate for a switched-off key: HTTP %d %s", status, out)
	}
}

func (f codeSigningApprovalFixture) keyLeaf(t *testing.T) []byte {
	t.Helper()
	der, err := f.h.srv.codeSign.keyLeaf(t.Context(), f.h.tenant, "release-key")
	if err != nil || len(der) == 0 {
		t.Fatalf("the key's certificate: %d bytes, %v", len(der), err)
	}
	return der
}
