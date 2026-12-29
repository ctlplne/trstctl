// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// The certificate of a code-signing key is for the name that was approved. A refused attempt for
// one name leaves nothing that another name under the same idempotency key can use.
func TestKeyCertificateIssuedForTheNameOfTheRequestUnderTheSameKey(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	_, inter := newEnrollmentHierarchy(t, f.h, "codeSigning")
	spec, err := json.Marshal(map[string]any{
		"managed_ca_id": inter.ID, "allowed_protocols": []string{"est"}, "allowed_ekus": []string{"codeSigning"},
		"allowed_subject_names": []string{"First Publisher", "Second Publisher"}, "max_validity": "2160h", "default_validity": "720h",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.store.CreateProfileVersion(t.Context(), store.ProfileRecord{TenantID: f.h.tenant, Name: "publisher", Spec: spec}); err != nil {
		t.Fatal(err)
	}
	operator := seedServedAPIToken(t, t.Context(), f.h.store, f.h.tenant, "release-operator",
		[]string{string(authz.KeysRead), string(authz.KeysWrite), string(authz.CertsIssue), string(authz.IssuersWrite), string(authz.ProfilesRead)})
	issue := func(name string) (int, []byte) {
		return doBearer(t, f.h.ts, http.MethodPost, "/api/v1/code-signing/keys/release-key/certificate-issuances", operator, "same-key",
			map[string]any{"ca_id": inter.ID, "profile_name": "publisher", "common_name": name})
	}
	issue("First Publisher")
	f.decide(t, "approvals", map[string]string{})
	issue("First Publisher")
	status, out := issue("Second Publisher")
	for round := 0; status == http.StatusForbidden && round < 6; round++ {
		rows, err := f.h.store.ListOperationApprovals(t.Context(), f.h.tenant, "pending", 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			doBearer(t, f.h.ts, http.MethodPost, "/api/v1/approval-requests/"+row.ID+"/approvals", f.approver, "round-"+row.ID, map[string]string{"intent_digest": row.IntentDigest})
		}
		status, out = issue("Second Publisher")
	}
	if status >= 300 {
		t.Fatalf("second name: HTTP %d %.300s", status, out)
	}
	info, err := certinfo.Inspect(f.keyLeaf(t))
	if err != nil {
		t.Fatal(err)
	}
	if info.Subject != "CN=Second Publisher" && info.Subject != "Second Publisher" {
		t.Fatalf("the key was certified for %q, want the name of the request that was approved", info.Subject)
	}
}
