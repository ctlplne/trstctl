// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// trstctl's own CA issues the certificate of a code-signing key. The request
// carries the publisher in its common name and no DNS name; the profile for
// code signing lists the names it signs, and a server certificate keeps the
// checks it has.
func TestServedCAIssuesACodeSigningCertificateUnderItsProfile(t *testing.T) {
	ctx := context.Background()
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "code-signing-operator", []string{"issuers:write", "issuers:read", "certs:issue", "profiles:write", "profiles:read"})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "code-signing-approver", []string{"issuers:write", "issuers:read", "certs:issue"})
	spec := map[string]any{
		"common_name": "code signing root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"extended_key_usages": []string{"codeSigning", "serverAuth"}, "signature_algorithm": "ecdsa-p256",
	}
	ceremony := createCACeremony(t, h, operator, "create_root", "", spec, 1, "code-signing-root-ceremony")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "code-signing-root-approval")
	root := createRootCA(t, h, operator, ceremony.ID, spec, "code-signing-root-create")
	createServedProfileVersion(t, h, operator, "release-code-signing", map[string]any{
		"allowed_ekus": []string{"codeSigning"}, "allowed_key_algorithms": []string{"ECDSA-P256"},
		"allowed_subject_names": []string{"Acme Release Engineering"}, "max_validity": "720h",
	})

	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	request := func(commonName string) string {
		t.Helper()
		der, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: commonName, RequestedEKUs: []string{"codeSigning"}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	evaluate := func(commonName string, profile string) (bool, string) {
		t.Helper()
		body := map[string]any{"csr_pem": request(commonName), "ttl_seconds": 7200}
		if profile != "" {
			body["profile_name"] = profile
		}
		code, out := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue/evaluate", operator, "", body)
		var answer struct {
			Allowed bool   `json:"allowed"`
			Reason  string `json:"reason"`
		}
		if code != http.StatusOK || json.Unmarshal(out, &answer) != nil {
			t.Fatalf("evaluate %q = %d %s", commonName, code, out)
		}
		return answer.Allowed, answer.Reason
	}

	if allowed, reason := evaluate("Acme Release Engineering", "release-code-signing"); !allowed {
		t.Fatalf("a listed publisher name under the code-signing profile was refused: %s", reason)
	}
	if allowed, reason := evaluate("Somebody Else", "release-code-signing"); allowed || !strings.Contains(reason, "not one of the subject names") {
		t.Fatalf("an unlisted name = %v %q; want refused with the list named", allowed, reason)
	}
	if allowed, _ := evaluate("Acme Release Engineering", "no-such-profile"); allowed {
		t.Fatal("a profile that is not active signed")
	}

	code, out := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue", operator, "code-signing-issue", map[string]any{
		"csr_pem": request("Acme Release Engineering"), "ttl_seconds": 7200, "profile_name": "release-code-signing",
	})
	var issued struct {
		CertificatePEM string `json:"certificate_pem"`
	}
	if code != http.StatusCreated || json.Unmarshal(out, &issued) != nil {
		t.Fatalf("issue = %d %s", code, out)
	}
	leaf, err := certinfo.Inspect([]byte(issued.CertificatePEM))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(leaf.ExtKeyUsages, []string{"codeSigning"}) || leaf.CommonName != "Acme Release Engineering" {
		t.Fatalf("issued certificate: usages %v, subject %q; want code signing only for the publisher", leaf.ExtKeyUsages, leaf.CommonName)
	}

	// Without the profile the same request keeps the common-name check.
	if allowed, _ := evaluate("Acme Release Engineering", ""); allowed {
		t.Fatal("a common name that no profile lists was signed")
	}
}
