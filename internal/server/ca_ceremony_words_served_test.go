// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// What a custodian reads beside a key ceremony is what the approval covers: nothing that only the
// opener wrote stands where the signed settings belong.
func TestServedCeremonyWordsComeFromWhatIsApproved(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	rights := []string{"issuers:write", "issuers:read"}
	mallory := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "mallory", rights)
	one := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "custodian-one", rights)
	seedServedAPIToken(t, t.Context(), h.store, h.tenant, "custodian-two", rights)

	rootSpec := map[string]any{"common_name": "Acme Production Root", "max_path_len": 2, "permitted_dns_domains": []string{"acme.example"},
		"ttl_seconds": int64((365 * 24 * time.Hour).Seconds()), "signature_algorithm": "ecdsa-p256"}
	rootCeremony := createCACeremony(t, h, mallory, "create_root", "", rootSpec, 1, "words-root")
	approveCACeremony(t, h, one, rootCeremony.ID, 1, "words-root-one")
	root := createRootCA(t, h, mallory, rootCeremony.ID, rootSpec, "words-root-create")

	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	own, err := crypto.SelfSignedHierarchyCA(key, crypto.HierarchyCAProfile{CommonName: "Mallory Signing CA", TTL: 200 * 24 * time.Hour, MaxPathLen: -1})
	if err != nil {
		t.Fatal(err)
	}
	start := func(idem string, body map[string]any) (int, []byte) {
		body["threshold"] = 1
		return doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", mallory, idem, body)
	}
	harmless := map[string]any{"common_name": "Partner Staging CA", "permitted_dns_domains": []string{"staging.partner.example"}, "ttl_seconds": 30 * 24 * 3600}
	for name, body := range map[string]map[string]any{
		"cross_sign_ca": {"operation": "cross_sign_ca", "authority_id": root.ID, "target_certificate_pem": string(own.CertificatePEM), "spec": harmless},
		"revoke_ca":     {"operation": "revoke_ca", "authority_id": root.ID, "reason": "superseded", "spec": harmless},
	} {
		if code, raw := start("words-spec-"+name, body); code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "takes no spec") {
			t.Errorf("%s with settings of its own = %d %s, want 422", name, code, raw)
		}
	}

	code, raw := start("words-cross", map[string]any{"operation": "cross_sign_ca", "authority_id": root.ID,
		"target_certificate_pem": string(own.CertificatePEM), "reason": "staging of the partner, ends in 30 days"})
	if code != http.StatusCreated {
		t.Fatalf("cross-sign ceremony = %d %s", code, raw)
	}
	var cross servedCACeremony
	if err := json.Unmarshal(raw, &cross); err != nil {
		t.Fatal(err)
	}
	seen := cross.Review
	if seen == nil || seen.CommonName != "Mallory Signing CA" || seen.Authority != "Acme Production Root" || !seen.OutsideKey ||
		seen.CertificateSHA256 != crypto.SHA256Hex(own.CertificateDER) || seen.NotAfter == "" || seen.MaxPathLen == nil {
		t.Fatalf("custodians read %+v", seen)
	}
	// The signing root keeps to acme.example and two levels, and so does what it signs.
	if !slices.Equal(seen.PermittedDNSDomains, []string{"acme.example"}) || *seen.MaxPathLen != 2 {
		t.Errorf("limits of the cross-signature = %v, %d levels", seen.PermittedDNSDomains, *seen.MaxPathLen)
	}

	under := createCACeremony(t, h, mallory, "create_intermediate", root.ID,
		map[string]any{"common_name": "Acme Issuing", "ttl_seconds": 3600, "signature_algorithm": "ecdsa-p256"}, 1, "words-intermediate")
	if under.Review == nil || !slices.Equal(under.Review.PermittedDNSDomains, []string{"acme.example"}) {
		t.Errorf("an intermediate that names nothing takes its parent's names; custodians read %+v", under.Review)
	}

	spec := map[string]any{"common_name": "SPIRE CA", "ttl_seconds": 3600, "extended_key_usages": []string{"clientAuth"}}
	code, raw = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", mallory, "words-standing", map[string]any{
		"operation": "grant_upstream_standing_approval", "authority_id": root.ID, "threshold": 2, "spec": spec,
		"principal": "spire-server", "trust_domain": "prod.example", "valid_for_seconds": 86400})
	var standing servedCACeremony
	if code != http.StatusCreated || json.Unmarshal(raw, &standing) != nil || standing.Review == nil ||
		standing.Review.Principal != "spire-server" || standing.Review.TrustDomain != "prod.example" || standing.Review.ValidForSeconds != 86400 {
		t.Errorf("standing approval = %d %s", code, raw)
	}

	long := make([]string, 700)
	for i := range long {
		long[i] = strings.Repeat("a", 30) + ".example"
	}
	code, raw = start("words-long", map[string]any{"operation": "create_root",
		"spec": map[string]any{"common_name": "Long", "ttl_seconds": 3600, "permitted_dns_domains": long}})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "too long to show") {
		t.Errorf("settings that cannot be shown = %d %.300s, want 422", code, raw)
	}
}
