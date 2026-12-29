// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// A certificate that an upstream CA issues through trstctl gets an owner by the same rule as a
// certificate that a client enrolls for: the owner that the request names, then the owner of the
// certificate that it replaces, then the default owner of the profile.
func TestServedExternalCAIssuanceTakesItsOwnerFromRequestPredecessorOrProfile(t *testing.T) {
	dc, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dc.Close)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.APIOptions = append(d.APIOptions, api.WithInsecureHeaderResolver())
		d.ExternalCAs = []ExternalCA{{ID: "digicert", Type: "digicert", CA: digicert.New("digicert", dc.URL(), []byte(dc.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))}}
	})
	ctx := t.Context()
	team := func(name string) string {
		t.Helper()
		owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", name, name+"@example.test")
		if err != nil {
			t.Fatal(err)
		}
		return owner.ID
	}
	named, fallback := team("Named"), team("Fallback")
	spec, err := json.Marshal(map[string]any{
		"name": "ext-owner", "max_validity": "720h", "allowed_protocols": []string{"api"}, "default_owner_id": fallback,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.CreateProfile(ctx, h.tenant, "ext-owner", spec); err != nil {
		t.Fatal(err)
	}
	ownerOf := func(certificatePEM string) string {
		t.Helper()
		der, err := certinfo.LeafDER([]byte(certificatePEM))
		if err != nil {
			t.Fatal(err)
		}
		row, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, crypto.SHA256Hex(der))
		if err != nil {
			t.Fatal(err)
		}
		if row.OwnerID == nil {
			return ""
		}
		return *row.OwnerID
	}
	body := func(name string, owner string) map[string]any {
		b := externalCAIssueRequestBody(t, name)
		b["profile_name"] = "ext-owner"
		if owner != "" {
			b["owner_id"] = owner
		}
		return b
	}

	if got := ownerOf(issueExternalCAWithBody(t, h, "digicert", "owner-profile", body("profile.owner.served.test", "")).CertificatePEM); got != fallback {
		t.Fatalf("a request without an owner got owner %q, want the profile's default %q", got, fallback)
	}
	first := issueExternalCAWithBody(t, h, "digicert", "owner-named", body("named.owner.served.test", named))
	if got := ownerOf(first.CertificatePEM); got != named {
		t.Fatalf("a request that names an owner got owner %q, want %q", got, named)
	}

	// The renewal of that certificate proves which one it replaces, so its owner stays, and the
	// default of the profile does not take over.
	previous, err := certinfo.LeafDER([]byte(first.CertificatePEM))
	if err != nil {
		t.Fatal(err)
	}
	csr := externalCACSR(t, "named.owner.served.test")
	renewed, err := h.srv.externalCAs.IssueExternalCA(ctx, h.tenant, "digicert", "owner-renewal", "binding-owner-renewal", api.ExternalCAIssueRequest{
		CSRDER: csr, DNSNames: []string{"named.owner.served.test"}, TTLSeconds: int64((24 * time.Hour).Seconds()),
		ProfileName: "ext-owner", RenewsLeafDER: previous,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := ownerOf(renewed.CertificatePEM); got != named {
		t.Fatalf("a renewal got owner %q, want the owner of the certificate it replaces, %q", got, named)
	}

	code, response := doExternalCARequest(t, h, http.MethodPost, "/api/v1/external-cas/digicert/issue", "owner-unknown", func() map[string]any {
		return body("unknown.owner.served.test", "00000000-0000-4000-8000-000000000001")
	}())
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("an owner that does not exist: status %d, want 422; body=%s", code, response)
	}
}
