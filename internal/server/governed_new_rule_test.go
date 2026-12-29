// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/profile"
)

// One person adds a certificate rule that grants more than the reviewed ones, in an
// installation where rules wait for a second person. Each case names a rule that the check
// reads as harmless and that issuance reads as something else.
func TestNoNewRuleGetsPastTheSecondPerson(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := context.Background()
	author := seedServedAPIToken(t, ctx, h.store, h.tenant, "author@example.test", []string{"profiles:read", "profiles:write"})
	reviewer := seedServedAPIToken(t, ctx, h.store, h.tenant, "reviewer@example.test", []string{"profiles:read", "profiles:write"})
	post := func(name, spec string) (int, []byte) {
		t.Helper()
		return doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles", author, "newrule-"+name,
			json.RawMessage(`{"name":"`+name+`","spec":`+spec+`}`))
	}
	must := func(name, spec string, want int) {
		t.Helper()
		if status, body := post(name, spec); status != want {
			t.Fatalf("new rule %s = %d %s, want %d", name, status, body, want)
		}
	}
	// The rules that exist before anybody asks for a second person.
	must("web", `{"max_validity":"24h","allowed_dns_suffixes":["shop.example.test"]}`, http.StatusCreated)
	must("web-acme", `{"max_validity":"24h","allowed_dns_suffixes":["shop.example.test"],"allowed_protocols":["acme"]}`, http.StatusCreated)
	must("lab", `{"allowed_dns_suffixes":["lab.example.test"]}`, http.StatusCreated)
	approval := parkGovernedProfile(t, h, author, "guarded")
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles/approvals/"+approval+"/approvals", reviewer,
		"newrule-review", map[string]any{"reason": "reviewed"}); status != http.StatusOK {
		t.Fatalf("approve the governed rule = %d %s", status, body)
	}
	// The control works for a plain request.
	must("bank-plain", `{"max_validity":"24h","allowed_dns_suffixes":["bank.example.test"]}`, http.StatusAccepted)

	active := func(name string) (profile.CertificateProfile, bool) {
		rec, err := h.store.GetActiveProfile(ctx, h.tenant, name)
		if err != nil {
			return profile.CertificateProfile{}, false
		}
		var spec profile.CertificateProfile
		if err := json.Unmarshal(rec.Spec, &spec); err != nil {
			t.Fatal(err)
		}
		t.Logf("rule %s is stored as %s", name, rec.Spec)
		return spec, true
	}

	t.Run("two spellings of a field", func(t *testing.T) {
		status, body := post("bank-twice", `{"max_validity":"87600h","allowed_dns_suffixes":["bank.example.test"],`+
			`"MAX_VALIDITY":"24h","ALLOWED_DNS_SUFFIXES":["shop.example.test"]}`)
		spec, on := active("bank-twice")
		if !on {
			t.Logf("answer %d %s", status, body)
			return
		}
		if err := spec.Validate(profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 256, DNSNames: []string{"pay.bank.example.test"},
			TTL: 87600 * time.Hour, RequestedEKUs: []string{"serverAuth"}, Protocol: "api"}); err == nil {
			t.Errorf("one person made a rule active that allows pay.bank.example.test for ten years; the answer was %d", status)
		}
	})
	t.Run("a blank before the proof mode", func(t *testing.T) {
		status, _ := post("acme-no-proof", `{"max_validity":"24h","allowed_dns_suffixes":["shop.example.test"],"allowed_protocols":["acme"],`+
			`"acme_auth_mode":" trust_authenticated"}`)
		spec, on := active("acme-no-proof")
		if !on {
			return
		}
		if mode, err := profile.NormalizeACMEAuthMode(spec.ACMEAuthMode); err == nil && mode == profile.ACMEAuthModeTrustAuthenticated {
			t.Errorf("one person made a rule active whose ACME orders prove no control of a name; the answer was %d", status)
		}
	})
	t.Run("a longer life beside a rule without a maximum", func(t *testing.T) {
		status, _ := post("lab-long", `{"max_validity":"87600h","allowed_dns_suffixes":["lab.example.test"]}`)
		spec, on := active("lab-long")
		if !on {
			return
		}
		lab, _ := active("lab")
		before, after := lab.LifetimeFor(87600*time.Hour).Effective, spec.LifetimeFor(87600*time.Hour).Effective
		if after > before {
			t.Errorf("one person made a rule active that gives certificates of %s where the widest reviewed rule gives %s; the answer was %d", after, before, status)
		}
	})
}
