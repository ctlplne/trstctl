// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/profile"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
)

// Test the running listener with a stock ACME client. Only the DNS TXT
// resolver is local. The client computes the record and the server verifies it.
func TestServedACMEWildcardProfile(t *testing.T) {
	const zone = "payments.example.test"
	const wildcard = "*." + zone
	key := bytes.Repeat([]byte{0x42}, 32)
	dns := &persistTXT{txt: map[string][]string{}}
	validators := acmesrv.Validators{DNS01: acmesrv.DNS01Validator{Resolver: dns}}
	h := newOperatingServedHarness(t, config.Protocols{
		ACME: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		ACMEEAB: config.ACMEExternalAccountBinding{Required: true, Keys: []config.ACMEExternalAccountBindingKey{
			{KeyID: "internal", HMACKey: key, Profile: "employees"},
			{KeyID: "regular", HMACKey: bytes.Repeat([]byte{0x52}, 32)},
		}},
	}, func(d *Deps) { d.ACMEValidators = &validators; d.DefaultProfile = "regular" })
	admin := seedScopedToken(t, h.store, h.tenant, "profiles:read", "profiles:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "wildcard-profile-reviewer", "profiles:read", "profiles:write")
	save := func(name, mode, version string, enable bool) {
		t.Helper()
		spec := map[string]any{"allowed_protocols": []string{"acme"}, "acme_auth_mode": mode, "max_validity": "24h", "allowed_dns_suffixes": []string{zone}}
		if enable {
			spec["allow_wildcards"] = true
		}
		code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", admin, "profile-"+name+"-"+version, map[string]any{"name": name, "spec": spec})
		if version != "1" {
			if code != http.StatusAccepted {
				t.Fatalf("edit %s version %s must wait for review: HTTP %d: %s", name, version, code, body)
			}
			approveServedProfileChange(t, h, reviewer, body)
		} else if code != http.StatusCreated {
			t.Fatalf("save %s version %s: HTTP %d: %s", name, version, code, body)
		}
	}
	save("employees", "trust_authenticated", "1", false)
	save("regular", "public_trust", "1", false)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	trusted := registerWithEAB(t, h, "internal", key)
	regular := registerWithEAB(t, h, "regular", bytes.Repeat([]byte{0x52}, 32))
	deny := func(t *testing.T, client *xacme.Client) {
		t.Helper()
		order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(wildcard))
		var problem *xacme.Error
		if !errors.As(err, &problem) || !strings.Contains(problem.Detail, "allow_wildcards") {
			if order != nil {
				t.Fatalf("wildcards disabled, order state %q", order.Status)
			}
			t.Fatalf("expected a profile explanation, got %v", err)
		}
	}
	t.Run("pinned_default_off", func(t *testing.T) { deny(t, trusted) })
	t.Run("public_default_off", func(t *testing.T) { deny(t, regular) })
	save("employees", "trust_authenticated", "2", true)
	save("regular", "public_trust", "2", true)
	prove := func(t *testing.T, client *xacme.Client, names ...string) *xacme.Order {
		t.Helper()
		order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(names...))
		if err != nil {
			t.Fatal(err)
		}
		if order.Status != xacme.StatusPending || len(order.AuthzURLs) != len(names) {
			t.Fatalf("wildcard needs proof, got %s with %d authorizations", order.Status, len(order.AuthzURLs))
		}
		seen := false
		for _, url := range order.AuthzURLs {
			az, err := client.GetAuthorization(ctx, url)
			if err != nil {
				t.Fatal(err)
			}
			if !az.Wildcard {
				if !slices.Contains(names, az.Identifier.Value) || az.Identifier.Value == wildcard || az.Status != xacme.StatusValid {
					t.Fatalf("unexpected ordinary authorization %s (%s)", az.Identifier.Value, az.Status)
				}
				continue
			}
			if az.Identifier.Value != zone || az.Status != xacme.StatusPending || len(az.Challenges) != 1 || az.Challenges[0].Type != acmesrv.ChallengeDNS01 {
				t.Fatalf("wildcard must request only DNS for the base name, got %s (%s)", az.Identifier.Value, az.Status)
			}
			seen = true
			challenge := az.Challenges[0]
			value, err := client.DNS01ChallengeRecord(challenge.Token)
			if err != nil {
				t.Fatal(err)
			}
			dns.mu.Lock()
			dns.txt["_acme-challenge."+zone] = []string{value}
			dns.mu.Unlock()
			if _, err := client.Accept(ctx, challenge); err != nil {
				t.Fatal(err)
			}
			if _, err := client.WaitAuthorization(ctx, url); err != nil {
				t.Fatal(err)
			}
		}
		if !seen {
			t.Fatal("no wildcard authorization")
		}
		ready, err := client.WaitOrder(ctx, order.URI)
		if err != nil || ready.Status != xacme.StatusReady {
			t.Fatalf("order after DNS validation: %v", err)
		}
		return ready
	}
	t.Run("pinned_mixed_and_renewal", func(t *testing.T) {
		names := []string{zone, wildcard}
		subject, err := crypto.GenerateHostSubjectKey(zone, names)
		if err != nil {
			t.Fatal(err)
		}
		defer subject.Destroy()
		var previous []byte
		var finalizeURL string
		for range 2 {
			ready := prove(t, trusted, names...)
			finalizeURL = ready.FinalizeURL
			chain, _, err := trusted.CreateOrderCert(ctx, ready.FinalizeURL, subject.CSRDER, true)
			if err != nil || len(chain) != 2 {
				t.Fatalf("wildcard signing: %v (chain %d)", err, len(chain))
			}
			if err := crypto.VerifyLeafSignedByCA(chain[0], caCertDER(t, h.caPEM)); err != nil {
				t.Fatal(err)
			}
			info, err := certinfo.Inspect(chain[0])
			if err != nil || len(info.DNSNames) != 2 || !slices.Contains(info.DNSNames, wildcard) || !slices.Contains(info.DNSNames, zone) {
				t.Fatalf("unexpected signed names: %v", err)
			}
			if bytes.Equal(previous, chain[0]) {
				t.Fatal("renewal reused the previous leaf")
			}
			previous = chain[0]
		}
		plan, err := h.srv.acmeOperatorPlan(ctx, h.tenant)
		if err != nil {
			t.Fatal(err)
		}
		ordinary, proved := 0, 0
		for _, row := range plan.ValidationActivity {
			if row.Domain == wildcard && !row.ValidationSkipped && row.ValidatedMethod == acmesrv.ChallengeDNS01 {
				proved++
			}
			if row.Domain == zone && row.ValidationSkipped && row.ValidatedMethod == "" {
				ordinary++
			}
		}
		if proved != 2 || ordinary != 2 {
			t.Fatalf("activity: %d verified wildcard and %d pre-authorized base names, want two each", proved, ordinary)
		}
		save("employees", "trust_authenticated", "3", false)
		replay, _, err := trusted.CreateOrderCert(ctx, finalizeURL, subject.CSRDER, true)
		if err != nil || len(replay) != 2 || !bytes.Equal(previous, replay[0]) {
			t.Fatalf("completed order changed after profile update: %v", err)
		}
		deny(t, trusted)
	})
	t.Run("public_recheck_before_signing", func(t *testing.T) {
		ready := prove(t, regular, wildcard)
		save("regular", "public_trust", "3", false)
		_, _, err := regular.CreateOrderCert(ctx, ready.FinalizeURL, buildServedCSR(t, wildcard), true)
		var problem *xacme.Error
		if !errors.As(err, &problem) || !strings.Contains(problem.Detail, "allow_wildcards") {
			t.Fatalf("expected current policy refusal, got %v", err)
		}
	})
}

// With no configured default, the order and signer must agree on the sole
// active rule. A managed zone may further restrict the rule.
func TestServedACMEWildcardImplicitRule(t *testing.T) {
	const zone = "orders.example.test"
	key := bytes.Repeat([]byte{0x49}, 32)
	h := newOperatingServedHarness(t, config.Protocols{
		ACME:    config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		ACMEEAB: config.ACMEExternalAccountBinding{Required: true, Keys: []config.ACMEExternalAccountBindingKey{{KeyID: "unbound", HMACKey: key}}},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := registerWithEAB(t, h, "unbound", key)
	order := func() (*xacme.Order, error) { return client.AuthorizeOrder(ctx, xacme.DomainIDs("*."+zone)) }
	refuse := func(reason string) {
		t.Helper()
		_, err := order()
		var problem *xacme.Error
		if !errors.As(err, &problem) || (problem.StatusCode != 400 && problem.StatusCode != 403) {
			t.Fatalf("%s: expected policy refusal, got %v", reason, err)
		}
	}
	refuse("no explicit grant")
	rule := profile.CertificateProfile{AllowedProtocols: []string{"acme"}, AllowWildcards: true, AllowedDNSSuffixes: []string{zone}}
	storeServerTestProfile(t, h.store, h.tenant, "orders", rule)
	o, err := order()
	if err != nil || o.Status != xacme.StatusPending || len(o.AuthzURLs) != 1 {
		t.Fatalf("sole rule must require DNS proof: %v", err)
	}
	seedDNS01Config(t, ctx, h, store.ACMEDNS01ProviderConfig{Name: "restricted", Provider: "manual", Zone: zone, AllowedMethods: []string{"dns-01"}, AllowWildcards: false})
	refuse("zone denies wildcard")
}
