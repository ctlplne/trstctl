// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pqc"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

const profileTestDay = 24 * time.Hour

// An administrator who writes "365 days" into a profile expects certificates that
// live 365 days: from EST and SCEP, whose clients name no lifetime, and from ACME,
// whose client may name an end date. The profile's own maximum still wins, and a
// profile with neither field behaves as it always did.
func TestProtocolIssuerGivesTheLifetimeTheProfileSays(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Profile lifetime CA", 10*365*profileTestDay)
	if err != nil {
		t.Fatal(err)
	}
	var signedTTL time.Duration
	issuer := &protocolIssuer{
		issue: func(_ context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) ([]byte, error) {
			signedTTL = ttl
			der, err := crypto.SignLeafFromCSRWithProfile(caDER, caKey, csrDER, ttl, leafProfile)
			if err != nil {
				return nil, err
			}
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
		},
		orch: h.orch, idem: orchestrator.NewIdempotency(h.store), store: h.store, log: h.log, caID: IssuingCAID(),
	}
	enroll := enrollerAdapter{tenantID: h.tenant, issuer: issuer}
	for _, tc := range []struct {
		name, protocol        string
		def, max, named, want time.Duration
		viaEnroller           bool
	}{
		{"EST gets the default", "est", 365 * profileTestDay, 0, 0, 365 * profileTestDay, true},
		{"SCEP gets the default", "scep", 365 * profileTestDay, 0, 0, 365 * profileTestDay, true},
		{"CMP gets the default", "cmp", 365 * profileTestDay, 400 * profileTestDay, 0, 365 * profileTestDay, true},
		{"ACME without an end date gets the default", "acme", 365 * profileTestDay, 0, 0, 365 * profileTestDay, false},
		{"ACME end date inside the default", "acme", 365 * profileTestDay, 0, 100 * profileTestDay, 100 * profileTestDay, false},
		{"ACME end date beyond the default with no maximum", "acme", 365 * profileTestDay, 0, 500 * profileTestDay, 365 * profileTestDay, false},
		{"ACME end date inside the maximum", "acme", 90 * profileTestDay, 400 * profileTestDay, 380 * profileTestDay, 380 * profileTestDay, false},
		{"ACME end date beyond the maximum", "acme", 90 * profileTestDay, 400 * profileTestDay, 500 * profileTestDay, 400 * profileTestDay, false},
		{"a shorter maximum still wins", "est", 0, 10 * profileTestDay, 0, 10 * profileTestDay, true},
		{"no field keeps thirty days", "est", 0, 0, 0, 30 * profileTestDay, true},
		{"no field keeps thirty days for ACME", "acme", 0, 0, 90 * profileTestDay, 30 * profileTestDay, false},
		{"a client may ask for less", "acme", 365 * profileTestDay, 0, 7 * profileTestDay, 7 * profileTestDay, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.NewReplacer(" ", "-").Replace(strings.ToLower(tc.name))
			storeServerTestProfile(t, h.store, h.tenant, name, profile.CertificateProfile{
				Name: name, AllowedEKUs: []string{"serverAuth"}, AllowedProtocols: []string{tc.protocol},
				DefaultValidity: profile.Duration(tc.def), MaxValidity: profile.Duration(tc.max),
			})
			issuer.defaultProfile = name
			csr := serverTestCSR(t, name+".example.test", nil)
			var der []byte
			if tc.viaEnroller {
				der, err = enroll.Enroll(ctx, csr, "", tc.protocol, name)
			} else {
				der, err = issuer.IssueProtocolLeaf(ctx, h.tenant, tc.protocol, name, csr, tc.named)
			}
			if err != nil {
				t.Fatalf("enroll: %v", err)
			}
			if signedTTL != tc.want {
				t.Fatalf("signed lifetime = %s, want %s", signedTTL, tc.want)
			}
			info, err := certinfo.Inspect(der)
			if err != nil {
				t.Fatal(err)
			}
			if got := time.Until(info.NotAfter); got < tc.want-time.Hour || got > tc.want+time.Minute {
				t.Fatalf("certificate ends in %s, want about %s", got, tc.want)
			}
		})
	}
}

// The identity path asks for the profile's default, and a renewal, a host agent's
// renewal and an endpoint binding take the lifetime from the same function.
func TestServedIdentityIssuanceAndRenewalFollowTheProfileDefault(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.DefaultProfile = "devices" })
	ctx := t.Context()
	storeServerTestProfile(t, h.store, h.tenant, "devices", profile.CertificateProfile{
		Name: "devices", DefaultValidity: profile.Duration(365 * profileTestDay), MaxValidity: profile.Duration(400 * profileTestDay),
		AllowedProtocols: []string{"api"},
	})
	storeServerTestProfile(t, h.store, h.tenant, "capped", profile.CertificateProfile{Name: "capped", MaxValidity: profile.Duration(10 * profileTestDay)})
	storeServerTestProfile(t, h.store, h.tenant, "plain", profile.CertificateProfile{Name: "plain"})

	requirement := func(name string) orchestrator.ProfileApprovalRequirement {
		t.Helper()
		got, err := h.srv.orch.ProfileApprovalRequirementByName(ctx, h.tenant, name)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for name, want := range map[string]int64{"devices": 365 * 86400, "capped": 10 * 86400, "plain": 30 * 86400} {
		got := requirement(name)
		if got.EffectiveTTLSeconds != want || got.EffectiveTTLSeconds > got.RequestedTTLSeconds {
			t.Fatalf("profile %s: requested %d effective %d, want effective %d and never above requested", name, got.RequestedTTLSeconds, got.EffectiveTTLSeconds, want)
		}
	}
	if got := requirement("capped"); got.RequestedTTLSeconds != 30*86400 {
		t.Fatalf("a profile that only caps still requests 30 days, got %d", got.RequestedTTLSeconds)
	}

	tok := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "owners:read", "owners:write",
		"identities:read", "identities:write", "certs:read", "certs:issue")
	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerWorkload, Name: "device-fleet"})
	if err != nil {
		t.Fatal(err)
	}
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/identities", tok, map[string]any{"owner_id": owner.ID, "kind": "x509", "name": "printer.example.test"})
	var ident struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(body, &ident) != nil {
		t.Fatalf("create identity = %d: %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+ident.ID+"/transitions", tok, "issue-year",
		map[string]any{"to": "issued", "reason": "device", "subject_csr_pem": string(subjectCSR(t, "printer.example.test"))})
	if status != http.StatusOK {
		t.Fatalf("issue = %d: %s", status, body)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/certificates", tok, nil)
	var listed struct {
		Items []struct {
			NotAfter time.Time `json:"not_after"`
		} `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &listed) != nil || len(listed.Items) != 1 {
		t.Fatalf("certificates = %d %s", status, body)
	}
	if got := time.Until(listed.Items[0].NotAfter); got < 365*profileTestDay-time.Hour || got > 365*profileTestDay+time.Minute {
		t.Fatalf("the identity path issued a certificate for %s, want 365 days", got)
	}

	dispatcher := h.srv.obHandler.(*issuanceDispatcher)
	binding, err := dispatcher.renewalIssuanceBinding(ctx, h.tenant, ident.ID, transitionTrigger{})
	if err != nil || binding == nil || binding.EffectiveTTLSeconds != 365*86400 || binding.RequestedTTLSeconds != 365*86400 {
		t.Fatalf("the renewal binding asks for %+v (%v), want the 365-day default", binding, err)
	}
	ttl, bound, err := dispatcher.issuanceTTL(ctx, h.tenant, nil)
	if err != nil || bound != nil || ttl != 365*profileTestDay {
		t.Fatalf("work with no binding asks for %s (%v), want the served profile's 365 days", ttl, err)
	}
}

// A profile whose default would be renewed at every check is refused at the
// endpoint preview, because the endpoint's certificates live as long as the
// default, not as long as the maximum.
func TestEndpointPreviewJudgesTheDefaultLifetimeNotTheMaximum(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		withAgentChannel(d)
		d.AgentClaimableJobKinds = []string{"endpoint.renew"}
		d.DefaultProfile = "endpoint-default"
	})
	registerServedTenant(t, h, "default lifetime preview")
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "profiles:write", "connectors:write", "certs:issue", "issuers:write")
	create := func(path string, request any) string {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodPost, path, token, request)
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", path, code, body)
		}
		var result struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal(err)
		}
		return result.ID
	}
	create("/api/v1/profiles", map[string]any{"name": "endpoint-default", "spec": map[string]any{
		"default_validity": "7m", "max_validity": "8760h", "allowed_protocols": []string{"api"},
		"allowed_dns_suffixes": []string{"partner-lab.example.com"}, "allowed_key_algorithms": []string{"ECDSA"},
	}})
	owner := create("/api/v1/owners", map[string]any{"kind": "workload", "name": "Java application"})
	target := create("/api/v1/connectors/targets", map[string]any{
		"name": "Application TLS", "connector": "nginx", "enabled": true,
		"config": map[string]any{"executor": "agent", "required_agent_role": "host", "required_agent_id": seedDestinationHost(t, h.store, h.tenant),
			"cert_path": "/app/tls/server.crt", "key_path": "/app/tls/server.key",
			"verify_address": "127.0.0.1:8443", "verify_server_name": "java.partner-lab.example.com"},
	})
	code, body := secretsReq(t, h, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/preview", token, map[string]any{
		"owner_id": owner, "identity_name": "java.partner-lab.example.com", "target_id": target,
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"}, "reason": "review the default lifetime"})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "too short to renew without a gap") {
		t.Fatalf("a 7 minute default under a one year maximum = %d %s, want the renewal-gap refusal", code, body)
	}
}

// A request that carries a key the profile refuses is refused when it is made,
// with the profile's own sentence; nothing is recorded or queued.
func TestServedRequestIsRefusedWithTheRuleForItsKey(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.DefaultProfile = "rsa3072"
		d.LicensedCSRParser = pqc.ParsePureMLDSACSR
		d.LicensedCSRInspector = pqc.InspectHybridCSR
	})
	ctx := t.Context()
	storeServerTestProfile(t, h.store, h.tenant, "rsa3072", profile.CertificateProfile{
		Name: "rsa3072", AllowedKeyAlgorithms: []string{"RSA"}, MinRSABits: 3072, AllowedProtocols: []string{"api"},
	})
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "owners:read", "owners:write",
		"identities:read", "identities:write", "certs:read", "certs:issue")
	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerWorkload, Name: "key-rules"})
	if err != nil {
		t.Fatal(err)
	}
	rsa2048CSR := func(name string) string {
		t.Helper()
		key, err := crypto.GenerateLockedKey(crypto.RSA2048)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: badSubjectCSR(t, key,
			crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{name}})}))
	}
	mldsaCSR := func(name string) string {
		t.Helper()
		key, err := pqc.GenerateKey(pqc.MLDSA65)
		if err != nil {
			t.Fatal(err)
		}
		der, err := crypto.CreateOpaqueCertificateRequest(crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{name}}, pqc.MLDSA65OID, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	newIdentity := func(name, storedCSR string) string {
		t.Helper()
		attrs := json.RawMessage(nil)
		if storedCSR != "" {
			attrs, _ = json.Marshal(map[string]string{"subject_csr_pem": storedCSR})
		}
		created, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID, Attributes: attrs})
		if err != nil {
			t.Fatal(err)
		}
		return created.ID
	}
	cases := []struct {
		name, host, rule string
		csr              string
		stored           bool
	}{
		{"a request with an RSA-2048 key", "rsa.example.test", "3072", rsa2048CSR("rsa.example.test"), false},
		{"an identity that stores an RSA-2048 key", "stored.example.test", "3072", rsa2048CSR("stored.example.test"), true},
		{"a request with an ML-DSA key", "pq.example.test", "ML-DSA", mldsaCSR("pq.example.test"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := tc.host
			storedCSR := ""
			if tc.stored {
				storedCSR = tc.csr
			}
			id := newIdentity(host, storedCSR)
			request := map[string]any{"to": "issued", "reason": "key rules"}
			if !tc.stored {
				request["subject_csr_pem"] = tc.csr
			}
			code, body := secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions/preview", tok, request)
			var preview struct {
				Ready          bool   `json:"ready"`
				ProfileRefused bool   `json:"profile_refused"`
				ProfileRefusal string `json:"profile_refusal"`
			}
			if code != http.StatusOK || json.Unmarshal(body, &preview) != nil || preview.Ready || !preview.ProfileRefused || !strings.Contains(preview.ProfileRefusal, tc.rule) {
				t.Fatalf("preview = %d %s, want a plan that is not ready and names %q", code, body, tc.rule)
			}
			before, err := h.log.LastSequence(ctx)
			if err != nil {
				t.Fatal(err)
			}
			code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", tok, "refuse-"+host, request)
			if code != http.StatusConflict || !strings.Contains(string(body), "profile_refused") || !strings.Contains(string(body), tc.rule) {
				t.Fatalf("request = %d %s, want 409 profile_refused naming %q", code, body, tc.rule)
			}
			if after, err := h.log.LastSequence(ctx); err != nil || after != before {
				t.Fatalf("the refused request recorded events: %d -> %d (%v)", before, after, err)
			}
			rows, err := orchestrator.NewOutbox(h.store).Pending(ctx, h.tenant)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if row.Destination == "ca.issue" {
					t.Fatalf("the refused request queued a certificate issuance: %+v", row)
				}
			}
			if got, err := h.store.GetIdentity(ctx, h.tenant, id); err != nil || got.Status != "requested" {
				t.Fatalf("the refused request moved the identity: %s %v", got.Status, err)
			}
		})
	}
}

// A refusal that only the mint can make, here for a key the control plane generates,
// leaves the identity saying which rule refused it, in the profile's own words and
// nothing else.
func TestServedIdentityNamesTheRuleThatRefusedItsCertificateAtTheMint(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.DefaultProfile = "rsa-only" })
	ctx := t.Context()
	storeServerTestProfile(t, h.store, h.tenant, "rsa-only", profile.CertificateProfile{
		Name: "rsa-only", AllowedKeyAlgorithms: []string{"RSA"}, AllowedProtocols: []string{"api"},
	})
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "owners:read", "owners:write",
		"identities:read", "identities:write", "certs:read", "certs:issue")
	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerWorkload, Name: "mint-refusal"})
	if err != nil {
		t.Fatal(err)
	}
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/identities", tok, map[string]any{"owner_id": owner.ID, "kind": "x509", "name": "mint.example.test"})
	var ident struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(body, &ident) != nil {
		t.Fatalf("create identity = %d: %s", status, body)
	}
	if status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+ident.ID+"/transitions", tok, "issue-mint-refusal",
		map[string]any{"to": "issued", "reason": "control plane key"}); status != http.StatusOK {
		t.Fatalf("issue = %d: %s", status, body)
	}
	for i := 0; i < 5; i++ {
		_ = h.srv.Drain(ctx)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+ident.ID, tok, nil)
	var got struct {
		Status  string `json:"status"`
		Code    string `json:"issuance_failure_code"`
		Detail  string `json:"issuance_failure_detail"`
		Kind    string `json:"kind"`
		Profile string `json:"profile_name"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &got) != nil {
		t.Fatalf("read identity = %d: %s", status, body)
	}
	if got.Status != store.IdentityIssuanceFailed || got.Code != "certificate_profile_refused" ||
		!strings.Contains(got.Detail, `"rsa-only"`) || !strings.Contains(got.Detail, "key algorithm") || len(got.Detail) > store.MaxProfileRefusalBytes {
		t.Fatalf("identity after the mint refused it = %s", body)
	}
}
