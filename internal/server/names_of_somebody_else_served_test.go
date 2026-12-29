// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A certificate gives its names to the identity that it was issued for and to no other one.

// signNext plays the host for the next job and asks for exactly the names that the job gives.
func (l protectedNameLab) signNext() (RelayDeployIntent, certinfo.Info, error) {
	l.t.Helper()
	l.dispatch()
	job := claimOneRenewal(l.t, l.t.Context(), l.roleHarness)
	var intent RelayDeployIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		l.t.Fatal(err)
	}
	template := crypto.CertificateRequestTemplate{CommonName: intent.SubjectCommonName, DNSNames: intent.SubjectDNSNames, EmailAddresses: intent.SubjectEmailAddresses, URIs: intent.SubjectURIs}
	for _, address := range intent.SubjectIPAddresses {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(address))
	}
	key, err := crypto.GenerateHostSubjectKeyFromTemplate(template)
	if err != nil {
		l.t.Fatal(err)
	}
	defer key.Destroy()
	signed, err := l.client.SignJobCSR(l.t.Context(), &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
	if err != nil {
		return intent, certinfo.Info{}, err
	}
	return intent, l.leaf(signed.CertificatePEM), nil
}

// secondRoot makes another root of the organization and lets the agent report that its host
// trusts it, so that a move has no trust to hand out first.
func (l protectedNameLab) secondRoot() servedCAAuthority {
	l.t.Helper()
	operator := seedScopedTokenSubject(l.t, l.store, l.tenant, "ca-operator", "issuers:read", "issuers:write")
	custodian := seedScopedTokenSubject(l.t, l.store, l.tenant, "ca-custodian", "issuers:read", "issuers:write")
	spec := map[string]any{"common_name": "Second root of the organization", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(l.t, l.servedHarness, operator, "create_root", "", spec, 1, "ceremony")
	approveCACeremony(l.t, l.servedHarness, custodian, ceremony.ID, 1, "ceremony-approval")
	root := createRootCA(l.t, l.servedHarness, operator, ceremony.ID, spec, "root")
	anchor, err := certinfo.Inspect(caCertDER(l.t, []byte(root.CertificatePEM)))
	if err != nil {
		l.t.Fatal(err)
	}
	agentID := agentRowID(l.tenant, l.agent)
	meta, _ := json.Marshal(map[string]string{"trust_store_kind": "os", "platform": "linux", "agent_id": agentID, "subject": anchor.Subject, "spki_sha256": anchor.SPKISHA256})
	if _, _, _, err := l.srv.orch.RecordAgentInventory(l.t.Context(), l.tenant, l.agent, agentID, "trust", []store.DiscoveryFinding{{Kind: "trust-store", Metadata: meta,
		Fingerprint: anchor.SHA256Fingerprint, Ref: "os//usr/local/share/ca-certificates/second.crt#0"}}); err != nil {
		l.t.Fatal(err)
	}
	return root
}

func (l protectedNameLab) move(key, identity string, root servedCAAuthority) (int, []byte) {
	l.t.Helper()
	return l.ask(key, "/api/v1/migrations/runs", map[string]any{"plan_id": "plan-names", "new_authority_id": root.ID,
		"waves": []any{map[string]any{"id": "first", "ordinal": 1, "members": []any{map[string]any{"identity_id": identity,
			"agent_id": agentRowID(l.tenant, l.agent), "trust_anchor_path": "/etc/ssl/second-root.pem"}}}}})
}

// The payments team has an approved certificate for www and pay. Everybody can read it from a
// TLS handshake. Alice runs a host for www, which no rule protects. Her host reports that
// certificate as the one that it found, she goes back to it, and then moves to another CA.
func TestServedMoveAsksForTheNamesOfSomebodyElsesCertificate(t *testing.T) {
	const name = "www.example.test"
	l := newProtectedNameLab(t, nil, withSecretsEnabled(t, nil))
	carol := seedScopedTokenSubject(t, l.store, l.tenant, "carol@example.test", "secrets:write", "certs:issue", "certs:read")
	path, request := "/v1/pki/sign/first-rule", map[string]any{"csr": pkiGateCSR(t, name, name, protectedName)}
	if status, raw := secretsReqKey(t, l.servedHarness, http.MethodPost, path, carol, "payments", request); status != http.StatusForbidden {
		t.Fatalf("the payments team's request does not wait: %d %.300s", status, raw)
	}
	approveWaiting(t, l.servedHarness, l.bob)
	status, raw := secretsReqKey(t, l.servedHarness, http.MethodPost, path, carol, "payments", request)
	var issued struct {
		Data struct {
			Certificate string `json:"certificate"`
		} `json:"data"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &issued) != nil || issued.Data.Certificate == "" {
		t.Fatalf("the payments team's approved certificate: %d %.300s", status, raw)
	}
	identity, target := l.site(name, nil, map[string]any{"verify_address": "127.0.0.1:8443", "verify_server_name": name})
	l.goBackToTheFoundCertificate(identity, target, []byte(issued.Data.Certificate))
	for way, ask := range map[string]func() (int, []byte){
		"a renewal": func() (int, []byte) {
			return l.ask("renew", "/api/v1/identities/"+identity+"/transitions", map[string]any{"to": "renewing", "reason": "renew it"})
		},
		"a move": func() (int, []byte) { return l.move("move", identity, l.secondRoot()) },
	} {
		if code, raw := ask(); !bytes.Contains(raw, []byte("approval")) || code == http.StatusCreated || code == http.StatusOK {
			t.Errorf("%s: alice alone goes on with the names that bob approved for the payments team: %d %.300s", way, code, raw)
		}
	}
}

// The approval holds for exactly the names that the second person reads. They come from the
// inventory's row; the job takes the names from the certificate itself.
func TestServedApproverReadsTheNamesThatTheJobHas(t *testing.T) {
	const name, harmless, address = "two.shop.example.test", "status.apps.example.test", "10.20.30.40"
	for _, tc := range []struct{ way, hidden string }{
		{"the host reported other names before", protectedName},
		{"an address in the found certificate", address},
	} {
		t.Run(tc.way, func(t *testing.T) {
			l := newProtectedNameLab(t, nil)
			createServedProfileVersionWithReview(t, l.servedHarness, l.alice, l.bob, "core-network", map[string]any{
				"max_validity": "720h", "requires_approval": true, "allowed_ip_cidrs": []string{"10.20.0.0/16"}})
			createServedProfileVersionWithReview(t, l.servedHarness, l.alice, l.bob, "first-rule", map[string]any{"max_validity": "719h", "allowed_dns_suffixes": []string{"example.test"},
				"allowed_ip_cidrs": []string{"10.0.0.0/8"}, "allowed_protocols": []string{"api"}, "allowed_key_algorithms": []string{"ECDSA"}})
			identity, target := l.site(name, nil, map[string]any{"verify_address": "127.0.0.1:8443", "verify_server_name": name})
			names, addresses := []string{name, harmless, protectedName}, []net.IP(nil)
			if tc.hidden == address {
				names, addresses = []string{name, harmless}, []net.IP{net.ParseIP(address)}
			}
			key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Destroy()
			csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: name, DNSNames: names, IPAddresses: addresses}, key)
			if err != nil {
				t.Fatal(err)
			}
			made, err := testExternalCACertificate(ca.IssueRequest{CSR: csr, DNSNames: names, TTL: 40 * time.Hour}, "made on this host")
			if err != nil {
				t.Fatal(err)
			}
			info := l.leaf(made.CertificatePEM)
			if tc.hidden == protectedName {
				told, _ := json.Marshal([]string{name, harmless})
				if _, err := l.client.ReportInventory(t.Context(), &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{{
					Kind: "x509_certificate", Ref: "file:/etc/nginx/shop.crt", Provenance: "filesystem:/etc/nginx/shop.crt", Fingerprint: strings.ToLower(info.SHA256Fingerprint), RiskScore: 10,
					Metadata: map[string]string{"subject": info.Subject, "issuer": info.Issuer, "serial": info.SerialNumber, "key_algorithm": info.KeyAlgorithm, "sans": string(told),
						"not_before": info.NotBefore.UTC().Format(time.RFC3339), "not_after": info.NotAfter.UTC().Format(time.RFC3339)}}}}); err != nil {
					t.Fatal(err)
				}
			}
			l.goBackToTheFoundCertificate(identity, target, made.CertificatePEM)
			next := func() (int, []byte) {
				return l.ask("renew", "/api/v1/identities/"+identity+"/transitions", map[string]any{"to": "renewing", "reason": "renew it"})
			}
			if tc.hidden == protectedName {
				// A certificate that a scan saw first has no renewal; a move to another CA takes it.
				root := l.secondRoot()
				next = func() (int, []byte) { return l.move("move", identity, root) }
			}
			if code, raw := next(); !bytes.Contains(raw, []byte("approval")) || code == http.StatusCreated {
				t.Fatalf("nobody is asked: %d %s", code, raw)
			}
			if read := approveWaiting(t, l.servedHarness, l.bob); !bytes.Contains(read, []byte(tc.hidden)) {
				t.Fatalf("bob does not read %s: %s", tc.hidden, read)
			}
			if code, raw := next(); code != http.StatusOK && code != http.StatusCreated {
				t.Fatalf("the approved command: %d %s", code, raw)
			}
			if intent, got, err := l.signNext(); err != nil || !slices.Contains(got.Names(), tc.hidden) {
				t.Errorf("bob approved %s and the job for %v %v gave %v: %v", tc.hidden, intent.SubjectDNSNames, intent.SubjectIPAddresses, got.Names(), err)
			}
		})
	}
}

// paymentsSite is the site of another team: a certificate for www and pay in a cluster, which
// bob approved. It returns the team's owner ID.
func (l protectedNameLab) paymentsSite(name string) string {
	l.t.Helper()
	payments := jsonStringField(l.t, l.must("payments", "/api/v1/owners", map[string]any{"name": "payments", "kind": "team"}), "id")
	cluster := jsonStringField(l.t, l.must("cluster", "/api/v1/connectors/targets", map[string]any{"name": "secret-pay", "connector": "k8s_secret", "enabled": true,
		"config": map[string]any{"namespace": "payments", "secret_name": "pay", "executor": "agent", "required_agent_id": registeredRoleAgentID(l.t, l.roleHarness)}}), "id")
	theirs := jsonStringField(l.t, l.must("their-identity", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": payments,
		"attributes": map[string]any{"profile_name": "first-rule", "deployment_target_id": cluster, "connector": "k8s_secret", "target": "secret-pay",
			"kubernetes_tls": map[string]any{"hosts": []string{name, protectedName}}}}), "id")
	path, first := "/api/v1/identities/"+theirs+"/transitions", map[string]any{"to": "issued", "reason": "first certificate"}
	if code, raw := l.ask("their-issue", path, first); code != http.StatusForbidden || !bytes.Contains(raw, []byte("production-web")) {
		l.t.Fatalf("the payments team's certificate does not wait: %d %s", code, raw)
	}
	approveWaiting(l.t, l.servedHarness, l.bob)
	l.must("their-issue", path, first)
	if _, legitimate, err := l.signNext(); err != nil || !slices.Contains(legitimate.DNSNames, protectedName) {
		l.t.Fatalf("the payments team's approved certificate: %v %v", legitimate.DNSNames, err)
	}
	return payments
}

// webServer makes alice's host a destination and returns its ID.
func (l protectedNameLab) webServer() string {
	l.t.Helper()
	return jsonStringField(l.t, l.must("target", "/api/v1/connectors/targets", map[string]any{"name": "shop-web", "connector": "nginx", "enabled": true,
		"config": map[string]any{"executor": "agent", "required_agent_id": registeredRoleAgentID(l.t, l.roleHarness), "required_agent_role": "host", "profile": "default",
			"cert_path": "/etc/nginx/shop.crt", "key_path": "/etc/nginx/shop.key"}}), "id")
}

// Alice makes an identity www of her own, on her own host, and writes the payments team as its
// owner: anybody who may write identities can. On her disk lies a certificate that she made
// herself for both names. The payments team's certificate has the same owner and name.
func TestServedRenewalAsksAlsoWhereTheOwnerHasThatName(t *testing.T) {
	const name = "www.example.test"
	for _, way := range []string{"the command to renew", "a renewal at its set time"} {
		t.Run(way, func(t *testing.T) {
			l := newProtectedNameLab(t, nil)
			payments, target := l.paymentsSite(name), l.webServer()
			mine := jsonStringField(t, l.must("identity", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": payments,
				"attributes": map[string]any{"profile_name": "first-rule", "deployment_target_id": target, "connector": "nginx", "target": "shop-web"}}), "id")
			l.goBackToTheFoundCertificate(mine, target, l.madeOnTheHost(name, protectedName))
			if way == "the command to renew" {
				if code, raw := l.ask("renew", "/api/v1/identities/"+mine+"/transitions", map[string]any{"to": "renewing", "reason": "renew it"}); code != http.StatusForbidden || !bytes.Contains(raw, []byte("production-web")) {
					t.Fatalf("alice renews alone with the payments team as the owner: %d %.260s", code, raw)
				}
				return
			}
			if err := l.srv.orch.Transition(t.Context(), l.tenant, mine, orchestrator.StateRenewing, "scheduled"); err != nil {
				t.Fatal(err)
			}
			if intent, got, err := l.signNext(); err == nil || !strings.Contains(err.Error(), "production-web") {
				t.Errorf("the job for %v gave %v on alice's host: %v; bob approved it for the payments team's cluster only", intent.SubjectDNSNames, got.DNSNames, err)
			}
		})
	}
}

// The same owner and name, and no found certificate: alice marks her first certificate as
// installed by hand. No record says what is in service, so the renewal has to follow her own
// certificate and not the older one of the payments team.
func TestServedRenewalFollowsTheIdentitysOwnCertificate(t *testing.T) {
	const name = "www.example.test"
	l := newProtectedNameLab(t, nil)
	payments, target := l.paymentsSite(name), l.webServer()
	mine := jsonStringField(t, l.must("identity", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": payments,
		"attributes": map[string]any{"profile_name": "first-rule"}}), "id")
	transitions := "/api/v1/identities/" + mine + "/transitions"
	l.must("issue", transitions, map[string]any{"to": "issued", "reason": "first certificate"})
	l.dispatch()
	l.must("deployed", transitions, map[string]any{"to": "deployed", "reason": "installed by hand"})
	l.must("bind", "/api/v1/identities/"+mine+"/connector-target", map[string]any{"target_id": target})
	l.must("renew", transitions, map[string]any{"to": "renewing", "reason": "renew it"})
	if intent, got, err := l.signNext(); err != nil || slices.Contains(intent.SubjectDNSNames, protectedName) || !slices.Equal(got.DNSNames, []string{name}) {
		t.Errorf("alice's renewal asks for %v and gives %v: %v", intent.SubjectDNSNames, got.DNSNames, err)
	}
}
