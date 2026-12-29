// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pqc"
	"trstctl.com/trstctl/internal/pqcmigration"
	"trstctl.com/trstctl/internal/store"
)

// A rule that protects a name asks for a second person whichever command brings the name. The
// certificate that a renewal or a move replaces can bring more names than the identity has.

// protectedNameLab is an installation where the rule production-web protects *.apps.example.test
// and alice, who may do everything about certificates but decide alone, asks for some.
type protectedNameLab struct {
	*roleHarness
	t          *testing.T
	alice, bob string
}

const protectedName = "pay.apps.example.test"

func newProtectedNameLab(t *testing.T, newKeys []string, opts ...func(*Deps)) protectedNameLab {
	t.Helper()
	deps := append([]func(*Deps){withIsolatedTenant, func(d *Deps) { d.RequiredApprovals = 1 }}, opts...)
	lab := protectedNameLab{t: t, roleHarness: newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost},
		[]string{agentJobKindEndpointRenew, "connector.rollback"}, deps...)}
	person := func(subject string) string {
		scopes := []string{"approvals:review"}
		for _, p := range []authz.Permission{authz.CertsIssue, authz.CertsRead, authz.IdentitiesRead, authz.IdentitiesWrite, authz.ProfilesRead,
			authz.ProfilesWrite, authz.OwnersRead, authz.OwnersWrite, authz.ConnectorsRead, authz.ConnectorsWrite, authz.KeysRead, authz.KeysWrite} {
			scopes = append(scopes, string(p))
		}
		return seedScopedTokenSubject(t, lab.store, lab.tenant, subject, scopes...)
	}
	lab.alice, lab.bob = person("alice@example.test"), person("bob@example.test")
	createServedProfileVersion(t, lab.servedHarness, lab.alice, "first-rule", map[string]any{"max_validity": "720h", "allowed_dns_suffixes": []string{"example.test"},
		"allowed_protocols": []string{"api"}, "allowed_key_algorithms": append([]string{"ECDSA"}, newKeys...)})
	createServedProfileVersionWithReview(t, lab.servedHarness, lab.alice, lab.bob, "production-web", map[string]any{
		"max_validity": "720h", "requires_approval": true, "allowed_dns_suffixes": []string{"apps.example.test"}})
	return lab
}

func (l protectedNameLab) ask(key, path string, body any) (int, []byte) {
	l.t.Helper()
	return secretsReqKey(l.t, l.servedHarness, http.MethodPost, path, l.alice, key, body)
}

func (l protectedNameLab) must(key, path string, body any) []byte {
	l.t.Helper()
	code, raw := l.ask(key, path, body)
	if code < 200 || code > 299 {
		l.t.Fatalf("%s: %d %s", path, code, raw)
	}
	return raw
}

// site makes an identity on a web server and returns its ID and that of the server.
func (l protectedNameLab) site(name string, attributes, config map[string]any) (identity, target string) {
	l.t.Helper()
	settings := map[string]any{"executor": "agent", "required_agent_id": registeredRoleAgentID(l.t, l.roleHarness), "required_agent_role": mtls.AgentRoleHost,
		"profile": "default", "cert_path": "/etc/nginx/shop.crt", "key_path": "/etc/nginx/shop.key"}
	for k, v := range config {
		settings[k] = v
	}
	owner := jsonStringField(l.t, l.must("owner", "/api/v1/owners", map[string]any{"name": "team", "kind": "team"}), "id")
	target = jsonStringField(l.t, l.must("target", "/api/v1/connectors/targets",
		map[string]any{"name": "shop-web", "connector": "nginx", "enabled": true, "config": settings}), "id")
	named := map[string]any{"profile_name": "first-rule", "deployment_target_id": target, "connector": "nginx", "target": "shop-web"}
	for k, v := range attributes {
		named[k] = v
	}
	return jsonStringField(l.t, l.must("identity", "/api/v1/identities",
		map[string]any{"kind": "x509_certificate", "name": name, "owner_id": owner, "attributes": named}), "id"), target
}

func (l protectedNameLab) dispatch() {
	l.t.Helper()
	for {
		more, err := l.srv.outbox.DispatchOneScoped(l.t.Context(), l.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue", "ca.renew"}})
		if err != nil {
			l.t.Fatal(err)
		}
		if !more {
			return
		}
	}
}

// serve plays the host for one job: it asks for exactly the names that the job gives it and
// reports. found is a certificate that it finds at the path, or nil.
func (l protectedNameLab) serve(found []byte) (certinfo.Info, error) {
	l.t.Helper()
	l.dispatch()
	job := claimOneRenewal(l.t, l.t.Context(), l.roleHarness)
	var intent RelayDeployIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		l.t.Fatal(err)
	}
	key, err := crypto.GenerateHostSubjectKey(intent.SubjectCommonName, intent.SubjectDNSNames)
	if err != nil {
		l.t.Fatal(err)
	}
	defer key.Destroy()
	signed, err := l.client.SignJobCSR(l.t.Context(), &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
	if err != nil {
		return certinfo.Info{}, err
	}
	leaf := l.leaf(signed.CertificatePEM)
	fingerprint := ""
	if found != nil {
		fingerprint = strings.ToLower(l.leaf(found).SHA256Fingerprint)
	}
	me := l.identity.Identity()
	report, err := transport.SignedReportWithAdoption(me, me.TenantID(), me.CommonName(), job.JobID, job.Attempt,
		transport.JobOutcomeExecuted, "", "", signed.Fingerprint,
		custody.Record{Origin: custody.OriginHostAgent, Storage: custody.StorageFile, Exportable: custody.Exportable, GeneratedBy: me.CommonName()},
		fingerprint, found, time.Now().UTC().Unix())
	if err != nil {
		l.t.Fatal(err)
	}
	if result, err := l.client.ReportJobResult(l.t.Context(), report); err != nil || !result.Accepted {
		l.t.Fatalf("report: %+v %v", result, err)
	}
	return leaf, nil
}

func (l protectedNameLab) leaf(certificatePEM []byte) certinfo.Info {
	l.t.Helper()
	der, err := certinfo.LeafDER(certificatePEM)
	if err != nil {
		l.t.Fatal(err)
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		l.t.Fatal(err)
	}
	return info
}

// madeOnTheHost is a certificate that whoever runs the host made themselves.
func (l protectedNameLab) madeOnTheHost(names ...string) []byte {
	l.t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		l.t.Fatal(err)
	}
	defer key.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: names[0], DNSNames: names}, key)
	if err != nil {
		l.t.Fatal(err)
	}
	made, err := testExternalCACertificate(ca.IssueRequest{CSR: csr, DNSNames: names, TTL: 40 * time.Hour}, "made on this host")
	if err != nil {
		l.t.Fatal(err)
	}
	return made.CertificatePEM
}

// goBackToTheFoundCertificate issues the site's first certificate, whose host finds another
// one at the path, and goes back to that.
func (l protectedNameLab) goBackToTheFoundCertificate(identity, target string, found []byte) {
	l.t.Helper()
	l.must("issue", "/api/v1/identities/"+identity+"/transitions", map[string]any{"to": "issued", "reason": "first certificate"})
	if _, err := l.serve(found); err != nil {
		l.t.Fatal(err)
	}
	l.must("back", "/api/v1/connectors/targets/"+target+"/rollback", map[string]any{"identity_id": identity, "reason": "the new one does not work"})
	restores, err := l.client.ClaimJobs(l.t.Context(), &transport.ClaimJobsRequest{Kinds: []string{"connector.rollback"}, Limit: 1, LeaseSeconds: 300})
	if err != nil || len(restores.Jobs) != 1 {
		l.t.Fatalf("restores %+v: %v", restores, err)
	}
	me := l.identity.Identity()
	report, err := transport.SignedReport(me, me.TenantID(), me.CommonName(), restores.Jobs[0].JobID, restores.Jobs[0].Attempt,
		transport.JobOutcomeExecuted, "", "", time.Now().UTC().Unix())
	if err != nil {
		l.t.Fatal(err)
	}
	if result, err := l.client.ReportJobResult(l.t.Context(), report); err != nil || !result.Accepted {
		l.t.Fatalf("report restore: %+v %v", result, err)
	}
	l.must("resume", "/api/v1/identities/"+identity+"/renewal/resume", map[string]any{"target_id": target})
}

func TestServedRenewalAsksForAProtectedNameOfAFoundCertificate(t *testing.T) {
	const name = "two.shop.example.test"
	l := newProtectedNameLab(t, nil)
	identity, target := l.site(name, nil, nil)
	l.goBackToTheFoundCertificate(identity, target, l.madeOnTheHost(name, protectedName))

	renew := func(key string) (int, []byte) {
		return l.ask(key, "/api/v1/identities/"+identity+"/transitions", map[string]any{"to": "renewing", "reason": "renew it"})
	}
	if code, raw := renew("renew"); code != http.StatusForbidden || !bytes.Contains(raw, []byte("production-web")) {
		t.Fatalf("one person renews a certificate that nobody issued, for the protected name on it: %d %s", code, raw)
	}
	if read := approveWaiting(t, l.servedHarness, l.bob); !bytes.Contains(read, []byte(protectedName)) || !bytes.Contains(read, []byte("production-web")) {
		t.Fatalf("the second person does not read the protected name: %s", read)
	}
	if code, raw := renew("renew"); code != http.StatusOK {
		t.Fatalf("the approved renewal = %d %s", code, raw)
	}
	renewed, err := l.serve(nil)
	if err != nil || !slices.Contains(renewed.DNSNames, protectedName) || !slices.Contains(renewed.DNSNames, name) {
		t.Fatalf("the approved renewal gave %v: %v", renewed.DNSNames, err)
	}
	// Now the site has a certificate from here with both names, so the next one needs nobody.
	if code, raw := renew("again"); code != http.StatusOK {
		t.Fatalf("a renewal of names that it has = %d %s", code, raw)
	}
	if _, err := l.serve(nil); err != nil {
		t.Fatal(err)
	}
}

// Where no person gives the command, as at the scheduled time, the signature asks.
func TestServedScheduledRenewalSignsNoProtectedNameOfAFoundCertificate(t *testing.T) {
	const name = "two.shop.example.test"
	l := newProtectedNameLab(t, nil)
	identity, target := l.site(name, nil, nil)
	l.goBackToTheFoundCertificate(identity, target, l.madeOnTheHost(name, protectedName))
	if err := l.srv.orch.Transition(t.Context(), l.tenant, identity, orchestrator.StateRenewing, "scheduled"); err != nil {
		t.Fatal(err)
	}
	if signed, err := l.serve(nil); err == nil || !strings.Contains(err.Error(), "production-web") {
		t.Fatalf("the scheduled renewal got a certificate for %v: %v", signed.DNSNames, err)
	}
}

func TestServedMoveToAPostQuantumKeyAsksForAProtectedName(t *testing.T) {
	crypto.InstallLicensedAlgorithmClassifier(pqc.ClassifyAlgorithm)
	l := newProtectedNameLab(t, []string{"ML-DSA-65"}, func(d *Deps) {
		runtime := pqcmigration.NewRuntime(d.Store)
		d.LicensedAPIOptionsFactory = runtime.APIOptionsFactory
		d.LicensedProjectionOptions = append(d.LicensedProjectionOptions, runtime.ProjectionOptions...)
		d.LicensedCSRParser = pqc.ParsePureMLDSACSR
		d.LicensedCSRInspector = pqc.InspectHybridCSR
		d.LicensedLeafSigner = pqc.SignLicensedLeafFromCSRWithProfile
		d.PreparedSubjectLeafSigner = pqc.SignPQCLeafFromCSRWithPreparation
	})
	if _, err := l.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: l.agent, Version: "host-test", Status: "active",
		Executors: &transport.ExecutorReport{Version: "host-test", HostTLSProbe: true,
			Kinds: []transport.ExecutorKind{{Kind: "endpoint.renew", Connectors: []string{"nginx"}}}}}); err != nil {
		t.Fatal(err)
	}
	const location = "10.0.0.60:10443"
	identity, target := l.site(protectedName, map[string]any{"subject_key_algorithm": "ML-DSA-65", "issuing_authority_source": "platform",
		"issuing_authority_id": "trstctl-issuing-ca"}, map[string]any{"verify_address": location, "verify_server_name": protectedName})
	asset, err := l.store.UpsertCryptoAsset(t.Context(), store.CryptoAsset{TenantID: l.tenant, Kind: "certificate-key", Location: location, Algorithm: "ECDSA", KeyBits: 256,
		Strength: "acceptable", QuantumVulnerable: true, CertificateFingerprint: strings.Repeat("c", 64)})
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		RunID             string `json:"run_id"`
		Status            string `json:"status"`
		ApprovalRequestID string `json:"approval_request_id"`
		Queued            int    `json:"queued"`
		Required          int    `json:"required_approvals"`
	}
	move := func(key string) (out answer) {
		t.Helper()
		if err := json.Unmarshal(l.must(key, "/api/v1/pqc/migrations", map[string]any{"asset_ids": []string{asset.ID}, "target_algorithm": "ML-DSA-65", "protocol": "host-csr",
			"certificate_bindings": []map[string]string{{"asset_id": asset.ID, "identity_id": identity, "target_id": target}}}), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if first := move("move"); first.Status != "pending_approval" || first.Required != 1 || first.ApprovalRequestID == "" || first.RunID != "" || first.Queued != 0 {
		t.Fatalf("one person moves a protected name to a new key: %+v", first)
	}
	if read := approveWaiting(t, l.servedHarness, l.bob); !bytes.Contains(read, []byte(protectedName)) || !bytes.Contains(read, []byte("production-web")) {
		t.Fatalf("the second person does not read the protected name: %s", read)
	}
	if second := move("approved"); second.RunID == "" || second.Queued == 0 {
		t.Fatalf("the approved move = %+v", second)
	}
	l.dispatch()
	job := claimOneRenewal(t, t.Context(), l.roleHarness)
	key, err := pqc.GenerateHostMLDSASubjectKey(crypto.CertificateRequestTemplate{CommonName: protectedName, DNSNames: []string{protectedName}}, pqc.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	if signed, err := l.client.SignJobCSR(t.Context(), &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER}); err != nil ||
		!slices.Contains(l.leaf(signed.CertificatePEM).DNSNames, protectedName) {
		t.Fatalf("the approved move signs nothing: %v", err)
	}
}

func TestServedMoveToAnotherCAAsksForAProtectedNameOfAFoundCertificate(t *testing.T) {
	const name = "two.shop.example.test"
	l := newProtectedNameLab(t, nil)
	identity, _ := l.site(name, nil, map[string]any{"verify_address": "127.0.0.1:8443", "verify_server_name": name})
	found := l.madeOnTheHost(name, protectedName)
	info := l.leaf(found)
	if _, err := l.srv.orch.RecordCertificate(t.Context(), l.tenant, store.Certificate{Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
		Serial: info.SerialNumber, Fingerprint: strings.ToLower(info.SHA256Fingerprint), KeyAlgorithm: info.KeyAlgorithm, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		Source: "discovery:network", ObservationOnly: true, CertificatePEM: found, CertificateDER: mustLeafDER(t, found)}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.srv.orch.RecordConnectorDelivery(t.Context(), l.tenant, store.ConnectorDeliveryReceipt{IdentityID: &identity, Destination: "connector.deploy",
		Connector: "nginx", Target: "shop-web", Fingerprint: strings.ToLower(info.SHA256Fingerprint), Status: "delivered", Reason: "it was there", IdempotencyKey: "there"}); err != nil {
		t.Fatal(err)
	}
	stored, err := l.store.GetIdentity(t.Context(), l.tenant, identity)
	if err != nil {
		t.Fatal(err)
	}
	stored.Status = "deployed"
	if err := l.store.UpsertIdentity(t.Context(), stored); err != nil {
		t.Fatal(err)
	}
	operator := seedScopedTokenSubject(t, l.store, l.tenant, "ca-operator", "issuers:read", "issuers:write")
	custodian := seedScopedTokenSubject(t, l.store, l.tenant, "ca-custodian", "issuers:read", "issuers:write")
	spec := map[string]any{"common_name": "Successor root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, l.servedHarness, operator, "create_root", "", spec, 1, "ceremony")
	approveCACeremony(t, l.servedHarness, custodian, ceremony.ID, 1, "ceremony-approval")
	successor := createRootCA(t, l.servedHarness, operator, ceremony.ID, spec, "root")

	start := func(key string) []byte {
		return l.must(key, "/api/v1/migrations/runs", map[string]any{"plan_id": "plan-names", "new_authority_id": successor.ID,
			"waves": []any{map[string]any{"id": "first", "ordinal": 1, "members": []any{map[string]any{"identity_id": identity,
				"agent_id": agentRowID(l.tenant, l.agent), "trust_anchor_path": filepath.Join(t.TempDir(), "root.pem")}}}}})
	}
	first := start("start")
	if !bytes.Contains(first, []byte(`"pending_approval"`)) {
		t.Fatalf("one person moves a protected name to another CA: %s", first)
	}
	if read := approveWaiting(t, l.servedHarness, l.bob); !bytes.Contains(read, []byte(protectedName)) || !bytes.Contains(read, []byte("production-web")) {
		t.Fatalf("the second person does not read the protected name: %s", read)
	}
}

func mustLeafDER(t *testing.T, certificatePEM []byte) []byte {
	t.Helper()
	der, err := certinfo.LeafDER(certificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
