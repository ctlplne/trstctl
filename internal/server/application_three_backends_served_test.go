// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/agent/verify"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/gcpcm"
	"trstctl.com/trstctl/internal/connector/gcpcm/gcpcmtest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboxgc"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The provider's map can change while one of its three TLS listeners lags.
// Only the selected object changes in the fixture. The application issues,
// renews, uploads and rolls the map back through the ordinary outbox paths.
func TestServedApplicationThreeLiveBackends(t *testing.T) {
	testServedApplicationThreeLiveBackends(t, ordersApplication)
}

type ordersScenario int

const (
	ordersApplication ordersScenario = iota
	ordersExpiry
	ordersRenewals
	ordersTransfer
	ordersShared
)

func TestServedExpiryRecoveryReassignment(t *testing.T) {
	testServedApplicationThreeLiveBackends(t, ordersTransfer)
}

func TestServedExpiryRecoveryLaterRenewals(t *testing.T) {
	testServedApplicationThreeLiveBackends(t, ordersRenewals)
}

func testServedApplicationThreeLiveBackends(t *testing.T, scenario ordersScenario) {
	personal := scenario != ordersApplication
	const name = "orders.served.test"
	const entryName = "orders-map/orders-entry"
	ctx := t.Context()
	provider := gcpcmtest.New(t.Name())
	t.Cleanup(provider.Close)
	entry, err := gcpcm.ParseCertificateMapEntry(entryName)
	if err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(provider.Client()) })
	registry.Register(gcpcm.New("orders-project", "global", gcpcm.StaticToken([]byte(t.Name())), gcpcm.WithEndpoint(provider.URL()), gcpcm.WithPollInterval(0), gcpcm.WithCertificateMapEntry(entry)))
	if err := registry.DeclareTargetVantage("gcp-certificate-manager", connector.VantageNetworkRelay); err != nil {
		t.Fatal(err)
	}
	signer, err := jose.GenerateRSASigningKey("orders-audit")
	if err != nil {
		t.Fatal(err)
	}
	// Pin the public key before the application or any export exists.
	pinned, err := signer.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	var mailbox *p15SMTPRelay
	var channels []notify.Notifier
	if personal {
		mailbox = startSMTPRelayCapture(t, make(chan smtpCapture, 32))
		cfg := config.Notifications{Email: config.NotificationEmail{Enabled: true, SMTPAddr: mailbox.addr, From: "alerts@drill.example", To: []string{responseTeam}, NamedRecipients: true, CertificateOwnerNotices: true, NamedRecipientDomains: []string{"drill.example"}}}
		channels, err = notificationChannelsFromConfig(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	var applicationDeps Deps
	network := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{relay.KindEndpointVerify, "connector.deploy", "connector.rollback"}, withIsolatedTenant, func(d *Deps) {
		if personal {
			d.LifecycleAlertBefore = 96 * 24 * time.Hour
			d.NotificationChannels = channels
			d.CertificateOwnerNotices = true
		}
		// A renewal lead shorter than the 30-day leaf keeps the fixed renewal
		// window, which runLifecycleOnceAt reaches 12 hours before expiry. The
		// warning about a certificate that renews by itself comes when its
		// renewal is late: when half of this lead is left.
		d.LifecycleRenewBefore = 7 * 24 * time.Hour
		d.EndpointVerificationInterval = time.Second
		d.AuditSigningKey = signer
		d.ConnectorRegistry = registry
		if !personal {
			withAIEnabled()(d)
			d.AIRateMax = 40
		}
		applicationDeps = *d
	})
	h := network.servedHarness
	sealed, err := h.srv.sealTenantSecretForTest(ctx, h.tenant, "connectors/gcp/orders", []byte(t.Name()))
	if err != nil {
		t.Fatal(err)
	}
	seedApplicationSecretFixture(t, h.store, h.tenant, "connectors/gcp/orders", sealed)
	if _, err := network.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: network.agent, Version: "orders-test", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	tok := seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue", "connectors:read", "connectors:write", "lifecycle:read", "secrets:read", "risk:read", "audit:read")
	post := func(path, key string, body any) {
		t.Helper()
		code, raw := secretsReqKey(t, h, http.MethodPost, path, tok, key, body)
		if code != http.StatusOK {
			t.Fatalf("%s HTTP %d %s", path, code, raw)
		}
	}
	var owner string
	if personal {
		for _, person := range []struct{ subject, email string }{{"alex", responseOwner}, {"robin", responseBackup}} {
			if _, err := h.srv.orch.UpsertTenantMember(ctx, h.tenant, store.TenantMember{Subject: person.subject, DisplayName: person.subject, Email: person.email, Roles: []string{"operator"}, Source: "manual"}); err != nil {
				t.Fatal(err)
			}
		}
		owner = servedCreateID(t, h, tok, "orders-owner", "/api/v1/owners", map[string]any{"kind": "user", "name": "Orders",
			"application_id": "commerce", "environment": "production", "service": "orders", "email": responseOwner, "business_unit": "commerce", "escalation_chain": []string{"robin"}})
		post("/api/v1/owners/"+owner+"/attest", "orders-attest", map[string]any{})
	} else {
		owner = servedCreateID(t, h, tok, "orders-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "Orders",
			"application_id": "commerce", "environment": "production", "service": "orders"})
	}
	id := servedCreateID(t, h, tok, "orders-cert", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": owner})
	base := "/api/v1/identities/" + id
	var backends []*cloudLoadBalancer
	var refs []store.BackendRevision
	register := func(label string, lb *cloudLoadBalancer) store.BackendRevision {
		t.Helper()
		target := servedCreateID(t, h, tok, "target-"+label, "/api/v1/connectors/targets", map[string]any{
			"name": label, "connector": "gcp-certificate-manager", "config": map[string]any{
				"endpoint": provider.URL(), "poll_interval": "1ms",
				"project": "orders-project", "location": "global", "bearer_token_ref": "secret://connectors/gcp/orders",
				"certificate_map_entry": entryName, "verify_address": lb.addr, "verify_server_name": name, "verify_private_egress_cidrs": []string{"127.0.0.1/32"},
			},
		})
		dest, err := h.store.GetDeploymentTarget(ctx, h.tenant, target)
		if err != nil {
			t.Fatal(err)
		}
		return store.BackendRevision{TargetID: target, Revision: dest.RevisionID}
	}
	for i, label := range []string{"orders-a", "orders-b", "orders-c"} {
		var lb *cloudLoadBalancer
		if i == 0 {
			// The primary follows the provider map immediately, including
			// during the relay's own post-deploy readback.
			primary, err := tlsprobe.NewSwitchingTestServer(func() ([]byte, []byte, bool) {
				links := provider.MapEntry(entryName)
				if len(links) != 1 {
					return nil, nil, false
				}
				_, key, ok := strings.Cut(links[0], "/certificates/")
				if !ok {
					return nil, nil, false
				}
				entry, exists := provider.Imported(key)
				return entry.PEMCertificate, entry.PEMPrivateKey, exists
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(primary.Close)
			lb = &cloudLoadBalancer{addr: primary.Addr}
		} else {
			lb = newCloudLoadBalancer(t, provider)
		}
		backends = append(backends, lb)
		refs = append(refs, register(label, lb))
	}
	for _, limited := range []string{seedScopedToken(t, h.store, h.tenant, "risk:read"), seedScopedToken(t, h.store, h.tenant, "identities:read", "certs:read", "connectors:read")} {
		if code, _ := secretsReq(t, h, http.MethodGet, base+"/application/cbom", limited, nil); code != http.StatusForbidden {
			t.Fatalf("application export without full read grant: HTTP %d", code)
		}
	}
	post(base+"/connector-target", "bind-orders", map[string]any{"target_id": refs[0].TargetID})
	post(base+"/application/backends", "review-orders", map[string]any{"backends": refs})
	initial, _, err := h.store.ApplicationBackends(ctx, h.tenant, id)
	if err != nil || initial.ReviewID == "" {
		t.Fatalf("expected a recorded review before issuance: %v", err)
	}
	catalog := orderCatalog(h.tenant, owner, id, initial.ReviewID, refs)
	post(base+"/transitions", "issue-orders", map[string]any{"to": "issued", "reason": "deploy orders certificate"})
	drain := func() {
		t.Helper()
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		channel := &servedHostRelayChannel{client: network.client, identity: network.identity}
		n, err := relay.RunOnce(ctx, channel, provider.Client(), 1, 120)
		if err != nil || n != 1 || !channel.lastAccepted || channel.lastReportErr != nil {
			t.Fatalf("provider jobs=%d outcome=%q accepted=%t err=%v report=%v", n, channel.lastOutcome, channel.lastAccepted, err, channel.lastReportErr)
		}
	}
	drain()
	active := func() store.Certificate {
		t.Helper()
		c, ok, err := h.store.LatestActiveIdentityCertificate(ctx, h.tenant, id)
		if err != nil || !ok || c.NotAfter == nil {
			t.Fatalf("no current certificate %v", err)
		}
		return c
	}
	bound := func(fp string) string {
		t.Helper()
		expected := connector.DeployedObjectName("orders-a", fp)
		linked := provider.MapEntry(entryName)
		if len(linked) != 1 || !strings.HasSuffix(linked[0], "/certificates/"+expected) {
			t.Fatalf("provider did not bind %s", expected)
		}
		return expected
	}
	old := active()
	before := bound(old.Fingerprint)
	for _, lb := range backends[1:] {
		lb.serve(before)
	}
	checkMCP := func(v cbom.ApplicationVerification) {
		t.Helper()
		if personal {
			return
		}
		rows := readApplicationMCP(t, h, tok, id)
		info := rows[0].Attributes
		if len(rows) != len(v.Backends)+1 || info["backend_state"] != v.State || info["backend_verified"] != fmt.Sprint(v.Verified) || info["backend_expected"] != fmt.Sprint(v.Expected) || info["expected_fingerprint"] != v.Fingerprint || info["backend_direction"] != v.Direction {
			t.Fatalf("MCP missed a reviewed server or changed the %d/%d %s decision, got %d server results", v.Verified, v.Expected, v.State, len(rows)-1)
		}
		for i, backend := range v.Backends {
			f := rows[i+1]
			attrs := f.Attributes
			if f.Kind != "application_backend" || attrs["backend_id"] != backend.TargetID || attrs["server_state"] != backend.State || attrs["observed_fingerprint"] != backend.ObservedFingerprint || backend.CheckedAt == nil || attrs["observed_at"] != backend.CheckedAt.UTC().Format(time.RFC3339Nano) {
				t.Fatalf("MCP mismatch for reviewed service %d in %s", i, v.Direction)
			}
			for _, key := range []string{"address", "name", "server_name", "agent", "evidence_digest", "revision"} {
				if _, ok := attrs[key]; ok {
					t.Fatalf("unexpected backend %s", key)
				}
			}
		}
		t.Logf("MCP matched the observations on every server during %s (%d/%d %s)", v.Direction, v.Verified, v.Expected, v.State)
	}

	// No scheduler is running here. A completed delivery must request an
	// independent check of the reviewed listeners, including after a restore.
	readAfterDelivery := func(fingerprint, direction string, count int, state string) {
		t.Helper()
		deadline := time.Now().Add(12 * time.Second)
		for {
			channel := &servedHostRelayChannel{client: network.client, identity: network.identity}
			n, err := relay.RunOnce(ctx, channel, http.DefaultClient, 1, 60)
			if err != nil || n > 0 && (n != 1 || channel.lastOutcome != relay.OutcomeExecuted || !channel.lastAccepted || channel.lastReportErr != nil) {
				t.Fatalf("automatic readback jobs=%d outcome=%s error=%v accepted=%t report=%v", n, channel.lastOutcome, err, channel.lastAccepted, channel.lastReportErr)
			}
			if n == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no verification job followed the completed delivery")
			}
			time.Sleep(200 * time.Millisecond)
		}
		code, raw := secretsReq(t, h, http.MethodGet, base+"/application", tok, nil)
		var app struct {
			Verification cbom.ApplicationVerification `json:"backend_verification"`
		}
		if code != http.StatusOK || json.Unmarshal(raw, &app) != nil {
			t.Fatalf("read back application HTTP %d", code)
		}
		v := app.Verification
		if v.Direction != direction || v.State != state || v.Fingerprint != fingerprint || v.Verified != count || v.Expected != 3 || len(v.Backends) != 3 {
			t.Fatalf("after delivery: want %d/3 %s, got %d/%d %s", count, state, v.Verified, v.Expected, v.State)
		}
		for i, b := range v.Backends {
			result, err := verify.Endpoint(ctx, verify.Request{Address: backends[i].addr, ServerName: name, Vantage: transport.VantageRelay, Expect: certinfo.Expectation{SHA256Fingerprint: fingerprint}})
			if err != nil || !result.Transcript.Reached || b.ObservedFingerprint != result.Transcript.ObservedFingerprint || b.CheckedAt == nil || b.CheckedAt.Before(v.StartedAt) || b.EvidenceDigest == "" || b.Agent != network.identity.Identity().CommonName() {
				t.Fatalf("listener %d disagrees with automatic observation, state %s", i, b.State)
			}
		}
		channel := &servedHostRelayChannel{client: network.client, identity: network.identity}
		if n, err := relay.RunOnce(ctx, channel, http.DefaultClient, 1, 60); err != nil || n != 0 {
			t.Fatalf("extra automatic work %d err=%v", n, err)
		}
		checkMCP(v)
		t.Logf("automatic %s readback matched all three independent observations at %d/3 %s", v.Direction, v.Verified, v.State)
	}
	readAfterDelivery(old.Fingerprint, "replace", 3, "verified")
	var observe func(store.Certificate, cbom.ApplicationVerification)
	if personal {
		if total, err := h.srv.runLifecycleAlertsOnce(ctx); err != nil || total != 0 {
			t.Fatalf("a certificate whose renewal is on time was warned about: count=%d err=%v", total, err)
		}
		if total, err := h.srv.runLifecycleAlertsAt(ctx, old.NotAfter.Add(-3*24*time.Hour)); err != nil || total < 1 {
			t.Fatalf("scheduler expiry alerts count=%d err=%v", total, err)
		}
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		email := map[string]int{}
		for len(mailbox.envelopes) > 0 {
			capture := <-mailbox.envelopes
			msg, err := mail.ReadMessage(strings.NewReader(capture.message))
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(body), old.Serial) {
				continue
			}
			if !strings.Contains(string(body), name) {
				t.Fatal("certificate name absent")
			}
			to, err := msg.Header.AddressList("To")
			if err != nil || len(to) != 1 || len(capture.recipients) != 1 || capture.recipients[0] != "<"+to[0].Address+">" {
				t.Fatal("recipient mismatch")
			}
			email[to[0].Address]++
		}
		if len(email) != 2 || email[responseOwner] != 1 || email[responseTeam] != 1 {
			t.Fatalf("messages for certificate team %d owner %d backup %d", email[responseTeam], email[responseOwner], email[responseBackup])
		}
		f := responseFixture{h: h, relay: mailbox, cert: old, ownerID: owner, admin: tok}
		row := f.notice(t, "expiry-person:"+old.ID)
		f.respond(t, row, "robin", "accept", "orders-wrong", 403)
		f.respond(t, row, "alex", "accept", "orders-accept", 200)
		f.respond(t, row, "alex", "accept", "orders-accept", 200)
		tok := seedScopedTokenSubject(t, h.store, h.tenant, "alex", "notifications:read", "notifications:write", "certs:read", "identities:read", "connectors:read")
		path := fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(h.tenant, row.ID))
		t.Logf("SMTP single envelope each to team and named owner matched original name and serial. Wrong responder refused. Owner accepted and replayed.")

		observe = observeExpiryRecovery(t, h, path, tok, id)
	}
	if n, err := h.srv.runLifecycleOnceAt(ctx, old.NotAfter.Add(-12*time.Hour)); err != nil || n != 1 {
		t.Fatalf("scheduled %d %v", n, err)
	}
	drain()
	next := active()
	after := bound(next.Fingerprint)
	if before == after {
		t.Fatal("renewal kept the predecessor")
	}
	catalog.Services[0].Certificates[0].Fingerprint = next.Fingerprint
	var activeReview string
	saveScope := func() {
		t.Helper()
		file, err := json.Marshal(catalog)
		if err != nil {
			t.Fatal(err)
		}
		path := estateURL + "/reviews?catalog_sha256=" + url.QueryEscape("sha256:"+crypto.SHA256Hex(file))
		if activeReview != "" {
			path += "&previous_review_id=" + url.QueryEscape(activeReview)
		}
		status, raw := secretsReqKey(t, h, http.MethodPost, path, tok, "save-"+catalog.Revision, catalog)
		var receipt servedCatalogReceipt
		if status != 200 || json.Unmarshal(raw, &receipt) != nil || receipt.ReviewID == "" || receipt.Previous != activeReview {
			t.Fatalf("save expected services HTTP %d", status)
		}
		activeReview = receipt.ReviewID
	}
	readScope := func() servedCatalogEstate {
		t.Helper()
		status, raw := secretsReq(t, h, http.MethodGet, estateURL+"?application_id=commerce", tok, nil)
		var saved servedCatalogEstate
		if status != 200 || json.Unmarshal(raw, &saved) != nil || saved.Catalog == nil || saved.Catalog.Revision != catalog.Revision || saved.Active != activeReview || saved.Comparison == nil || len(saved.Comparison.Services) != 1 {
			t.Fatalf("saved service list missing HTTP %d", status)
		}
		return saved
	}
	saveScope()

	var earlier *signedListenerCapture
	captureStep := func(observed map[string]string, count, total int, state string) {
		t.Helper()
		capture := checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, count, total, state)
		capture.observed = observed
		if earlier != nil {
			checkListenerPair(t, pinned, *earlier, capture)
		}
		earlier = &capture
	}
	refreshThree := func() {
		t.Helper()
		// Transcript times have second precision. A new observation must
		// unambiguously follow the receipt it is verifying.
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
		if n, err := h.srv.queueEndpointVerificationSweep(ctx, h.tenant); err != nil || n != len(refs) {
			t.Fatalf("scheduled %d of %d reviewed listeners: %v", n, len(refs), err)
		}
		channel := &servedHostRelayChannel{client: network.client, identity: network.identity}
		n, err := relay.RunOnce(ctx, channel, http.DefaultClient, 1, 60)
		if err != nil || n != 1 || channel.lastOutcome != relay.OutcomeExecuted || !channel.lastAccepted || channel.lastReportErr != nil {
			t.Fatalf("relay jobs=%d outcome=%q accepted=%t err=%v report=%v", n, channel.lastOutcome, channel.lastAccepted, err, channel.lastReportErr)
		}
	}
	check := func(want string, count int, state string) {
		t.Helper()
		refreshThree()
		// These extra TLS handshakes are an independent comparison only.
		// The application view must rely on the signed report above.
		observed := make(map[string]string)
		for i, lb := range backends {
			result, err := verify.Endpoint(ctx, verify.Request{Address: lb.addr, ServerName: name, Vantage: transport.VantageRelay, Expect: certinfo.Expectation{SHA256Fingerprint: want}})
			if err != nil || !result.Transcript.Reached {
				t.Fatalf("listener %d failed %v", i, err)
			}
			observed[refs[i].TargetID] = result.Transcript.ObservedFingerprint
		}
		code, raw := secretsReq(t, h, http.MethodGet, base+"/application", tok, nil)
		var response struct {
			Verification cbom.ApplicationVerification `json:"backend_verification"`
		}
		if code != http.StatusOK || json.Unmarshal(raw, &response) != nil {
			t.Fatalf("application HTTP %d", code)
		}
		v := response.Verification
		if v.State != state || v.Expected != 3 || v.Verified != count || v.Fingerprint != want || len(v.Backends) != 3 {
			t.Fatalf("want %d of 3, %s, got %+v", count, state, v)
		}
		for i, b := range v.Backends {
			if b.Name != fmt.Sprintf("orders-%c", 'a'+i) || b.ObservedFingerprint != observed[b.TargetID] || b.EvidenceDigest == "" || b.Agent != network.identity.Identity().CommonName() {
				t.Fatalf("wrong member evidence %+v", b)
			}
		}
		if observe != nil {
			observe(next, v)
		}
		checkMCP(v)
		snapshot := verifyApplicationBill(t, h, tok, id, v, old.Fingerprint, next.Fingerprint)
		checkOfflineApplication(t, catalog, pinned, snapshot, count, state)
		checkOfflineApplication(t, catalog, pinned, servedCycloneDX17(t, h, tok, base+"/application/cbom", pinned, 2), count, state)
		estate := readEstate(t, h, tok, &catalog)
		saved := readScope()
		captureStep(observed, count, 3, state)
		if saved.Comparison.State != state || saved.Comparison.Services[0].VerifiedTargets != count || saved.Comparison.Services[0].ExpectedTargets != 3 {
			t.Fatalf("saved catalog disagrees with the live listeners at %d/3 %s", count, state)
		}
		if len(estate.Identities) != 1 || estate.Identities[0].IdentityID != id || estate.Identities[0].Owner == nil ||
			estate.Identities[0].Owner.ID != owner || estate.Identities[0].Current == nil || estate.Identities[0].Current.Fingerprint != next.Fingerprint ||
			estate.Identities[0].Predecessor == nil || estate.Identities[0].Predecessor.Fingerprint != old.Fingerprint ||
			estate.Comparison.State != state || len(estate.Comparison.Services) != 1 || estate.Comparison.Services[0].VerifiedTargets != count ||
			estate.Identities[0].Verification == nil || estate.Identities[0].Verification.State != state {
			t.Fatalf("application inventory and offline comparison disagree at %d/3 %s", count, state)
		}
		t.Logf("observed %d/%d %s, third backend %s", v.Verified, v.Expected, v.State, v.Backends[2].State)
	}
	backends[1].serve(after)
	readAfterDelivery(next.Fingerprint, "replace", 2, "open")
	check(next.Fingerprint, 2, "open")
	// Read the saved decision first. Scheduling a fresh sweep before
	// this check could hide a restart that discarded the partial rollout.
	restartApplicationControlPlane(t, network, applicationDeps)
	partial := readScope().Comparison.Services[0]
	if partial.State != "open" || partial.ExpectedTargets != 3 || partial.VerifiedTargets != 2 {
		t.Fatalf("lost partial deployment across restart: %+v", partial)
	}
	if current := active(); current.ID != next.ID || current.Fingerprint != next.Fingerprint {
		t.Fatal("partial rollout restart changed the issued certificate")
	}
	bound(next.Fingerprint)
	check(next.Fingerprint, 2, "open")
	t.Log("the same issued certificate, controller assignment and 2/3 open review survived an API and relay channel restart")
	backends[2].serve(after)
	// The third service switched after the last observation. Reading the
	// application view again must stay passive. Ask for a fresh comparison
	// explicitly and require the new signed observation from the real relay.
	if active().ID != next.ID {
		t.Fatal("unexpected certificate change")
	}
	for attempt := 1; attempt <= 2; attempt++ {
		code, raw := secretsReq(t, h, http.MethodGet, base+"/application", tok, nil)
		var app struct {
			Verification cbom.ApplicationVerification `json:"backend_verification"`
		}
		if code != http.StatusOK || json.Unmarshal(raw, &app) != nil || app.Verification.Verified != 2 || app.Verification.ReviewID != initial.ReviewID || app.Verification.Fingerprint != next.Fingerprint {
			t.Fatalf("GET before explicit refresh %d/%d", code, app.Verification.Verified)
		}
	}
	for i, lb := range backends {
		result, err := verify.Endpoint(ctx, verify.Request{Address: lb.addr, ServerName: name, Vantage: transport.VantageRelay, Expect: certinfo.Expectation{SHA256Fingerprint: next.Fingerprint}})
		if err != nil || result.Transcript.ObservedFingerprint != next.Fingerprint {
			t.Fatalf("listener %d did not switch: %v", i, err)
		}
	}
	t.Log("All three independent TLS reads show the successor. Two ordinary application GETs still show the previous 2/3 measurement.")
	recheckPath := base + "/application/backends/verify"
	recheck := func(actor, key, review, fp string, want int) []byte {
		t.Helper()
		code, raw := secretsReqKey(t, h, http.MethodPost, recheckPath, actor, key, map[string]any{"review_id": review, "expected_fingerprint": fp})
		if code != want {
			t.Fatalf("recheck %s status %d, want %d", key, code, want)
		}
		return raw
	}
	restricted := seedScopedToken(t, h.store, h.tenant, "connectors:write", "connectors:read", "identities:read", "certs:read")
	recheck(restricted, "read-only-orders", initial.ReviewID, next.Fingerprint, http.StatusForbidden)
	recheck(tok, "orders-review-stale", "previous-review", next.Fingerprint, http.StatusConflict)
	recheck(tok, "orders-wrong-certificate", initial.ReviewID, old.Fingerprint, http.StatusConflict)
	recheck(tok, "", initial.ReviewID, next.Fingerprint, http.StatusBadRequest)
	if code, _ := secretsReqKey(t, h, http.MethodPost, recheckPath, tok, "orders-custom-address", map[string]any{
		"review_id": initial.ReviewID, "expected_fingerprint": next.Fingerprint, "address": backends[0].addr,
	}); code != http.StatusBadRequest {
		t.Fatalf("caller supplied address returned %d", code)
	}
	key := "orders-recheck-current"
	raw := recheck(tok, key, initial.ReviewID, next.Fingerprint, http.StatusAccepted)
	var receipt struct {
		RequestID string    `json:"request_id"`
		Expected  int       `json:"expected"`
		QueuedAt  time.Time `json:"queued_at"`
	}
	if err := json.Unmarshal(raw, &receipt); err != nil || receipt.Expected != 3 || receipt.QueuedAt.IsZero() || receipt.RequestID == "" {
		t.Fatalf("invalid verification receipt: %v", err)
	}
	if string(recheck(tok, key, initial.ReviewID, next.Fingerprint, http.StatusAccepted)) != string(raw) {
		t.Fatal("request retry changed the receipt")
	}
	recheck(tok, key, initial.ReviewID, old.Fingerprint, http.StatusConflict)
	if saved := readScope().Comparison.Services[0]; saved.VerifiedTargets != 2 || saved.State != "open" {
		t.Fatal("request acceptance must not confirm a certificate")
	}
	readAfterDelivery(next.Fingerprint, "replace", 3, "verified")
	if live := readScope().Comparison.Services[0]; live.VerifiedTargets != 3 || live.State != "verified" {
		t.Fatal("the application catalog did not pick up the fresh measurements")
	}
	t.Log("one request, one relay job, and all three listeners now verified before any scheduled sweep")

	check(next.Fingerprint, 3, "verified")
	if scenario == ordersShared {
		other := newCloudLoadBalancer(t, provider)
		exerciseSharedRecovery(t, network, mailbox, tok, owner, id, old, next, other, register("receipts", other), before, after)
		return
	}
	if scenario == ordersRenewals || scenario == ordersTransfer {
		// The first replacement has already resolved the original warning.
		// A second and third renewal must leave that warning actionable.
		for round := 2; round <= 3; round++ {
			if _, err := h.srv.runLifecycleAlertsAt(ctx, next.NotAfter.Add(-3*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := h.srv.Drain(ctx); err != nil {
				t.Fatal(err)
			}
			f := responseFixture{h: h, relay: mailbox, cert: next, ownerID: owner, admin: tok}
			named := f.notice(t, "expiry-person:"+next.ID)
			key := fmt.Sprintf("orders-cycle-%d", round)
			f.respond(t, named, "robin", "accept", key+"-wrong", 403)
			f.respond(t, named, "alex", "accept", key+"-accept", 200)
			f.respond(t, named, "alex", "handoff", key+"-handoff", 200)
			if err := h.srv.Drain(ctx); err != nil {
				t.Fatal(err)
			}
			backup := f.notice(t, "expiry-backup:"+next.ID+":1")
			f.respond(t, backup, "robin", "accept", key+"-backup", 200)
			checkRenewalEnvelopes(t, mailbox, next)
			t.Logf("cycle %d owner and backup accepted in order", round)
			if n, err := h.srv.runLifecycleOnceAt(ctx, next.NotAfter.Add(-12*time.Hour)); err != nil || n != 1 {
				t.Fatalf("scheduled renewal %d: jobs %d error %v", round, n, err)
			}
			drain()
			previous := next
			next = active()
			if next.ReplacesID == nil || *next.ReplacesID != previous.ID || !next.NotAfter.After(*previous.NotAfter) {
				t.Fatalf("missing renewal link in cycle %d", round)
			}
			live := bound(next.Fingerprint)
			backends[1].serve(live)
			readAfterDelivery(next.Fingerprint, "replace", 2, "open")
			review := func() {
				t.Helper()
				code, raw := secretsReq(t, h, http.MethodGet, base+"/application", tok, nil)
				var app struct {
					Verification cbom.ApplicationVerification `json:"backend_verification"`
				}
				if code != 200 || json.Unmarshal(raw, &app) != nil || app.Verification.Previous != previous.Fingerprint {
					t.Fatalf("application did not report renewal %d", round)
				}
				observe(next, app.Verification)
				checkServedRenewalPath(t, f, old, previous, next, id, round, app.Verification.ReviewID)
			}
			review()
			var afterTransfer func()
			if scenario == ordersTransfer {
				f.cert = old
				afterTransfer = transferReopenedExpiry(t, f, id, next)
			}
			backends[2].serve(live)
			refreshThree()
			for i, lb := range backends {
				result, err := verify.Endpoint(ctx, verify.Request{Address: lb.addr, ServerName: name, Vantage: transport.VantageRelay, Expect: certinfo.Expectation{SHA256Fingerprint: next.Fingerprint}})
				if err != nil || !result.Transcript.Reached || result.Transcript.ObservedFingerprint != next.Fingerprint {
					t.Fatalf("cycle %d listener %d does not serve the replacement", round, i)
				}
			}
			if afterTransfer != nil {
				afterTransfer()
				return
			}
			review()
		}
		verifyLaterRenewalReplay(t, h, mailbox, old, next)
		checkSharedExpiryAfterRecovery(t, h, mailbox, owner, id, old, next)
		return
	}
	backends[2].serve(before)
	check(next.Fingerprint, 2, "open")
	backends[2].serve(after)
	check(next.Fingerprint, 3, "verified")
	replacedCapture := *earlier
	post("/api/v1/connectors/targets/"+refs[0].TargetID+"/rollback", "rollback-orders", map[string]any{"identity_id": id, "reason": "restore known working configuration"})
	drain()
	bound(old.Fingerprint)
	readAfterDelivery(old.Fingerprint, "rollback", 1, "open")
	// The server still holds the replacement review. Check its revision and
	// fingerprint before preparing the new recovery review.
	prior := readScope()
	if prior.Comparison.State != "open" {
		t.Fatal("an earlier replacement review confirmed a rollback")
	}
	if len(prior.Catalog.Services) != 1 || len(prior.Catalog.Services[0].Certificates) != 1 ||
		prior.Catalog.Services[0].Certificates[0].Fingerprint != next.Fingerprint {
		t.Fatal("rollback rewrote the reviewed replacement")
	}
	catalog.Revision = "recovery-2"
	catalog.Services[0].Certificates[0].Fingerprint = old.Fingerprint
	catalog.Services[0].Certificates[0].Direction = "rollback"
	saveScope()
	check(old.Fingerprint, 1, "open")
	backends[1].serve(before)
	recheck(tok, "orders-rollback-changed", initial.ReviewID, next.Fingerprint, http.StatusConflict)
	recheck(tok, "orders-recheck-recovery", initial.ReviewID, old.Fingerprint, http.StatusAccepted)
	readAfterDelivery(old.Fingerprint, "rollback", 2, "open")
	check(old.Fingerprint, 2, "open")
	backends[2].serve(before)
	check(old.Fingerprint, 3, "rolled_back")

	checkServedApplicationAssurance(t, h, tok, pinned, replacedCapture, *earlier, next, old)

	// A service registry now includes a fourth listener. Its existence
	// changes the denominator even before an operator approves a probe.
	fourth := newCloudLoadBalancer(t, provider)
	fourth.serve(after)
	fourthRef := register("orders-d", fourth)
	fourthID := fourthRef.TargetID
	all := append(append([]store.BackendRevision{}, refs...), fourthRef)
	item := &catalog.Services[0].Certificates[0]
	catalog.Revision = "inventory-4"
	item.Targets = append(item.Targets, cbom.CatalogTarget{TargetID: fourthID, Revision: fourthRef.Revision})
	checkFourth := func(covered int, state, reason string) {
		t.Helper()
		current := readScope().Comparison
		if current.State != state || current.Services[0].ExpectedTargets != 4 || current.Services[0].VerifiedTargets != covered {
			t.Fatalf("fourth listener got %d of %d %s want %d of 4 %s", current.Services[0].VerifiedTargets, current.Services[0].ExpectedTargets, current.State, covered, state)
		}
		if reason != "" {
			for _, g := range current.Gaps {
				if g.TargetID == fourthID && g.Reason == reason {
					return
				}
			}
			t.Fatalf("missing expected reason %q for orders-d: %+v", reason, current.Gaps)
		}
	}
	saveScope()
	checkFourth(3, "open", "missing_target")
	// The last three readings still apply. Neither the live nor the
	// archived comparison may invent a fourth reading from the catalog.
	captureStep(earlier.observed, 3, 4, "open")
	// Reviewing the registry cannot authorize a new relay destination.
	previous, stillApproved, err := h.store.ApplicationBackends(ctx, h.tenant, id)
	if err != nil || len(stillApproved) != 3 || previous.ReviewID != item.ReviewID {
		t.Fatal("the service list silently authorized the new listener")
	}
	post(base+"/application/backends", "approve-four", map[string]any{"previous_review_id": previous.ReviewID, "backends": all})
	approved, members, err := h.store.ApplicationBackends(ctx, h.tenant, id)
	if err != nil || approved.ReviewID == previous.ReviewID || len(members) != 4 {
		t.Fatal("the new scope did not receive a separate review")
	}
	checkFourth(0, "open", "")
	catalog.Revision = "approved-4"
	item.ReviewID = approved.ReviewID
	saveScope()
	checkFourth(0, "open", "")
	refreshFour := func(expectedFP string) map[string]string {
		t.Helper()
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
		if n, err := h.srv.queueEndpointVerificationSweep(ctx, h.tenant); err != nil || n != 4 {
			t.Fatalf("expected four checks, queued=%d err=%v", n, err)
		}
		channel := &servedHostRelayChannel{client: network.client, identity: network.identity}
		if n, err := relay.RunOnce(ctx, channel, http.DefaultClient, 1, 60); err != nil || n != 1 || !channel.lastAccepted || channel.lastReportErr != nil || channel.lastOutcome != relay.OutcomeExecuted {
			t.Fatalf("fourth listener sweep count=%d err=%v outcome=%s", n, err, channel.lastOutcome)
		}
		observed := make(map[string]string)
		for i, lb := range append(append([]*cloudLoadBalancer{}, backends...), fourth) {
			want := old.Fingerprint
			if all[i].TargetID == fourthID {
				want = expectedFP
			}
			result, err := verify.Endpoint(ctx, verify.Request{Address: lb.addr, ServerName: name, Vantage: transport.VantageRelay, Expect: certinfo.Expectation{SHA256Fingerprint: want}})
			if err != nil || !result.Transcript.Reached || result.Transcript.ObservedFingerprint != want {
				t.Fatalf("independent readback disagreed with listener %d", i)
			}
			observed[all[i].TargetID] = result.Transcript.ObservedFingerprint
		}
		return observed
	}
	mixed := refreshFour(next.Fingerprint)
	checkFourth(3, "open", "different")
	captureStep(mixed, 3, 4, "open")
	fourth.serve(before)
	recovered := refreshFour(old.Fingerprint)
	checkFourth(4, "rolled_back", "")
	captureStep(recovered, 4, 4, "rolled_back")
	t.Log("fourth listener kept recovery open until separately approved, freshly checked and independently observed serving the restored certificate")
	// Restore the original three-member scope for the existing removal drill.
	post(base+"/application/backends", "remove-orders-d", map[string]any{"previous_review_id": approved.ReviewID, "backends": refs})
	restored, restoredMembers, err := h.store.ApplicationBackends(ctx, h.tenant, id)
	if err != nil || len(restoredMembers) != 3 || restored.ReviewID == approved.ReviewID {
		t.Fatal("three-listener scope did not return")
	}
	catalog.Revision = "restored-3"
	item.ReviewID = restored.ReviewID
	item.Targets = item.Targets[:3]
	saveScope()
	processTime := time.Now().UTC()
	check(old.Fingerprint, 3, "rolled_back")

	// A correct TLS rollback cannot vouch for the build on each server.
	// The simulated process inventory is collected before the independent
	// listener readings. Keep those readings unchanged for both reviews.
	plain := catalog
	var traceFiles []string
	for _, wrong := range []bool{true, false} {
		catalog, traceFiles = ordersTrace(t, plain, backends[:3], processTime, wrong)
		saveScope()
		saved := readScope()
		s := saved.Comparison.Services[0]
		if s.VerifiedTargets != 3 || s.Trace == nil || len(s.Trace.Calls) != 1 || s.Trace.Calls[0].Version != "3.13" || len(s.Trace.DeclaredOnly) != 1 || s.Trace.DeclaredOnly[0].Library != "unused" {
			t.Fatalf("lost build or endpoint observations: %+v", s)
		}
		want := "rolled_back"
		if wrong {
			want = "open"
			if s.Trace.Linked != 2 || s.Trace.State != "open" || len(saved.Comparison.Gaps) != 1 || saved.Comparison.Gaps[0].TargetID != refs[2].TargetID || saved.Comparison.Gaps[0].Reason != "trace_image_changed" {
				t.Fatalf("expected a single open image mismatch on the third member: %+v", saved.Comparison)
			}
		} else if s.Trace.Linked != 3 || s.Trace.State != "linked" {
			t.Fatalf("three corrected instances did not link: %+v", s.Trace)
		}
		if saved.Comparison.State != want {
			t.Fatalf("application state %s, wanted %s", saved.Comparison.State, want)
		}
		capture := checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, 3, 3, want)
		checkTraceLimits(t, capture.report)
		t.Logf("source and build evidence linked %d of 3 processes, TLS verified %d, application %s", s.Trace.Linked, s.VerifiedTargets, want)
	}

	// A supplied infrastructure report is reviewed separately from live TLS.
	// Retain the last good key observation while the source is unavailable.
	svc := &catalog.Services[0]
	svc.Assets = []cbom.CatalogAsset{
		{Kind: "database", ID: "orders-db", Source: "db-west", KeyID: "orders-kms"},
		{Kind: "volume", ID: "data", Source: "disk-west", KeyID: "orders-kms"},
		{Kind: "kms_key", ID: "orders-kms", Source: "keys"},
		{Kind: "supplier_device", ID: "gateway", Source: "supplier", Revision: "v3"},
		{Kind: "directory", ID: "orders-role", Source: "directory"},
	}
	for i, asset := range svc.Assets {
		v := cbom.AssetObservation{Kind: asset.Kind, ID: asset.ID, ObservedAt: processTime, State: []string{"encrypted", "encrypted", "enabled", "attested", "linked"}[i], KeyID: asset.KeyID, Revision: asset.Revision}
		if asset.Kind == "kms_key" {
			v.Algorithm = "AES-256"
		}
		if asset.Kind == "supplier_device" {
			v.Algorithm = "SHA256"
			v.Digest = "sha256:" + crypto.SHA256Hex([]byte("gateway v3 supplier stand-in"))
		}
		svc.AssetReports = append(svc.AssetReports, cbom.AssetReport{Source: asset.Source, Status: "succeeded", ReportedAt: processTime, Observations: []cbom.AssetObservation{v}})
	}
	for _, step := range []struct{ status, want string }{{"failed", "open"}, {"succeeded", "rolled_back"}} {
		catalog.Revision = "asset-" + step.status
		keys := &svc.AssetReports[2]
		keys.Status = step.status
		keys.ReportedAt = time.Now().UTC()
		if step.status == "succeeded" {
			keys.Observations[0].ObservedAt = keys.ReportedAt
		}
		saveScope()
		saved := readScope()
		service := saved.Comparison.Services[0]
		if saved.Comparison.State != step.want || service.VerifiedTargets != 3 || len(service.AssetChecks) != 5 || service.Trace == nil || service.Trace.Linked != 3 {
			t.Fatalf("source %s, expected %s and five inventory checks with three live TLS and process matches, got %+v", step.status, step.want, saved.Comparison)
		}
		key := service.AssetChecks[2]
		if key.SourceStatus != step.status || key.Observation == nil || !key.Observation.ObservedAt.Equal(keys.Observations[0].ObservedAt) || key.ReportedAt == nil || !key.ReportedAt.Equal(keys.ReportedAt) {
			t.Fatalf("key attempt overwrote an observation: %+v", key)
		}
		if step.status == "failed" {
			if len(saved.Comparison.Gaps) != 1 || key.Reason != "asset_source_failed" || saved.Comparison.Gaps[0].AssetID != "orders-kms" || saved.Comparison.Gaps[0].Source != "keys" {
				t.Fatalf("failed key source went missing: %+v", saved.Comparison)
			}
		} else if key.State != "reported" || len(saved.Comparison.Gaps) != 0 {
			t.Fatalf("fresh key report did not clear the warning: %+v", saved.Comparison)
		}
		checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, 3, 3, step.want)
		t.Logf("supplied key manager %s, 5 assets, 3 listeners, 3 processes, saved and offline application %s", step.status, step.want)
	}

	// The listeners and relay are real. Two stand-in client versions
	// supply test receipts independently of the listener observations.
	tested := &svc.Certificates[0]
	tested.Clients = []string{"desktop/3", "mobile/12"}
	catalog.Revision = "client-plan"
	saveScope()
	previewClients := readScope().Comparison
	if len(previewClients.Services[0].ClientChecks) != 1 || previewClients.State != "open" || len(previewClients.Gaps) != 6 {
		t.Fatal("a verified relay was treated as a named client")
	}
	planned := previewClients.Services[0].ClientChecks[0]
	if planned.Expected != 6 || planned.Accepted != 0 || len(planned.Results) != 6 || planned.ScopeDigest == "" {
		t.Fatal("missing client expectations")
	}
	clientReceipts := make([]json.RawMessage, len(planned.Results))
	tested.ClientReports = make([]cbom.ClientReport, len(planned.Results))
	supply := func(i int, outcome string) {
		t.Helper()
		row := planned.Results[i]
		receipt, err := json.Marshal(map[string]any{
			"client": row.Client, "target_id": row.TargetID, "scope_digest": planned.ScopeDigest,
			"observed_at": processTime, "outcome": outcome, "observed_fingerprint": old.Fingerprint,
		})
		if err != nil {
			t.Fatal(err)
		}
		clientReceipts[i] = receipt
		var report cbom.ClientReport
		if err = json.Unmarshal(receipt, &report); err != nil {
			t.Fatal(err)
		}
		report.EvidenceDigest = "sha256:" + crypto.SHA256Hex(receipt)
		tested.ClientReports[i] = report
	}
	for i := 0; i < 5; i++ {
		supply(i, "accepted")
	}
	supply(5, "rejected")
	last := &tested.ClientReports[5]
	catalog.Revision = "client-rejection"
	saveScope()
	refused := readScope().Comparison
	if refused.State != "open" || len(refused.Gaps) != 1 || refused.Gaps[0].Client != "mobile/12" || refused.Gaps[0].TargetID != last.TargetID || refused.Gaps[0].Reason != "client_rejected" ||
		refused.Services[0].ClientChecks[0].Accepted != 5 || refused.Services[0].VerifiedTargets != 3 {
		t.Fatal("the rejected client was hidden by three matching listeners")
	}
	checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, 3, 3, "open", clientReceipts...)
	supply(5, "accepted")
	catalog.Revision = "client-recovery"
	saveScope()
	confirmed := readScope().Comparison
	if confirmed.State != "rolled_back" || confirmed.Services[0].ClientChecks[0].Accepted != 6 {
		t.Fatal("the final client result did not confirm the rollback")
	}
	checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, 3, 3, "rolled_back", clientReceipts...)
	t.Log("three verified listeners, six independently checked client results, one rejection kept rollback open until six accepted")

	// Identify the same ticket in the catalog and the ticket system. This
	// stand-in supplies the business decision only. The listener observations
	// still come from the enrolled relay and the real TLS servers.
	stamp := time.Now().UTC()
	casePlan := &cbom.ServiceChange{System: "operations", TicketID: "CHG-42", Reason: "Restore the served certificate", WindowStart: stamp.Add(-time.Hour), WindowEnd: stamp.Add(time.Hour), DueAt: stamp.Add(2 * time.Hour)}
	svc.Change = casePlan
	svc.BusinessImpact = "Orders cannot settle"
	catalog.Revision = "case-1"
	previewChange := readEstate(t, h, tok, &catalog).Comparison.Services[0].Change
	if previewChange == nil || previewChange.Action != "refresh" || previewChange.ScopeSHA256 == "" {
		t.Fatal("the catalog preview did not identify the work to review")
	}
	casePlan.Report = &cbom.TicketReport{Revision: "1", Assignee: "old-team", Status: "open", ReportedAt: stamp, ValidUntil: stamp.Add(time.Hour)}
	saveScope()
	firstCase := readScope().Comparison.Services[0].Change
	if firstCase == nil || firstCase.Action != "reassign" || firstCase.CaseID != previewChange.CaseID {
		t.Fatal("incorrect ticket assignment was not reported")
	}
	checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, 3, 3, "open")
	catalog.Revision = "case-2"
	casePlan.Report.Assignee = owner
	casePlan.Report.Revision = "2"
	casePlan.Report.ReportedAt = time.Now().UTC()
	casePlan.Report.Status = "closed"
	casePlan.Report.Approval = &cbom.ChangeDecision{ID: "decision-42", By: "ops-board", Decision: "approved", At: stamp.Add(-time.Hour), ScopeSHA256: firstCase.ScopeSHA256}
	saveScope()
	confirmCase := func(want string) {
		t.Helper()
		item := readScope().Comparison.Services[0].Change
		if item == nil || item.CaseID != firstCase.CaseID || item.Action != want || item.ScopeSHA256 != firstCase.ScopeSHA256 {
			t.Fatalf("ticket result %v, want %s", item, want)
		}
	}
	confirmCase("none")
	// A newer inventory must not silently replace a closed ticket with
	// an older observation, or change the facts on the same ticket revision.
	for _, kind := range []string{"older", "changed"} {
		rejected := catalog
		rejected.Revision = "case-" + kind
		rejected.Services = append([]cbom.CatalogService(nil), catalog.Services...)
		plan, report := *casePlan, *casePlan.Report
		report.Status = "open"
		if kind == "older" {
			report.Revision = "1"
			report.ReportedAt = stamp.Add(-time.Minute)
		} else {
			report.ReportedAt = time.Now().UTC()
		}
		plan.Report = &report
		rejected.Services[0].Change = &plan
		file, err := json.Marshal(rejected)
		if err != nil {
			t.Fatal(err)
		}
		path := estateURL + "/reviews?catalog_sha256=" + url.QueryEscape("sha256:"+crypto.SHA256Hex(file)) + "&previous_review_id=" + url.QueryEscape(activeReview)
		status, _ := secretsReqKey(t, h, http.MethodPost, path, tok, "reject-"+kind, rejected)
		if status != http.StatusConflict {
			t.Fatalf("%s ticket report returned HTTP %d, want 409", kind, status)
		}
		confirmCase("none")
	}
	recoveredCase := checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, 3, 3, "rolled_back")
	// Start an independent archive comparison from the new business review.
	recoveredCase.observed = earlier.observed
	earlier = &recoveredCase
	backends[2].serve(after)
	check(old.Fingerprint, 2, "open")
	confirmCase("reopen")
	backends[2].serve(before)
	check(old.Fingerprint, 3, "rolled_back")
	confirmCase("none")
	t.Log("same ticket survived reassignment, drift reopened it and three new listener observations confirmed recovery")

	// The same rollback must also pass the reviewed canary. A completed
	// client list alone cannot close the ticket while the pilot is pending.
	pilot, finishPilot := startApplicationPilot(t, network, name, *tested, backends)
	tested.Pilot = pilot
	previewPilot := readEstate(t, h, tok, &catalog).Comparison.Services[0]
	if len(previewPilot.PilotChecks) != 1 || previewPilot.PilotChecks[0].State != "pilot_running" || previewPilot.Change.ScopeSHA256 == firstCase.ScopeSHA256 {
		t.Fatalf("new pilot did not bind to the change: %+v", previewPilot.PilotChecks)
	}
	planned = previewPilot.ClientChecks[0]
	processTime = time.Now().UTC()
	for i := range planned.Results {
		supply(i, "accepted")
	}
	// A stand-in ticket system supplies a planned decision and a temporary
	// exception. Save its reading before incorporating it into the review.
	ticket := cbom.TicketReading{TenantID: h.tenant, ApplicationID: catalog.ApplicationID, CaseID: previewPilot.Change.CaseID,
		System: casePlan.System, TicketID: casePlan.TicketID, ScopeDigest: previewPilot.Change.ScopeSHA256, Report: *casePlan.Report}
	ticket.Report.Revision = "3"
	ticket.Report.ReportedAt = processTime
	ticket.Report.Approval = &cbom.ChangeDecision{ID: "decision-43", By: "ops-board", Decision: "approved", At: stamp.Add(-time.Hour), ScopeSHA256: ticket.ScopeDigest}
	ticket.Report.Exception = &cbom.ChangeException{ID: "temporary-43", By: "ops-board", Reason: "Retain the predecessor until the mobile upgrade", At: stamp, ExpiresAt: stamp.Add(time.Hour), ScopeSHA256: ticket.ScopeDigest}
	ticketJSON, err := json.Marshal(ticket)
	if err != nil {
		t.Fatal(err)
	}
	var observed cbom.TicketReading
	if err := cbom.DecodeTicketReading(ticketJSON, &observed); err != nil {
		t.Fatal(err)
	}
	casePlan.Report = &observed.Report
	catalog.Revision = "orders-pilot"
	saveScope()
	selection := cbom.TicketSelection{ApplicationID: catalog.ApplicationID, ReviewID: activeReview, CaseID: previewPilot.Change.CaseID, ScopeDigest: previewPilot.Change.ScopeSHA256, Action: "reopen"}
	finishPilot(func() {
		restartApplicationControlPlane(t, network, applicationDeps)
		current := readScope().Comparison.Services[0]
		if current.State != "open" || current.Change == nil || current.Change.Action != "reopen" || len(current.PilotChecks) != 1 || current.PilotChecks[0].State != "pilot_running" {
			t.Fatalf("interrupted pilot was lost: %+v", current.PilotChecks)
		}
		if _, update, err := h.srv.api.CurrentTicketUpdate(ctx, h.tenant, selection); err != nil || update.TicketSelection != selection {
			t.Fatalf("ticket worker lost pending pilot: %v", err)
		}
		checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, 3, 3, "open", clientReceipts...)
		t.Log("resumed same review and open ticket after restarting API and relay channel during canary traffic wait")
	})
	pending := readScope().Comparison.Services[0]
	if pending.State != "open" || pending.Change.Action != "reopen" || !pending.PilotChecks[0].SignatureVerified {
		t.Fatalf("change closed without fresh listener evidence: %+v", pending.PilotChecks)
	}
	beforeReadback := checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, 3, 3, "open", clientReceipts...)
	refreshThree()
	complete := readScope().Comparison
	result := complete.Services[0]
	if complete.State != "rolled_back" || result.ClientChecks[0].Accepted != 6 || result.Change.Action != "none" || result.PilotChecks[0].Confirmed != 3 || !result.PilotChecks[0].SignatureVerified {
		t.Fatalf("verified pilot missing in restored application: %+v %+v", result.PilotChecks, complete.Gaps)
	}
	afterReadback := checkSignedCoverage(t, h, tok, pinned, catalog, activeReview, 3, 3, "rolled_back", clientReceipts...)
	checkRecoveryArchive(t, h, tok, pinned, beforeReadback, afterReadback, old, next, traceFiles, ticketJSON, clientReceipts)
	if _, _, err := h.srv.api.CurrentTicketUpdate(ctx, h.tenant, selection); !errors.Is(err, cbom.ErrTicketChanged) {
		t.Fatalf("ticket worker accepted an obsolete reopen after recovery: %v", err)
	}
	t.Log("signed pilot, selected issuer, three traffic observations and six named client receipts required a fresh independent listener check")

	// After a membership change, historical relay rows must not put the
	// removed listener back into future sweeps or satisfy the new review.
	review, _, err := h.store.ApplicationBackends(ctx, h.tenant, id)
	if err != nil || review.ReviewID == "" {
		t.Fatalf("reload backend review: %v", err)
	}
	post(base+"/application/backends", "remove-orders-c", map[string]any{"previous_review_id": review.ReviewID, "backends": refs[:2]})
	if saved := readScope(); saved.Comparison.State != "open" || saved.Comparison.Services[0].ExpectedTargets != 3 || saved.Comparison.Services[0].VerifiedTargets != 0 {
		t.Fatal("removing a listener silently shrank the independently approved inventory")
	}
	code, raw := secretsReq(t, h, http.MethodGet, base+"/application", tok, nil)
	var refreshed struct {
		Verification cbom.ApplicationVerification `json:"backend_verification"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &refreshed) != nil || refreshed.Verification.Expected != 2 ||
		refreshed.Verification.Verified != 0 || refreshed.Verification.State != "open" || refreshed.Verification.ReviewID == review.ReviewID {
		t.Fatalf("new review reused old observations: %+v", refreshed.Verification)
	}
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	if n, err := h.srv.queueEndpointVerificationSweep(ctx, h.tenant); err != nil || n != 2 {
		t.Fatalf("removed member was still scheduled, queued=%d err=%v", n, err)
	}
	if personal {
		verifyRecoveryHistory(t, h, old, mailbox)
	}
}

// Reassignment must start a fresh decision even when the original warning
// follows a superseded leaf through a second renewal. The previous responder
// must never inherit access to the replacement decision.
func transferReopenedExpiry(t *testing.T, f responseFixture, id string, next store.Certificate) func() {
	t.Helper()
	h := f.h
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	if first.ExpiryRecovery == nil || first.ExpiryRecovery.State != "reopened" || first.Decision != "accepted" {
		t.Fatal("no reopened acceptance")
	}
	replacement := f.transferOwner(t)
	permissions := []string{"notifications:read", "notifications:write", "certs:read", "identities:read", "connectors:read"}
	alex := seedScopedTokenSubject(t, h.store, h.tenant, "alex", permissions...)
	robin := seedScopedTokenSubject(t, h.store, h.tenant, "robin", permissions...)
	prior := len(f.relay.envelopes)
	code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/ownership/assignments", f.admin, "orders-reassignment", map[string]any{"owner_id": replacement, "inventory_ids": []string{"certificate/" + f.cert.ID}, "reason": "Switch the on-call owner during a renewal."})
	if code != 200 {
		t.Fatalf("ownership assignment HTTP %d", code)
	}
	path := func(row store.NotificationOutboxRecord) string {
		return fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(h.tenant, row.ID))
	}
	read := func(row store.NotificationOutboxRecord, token string, want int) string {
		t.Helper()
		code, raw := secretsReq(t, h, http.MethodGet, path(row)+"?include_renewal_path=true", token, nil)
		if code != want {
			t.Fatalf("renewal path HTTP %d want %d", code, want)
		}
		if want != 200 {
			return ""
		}
		var v struct {
			Response struct {
				Path struct {
					Review    string `json:"review_id"`
					Successor string `json:"successor_id"`
					Renewals  int    `json:"renewals"`
				} `json:"renewal_path"`
			} `json:"response"`
		}
		if json.Unmarshal(raw, &v) != nil || v.Response.Path.Review == "" || v.Response.Path.Successor != next.ID || v.Response.Path.Renewals != 2 {
			t.Fatal("incoming responder lost the chain")
		}
		return v.Response.Path.Review
	}
	read(first, alex, 403)
	read(first, robin, 403)
	if _, visible, err := h.store.ExpiryRecoverySnapshot(t.Context(), h.tenant, first.ID, first.ResponderRef); err != nil || visible {
		t.Fatal("prior responder retained access in a fresh snapshot")
	}
	f.respond(t, first, "alex", "handoff", "reassigned-prior", 403)
	f.advance(t, time.Now().UTC())
	f.advance(t, time.Now().UTC())
	retired := f.notice(t, first.IdempotencyKey)
	if retired.NextNoticeID == nil || retired.Decision != "changed" || !retired.ExpiryTransferred || retired.ExpiryAcceptedAt == nil || first.ExpiryAcceptedAt == nil || !retired.ExpiryAcceptedAt.Equal(*first.ExpiryAcceptedAt) {
		t.Fatal("reopened incident did not transfer with its original acceptance")
	}
	fresh, err := h.store.GetNotificationOutbox(t.Context(), h.tenant, *retired.NextNoticeID)
	if err != nil || fresh.Status != "sent" || fresh.ResponderRef == first.ResponderRef || fresh.ExpiryDue == nil || len(f.relay.envelopes) != prior+1 {
		t.Fatalf("expected one new delivery, got %d status %q", len(f.relay.envelopes)-prior, fresh.Status)
	}
	for i := 0; i < prior; i++ {
		<-f.relay.envelopes
	}
	c := <-f.relay.envelopes
	msg, err := mail.ReadMessage(strings.NewReader(c.message))
	if err != nil {
		t.Fatal(err)
	}
	to, err := msg.Header.AddressList("To")
	if err != nil || len(to) != 1 || to[0].Address != responseBackup || len(c.recipients) != 1 || c.recipients[0] != "<"+responseBackup+">" {
		t.Fatal("wrong on-call recipient")
	}
	text, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil || !strings.Contains(string(text), f.cert.Serial) || !strings.Contains(string(text), "reopened") || strings.Contains(string(fresh.Payload), "@") {
		t.Fatal("missing reopening context or unsafe contact")
	}
	denyReplay := func(key string, payload []byte) {
		t.Helper()
		err := h.srv.notifications.DispatchMessage(t.Context(), notify.DeliveryMessage{TenantID: h.tenant, Destination: fresh.Destination, IdempotencyKey: key, Payload: payload, OutboxID: fresh.ID})
		if err == nil || len(f.relay.envelopes) != 0 {
			t.Fatal("unbound or obsolete recovery request could send mail")
		}
	}
	denyReplay(fresh.IdempotencyKey+"-wrong", fresh.Payload)
	denyReplay(fresh.IdempotencyKey, append([]byte(" "), fresh.Payload...))
	f.respond(t, fresh, "alex", "accept", "reassigned-wrong", 403)
	read(fresh, robin, 403)
	f.respond(t, fresh, "robin", "accept", "reassigned-accept", 200)
	denyReplay(fresh.IdempotencyKey, fresh.Payload)
	read(fresh, alex, 403)
	review := read(fresh, robin, 200)
	resolve := func(token, key string, want int) {
		t.Helper()
		code, _ := secretsReqKey(t, h, http.MethodPost, path(fresh)+"/resolve", token, key, map[string]any{"identity_id": id, "successor_id": next.ID, "review_id": review, "expected_fingerprint": next.Fingerprint})
		if code != want {
			t.Fatalf("reassigned resolution %s HTTP %d want %d", key, code, want)
		}
	}
	resolve(robin, "incoming-incomplete", 409)
	return func() {
		t.Helper()
		resolve(alex, "former-resolve", 403)
		resolve(robin, "incoming-resolve", 200)
		resolve(robin, "incoming-resolve", 200)
		if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
			t.Fatal(err)
		}
		f.advance(t, time.Now().UTC())
		after := f.notice(t, fresh.IdempotencyKey)
		before := f.notice(t, first.IdempotencyKey)
		if after.ExpiryRecovery == nil || after.ExpiryRecovery.State != "resolved" || after.ExpiryRecovery.Servers != 3 || after.ExpiryRecovery.SuccessorID != next.ID || after.DecidedBy != "robin" || before.NextNoticeID == nil || *before.NextNoticeID != fresh.ID || len(f.relay.envelopes) != 0 {
			t.Fatal("lost decision or duplicate notification after replay")
		}
		// The intermediate leaf was accepted by a backup, never resolved
		// or reopened. Moving it must not revive a normal expiry warning.
		if next.ReplacesID == nil {
			t.Fatal("missing predecessor")
		}
		key := "expiry-backup:" + *next.ReplacesID + ":1"
		prior := f.notice(t, key)
		if prior.Decision != "accepted" || prior.ExpiryRecovery != nil {
			t.Fatal("missing ordinary acceptance")
		}
		code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/ownership/assignments", f.admin, "ordinary-reassignment", map[string]any{"owner_id": replacement, "inventory_ids": []string{"certificate/" + *next.ReplacesID}, "reason": "Switch on-call responsibility on the intermediate certificate."})
		if code != 200 {
			t.Fatalf("intermediate assignment HTTP %d", code)
		}
		f.advance(t, time.Now().UTC())
		if moved := f.notice(t, key); !moved.ExpiryTransferred || moved.NextNoticeID != nil || len(f.relay.envelopes) != 0 {
			t.Fatal("ordinary superseded expiry request sent again")
		}
		t.Log("reopened incident transferred once, incomplete recovery refused, three newly observed servers resolved by the replacement")
	}
}

func checkRenewalEnvelopes(t *testing.T, relay *p15SMTPRelay, leaf store.Certificate) {
	t.Helper()
	counts := map[string]int{}
	for len(relay.envelopes) > 0 {
		c := <-relay.envelopes
		msg, err := mail.ReadMessage(strings.NewReader(c.message))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), leaf.Serial) {
			continue
		}
		to, err := msg.Header.AddressList("To")
		if err != nil || len(to) != 1 || len(c.recipients) != 1 || c.recipients[0] != "<"+to[0].Address+">" {
			t.Fatal("renewal recipient mismatch")
		}
		counts[to[0].Address]++
	}
	if len(counts) != 3 || counts[responseTeam] != 1 || counts[responseOwner] != 1 || counts[responseBackup] != 1 {
		t.Fatalf("replacement alerts team=%d owner=%d backup=%d", counts[responseTeam], counts[responseOwner], counts[responseBackup])
	}
}

func checkServedRenewalPath(t *testing.T, f responseFixture, original, previous, next store.Certificate, identity string, round int, review string) {
	t.Helper()
	h := f.h
	row := f.notice(t, "expiry-person:"+original.ID)
	path := fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(h.tenant, row.ID))
	permissions := []string{"notifications:read", "notifications:write", "certs:read", "identities:read", "connectors:read"}
	actor := seedScopedTokenSubject(t, h.store, h.tenant, "alex", permissions...)
	limited := seedScopedTokenSubject(t, h.store, h.tenant, "alex", permissions[:4]...)
	other := seedScopedTokenSubject(t, h.store, h.tenant, "robin", permissions...)
	read := func(token, params string, status int) map[string]any {
		t.Helper()
		code, raw := secretsReq(t, h, http.MethodGet, path+params, token, nil)
		if code != status {
			t.Fatalf("renewal path %s HTTP %d want %d", params, code, status)
		}
		var view struct {
			Response struct {
				Path map[string]any `json:"renewal_path"`
			} `json:"response"`
		}
		if json.Unmarshal(raw, &view) != nil {
			t.Fatal("invalid detail")
		}
		if status != 200 && view.Response.Path != nil {
			t.Fatal("unauthorized path exposed")
		}
		return view.Response.Path
	}
	const q = "?include_renewal_path=true"
	if read(actor, "", 200) != nil || read(actor, "?include_renewal_path=false", 200) != nil {
		t.Fatal("ordinary detail exposed extra renewal context")
	}
	read(limited, q, 403)
	read(other, q, 403)
	read(actor, q+"&include_renewal_path=true", 400)
	read(actor, "?include_renewal_path=yes", 400)
	facts := read(actor, q, 200)
	if facts["renewals"] != float64(round) || facts["identity_id"] != identity || facts["review_id"] != review || facts["successor_id"] != next.ID || facts["original_fingerprint"] != original.Fingerprint || facts["previous_fingerprint"] != previous.Fingerprint || facts["current_fingerprint"] != next.Fingerprint {
		t.Fatal("incomplete or mismatched renewal path")
	}
}

func verifyLaterRenewalReplay(t *testing.T, h *servedHarness, mailbox *p15SMTPRelay, original, latest store.Certificate) {
	t.Helper()
	f := responseFixture{h: h, relay: mailbox, cert: original}
	key := "expiry-person:" + original.ID
	saved := f.notice(t, key)
	if saved.ExpiryRecovery == nil || saved.ExpiryRecovery.State != "resolved" || saved.ExpiryRecovery.SuccessorID != latest.ID || saved.ExpiryAcceptedAt == nil {
		t.Fatal("missing final renewal decision")
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	mail := len(mailbox.envelopes)
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	replay := f.notice(t, key)
	if replay.ExpiryRecovery == nil || replay.ExpiryRecovery.EvidenceSHA256 != saved.ExpiryRecovery.EvidenceSHA256 || replay.ExpiryRecovery.Version != saved.ExpiryRecovery.Version || replay.ExpiryRecovery.SuccessorID != latest.ID || replay.ExpiryAcceptedAt == nil || !replay.ExpiryAcceptedAt.Equal(*saved.ExpiryAcceptedAt) {
		t.Fatal("rebuild lost the original acceptance or latest renewal")
	}
	if err := h.srv.Drain(t.Context()); err != nil || len(mailbox.envelopes) != mail {
		t.Fatalf("rebuild repeated notifications: %v", err)
	}
}

// A later delivery can link a second application after the original responder
// has already resolved the warning. The first application is still healthy.
// Its evidence must no longer authorize closing the whole incident.
func checkSharedExpiryAfterRecovery(t *testing.T, h *servedHarness, mailbox *p15SMTPRelay, owner, identity string, original, latest store.Certificate) {
	t.Helper()
	ctx := t.Context()
	f := responseFixture{h: h, relay: mailbox, cert: original}
	key := "expiry-person:" + original.ID
	before := f.notice(t, key)
	if before.ExpiryRecovery == nil || before.ExpiryRecovery.State != "resolved" || before.ExpiryAcceptedAt == nil {
		t.Fatal("missing original closure")
	}
	admin := seedScopedToken(t, h.store, h.tenant, "owners:read", "identities:read", "identities:write")
	other := servedCreateID(t, h, admin, "receipts-cert", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "receipts.served.test", "owner_id": owner})
	if _, err := h.srv.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{
		IdentityID: &other, Destination: "connector.deploy", Connector: "nginx", Target: "receipts-deployed", Fingerprint: original.Fingerprint, Status: "verified", IdempotencyKey: "receipts-original-verified",
	}); err != nil {
		t.Fatal(err)
	}
	actor := seedScopedTokenSubject(t, h.store, h.tenant, "alex", "notifications:read", "notifications:write", "certs:read", "identities:read", "connectors:read")
	code, raw := secretsReq(t, h, http.MethodGet, "/api/v1/certificates/"+original.ID, actor, nil)
	var cert struct {
		IDs []string `json:"identity_ids"`
	}
	if code != 200 || json.Unmarshal(raw, &cert) != nil || len(cert.IDs) != 2 ||
		identity == other || !slices.Contains(cert.IDs, identity) || !slices.Contains(cert.IDs, other) {
		t.Fatalf("shared inventory returned HTTP %d with %d identities", code, len(cert.IDs))
	}
	if _, err := h.srv.runLifecycleAlertsOnce(ctx); err != nil {
		t.Fatal(err)
	}
	after := f.notice(t, key)
	if after.ExpiryRecovery == nil || after.ExpiryRecovery.State != "reopened" || after.ExpiryRecovery.Version == before.ExpiryRecovery.Version || after.ExpiryRecovery.EvidenceSHA256 != before.ExpiryRecovery.EvidenceSHA256 || after.ExpiryAcceptedAt == nil || !after.ExpiryAcceptedAt.Equal(*before.ExpiryAcceptedAt) {
		t.Fatal("the second identity did not reopen the original decision with its evidence intact")
	}
	path := fmt.Sprintf("/api/v1/notifications/%d/resolve", shownOutboxID(h.tenant, after.ID))
	body := map[string]any{"identity_id": identity, "successor_id": latest.ID, "review_id": before.ExpiryRecovery.ReviewID, "expected_fingerprint": latest.Fingerprint, "previous_version": after.ExpiryRecovery.Version}
	if code, _ := secretsReqKey(t, h, http.MethodPost, path, actor, "shared-original-closure", body); code != http.StatusConflict {
		t.Fatalf("one identity offered to close a shared warning, got HTTP %d", code)
	}
	if _, err := h.srv.runLifecycleAlertsOnce(ctx); err != nil {
		t.Fatal(err)
	}
	again := f.notice(t, key)
	if again.ExpiryRecovery == nil || again.ExpiryRecovery.State != "reopened" || again.ExpiryRecovery.Version != after.ExpiryRecovery.Version {
		t.Fatal("a refused decision or repeat check changed the reopened warning")
	}
}

// A fourth listener follows the same provider certificate, but is reviewed
// separately. Only the second delivery receipts are simulated. Each TLS
// reading is made independently and compared to the enrolled network relay.
func TestServedSharedExpiryRecovery(t *testing.T) {
	testServedApplicationThreeLiveBackends(t, ordersShared)
}

func exerciseSharedRecovery(t *testing.T, network *roleHarness, mailbox *p15SMTPRelay, admin, owner, first string, old, next store.Certificate, lb *cloudLoadBalancer, target store.BackendRevision, before, after string) {
	t.Helper()
	h := network.servedHarness
	ctx := t.Context()
	f := responseFixture{h: h, relay: mailbox, cert: old}
	notice := func() store.NotificationOutboxRecord { return f.notice(t, "expiry-person:"+old.ID) }
	initial := notice()
	if initial.ExpiryRecovery == nil || initial.ExpiryRecovery.State != "resolved" {
		t.Fatal("missing first recovery")
	}
	other := servedCreateID(t, h, admin, "receipts-cert", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "receipts.served.test", "owner_id": owner})
	base := "/api/v1/identities/" + other
	if code, _ := secretsReqKey(t, h, http.MethodPost, base+"/connector-target", admin, "bind-receipts", map[string]any{"target_id": target.TargetID}); code != 200 {
		t.Fatalf("second binding HTTP %d", code)
	}
	if code, _ := secretsReqKey(t, h, http.MethodPost, base+"/application/backends", admin, "receipts-review", map[string]any{"backends": []store.BackendRevision{target}}); code != 200 {
		t.Fatalf("second review HTTP %d", code)
	}
	review, _, err := h.store.ApplicationBackends(ctx, h.tenant, other)
	if err != nil || review.ReviewID == "" {
		t.Fatal("missing independent second review")
	}
	// The same completed upstream issuance serves both applications. Do
	// not issue a different certificate under the name of the second service.
	if err := h.srv.orch.TransitionAfterCompletedSideEffect(ctx, h.tenant, other, orchestrator.StateIssued, "shared upstream issuance", "ca.issue"); err != nil {
		t.Fatal(err)
	}
	deliver := func(key, fp string) {
		t.Helper()
		if _, err := h.srv.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{IdentityID: &other, Destination: "connector.deploy", Connector: "gcp-certificate-manager", Target: "receipts", BoundTargetID: target.TargetID, CommandQueuedAt: time.Now().UTC(), Fingerprint: fp, Status: "verified", IdempotencyKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	lb.serve(before)
	deliver("receipts-old", old.Fingerprint)
	deliver("receipts-new", next.Fingerprint)
	actor := seedScopedTokenSubject(t, h.store, h.tenant, "alex", "notifications:read", "notifications:write", "identities:read", "certs:read", "connectors:read")
	path := fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(h.tenant, initial.ID))
	check := func(key, fp string) {
		t.Helper()
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
		if code, raw := secretsReqKey(t, h, http.MethodPost, base+"/application/backends/verify", admin, key, map[string]any{"review_id": review.ReviewID, "expected_fingerprint": next.Fingerprint}); code != 202 {
			t.Fatalf("verification HTTP %d %.180s", code, raw)
		}
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(2 * time.Second)))
		channel := &servedHostRelayChannel{client: network.client, identity: network.identity}
		n, err := relay.RunOnce(ctx, channel, http.DefaultClient, 1, 60)
		if err != nil || n != 1 || channel.lastOutcome != relay.OutcomeExecuted || !channel.lastAccepted || channel.lastReportErr != nil {
			t.Fatalf("second relay failed jobs=%d %v %v", n, err, channel.lastReportErr)
		}
		result, err := verify.Endpoint(ctx, verify.Request{Address: lb.addr, ServerName: "orders.served.test", Vantage: transport.VantageRelay, Expect: certinfo.Expectation{SHA256Fingerprint: next.Fingerprint}})
		if err != nil || !result.Transcript.Reached || result.Transcript.ObservedFingerprint != fp {
			t.Fatalf("independent reading failed %v", err)
		}
		var app struct {
			Verification cbom.ApplicationVerification `json:"backend_verification"`
		}
		code, raw := secretsReq(t, h, http.MethodGet, base+"/application", admin, nil)
		v := &app.Verification
		if code != 200 || json.Unmarshal(raw, &app) != nil || v.Expected != 1 || len(v.Backends) != 1 || v.Backends[0].ObservedFingerprint != fp || v.Backends[0].EvidenceDigest == "" || v.Backends[0].Agent != network.identity.Identity().CommonName() || (v.Verified == 1) != (fp == next.Fingerprint) {
			t.Fatalf("second application disagrees with listener HTTP %d %s %d/%d", code, v.State, v.Verified, v.Expected)
		}
		if err := h.srv.orch.RecheckExpiryRecoveries(ctx, h.tenant, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		t.Logf("Orders 3/3, Receipts %d/1. Independent TLS and relay agree", v.Verified)
	}
	read := func() map[string]any {
		t.Helper()
		var reply struct {
			Response map[string]any `json:"response"`
		}
		code, raw := secretsReq(t, h, http.MethodGet, path+"?include_renewal_path=true", actor, nil)
		if code != 200 || json.Unmarshal(raw, &reply) != nil || reply.Response["state"] != "accepted" || reply.Response["assigned_to_you"] != true {
			t.Fatalf("shared warning HTTP %d", code)
		}
		shared, _ := reply.Response["shared_recovery"].(map[string]any)
		return shared
	}
	check("receipts-behind", old.Fingerprint)
	reopened := notice().ExpiryRecovery
	if reopened == nil || reopened.State != "reopened" || read() != nil {
		t.Fatal("a lagging application was ignored")
	}
	body := map[string]any{"identity_id": first, "successor_id": next.ID, "review_id": initial.ExpiryRecovery.ReviewID, "expected_fingerprint": next.Fingerprint, "previous_version": reopened.Version}
	send := func(key string, want int) {
		t.Helper()
		if code, _ := secretsReqKey(t, h, http.MethodPost, path+"/resolve", actor, key, body); code != want {
			t.Fatalf("%s HTTP %d want %d", key, code, want)
		}
	}
	send("one-only", 409)
	lb.serve(after)
	check("receipts-current", next.Fingerprint)
	// The issued edge above is unkeyed. It does not prove local fulfillment,
	// even though the independent service already shows a replacement.
	if read() != nil {
		t.Fatal("an unconfirmed issuance must block shared resolution even on a healthy listener")
	}
	if err := h.srv.orch.TransitionAfterCompletedSideEffect(ctx, h.tenant, other, orchestrator.StateDeployed, "shared deployment confirmed by signed relay", "connector.deploy"); err != nil {
		t.Fatal(err)
	}
	ready := read()
	if ready == nil || ready["servers"] != float64(4) {
		t.Fatal("all four listeners confirmed but the responder cannot review a joint recovery")
	}

	choose := func(m map[string]any) {
		t.Helper()
		apps, _ := m["applications"].([]any)
		if len(apps) != 2 || len(fmt.Sprint(m["evidence_sha256"])) != 64 || m["valid_until"] == nil {
			t.Fatal("missing joint evidence")
		}
		ids := []string{first, other}
		slices.Sort(ids)
		for i, a := range apps {
			row := a.(map[string]any)
			if row["identity_id"] != ids[i] || row["successor_id"] != next.ID || row["current_fingerprint"] != next.Fingerprint || row["renewals"] != float64(1) {
				t.Fatal("joint review did not cover both replacements")
			}
		}
		anchor := apps[0].(map[string]any)
		body["identity_id"] = anchor["identity_id"]
		body["review_id"] = anchor["review_id"]
		body["shared_evidence_sha256"] = m["evidence_sha256"]
	}
	choose(ready)
	for _, p := range []struct {
		user  string
		perms []string
	}{
		{"robin", []string{"notifications:read", "notifications:write", "identities:read", "certs:read", "connectors:read"}},
		{"alex", []string{"notifications:read", "notifications:write", "identities:read", "certs:read"}},
	} {
		restricted := seedScopedTokenSubject(t, h.store, h.tenant, p.user, p.perms...)
		if code, raw := secretsReq(t, h, http.MethodGet, path+"?include_renewal_path=true", restricted, nil); code != 403 || strings.Contains(string(raw), "shared_recovery") {
			t.Fatalf("disclosed the shared review HTTP %d", code)
		}
		if code, _ := secretsReqKey(t, h, http.MethodPost, path+"/resolve", restricted, "restricted-"+p.user, body); code != 403 {
			t.Fatalf("restricted decision returned HTTP %d", code)
		}
	}
	if code, raw := secretsReq(t, h, http.MethodGet, path, actor, nil); code != 200 || strings.Contains(string(raw), "shared_recovery") {
		t.Fatal("ordinary inbox revealed the private application review")
	}
	delete(body, "shared_evidence_sha256")
	send("incomplete-proof", 409)
	body["shared_evidence_sha256"] = strings.Repeat("b", 64)
	send("incorrect-proof", 409)
	choose(ready)
	check("receipts-fresh", next.Fingerprint)
	send("stale-proof", 409)
	refreshed := read()
	if refreshed["evidence_sha256"] == ready["evidence_sha256"] {
		t.Fatal("a fresh observation left the old proof valid")
	}
	choose(refreshed)
	send("joint", 200)
	send("joint", 200)
	closed := notice().ExpiryRecovery
	if closed.State != "resolved" || closed.Servers != 4 || closed.EvidenceSHA256 != refreshed["evidence_sha256"] {
		t.Fatal("missing resolution for both applications")
	}
	check("receipts-still-healthy", next.Fingerprint)
	if notice().ExpiryRecovery.Version != closed.Version {
		t.Fatal("healthy new reading caused a false reopening")
	}
	lb.serve(before)
	check("receipts-regressed", old.Fingerprint)
	changed := notice()
	if changed.ExpiryRecovery.State != "reopened" || changed.ExpiryRecovery.Version == closed.Version || changed.ExpiryRecovery.EvidenceSHA256 != closed.EvidenceSHA256 || !changed.ExpiryAcceptedAt.Equal(*initial.ExpiryAcceptedAt) || read() != nil {
		t.Fatal("rollback in the second application failed to reopen the incident")
	}
	send("stale-after-reopen", 409)
	body["previous_version"] = changed.ExpiryRecovery.Version
	send("old-after-reopen", 409)
	lb.serve(after)
	check("receipts-restored", next.Fingerprint)
	choose(read())
	send("both-restored", 200)
	final := notice().ExpiryRecovery
	if len(final.Applications) != 2 || final.Applications[0].IdentityID == final.Applications[1].IdentityID {
		t.Fatal("resolution did not preserve both services")
	}
	if final.State != "resolved" || final.Servers != 4 || final.EvidenceSHA256 == closed.EvidenceSHA256 || final.Version == closed.Version {
		t.Fatal("missing renewed joint proof")
	}
	verifyLaterRenewalReplay(t, h, mailbox, old, next)
	replay := notice().ExpiryRecovery
	if replay == nil || !slices.Equal(replay.Applications, final.Applications) {
		t.Fatal("rebuilding lost individual proofs")
	}
}

// Follow one accepted warning through the same live listener observations
// as the application ticket. Acceptance and recovery are independent facts.
func TestServedExpiryRecoveryLiveBackends(t *testing.T) {
	testServedApplicationThreeLiveBackends(t, ordersExpiry)
}

func observeExpiryRecovery(t *testing.T, h *servedHarness, path, token, identity string) func(store.Certificate, cbom.ApplicationVerification) {
	t.Helper()
	permissions := []string{"notifications:read", "notifications:write", "certs:read", "identities:read", "connectors:read"}
	other := seedScopedTokenSubject(t, h.store, h.tenant, "robin", permissions...)
	limited := seedScopedTokenSubject(t, h.store, h.tenant, "alex", permissions[:4]...)
	var version, accepted, phase string
	var rounds int
	read := func() map[string]any {
		t.Helper()
		code, raw := secretsReq(t, h, http.MethodGet, path, token, nil)
		var reply struct {
			Response map[string]any `json:"response"`
		}
		if code != 200 || json.Unmarshal(raw, &reply) != nil || reply.Response["state"] != "accepted" || reply.Response["actor"] != "alex" {
			t.Fatalf("lost original acceptance, HTTP %d", code)
		}
		if accepted == "" {
			accepted, _ = reply.Response["accepted_at"].(string)
		}
		if accepted == "" || reply.Response["accepted_at"] != accepted {
			t.Fatal("original acceptance changed")
		}
		recovery, _ := reply.Response["recovery"].(map[string]any)
		return recovery
	}
	read()
	return func(next store.Certificate, v cbom.ApplicationVerification) {
		t.Helper()
		rounds++
		key := fmt.Sprintf("orders-resolution-%d", rounds)
		complete := v.Direction == "replace" && v.State == "verified" && v.Verified == 3
		check := func() {
			t.Helper()
			if _, err := h.srv.runLifecycleAlertsOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		check()
		current := read()
		if phase == "resolved" && !complete {
			if current["state"] != "reopened" || current["reopened_at"] == nil || current["version"] == version || current["resolved_at"] == nil {
				t.Fatal("scope regressed but the incident did not reopen")
			}
			version, _ = current["version"].(string)
			phase = "reopened"
			check()
			if err := h.srv.Drain(t.Context()); err != nil {
				t.Fatal(err)
			}
			current = read()
		}
		if phase == "" && current != nil || phase != "" && (current["state"] != phase || current["version"] != version || version == "") {
			t.Fatal("unexpected decision or duplicate transition")
		}
		body := map[string]any{"identity_id": identity, "successor_id": next.ID, "review_id": v.ReviewID, "expected_fingerprint": next.Fingerprint, "previous_version": version}
		send := func(user, suffix string, want int) []byte {
			t.Helper()
			status, raw := secretsReqKey(t, h, http.MethodPost, path+"/resolve", user, key+suffix, body)
			if status != want {
				t.Fatalf("resolve %s %s %d/3 got HTTP %d want %d: %.240s", suffix, v.Direction, v.Verified, status, want, raw)
			}
			return raw
		}
		if !complete {
			send(token, "-incomplete", 409)
			if phase == "" && read() != nil {
				t.Fatal("failed resolution created evidence")
			}
			return
		}
		send(other, "-other", 403)
		send(limited, "-limited", 403)
		body["expected_fingerprint"] = strings.Repeat("b", 64)
		send(token, "-stale", 409)
		body["expected_fingerprint"] = next.Fingerprint
		if phase == "reopened" {
			body["previous_version"] = ""
			send(token, "-old-version", 409)
			body["previous_version"] = version
		}
		receipt := send(token, "", 200)
		if string(receipt) != string(send(token, "", 200)) {
			t.Fatal("replay changed recovery receipt")
		}
		check()
		outcome := read()
		if outcome["state"] != "resolved" || outcome["version"] == version || outcome["resolved_at"] == nil || outcome["reopened_at"] != nil || outcome["servers"] != float64(3) || len(fmt.Sprint(outcome["evidence_sha256"])) != 64 {
			t.Fatal("missing resolution or proof")
		}
		version, _ = outcome["version"].(string)
		phase = "resolved"
		send(token, "-duplicate", 409)
		t.Logf("confirmed owner recovery after %d live readings", rounds)
	}
}

// Recreate a delayed first delivery against a fresh SMTP relay. The earlier
// successful delivery ledger must not hide stale routing during this check.
func checkDelayedReopening(t *testing.T, f responseFixture, earlier, latest string) {
	t.Helper()
	mail := startSMTPRelayCapture(t, make(chan smtpCapture, 8))
	cfg := config.Notifications{Email: config.NotificationEmail{Enabled: true, SMTPAddr: mail.addr, From: "alerts@drill.example", To: []string{responseTeam}, NamedRecipients: true, CertificateOwnerNotices: true, NamedRecipientDomains: []string{"drill.example"}}}
	channels, err := notificationChannelsFromConfig(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := notify.NewDispatcher(channels...)
	defer d.Close()
	d.EnableExpiryOwners(f.h.store, 0, 0)
	observer := &countingAlertObserver{}
	worker := issuanceDispatcher{store: f.h.store, notifications: d, alertObservers: []AlertObserver{observer}}
	deliver := func(prefix, version string) error {
		t.Helper()
		row := f.notice(t, prefix+version)
		return worker.Deliver(t.Context(), orchestrator.Message{
			TenantID: f.h.tenant, Destination: row.Destination, IdempotencyKey: row.IdempotencyKey, Payload: row.Payload, ID: row.ID,
		})
	}
	team := "expiry-reopened:" + f.cert.ID + ":"
	for _, prefix := range []string{team, notify.ExpiryReopeningPrefix} {
		err := deliver(prefix, earlier)
		var class interface{ SafeDeliveryClass() string }
		if !errors.As(err, &class) || class.SafeDeliveryClass() != "notification_expiry_reopening_inactive" || !orchestrator.IsDefiniteNoEffect(err) {
			t.Errorf("obsolete reopen team=%t not classified as withheld before delivery: %v", prefix == team, err)
		}
	}
	if len(mail.envelopes) != 0 || observer.seen.Load() != 0 {
		t.Fatalf("obsolete reopening reached %d SMTP envelopes and %d ticket observers", len(mail.envelopes), observer.seen.Load())
	}
	for _, prefix := range []string{team, notify.ExpiryReopeningPrefix} {
		if err := deliver(prefix, latest); err != nil {
			t.Fatalf("current reopening refused: %v", err)
		}
	}
	if len(mail.envelopes) != 2 || observer.seen.Load() != 1 {
		t.Fatalf("current reopening reached %d SMTP envelopes and %d ticket observers", len(mail.envelopes), observer.seen.Load())
	}
}

func verifyRecoveryHistory(t *testing.T, h *servedHarness, original store.Certificate, mailbox *p15SMTPRelay) {
	t.Helper()
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	var history []store.ExpiryDecision
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		if e.TenantID != h.tenant || e.Type != projections.EventExpiryResponse {
			return nil
		}
		var d store.ExpiryDecision
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return err
		}
		if d.CertificateID == original.ID {
			if strings.Contains(string(e.Data), "@") {
				t.Fatal("a mailbox leaked into an expiry decision")
			}
			history = append(history, d)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(history) != 5 || history[0].State != "accepted" || history[0].ActorRef == "" {
		t.Fatalf("expected acceptance and two resolution/reopening pairs, got %d", len(history))
	}
	for _, i := range []int{1, 3} {
		closed, reopened := history[i], history[i+1]
		if closed.State != "resolved" || closed.ActorRef != history[0].ActorRef || closed.Recovery == nil ||
			reopened.State != "reopened" || reopened.ActorRef != "" || reopened.Recovery == nil ||
			reopened.Recovery.Version == closed.Recovery.Version || reopened.Recovery.EvidenceSHA256 != closed.Recovery.EvidenceSHA256 ||
			!reopened.Recovery.ResolvedAt.Equal(closed.At) || closed.NoticeKey != history[0].NoticeKey || reopened.NoticeKey != closed.NoticeKey {
			t.Fatal("lost recovery attribution or evidence")
		}
	}
	if history[1].Recovery.EvidenceSHA256 == history[3].Recovery.EvidenceSHA256 {
		t.Fatal("recovery reused old observations")
	}
	sent := map[string]int{}
	for len(mailbox.envelopes) > 0 {
		capture := <-mailbox.envelopes
		msg, err := mail.ReadMessage(strings.NewReader(capture.message))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), "Expiry warning reopened") {
			continue
		}
		if !strings.Contains(string(body), original.Serial) || !strings.Contains(string(body), original.Subject) {
			t.Fatal("reopening message did not identify original certificate")
		}
		to, err := msg.Header.AddressList("To")
		if err != nil || len(to) != 1 || len(capture.recipients) != 1 || capture.recipients[0] != "<"+to[0].Address+">" {
			t.Fatal("reopened notice recipient mismatch")
		}
		sent[to[0].Address]++
	}
	if sent[responseOwner] != 2 || sent[responseTeam] != 2 || len(sent) != 2 {
		t.Fatalf("two reopenings, mailbox counts owner=%d team=%d backup=%d", sent[responseOwner], sent[responseTeam], sent[responseBackup])
	}

	// Retry the earlier and latest messages after the original member's
	// address changes. Neither delivery may follow the new address.
	f := responseFixture{h: h, relay: mailbox, cert: original}
	checkDelayedReopening(t, f, history[2].Recovery.Version, history[4].Recovery.Version)
	retry := func(version string) {
		t.Helper()
		row := f.notice(t, notify.ExpiryReopeningPrefix+version)
		if strings.Contains(string(row.Payload), "@") || row.ExpiryDue != nil || row.Decision != "" {
			t.Fatal("follow-up retained a mailbox, armed a new timer or changed the acceptance")
		}
		err := h.srv.notifications.DispatchMessage(t.Context(), notify.DeliveryMessage{TenantID: h.tenant, Destination: row.Destination, IdempotencyKey: row.IdempotencyKey, Payload: row.Payload, OutboxID: row.ID})
		if err == nil || len(mailbox.envelopes) != 0 {
			t.Fatal("obsolete reopening mail could be sent again")
		}
	}
	// The old event must already be ineligible, even with the same contact.
	retry(history[2].Recovery.Version)
	if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant, store.TenantMember{Subject: "alex", DisplayName: "alex", Email: "moved@drill.example", Roles: []string{"operator"}, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	retry(history[4].Recovery.Version)
	if _, err := outboxgc.New(h.store, time.Nanosecond).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	saved := f.notice(t, history[0].NoticeKey)
	if saved.ExpiryRecovery == nil || saved.ExpiryRecovery.Version != history[4].Recovery.Version || saved.ExpiryRecovery.State != "reopened" {
		t.Fatal("cleanup lost the responder's open incident")
	}
	t.Log("delayed email refused after later decision and address change. Reopened case survived outbox cleanup.")

	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("rebuild expiry evidence: %v", err)
	}
	replay := f.notice(t, history[0].NoticeKey)
	if replay.ExpiryRecovery == nil || replay.ExpiryRecovery.Version != saved.ExpiryRecovery.Version || replay.ExpiryRecovery.State != "reopened" ||
		replay.ExpiryRecovery.EvidenceSHA256 != saved.ExpiryRecovery.EvidenceSHA256 || replay.ExpiryAcceptedAt == nil || saved.ExpiryAcceptedAt == nil ||
		!replay.ExpiryAcceptedAt.Equal(*saved.ExpiryAcceptedAt) {
		t.Fatal("replay changed the original acceptance, proof or reopening")
	}
	if err := h.srv.Drain(t.Context()); err != nil || len(mailbox.envelopes) != 0 {
		t.Fatal("replay redelivered the warning or failed to drain")
	}
	t.Log("rebuilt the original acceptance, resolution and reopening from events without sending email again")

	t.Log("five matching decisions and two separate SMTP deliveries per reopening, no duplicate after retry")
}

// countingAlertObserver counts the alerts an attached observer is handed.
type countingAlertObserver struct{ seen atomic.Int32 }

func (o *countingAlertObserver) ObserveAlert(context.Context, string, string, notify.Alert) error {
	o.seen.Add(1)
	return nil
}
