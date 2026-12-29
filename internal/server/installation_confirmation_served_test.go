// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/store"
)

// lastThird is past the point at which a thirty-day certificate of these hosts is due.
const lastThird = 25 * 24 * time.Hour

// unconfirmedHost is a healing host whose agent also repeats checks of its own listeners.
func unconfirmedHost(t *testing.T, dnsName string) *healingHost {
	t.Helper()
	h := newHealingHost(t, dnsName, "2160h", nil, func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	if _, err := h.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: h.agent, Version: "heal", Status: "active",
		Executors: &transport.ExecutorReport{Version: "heal", Kinds: []transport.ExecutorKind{
			{Kind: agentJobKindEndpointRenew}, {Kind: agentrelay.KindEndpointLocalVerify}}}}); err != nil {
		t.Fatal(err)
	}
	h.token = seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "certs:issue", "connectors:read", "connectors:write", "lifecycle:read", "owners:read")
	return h
}

// deadAddress is a local address where nothing listens yet.
func deadAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

// start runs a service at address that presents the pair in certPath and keyPath.
func (h *healingHost) start(address, certPath, keyPath string) (stop func()) {
	h.t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		h.t.Fatal(err)
	}
	tlsServer, err := mtls.ServerCertFromFiles(certPath, keyPath)
	if err != nil {
		h.t.Fatal(err)
	}
	tlsServer.SetReloadCheckInterval(time.Millisecond)
	server := &http.Server{Handler: http.NotFoundHandler()} // #nosec G112 -- loopback fixture is closed below (CWE-400)
	done := make(chan struct{})
	go func() { defer close(done); _ = tlsServer.ServeHTTPS(server, listener) }()
	stop = func() { _ = server.Close(); <-done }
	h.t.Cleanup(stop)
	return stop
}

func (h *healingHost) configured(key string) string {
	h.t.Helper()
	var config map[string]any
	if err := json.Unmarshal(h.target.Config, &config); err != nil {
		h.t.Fatal(err)
	}
	return config[key].(string)
}

// pointAt saves the destination with another check address.
func (h *healingHost) pointAt(address string, autoRollback bool) {
	h.t.Helper()
	var config map[string]any
	if err := json.Unmarshal(h.target.Config, &config); err != nil {
		h.t.Fatal(err)
	}
	config["verify_address"], config["auto_rollback_on_verify_failure"] = address, autoRollback
	raw, err := json.Marshal(config)
	if err != nil {
		h.t.Fatal(err)
	}
	next := h.target
	next.Config = raw
	if h.target, err = h.srv.orch.UpsertDeploymentTarget(h.t.Context(), h.tenant, next); err != nil {
		h.t.Fatal(err)
	}
}

// interrupted is the host's agent with a chance to act just before a job's last report:
// meet decides whether the report is sent at all.
type interrupted struct {
	*servedHostRelayChannel
	meet func(send func() (bool, error)) (bool, error)
}

func (c interrupted) ReportJobResult(ctx context.Context, jobID int64, attempt int, outcome, detail, evidence string) (bool, error) {
	send := func() (bool, error) {
		return c.servedHostRelayChannel.ReportJobResult(ctx, jobID, attempt, outcome, detail, evidence)
	}
	if outcome == transport.JobOutcomeAuthorizeRollback || outcome == transport.JobOutcomeExtend {
		return send()
	}
	return c.meet(send)
}

// A host renewal reports with the custody of the key it made.
func (c interrupted) ReportJobResultWithCustody(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidence, fingerprint string, record custody.Record) (bool, error) {
	return c.meet(func() (bool, error) {
		return c.servedHostRelayChannel.ReportJobResultWithCustody(ctx, jobID, attempt, outcome, detail, evidence, fingerprint, record)
	})
}

func (c interrupted) ReportHostRenewResultWithCustody(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidence, fingerprint string, record custody.Record, connectorName, target, binding string) (bool, error) {
	return c.meet(func() (bool, error) {
		return c.servedHostRelayChannel.ReportHostRenewResultWithCustody(ctx, jobID, attempt, outcome, detail, evidence, fingerprint, record, connectorName, target, binding)
	})
}

// passMeeting is pass for an agent whose last report meets meet.
func (h *healingHost) passMeeting(label string, meet func(func() (bool, error)) (bool, error)) *servedHostRelayChannel {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), 90*time.Second)
	defer cancel()
	profile := connector.LocalOpsConfig{AllowedRoots: []string{h.root},
		Actions: []connector.LocalAction{{LogicalName: "nginx", Command: regularHostCommand(h.t, h.reload), Timeout: 5 * time.Second}}}
	channel := &servedHostRelayChannel{client: h.client, identity: h.identity}
	if _, err := agentrelay.RunOnceWithSelfUpgradeAndHostRollback(ctx, interrupted{channel, meet}, http.DefaultClient, profile, nil, nil, h.state, 1, 60); err != nil {
		h.t.Fatalf("%s: agent pass: %v", label, err)
	}
	return channel
}

// lapse ends the lease of the waiting job, as an outage of the control plane does.
func (h *healingHost) lapse(destination string) {
	h.t.Helper()
	if err := h.store.WithTenant(h.t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(h.t.Context(), `UPDATE outbox SET claim_expires_at = now() - interval '1 second', agent_next_attempt_at = now() - interval '1 second'
		   WHERE tenant_id = $1 AND destination = $2 AND status = 'pending'`, h.tenant, destination)
		return err
	}); err != nil {
		h.t.Fatal(err)
	}
}

// read decodes a successful GET.
func (h *healingHost) read(path string, into any) {
	h.t.Helper()
	code, body := secretsReq(h.t, h.servedHarness, http.MethodGet, path, h.token, nil)
	if code != http.StatusOK {
		h.t.Fatalf("GET %s = %d %s", path, code, body)
	}
	if err := json.Unmarshal(body, into); err != nil {
		h.t.Fatal(err)
	}
}

// writePair stores a pair for a second service.
func writePair(t *testing.T, cert, key []byte) (certPath, keyPath string) {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "other.crt"), filepath.Join(dir, "other.key")
	if err := os.WriteFile(certPath, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// installUnchecked issues and installs the first certificate while its check fails.
func (h *healingHost) installUnchecked() {
	h.t.Helper()
	if err := h.srv.orch.Transition(h.t.Context(), h.tenant, h.identityID, "issued", "issue"); err != nil {
		h.t.Fatal(err)
	}
	if ok, err := h.srv.DispatchIssuanceOnce(h.t.Context()); err != nil || !ok {
		h.t.Fatalf("dispatch the first issuance: %v %v", ok, err)
	}
	if channel := h.pass("first installation"); channel.lastOutcome != transport.JobOutcomeVerifyFailed || !channel.lastAccepted {
		h.t.Fatalf("first installation: outcome %q accepted %v detail %q", channel.lastOutcome, channel.lastAccepted, channel.lastDetail)
	}
	if got := h.status(); got != "issued" {
		h.t.Fatalf("an installation that nobody confirmed is %s", got)
	}
}

func (h *healingHost) checks(at time.Time) int {
	h.t.Helper()
	n, err := h.srv.RunInstallationChecksOnce(h.t.Context(), at)
	if err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *healingHost) count(where string) (n int) {
	h.t.Helper()
	if err := h.store.WithTenant(h.t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(h.t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND `+where, h.tenant).Scan(&n)
	}); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// warned checks the warning on Home, in the list and on the site's page.
func (h *healingHost) warned(label, found string) {
	h.t.Helper()
	read := func(path string, into any) {
		code, body := secretsReq(h.t, h.servedHarness, http.MethodGet, path, h.token, nil)
		if code != http.StatusOK {
			h.t.Fatalf("%s: GET %s = %d %s", label, path, code, body)
		}
		if err := json.Unmarshal(body, into); err != nil {
			h.t.Fatal(err)
		}
	}
	type check struct {
		Found, Address string
	}
	type site struct {
		ID    string `json:"id"`
		Check *check `json:"installation_check"`
	}
	var home struct {
		Unconfirmed int `json:"installations_unconfirmed"`
	}
	var page site
	var list struct {
		Items []site `json:"items"`
	}
	read("/api/v1/home/attention", &home)
	read("/api/v1/identities/"+h.identityID, &page)
	read("/api/v1/identities?attention=unconfirmed", &list)
	want := 1
	if found == "" {
		want = 0
	}
	if home.Unconfirmed != want || len(list.Items) != want || (page.Check != nil) != (want == 1) ||
		(want == 1 && (page.Check.Found != found || list.Items[0].Check == nil || page.Check.Address != h.configured("verify_address"))) {
		h.t.Fatalf("%s: home %d, list %+v, page %+v; want %q", label, home.Unconfirmed, list.Items, page.Check, found)
	}
	// A reader who may not read destinations learns that the site is unconfirmed, not where
	// trstctl looked.
	reader := seedScopedToken(h.t, h.store, h.tenant, "identities:read")
	code, body := secretsReq(h.t, h.servedHarness, http.MethodGet, "/api/v1/identities/"+h.identityID, reader, nil)
	if address := h.configured("verify_address"); code != http.StatusOK || address != "" && strings.Contains(string(body), address) {
		h.t.Fatalf("%s: without connectors:read the site reads %d %s", label, code, body)
	}
}

// A service that was still starting when its certificate was installed is looked at again,
// and the site is deployed once the certificate is seen.
func TestServedInstallationIsConfirmedWhenTheServiceStartsLater(t *testing.T) {
	h := unconfirmedHost(t, "late.example.test")
	address := deadAddress(t)
	h.pointAt(address, false)
	h.installUnchecked()
	h.warned("after the failed check", "unreachable")

	if n := h.checks(time.Now().Add(10 * time.Second)); n != 0 {
		t.Fatalf("looked again after 10 seconds (%d)", n)
	}
	later := time.Now().Add(40 * time.Second)
	if n, again := h.checks(later), h.checks(later.Add(3*time.Minute)); n != 1 || again != 0 {
		t.Fatalf("questions queued = %d then %d; a host that has not answered is asked once", n, again)
	}
	h.pass("the service is not up yet")
	h.checks(later)
	if got := h.status(); got != "issued" {
		t.Fatalf("an unreachable listener made the site %s", got)
	}

	h.start(address, h.configured("cert_path"), h.configured("key_path"))
	if n := h.checks(later.Add(3 * time.Minute)); n != 1 {
		t.Fatalf("the next look was not queued (%d)", n)
	}
	h.pass("the service is up")
	h.checks(time.Now())
	if got := h.status(); got != "deployed" {
		t.Fatalf("a seen certificate left the site %s", got)
	}
	h.warned("after it was seen", "")
	if h.count(`destination = 'endpoint.renew'`) != 1 {
		t.Fatal("confirming installed the certificate again")
	}
}

// A check address that cannot work is corrected: the host looks at once. A listener that
// serves another certificate never counts.
func TestServedInstallationIsConfirmedAfterTheAddressIsCorrected(t *testing.T) {
	h := unconfirmedHost(t, "corrected.example.test")
	h.pointAt(deadAddress(t), false)
	h.installUnchecked()

	foreignCert, foreignKey := issueHostPair(t, h.roleHarness, h.dnsName)
	certPath, keyPath := writePair(t, foreignCert, foreignKey)
	secret.Wipe(foreignKey)
	foreign := deadAddress(t)
	h.start(foreign, certPath, keyPath)
	h.pointAt(foreign, false)
	if n := h.checks(time.Now()); n != 1 {
		t.Fatalf("saving the destination queued %d looks, want one at once", n)
	}
	h.pass("another certificate")
	h.checks(time.Now())
	h.warned("a foreign certificate", "another_certificate")
	if got := h.status(); got != "issued" {
		t.Fatalf("a foreign certificate made the site %s", got)
	}

	// Days later, as after an upgrade, the site is still looked at.
	h.pointAt(h.address, false)
	if n := h.checks(time.Now().Add(72 * time.Hour)); n != 1 {
		t.Fatalf("an old unconfirmed site was asked about %d times", n)
	}
	h.pass("the right address")
	h.checks(time.Now())
	if got := h.status(); got != "deployed" {
		t.Fatalf("the corrected address left the site %s", got)
	}
	h.warned("after it was seen", "")
}

// A site that nobody can check is renewed at its lead time all the same, twice over, keeps
// the newest certificate and warns once per certificate with a third of its life left.
func TestServedUnconfirmedSiteIsRenewedOnTime(t *testing.T) {
	h := unconfirmedHost(t, "silent.example.test")
	h.pointAt(deadAddress(t), true)
	h.installUnchecked()

	installed := func() string {
		sites, err := h.store.ListUnconfirmedInstallations(t.Context(), h.tenant, nil, 10)
		if err != nil || len(sites) != 1 {
			t.Fatalf("unconfirmed sites = %+v %v", sites, err)
		}
		return sites[0].Fingerprint
	}
	for round := 1; round <= 2; round++ {
		// The second round runs after the first certificate would have ended.
		late := time.Now().Add(time.Duration(round) * lastThird)
		before, jobs := installed(), h.hostJobs()
		if n, err := h.srv.runLifecycleOnceAt(t.Context(), time.Now()); err != nil || n != 0 {
			t.Fatalf("round %d: renewed %d before the lead time (%v)", round, n, err)
		}
		if n, err := h.srv.runLifecycleOnceAt(t.Context(), late); err != nil || n != 1 {
			t.Fatalf("round %d: the sweep renewed %d (%v)\n%s", round, n, err, h.log.String())
		}
		h.awaitHostJob("scheduled renewal", jobs)
		if channel := h.pass("renewal nobody can check"); channel.lastOutcome != transport.JobOutcomeVerifyFailed || !channel.lastAccepted {
			t.Fatalf("round %d: outcome %q accepted %v", round, channel.lastOutcome, channel.lastAccepted)
		}
		if got := h.status(); got != "renewal_failed" {
			t.Fatalf("round %d: the site is %s", round, got)
		}
		if installed() == before || h.hostJobs() != jobs+1 {
			t.Fatalf("round %d: want one job and a new certificate on disk", round)
		}
		if h.count(`destination = 'connector.rollback'`) != 0 {
			t.Fatalf("round %d: an older certificate was put back", round)
		}
	}
	if n := h.count(`idempotency_key LIKE 'install-unconfirmed:%'`); n != 2 {
		t.Fatalf("third-of-life warnings = %d, want one for each certificate that reached it", n)
	}
	h.warned("after two renewals", "unreachable")
}

// A renewal during which the service was stopped finishes by itself once the service
// presents the new certificate.
func TestServedStoppedServiceRenewalFinishesByItself(t *testing.T) {
	h := unconfirmedHost(t, "stopped.example.test")
	address := deadAddress(t)
	certPath, keyPath := h.configured("cert_path"), h.configured("key_path")
	stop := h.start(address, certPath, keyPath)
	h.pointAt(address, false)
	if err := h.srv.orch.Transition(t.Context(), h.tenant, h.identityID, "issued", "issue"); err != nil {
		t.Fatal(err)
	}
	if ok, err := h.srv.DispatchIssuanceOnce(t.Context()); err != nil || !ok {
		t.Fatalf("dispatch the first issuance: %v %v", ok, err)
	}
	if channel := h.pass("first installation"); channel.lastOutcome != transport.JobOutcomeVerified || h.status() != "deployed" {
		t.Fatalf("first installation: %q, site %s", channel.lastOutcome, h.status())
	}
	stop()

	h.startRenewal("renew-while-stopped")
	if channel := h.pass("the service is stopped"); channel.lastOutcome != transport.JobOutcomeVerifyFailed {
		t.Fatalf("outcome %q %q", channel.lastOutcome, channel.lastDetail)
	}
	if got := h.status(); got != "renewal_failed" {
		t.Fatalf("the site is %s", got)
	}
	h.start(address, certPath, keyPath)
	if n := h.checks(time.Now().Add(40 * time.Second)); n != 1 {
		t.Fatalf("looks queued = %d", n)
	}
	h.pass("the service is back")
	h.checks(time.Now())
	if got := h.status(); got != "deployed" {
		t.Fatalf("the site is %s", got)
	}
}

// A person can renew such a site at any time,
// and the product names what happens next instead of saying that nothing is scheduled.
func TestServedUnconfirmedSiteRenewsOnRequest(t *testing.T) {
	h := unconfirmedHost(t, "ended.example.test")
	address := deadAddress(t)
	h.pointAt(address, false)
	h.installUnchecked()

	code, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/identities/"+h.identityID+"/application", h.token, nil)
	var view struct {
		Renewal struct {
			NextAction string `json:"next_action"`
		} `json:"renewal"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &view) != nil || view.Renewal.NextAction != "renew before expiry" {
		t.Fatalf("next action = %d %s", code, body)
	}
	// Deploy says what to use instead.
	code, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/identities/"+h.identityID+"/transitions/preview", h.token,
		map[string]any{"to": "deployed", "reason": "deploy by hand"})
	if !strings.Contains(string(body), "Use Retry delivery") {
		t.Fatalf("deploy preview = %d %s", code, body)
	}
	jobs := h.hostJobs()
	h.startRenewal("renew-by-hand")
	h.start(address, h.configured("cert_path"), h.configured("key_path"))
	before := h.served()
	if channel := h.pass("renewal requested by a person"); channel.lastOutcome != transport.JobOutcomeVerified {
		t.Fatalf("outcome %q %q", channel.lastOutcome, channel.lastDetail)
	}
	if h.status() != "deployed" || h.hostJobs() != jobs+1 || h.served() == before {
		t.Fatalf("site %s, jobs %d", h.status(), h.hostJobs())
	}
}

// A replacement takes the site over: its certificate is the one to confirm, and the
// identity it replaced is neither looked for, warned about nor deployable any more.
func TestServedReplacementTakesOverAnUnconfirmedSite(t *testing.T) {
	h := unconfirmedHost(t, "handed-over.example.test")
	address := deadAddress(t)
	h.pointAt(address, false)
	h.installUnchecked()
	replaced, err := h.store.GetIdentity(t.Context(), h.tenant, h.identityID)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, key string, request map[string]any) (out map[string]any) {
		t.Helper()
		code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, path, h.token, key, request)
		if code != http.StatusOK && code != http.StatusCreated {
			t.Fatalf("POST %s = %d %s", path, code, body)
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	request := map[string]any{"owner_id": replaced.OwnerID, "identity_name": replaced.Name, "target_id": h.target.ID, "replace_identity_id": replaced.ID,
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"}, "reason": "move to a new certificate"}
	request["preview_fingerprint"] = post("/api/v1/lifecycle/endpoint-bindings/preview", "replace-preview", request)["request_fingerprint"]
	binding := post("/api/v1/lifecycle/endpoint-bindings", "replace", request)
	h.identityID = binding["identity"].(map[string]any)["id"].(string)
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	h.start(address, h.configured("cert_path"), h.configured("key_path"))
	before := h.served()
	if channel := h.pass("the replacement"); channel.lastOutcome != transport.JobOutcomeVerified {
		t.Fatalf("outcome %q %q", channel.lastOutcome, channel.lastDetail)
	}
	if h.status() != "deployed" || h.served() == before {
		t.Fatalf("the replacement is %s and the listener still presents the old certificate: %t", h.status(), h.served() == before)
	}
	sites, err := h.store.ListUnconfirmedInstallations(t.Context(), h.tenant, nil, 10)
	if err != nil || len(sites) != 0 {
		t.Fatalf("unconfirmed sites after the handover: %+v %v", sites, err)
	}
	if n := h.checks(time.Now().Add(time.Hour)); n != 0 {
		t.Fatalf("%d looks queued for the certificate that was replaced", n)
	}
	h.warned("after the handover", "")
	// Its end concerns nobody either: the only certificate to warn about is the one in service.
	end := h.serving().NotAfter
	ending, err := h.store.ListAlertableCertificates(t.Context(), h.tenant, end.Add(-24*time.Hour), end.Add(24*time.Hour))
	if err != nil || len(ending) != 1 || ending[0].Fingerprint != h.served() {
		t.Fatalf("certificates to warn about: %+v %v", ending, err)
	}
	code, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/identities/"+replaced.ID+"/transitions/preview", h.token,
		map[string]any{"to": "deployed", "reason": "deploy by hand"})
	if !strings.Contains(string(body), h.identityID+" replaced this one") {
		t.Fatalf("deploying the old certificate again: %d %s", code, body)
	}
}

// After a restore the endpoint serves the certificate that came back. Resuming renewal
// says which one is served, and renews it on its own dates.
func TestServedResumeAfterRestoreRenewsTheRestoredCertificate(t *testing.T) {
	h := unconfirmedHost(t, "restored.example.test")
	h.srv.lifecycleRenewBefore = time.Hour
	if err := h.srv.orch.Transition(t.Context(), h.tenant, h.identityID, "issued", "issue"); err != nil {
		t.Fatal(err)
	}
	if ok, err := h.srv.DispatchIssuanceOnce(t.Context()); err != nil || !ok {
		t.Fatalf("dispatch the first issuance: %v %v", ok, err)
	}
	if channel := h.pass("first installation"); channel.lastOutcome != transport.JobOutcomeVerified {
		t.Fatalf("first installation: %q %q", channel.lastOutcome, channel.lastDetail)
	}
	restored := h.served()
	h.startRenewal("renew")
	successor := h.healed("renewal", restored)

	code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/connectors/targets/"+h.target.ID+"/rollback", h.token,
		"restore", map[string]any{"identity_id": h.identityID, "reason": "the new certificate causes trouble"})
	if code != http.StatusOK {
		t.Fatalf("restore = %d %s", code, body)
	}
	// The first attempt restores, and its report never arrives before the lease ends.
	h.passMeeting("restore during an outage", func(func() (bool, error)) (bool, error) {
		h.lapse("connector.rollback")
		return false, errors.New("the control plane is away")
	})
	if h.served() != restored {
		t.Fatal("the first attempt did not restore")
	}
	// The second attempt finds the old certificate in place. The result cannot be stored at
	// first, so the job stays open; the same report, sent after the lease ran out, is taken.
	exec := func(statement string) {
		t.Helper()
		if _, err := h.store.SystemPool().Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE FUNCTION refuse_restore_result() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'receipts are away'; END $$`)
	exec(`CREATE TRIGGER refuse_restore_result BEFORE INSERT ON connector_delivery_receipts FOR EACH ROW
	        WHEN (NEW.status = 'rolled_back') EXECUTE FUNCTION refuse_restore_result()`)
	channel := h.passMeeting("restore again", func(send func() (bool, error)) (bool, error) {
		if accepted, err := send(); err == nil {
			t.Fatalf("a result that was not stored was answered accepted=%t", accepted)
		}
		exec(`DROP TRIGGER refuse_restore_result ON connector_delivery_receipts`)
		h.lapse("connector.rollback")
		return send()
	})
	if !channel.lastAccepted || h.count(`destination = 'connector.rollback' AND status = 'delivered'`) != 1 {
		t.Fatalf("the resent report: accepted %v %v", channel.lastAccepted, channel.lastReportErr)
	}
	var results []string
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(t.Context(), `SELECT status || ' ' || fingerprint FROM connector_delivery_receipts
		   WHERE tenant_id = $1 AND destination = 'connector.rollback' AND idempotency_key LIKE '%:rollback-result'`, h.tenant)
		if err != nil {
			return err
		}
		results, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil || len(results) != 1 || results[0] != "rolled_back "+restored {
		t.Fatalf("restore results = %q %v", results, err)
	}
	certificate, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, restored)
	if err != nil {
		t.Fatal(err)
	}
	// Home and the lifecycle report follow the certificate that came back.
	follow := func(label string, held int) {
		t.Helper()
		var home struct {
			Held int `json:"renewals_held"`
		}
		var plan struct {
			Items []struct {
				CertificateID string   `json:"certificate_id"`
				Blockers      []string `json:"blockers"`
			} `json:"items"`
		}
		h.read("/api/v1/home/attention", &home)
		h.read("/api/v1/lifecycle/automation-plan", &plan)
		if home.Held != held || len(plan.Items) != 1 || plan.Items[0].CertificateID != certificate.ID || len(plan.Items[0].Blockers) != held {
			t.Fatalf("%s: home holds %d, plan %+v", label, home.Held, plan.Items)
		}
	}
	follow("after the restore", 1)
	code, body = secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/identities/"+h.identityID+"/renewal/resume", h.token,
		"resume", map[string]any{"target_id": h.target.ID})
	if code != http.StatusOK {
		t.Fatalf("resume = %d %s", code, body)
	}
	code, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/identities/"+h.identityID+"/application", h.token, nil)
	var view struct {
		State  string `json:"inventory_state"`
		Served *struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"served"`
		Renewal struct {
			NextAction string `json:"next_action"`
		} `json:"renewal"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &view) != nil || view.State == "served" ||
		view.Served == nil || view.Served.Fingerprint != restored || view.Served.Fingerprint == successor ||
		view.Renewal.NextAction == "blocked" {
		t.Fatalf("after the resume the application view reads %d %s", code, body)
	}
	follow("after the resume", 0)
	// The restored certificate's own end decides: it is due in its last third.
	if n, err := h.srv.runLifecycleOnceAt(t.Context(), time.Now().Add(lastThird)); err != nil || n != 1 {
		t.Fatalf("the sweep after the resume renewed %d (%v)", n, err)
	}
}

// A retry whose attempts end before the installation leaves the site as it was: still
// looked at, confirmed when the certificate is served, and open to another retry.
func TestServedUnconfirmedSiteSurvivesAttemptsThatChangedNothing(t *testing.T) {
	h := unconfirmedHost(t, "retried.example.test")
	address := deadAddress(t)
	h.pointAt(address, false)
	h.installUnchecked()

	sites, err := h.store.ListUnconfirmedInstallations(t.Context(), h.tenant, nil, 10)
	if err != nil || len(sites) != 1 {
		t.Fatalf("unconfirmed sites = %+v %v", sites, err)
	}
	var receipt string
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT id::text FROM connector_delivery_receipts WHERE tenant_id = $1 AND idempotency_key = $2`,
			h.tenant, sites[0].ReceiptKey).Scan(&receipt)
	}); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/connectors/deliveries/" + receipt
	offered := func(label string) map[string]any {
		t.Helper()
		code, raw := secretsReq(t, h.servedHarness, http.MethodGet, path, h.token, nil)
		var read struct {
			Retry map[string]any `json:"retry"`
		}
		if code != http.StatusOK || json.Unmarshal(raw, &read) != nil || read.Retry == nil {
			t.Fatalf("%s: no retry is offered: %d %s", label, code, raw)
		}
		return read.Retry
	}
	retry := func(key string) {
		t.Helper()
		code, raw := secretsReqKey(t, h.servedHarness, http.MethodPost, path+"/retry", h.token, key, offered(key))
		if code != http.StatusAccepted {
			t.Fatalf("%s = %d %s", key, code, raw)
		}
	}
	retry("first-retry")
	h.reload = regularHostCommand(t, "/usr/bin/false")
	for attempt := 1; attempt <= 2; attempt++ {
		h.dueNow()
		if channel := h.pass("attempt before the installation"); channel.lastOutcome != transport.JobOutcomeFailed || !channel.lastAccepted {
			t.Fatalf("attempt %d: outcome %q accepted %v", attempt, channel.lastOutcome, channel.lastAccepted)
		}
	}
	h.warned("after two attempts that changed nothing", "unreachable")
	h.reload = regularHostCommand(t, "/usr/bin/true")
	// The control plane is away while the agent works, and the lease ends.
	h.dueNow()
	h.passMeeting("attempt whose report is lost", func(func() (bool, error)) (bool, error) {
		h.lapse("endpoint.renew")
		return false, errors.New("the control plane is away")
	})
	if h.count(`destination = 'endpoint.renew' AND status = 'pending'`) != 1 {
		t.Fatal("the lost report ended the job")
	}
	h.warned("after a lost claim", "unreachable")

	// The job is still the one to run again, and the listener still decides.
	h.dueNow()
	if channel := h.pass("third attempt"); channel.lastOutcome != transport.JobOutcomeVerifyFailed || !channel.lastAccepted {
		t.Fatalf("third attempt: outcome %q accepted %v detail %q", channel.lastOutcome, channel.lastAccepted, channel.lastDetail)
	}
	offered("after the attempts")
	h.start(address, h.configured("cert_path"), h.configured("key_path"))
	if n := h.checks(time.Now().Add(3 * time.Minute)); n != 1 {
		t.Fatalf("looks queued = %d", n)
	}
	h.pass("the service is up")
	h.checks(time.Now())
	if got := h.status(); got != "deployed" {
		t.Fatalf("the site is %s", got)
	}
}

// Three old failed checks among many identities cost the look for unconfirmed sites no
// walk over the identities.
func TestUnconfirmedLookupStartsFromTheFailedReceipts(t *testing.T) {
	h := unconfirmedHost(t, "cost.example.test")
	ctx := t.Context()
	var plan []string
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		for _, statement := range []string{
			`INSERT INTO identities (id, tenant_id, kind, name, owner_id, status, attributes)
			 SELECT gen_random_uuid(), tenant_id, kind, 'bulk-' || n, owner_id, 'deployed', attributes
			   FROM identities, generate_series(1, 10000) n WHERE tenant_id = $1 AND name = 'cost.example.test'`,
			`INSERT INTO connector_delivery_receipts (id, tenant_id, identity_id, destination, connector, target, fingerprint, status, reason, idempotency_key, attempts, created_at, updated_at)
			 SELECT gen_random_uuid(), tenant_id, id, 'connector.deploy', 'nginx', 'bulk', repeat('a', 64), 'delivered',
			        CASE WHEN name IN ('bulk-1', 'bulk-2', 'bulk-3') THEN 'agent_delivered_verification_failed' ELSE 'agent_delivered_and_verified' END,
			        name, 1, now(), now() FROM identities WHERE tenant_id = $1 AND name LIKE 'bulk-%'`,
		} {
			if _, err := tx.Exec(ctx, statement, h.tenant); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.SystemPool().Exec(ctx, `ANALYZE identities, connector_delivery_receipts`); err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) `+store.UnconfirmedInstallationsQuery, h.tenant, nil, 200, nil, nil)
		if err != nil {
			return err
		}
		plan, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(plan, "\n")
	if strings.Contains(text, "Seq Scan on identities") || !strings.Contains(text, "connector_delivery_receipts_unconfirmed_idx") {
		t.Fatalf("the look walks the identities:\n%s", text)
	}
}
