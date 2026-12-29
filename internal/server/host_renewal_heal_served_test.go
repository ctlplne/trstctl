// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// outageCA stands in for an ACME CA validating DNS-01 against the endpoint's
// zone. While DNS is down an order cannot be validated: the ACME adapter calls
// that a failure before finalization (nothing was submitted for signing), and
// a CA that answers ambiguously leaves the control plane unsure whether it
// minted one.
type outageCA struct {
	name      string
	down      atomic.Bool
	ambiguous atomic.Bool
}

func (c *outageCA) Name() string { return c.name }

func (c *outageCA) Issue(_ context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	if c.down.Load() {
		cause := errors.New("dns-01 validation failed: no TXT answer from the zone's name servers (SERVFAIL)")
		if c.ambiguous.Load() {
			return ca.Certificate{}, cause
		}
		return ca.Certificate{}, fmt.Errorf("%w: %w", ca.ErrIssuanceNotSubmitted, cause)
	}
	return testExternalCACertificate(req, c.name)
}

// healingHost is one enrolled host agent that serves one managed name through a
// live TLS listener. Nothing on the host is restarted or deleted between steps,
// so a test shows what the product recovers from without help.
type healingHost struct {
	*roleHarness
	log         *lockedBuffer // the control plane's own log
	t           *testing.T
	identityID  string
	target      store.DeploymentTarget
	token       string
	dnsName     string
	address     string
	root        string
	rollbackDir string
	state       *agentrelay.HostRollbackStore
	reload      string // the command the service is tested and reloaded with
}

// newHealingHost installs a predecessor on the host and requests a managed
// certificate for it, limited to maxValidity. The authority that issuer names
// issues it, or the built-in CA when issuer is nil.
func newHealingHost(t *testing.T, dnsName, maxValidity string, issuer func(*roleHarness) (source, id string), options ...func(*Deps)) *healingHost {
	t.Helper()
	serverLog := &lockedBuffer{}
	options = append(options, func(d *Deps) { d.Logger = slog.New(slog.NewJSONHandler(serverLog, nil)) })
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew, agentrelay.KindEndpointLocalVerify, "connector.rollback"}, options...)
	ctx := t.Context()
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "heal", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	host := &healingHost{roleHarness: h, log: serverLog, t: t, identityID: "36360000-0000-4000-8000-000000000036", dnsName: dnsName,
		root: t.TempDir(), reload: regularHostCommand(t, "/usr/bin/true")}
	host.rollbackDir = filepath.Join(host.root, "rollback")
	fixture, err := os.OpenRoot(host.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fixture.Close() })
	certPath, keyPath := filepath.Join(host.root, "listener.crt"), filepath.Join(host.root, "listener.key")
	oldCert, oldKey := issueHostPair(t, h, dnsName)
	if err := fixture.WriteFile("listener.crt", oldCert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fixture.WriteFile("listener.key", oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	secret.Wipe(oldCert)
	secret.Wipe(oldKey)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host.address = listener.Addr().String()
	tlsServer, err := mtls.ServerCertFromFiles(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	tlsServer.SetReloadCheckInterval(time.Millisecond)
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})} // #nosec G112 -- loopback fixture is closed below (CWE-400)
	serveDone := make(chan error, 1)
	go func() { serveDone <- tlsServer.ServeHTTPS(httpServer, listener) }()
	t.Cleanup(func() {
		_ = httpServer.Close()
		if serveErr := <-serveDone; serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			t.Errorf("listener: %v", serveErr)
		}
	})

	targetConfig, err := json.Marshal(map[string]any{
		"executor": "agent", "cert_path": certPath, "key_path": keyPath,
		"required_agent_id": agentRowID(h.tenant, h.agent), "required_agent_role": mtls.AgentRoleHost,
		"verify_address": host.address, "verify_server_name": dnsName,
	})
	if err != nil {
		t.Fatal(err)
	}
	host.target, err = h.srv.orch.UpsertDeploymentTarget(ctx, h.tenant, store.DeploymentTarget{Name: "host/heal", Type: "nginx", Config: targetConfig, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "workload", "Heal owner", "")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := json.Marshal(map[string]any{"name": "heal-api", "max_validity": maxValidity, "allowed_protocols": []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.CreateProfile(ctx, h.tenant, "heal-api", spec); err != nil {
		t.Fatal(err)
	}
	binding := map[string]string{"deployment_target_id": host.target.ID, "connector": host.target.Type, "target": host.target.Name, "profile_name": "heal-api"}
	if issuer != nil {
		binding["issuing_authority_source"], binding["issuing_authority_id"] = issuer(h)
	}
	attrs, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.EnsureIdentity(ctx, h.tenant, host.identityID, store.Identity{Kind: store.KindX509Certificate, Name: dnsName, OwnerID: owner.ID, Attributes: attrs}); err != nil {
		t.Fatal(err)
	}
	// One agent ledger for the whole test: the host is never restarted and
	// nothing in this directory is deleted by hand.
	host.state, err = agentrelay.NewHostRollbackStore(host.rollbackDir, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	startServedExternalCADispatcher(t, h.servedHarness)
	host.token = seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "certs:issue", "connectors:read", "connectors:write")
	return host
}

// serving is the certificate the endpoint presents.
func (h *healingHost) serving() certinfo.Info {
	h.t.Helper()
	res, err := tlsprobe.Probe(h.t.Context(), h.address, tlsprobe.WithServerName(h.dnsName), tlsprobe.WithTimeout(5*time.Second))
	if err != nil || len(res.PeerCertificates) == 0 {
		h.t.Fatalf("probe the endpoint: %v", err)
	}
	info, err := certinfo.Inspect(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: res.PeerCertificates[0]}))
	if err != nil {
		h.t.Fatal(err)
	}
	return info
}

func (h *healingHost) served() string {
	h.t.Helper()
	return h.serving().SHA256Fingerprint
}

// pass is one agent pass: claim what is due, do it, report it.
func (h *healingHost) pass(label string) *servedHostRelayChannel {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), 90*time.Second)
	defer cancel()
	profile := connector.LocalOpsConfig{AllowedRoots: []string{h.root},
		Actions: []connector.LocalAction{{LogicalName: "nginx", Command: regularHostCommand(h.t, h.reload), Timeout: 5 * time.Second}}}
	channel := &servedHostRelayChannel{client: h.client, identity: h.identity}
	if _, err := agentrelay.RunOnceWithSelfUpgradeAndHostRollback(ctx, channel, http.DefaultClient, profile, nil, nil, h.state, 1, 60); err != nil {
		h.t.Fatalf("%s: agent pass: %v", label, err)
	}
	return channel
}

func (h *healingHost) status() string {
	h.t.Helper()
	ident, err := h.store.GetIdentity(h.t.Context(), h.tenant, h.identityID)
	if err != nil {
		h.t.Fatal(err)
	}
	return ident.Status
}

// dueNow ends the retry wait of a failed host job.
func (h *healingHost) dueNow() {
	h.t.Helper()
	if err := h.store.WithTenant(h.t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(h.t.Context(), `UPDATE outbox SET agent_next_attempt_at = now() - interval '1 second'
		   WHERE tenant_id = $1 AND destination = 'endpoint.renew' AND status = 'pending'`, h.tenant)
		return err
	}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *healingHost) hostJobs() int {
	h.t.Helper()
	var n int
	if err := h.store.WithTenant(h.t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(h.t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = 'endpoint.renew'`, h.tenant).Scan(&n)
	}); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// startRenewal is an operator's Renew or Retry renewal.
func (h *healingHost) startRenewal(label string) {
	h.t.Helper()
	before := h.hostJobs()
	code, body := secretsReqKey(h.t, h.servedHarness, http.MethodPost, "/api/v1/identities/"+h.identityID+"/transitions", h.token,
		"heal-"+label, map[string]any{"to": "renewing", "reason": label})
	if code != http.StatusOK {
		h.t.Fatalf("%s: renew = %d %s", label, code, body)
	}
	h.awaitHostJob(label, before)
}

// awaitHostJob dispatches the accepted renewal until the host has its job. The
// background dispatcher may claim the renewal first.
func (h *healingHost) awaitHostJob(label string, before int) {
	h.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := h.srv.outbox.DispatchOneScoped(h.t.Context(), h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.renew"}}); err != nil {
			h.t.Fatalf("%s: dispatch the renewal: %v", label, err)
		}
		if h.hostJobs() > before {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("%s: the renewal offered the host no job", label)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// logged checks that the control plane's log says what went wrong and where.
func (h *healingHost) logged(message string, fields ...string) {
	h.t.Helper()
	for _, line := range strings.Split(h.log.String(), "\n") {
		if !strings.Contains(line, `"msg":"`+message+`"`) {
			continue
		}
		missing := false
		for _, field := range fields {
			missing = missing || !strings.Contains(line, field)
		}
		if !missing {
			return
		}
	}
	h.t.Fatalf("the server log has no %q with %q:\n%s", message, fields, h.log.String())
}

func (h *healingHost) pendingSlots() int {
	h.t.Helper()
	entries, err := os.ReadDir(h.rollbackDir)
	if err != nil {
		h.t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".renew") {
			n++
		}
	}
	return n
}

// runOfFailedRenewalIsFailed checks that no rotation run of an identity whose renewal
// failed still reads as running.
func (h *healingHost) runOfFailedRenewalIsFailed() {
	h.t.Helper()
	code, body := secretsReq(h.t, h.servedHarness, http.MethodGet, "/api/v1/lifecycle/rotation-runs?identity_id="+h.identityID,
		seedScopedToken(h.t, h.store, h.tenant, "lifecycle:read"), nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"status":"failed"`) || strings.Contains(string(body), `"status":"running"`) {
		h.t.Fatalf("rotation runs of a failed renewal = %d %s, want failed", code, body)
	}
}

// causeIs checks the A36 console part: the identity read and the renewal_failed
// alert say why the job did not complete, in plain words, and name the one retry.
func (h *healingHost) causeIs(label, want string, alert bool) {
	h.t.Helper()
	code, body := secretsReq(h.t, h.servedHarness, http.MethodGet, "/api/v1/identities/"+h.identityID, h.token, nil)
	var read struct {
		Status         string `json:"status"`
		RenewalFailure *struct {
			Cause string `json:"cause"`
			JobID int64  `json:"job_id"`
		} `json:"renewal_failure"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &read) != nil || read.RenewalFailure == nil ||
		read.RenewalFailure.Cause != want || read.RenewalFailure.JobID == 0 {
		h.t.Fatalf("%s: identity read = %d %s, want renewal_failure.cause %q", label, code, body, want)
	}
	if !alert {
		return
	}
	var detail string
	if err := h.store.WithTenant(h.t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(h.t.Context(), `SELECT convert_from(payload, 'UTF8')::jsonb ->> 'detail' FROM outbox
		   WHERE tenant_id = $1 AND destination = 'notification.renewal_failure' ORDER BY id DESC LIMIT 1`, h.tenant).Scan(&detail)
	}); err != nil {
		h.t.Fatalf("%s: read the renewal_failed alert: %v", label, err)
	}
	if !strings.Contains(detail, "Why: "+want) || !strings.Contains(detail, "Retry renewal") {
		h.t.Fatalf("%s: the alert says %q, want the cause %q and the retry", label, detail, want)
	}
}

// healed runs one agent pass that must leave the endpoint on a new certificate,
// the identity deployed and nothing pending on the host.
func (h *healingHost) healed(label, before string) string {
	h.t.Helper()
	channel := h.pass(label)
	if channel.lastOutcome != transport.JobOutcomeVerified || !channel.lastAccepted {
		h.t.Fatalf("%s: outcome %q accepted %v detail %q signErr %v", label, channel.lastOutcome, channel.lastAccepted, channel.lastDetail, channel.lastSignErr)
	}
	if got := h.status(); got != "deployed" {
		h.t.Fatalf("%s: identity is %s, want deployed", label, got)
	}
	serving := h.serving()
	now := serving.SHA256Fingerprint
	if now == before || !strings.EqualFold(now, channel.lastCredentialFingerprint) {
		h.t.Fatalf("%s: the endpoint serves %s (was %s), want the renewed %s", label, now, before, channel.lastCredentialFingerprint)
	}
	if !serving.NotAfter.After(time.Now()) {
		h.t.Fatalf("%s: the endpoint serves a certificate that expired at %s", label, serving.NotAfter)
	}
	if n := h.pendingSlots(); n != 0 {
		h.t.Fatalf("%s: %d pending host keys remain after the renewal completed", label, n)
	}
	return now
}

// issueFirst issues and installs the managed certificate.
func (h *healingHost) issueFirst() string {
	h.t.Helper()
	if err := h.srv.orch.Transition(h.t.Context(), h.tenant, h.identityID, orchestrator.StateIssued, "issue"); err != nil {
		h.t.Fatal(err)
	}
	if ok, err := h.srv.DispatchIssuanceOnce(h.t.Context()); err != nil || !ok {
		h.t.Fatalf("dispatch the first issuance: %v %v", ok, err)
	}
	return h.healed("first issuance", h.served())
}

// An external CA that returns no issuer gets none added: the built-in CA's certificate
// once went to the host behind a certificate that this CA had not signed.
func TestServedAHostGetsNoIssuerThatDidNotSignItsCertificate(t *testing.T) {
	upstream := &outageCA{name: "leaf-only"}
	host := newHealingHost(t, "leaf-only.test", "720h", func(*roleHarness) (string, string) { return "external", upstream.name },
		func(d *Deps) { d.ExternalCAs = []ExternalCA{{ID: upstream.name, Type: "leaf-only-test", CA: upstream}} })
	host.issueFirst()
	var installed []byte
	if err := filepath.WalkDir(host.root, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(path, ".crt") {
			installed, err = os.ReadFile(path) // #nosec G122 G304 -- the test's own temporary files (CWE-22, CWE-367)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(installed, []byte("-----BEGIN CERTIFICATE-----")); n != 1 {
		t.Fatalf("the host has %d certificates in its file, want the one that the CA returned", n)
	}
}

// TestServedHostRenewalHealsAfterAnOutageA36 is the owner's lab finding
// (2026-11-10) on the assembled control plane and the shipping agent runtime:
// a DNS-01 outage during a host renewal must heal with nothing deleted on the
// agent host and nothing restarted. An outage the CA reports as not submitted
// heals on its own: the same job resumes with its retained key once DNS is
// back. One the CA leaves unconfirmed blocks that job's signing for good; one
// Retry renewal ends the job and the next one completes. And a job an operator
// cancelled before its key was signed no longer refuses every later job for
// the target as another job's key: the next job names it, and the agent wipes
// that key.
func TestServedHostRenewalHealsAfterAnOutageA36(t *testing.T) {
	const authority = "dns01-acme"
	upstream := &outageCA{name: authority}
	host := newHealingHost(t, "heal-a36.test", "720h", func(*roleHarness) (string, string) { return "external", authority },
		func(d *Deps) { d.ExternalCAs = []ExternalCA{{ID: authority, Type: "acme-dns01-test", CA: upstream}} })
	ctx, h := t.Context(), host.roleHarness
	fingerprint := host.issueFirst()

	// 1. DNS down mid-renewal, reported as not submitted: the job fails and
	// keeps its key; once DNS is back its next attempt completes.
	upstream.down.Store(true)
	host.startRenewal("outage-not-submitted")
	if channel := host.pass("not-submitted outage"); channel.lastOutcome != transport.JobOutcomeFailed {
		t.Fatalf("the outage did not fail the renewal: %q %q", channel.lastOutcome, channel.lastDetail)
	}
	if got := host.status(); got != "renewal_failed" || host.pendingSlots() != 1 {
		t.Fatalf("after the outage: identity %s, %d pending keys", got, host.pendingSlots())
	}
	host.causeIs("not-submitted outage", store.RenewalCauseCADidNotIssue, true)
	host.runOfFailedRenewalIsFailed()
	upstream.down.Store(false)
	host.dueNow()
	fingerprint = host.healed("DNS back, same job", fingerprint)

	// 2. A CA that leaves the outage unconfirmed: the job's signing can never
	// finish, even with DNS back. One Retry renewal ends it and the next job
	// completes.
	upstream.down.Store(true)
	upstream.ambiguous.Store(true)
	host.startRenewal("outage-unconfirmed")
	if channel := host.pass("unconfirmed outage"); channel.lastOutcome != transport.JobOutcomeFailed {
		t.Fatalf("the outage did not fail the renewal: %q %q", channel.lastOutcome, channel.lastDetail)
	}
	upstream.down.Store(false)
	upstream.ambiguous.Store(false)
	host.dueNow()
	if channel := host.pass("DNS back, stuck job"); channel.lastOutcome != transport.JobOutcomeFailed || host.served() != fingerprint {
		t.Fatalf("the unconfirmed job completed on its own: %q %q", channel.lastOutcome, channel.lastDetail)
	}
	host.causeIs("unconfirmed outage", store.RenewalCauseCAUnconfirmed, false)
	host.startRenewal("retry-after-unconfirmed")
	var superseded int
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND status = 'cancelled' AND last_error = $2`,
			h.tenant, store.OutboxLastErrorSupersededByRetry).Scan(&superseded)
	}); err != nil {
		t.Fatal(err)
	}
	if superseded < 1 {
		t.Fatal("the retry did not end the stuck job")
	}
	// The run of the job that the retry ended is ended too, with the cause, not left "running".
	var cursor hostRotationRecoveryCursor
	for i := 0; i < 6; i++ {
		if err := host.srv.reconcileHostRotationResults(ctx, &cursor); err != nil {
			t.Fatal(err)
		}
	}
	var open int
	var cause string
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM lifecycle_rotation_runs r JOIN outbox j ON j.tenant_id = r.tenant_id
			AND j.idempotency_key = 'host-renew:renew:' || r.idempotency_key
			WHERE r.tenant_id = $1 AND r.status = 'running' AND j.status = 'cancelled'`, h.tenant).Scan(&open); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT coalesce(max(r.error), '') FROM lifecycle_rotation_runs r JOIN outbox j ON j.tenant_id = r.tenant_id
			AND j.idempotency_key = 'host-renew:renew:' || r.idempotency_key
			WHERE r.tenant_id = $1 AND r.status = 'failed' AND j.status = 'cancelled'`, h.tenant).Scan(&cause)
	}); err != nil {
		t.Fatal(err)
	}
	if open != 0 || !strings.Contains(cause, "replaced this host renewal") {
		t.Fatalf("%d runs of ended jobs still read running; the cause of the ended one is %q", open, cause)
	}
	fingerprint = host.healed("one retry", fingerprint)

	// 3. The A36 lead: an operator cancels a job that failed before signing,
	// then renews again. The cancelled job's key no longer refuses the next.
	upstream.down.Store(true)
	host.startRenewal("outage-then-cancel")
	if channel := host.pass("outage before cancel"); channel.lastOutcome != transport.JobOutcomeFailed {
		t.Fatalf("the outage did not fail the renewal: %q %q", channel.lastOutcome, channel.lastDetail)
	}
	upstream.down.Store(false)
	if code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/connectors/targets/"+host.target.ID+"/cancel", host.token,
		"heal-cancel", map[string]any{"reason": "restart the renewal"}); code != http.StatusOK {
		t.Fatalf("cancel = %d %s", code, body)
	}
	if host.pendingSlots() != 1 {
		t.Fatalf("the cancelled job's unsigned key is gone before any job named it: %d", host.pendingSlots())
	}
	host.startRenewal("renew-after-cancel")
	host.healed("renewal after the cancel", fingerprint)
}

// The service on the host refuses a new certificate because its configuration
// has an error, so the job waits with a signed certificate and its key on the
// host. The operator repairs the configuration and chooses Retry renewal rather
// than wait for the job's own next attempt. The retry ends that job, whose key
// used to keep the target refusing every renewal after it until someone deleted
// a file on the host.
func TestServedRenewalRetryReplacesAJobWhoseCertificateWasSigned(t *testing.T) {
	host := newHealingHost(t, "heal-refused.test", "720h", nil, func(d *Deps) { d.LifecycleAlertBefore = 14 * 24 * time.Hour })
	fingerprint := host.issueFirst()

	host.reload = regularHostCommand(t, "/usr/bin/false")
	host.startRenewal("refused-by-the-service")
	if channel := host.pass("service refuses it"); channel.lastOutcome != transport.JobOutcomeFailed || channel.lastDetail != transport.RenewInstallFailedConfigTest {
		t.Fatalf("a refused configuration = %q %q", channel.lastOutcome, channel.lastDetail)
	}
	if host.served() != fingerprint || host.pendingSlots() != 1 {
		t.Fatalf("after the refusal the endpoint serves %s with %d pending keys, want the current certificate and one key", host.served(), host.pendingSlots())
	}
	host.causeIs("service refuses it", store.RenewalCauseHostConfigTest, true)
	// The inventory holds the new certificate, which no client sees. The warning before
	// the end is about the one that they do.
	serving := host.serving()
	if warned, err := host.srv.runLifecycleAlertsAt(t.Context(), serving.NotAfter.Add(-time.Hour)); err != nil || warned != 1 {
		t.Fatalf("an hour before the served certificate ends, %d warnings, %v; want one", warned, err)
	}
	var warning []byte
	if err := host.store.WithTenant(t.Context(), host.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT payload FROM outbox WHERE tenant_id = $1 AND destination = 'notification.expiry'`, host.tenant).Scan(&warning)
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(warning), serving.SerialNumber) {
		t.Fatalf("the warning %s is not about the served certificate %s", warning, serving.SerialNumber)
	}
	host.logged("agent job attempt failed", `"identity_id":"`+host.identityID+`"`, `"target_id":"`+host.target.ID+`"`, `"retries":true`, "configuration test")

	host.reload = regularHostCommand(t, "/usr/bin/true")
	host.startRenewal("retry-after-the-repair")
	host.healed("retry after the repair", fingerprint)

	// The certificate that the refused attempt signed was never installed. Only the
	// one in service stays in stock.
	var active int
	if err := host.store.WithTenant(t.Context(), host.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT count(*) FROM certificates
			WHERE tenant_id = $1 AND status = 'active' AND issuance_idempotency_key LIKE 'agentcsr:%'`, host.tenant).Scan(&active)
	}); err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("%d certificates signed for the site are active, want the one in service", active)
	}
}

// A site that leaves service while its host never installed the certificate signed for it
// keeps no unused certificate in stock: no renewal will follow to retire it.
func TestServedClosedSiteRetiresTheCertificateNoHostInstalled(t *testing.T) {
	host := newHealingHost(t, "heal-closed.test", "720h", nil)
	fingerprint := host.issueFirst()
	host.reload = regularHostCommand(t, "/usr/bin/false")
	host.startRenewal("refused-before-closing")
	host.pass("service refuses it")
	active := func() []string {
		t.Helper()
		var out []string
		if err := host.store.WithTenant(t.Context(), host.tenant, func(tx pgx.Tx) error {
			rows, err := tx.Query(t.Context(), `SELECT fingerprint FROM certificates
				WHERE tenant_id = $1 AND status = 'active' AND issuance_idempotency_key LIKE 'agentcsr:%'`, host.tenant)
			if err != nil {
				return err
			}
			out, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// Signing superseded the served certificate in the inventory, so the only active one
	// is the one that no host has.
	if got := active(); len(got) != 1 || got[0] == fingerprint {
		t.Fatalf("after the refusal the active certificates are %v, want only the unused one", got)
	}
	if err := host.srv.orch.Transition(t.Context(), host.tenant, host.identityID, orchestrator.StateRevoked, "superseded"); err != nil {
		t.Fatal(err)
	}
	if got := active(); len(got) != 0 {
		t.Fatalf("after the site closed %v are still active, want none", got)
	}
}

// A host renewal that ended before it changed anything on its host leaves the
// current certificate serving and close to expiry. The scheduler starts the next
// one without an operator, however many ended that way.
func TestServedSchedulerRestartsARenewalThatNeverReachedItsHost(t *testing.T) {
	host := newHealingHost(t, "heal-unattended.test", "720h", nil, func(d *Deps) { d.LifecycleRenewBefore = 24 * time.Hour })
	ctx := t.Context()
	fingerprint := host.issueFirst()
	due := host.serving().NotAfter.Add(-time.Hour)

	sweep := func() int {
		t.Helper()
		before := host.hostJobs()
		queued, err := host.srv.runLifecycleOnceAt(ctx, due)
		if err != nil {
			t.Fatal(err)
		}
		if queued > 0 {
			host.awaitHostJob("scheduled renewal", before)
		}
		return queued
	}
	endWithoutInstalling := func(detail string) {
		t.Helper()
		claimed, err := host.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
		if err != nil || len(claimed.Jobs) != 1 {
			t.Fatalf("claim the scheduled renewal: %d jobs, %v", len(claimed.Jobs), err)
		}
		job := claimed.Jobs[0]
		if reported, err := host.client.ReportJobResult(ctx, host.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, detail, "")); err != nil || !reported.Accepted {
			t.Fatalf("report %q = %+v, %v", detail, reported, err)
		}
		if got := host.status(); got != "renewal_failed" {
			t.Fatalf("after %q the identity is %s, want renewal_failed", detail, got)
		}
	}
	// signFor has the control plane sign the scheduled job's certificate, which
	// the host then never installs.
	signFor := func() {
		t.Helper()
		host.reload = regularHostCommand(t, "/usr/bin/false")
		if channel := host.pass("sign without installing"); channel.lastDetail != transport.RenewInstallFailedConfigTest {
			t.Fatalf("the refused install = %q %q", channel.lastOutcome, channel.lastDetail)
		}
		host.reload = regularHostCommand(t, "/usr/bin/true")
		host.dueNow()
	}
	for i, end := range []struct {
		signed        bool
		detail, cause string
	}{
		{true, transport.HostRenewCertificateExpiredDetail, store.RenewalCauseHostCertExpired},
		{false, transport.HostRenewSlotBusyDetail, store.RenewalCauseHostSlotBusy},
		{true, transport.HostRenewNoRetainedKeyDetail, store.RenewalCauseHostKeyLost},
	} {
		if queued := sweep(); queued != 1 {
			t.Fatalf("sweep %d queued %d renewals, want 1 without an operator", i+1, queued)
		}
		if end.signed {
			signFor()
		}
		endWithoutInstalling(end.detail)
		// A job with a signed certificate already alerted when the service
		// refused it; its end changes the cause the identity shows.
		host.causeIs(end.detail, end.cause, !end.signed)
	}
	// A host that keeps refusing is tried again for as long as its certificate is
	// needed; the waits between the attempts grow (failedRenewalWait).
	for i := 4; i <= 6; i++ {
		if queued := sweep(); queued != 1 {
			t.Fatalf("sweep %d queued %d renewals, want the scheduler to go on trying", i, queued)
		}
		endWithoutInstalling(transport.HostRenewSlotBusyDetail)
	}
	if host.served() != fingerprint {
		t.Fatal("a renewal that never reached the host changed what it serves")
	}
	if queued := sweep(); queued != 1 {
		t.Fatalf("a later sweep queued %d renewals, want 1", queued)
	}
	host.healed("scheduled retry after the repair", fingerprint)
}

// A seven-day certificate is inside the fourteen-day alert window all its life,
// and trstctl renews it in its last third. Its expiry warning means that renewal
// is late, so it must not go out in the pass that starts the renewal on time. It
// did: that pass had just marked the identity as renewing.
func TestServedShortCertificateWarnsOnlyWhenItsRenewalIsLate(t *testing.T) {
	const life = 7 * 24 * time.Hour
	host := newHealingHost(t, "heal-warning.test", life.String(), nil, func(d *Deps) {
		d.LifecycleRenewBefore, d.LifecycleAlertBefore = 30*24*time.Hour, 14*24*time.Hour
	})
	ctx := t.Context()
	fingerprint := host.issueFirst()
	host.startRenewal("short-lived")
	host.healed("short-lived renewal", fingerprint)
	serving := host.serving()
	if got := serving.NotAfter.Sub(serving.NotBefore); got != life {
		t.Fatalf("the fixture's certificate lives %s, want %s", got, life)
	}

	warnings := func() (n int) {
		t.Helper()
		if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = 'notification.expiry'`, host.tenant).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := warnings()

	due := serving.NotAfter.Add(-life / 3).Add(time.Minute)
	if queued, err := host.srv.runLifecycleOnceAt(ctx, due); err != nil || queued != 1 || host.status() != "renewing" {
		t.Fatalf("the due pass queued %d renewals (%v), identity %s", queued, err, host.status())
	}
	if _, err := host.srv.runLifecycleAlertsAt(ctx, due); err != nil {
		t.Fatal(err)
	}
	if got := warnings() - before; got != 0 {
		t.Fatalf("the pass that started the renewal sent %d expiry warnings, want none", got)
	}
	late := serving.NotAfter.Add(-life / 6).Add(time.Minute)
	if _, err := host.srv.runLifecycleAlertsAt(ctx, late); err != nil {
		t.Fatal(err)
	}
	if got := warnings() - before; got != 1 {
		t.Fatalf("a renewal still open in the last sixth sent %d warnings, want one", got)
	}
}
