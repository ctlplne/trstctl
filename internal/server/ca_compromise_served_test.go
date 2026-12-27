// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

// maxSitesOfOneRun is the number that the API gives as sites_per_run.
const maxSitesOfOneRun = 100

// compromiseFixture is a root, two issuing CAs below it, and sites on real listeners that
// an enrolled host agent manages, all issued by the first CA through the endpoint lifecycle.
type compromiseFixture struct {
	t               *testing.T
	h               *roleHarness
	operator        string
	custodian       string
	root, old, next servedCAAuthority
	channel         *servedHostRelayChannel
	profile         connector.LocalOpsConfig
	state           *agentrelay.HostRollbackStore
	sites           []string
	dir, agentID    string
	addresses       map[string]string
	targets         map[string]string
	seq             int
}

func (f *compromiseFixture) call(method, path string, body any, want int) []byte {
	f.t.Helper()
	f.seq++
	status, out := secretsReqKey(f.t, f.h.servedHarness, method, path, f.operator, fmt.Sprintf("compromise-%d", f.seq), body)
	if status != want {
		f.t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, out)
	}
	return out
}

func (f *compromiseFixture) into(raw []byte, out any) {
	f.t.Helper()
	if err := json.Unmarshal(raw, out); err != nil {
		f.t.Fatalf("decode %s: %v", raw, err)
	}
}

func (f *compromiseFixture) id(raw []byte) string {
	f.t.Helper()
	var out struct {
		ID string `json:"id"`
	}
	f.into(raw, &out)
	return out.ID
}

// drain runs the control plane's work and the host agent's jobs until neither has any.
func (f *compromiseFixture) drain() {
	f.t.Helper()
	for range 200 {
		busy := false
		for _, prefix := range []string{"ca.issue", "incident."} {
			dispatched, err := f.h.srv.outbox.DispatchOneScoped(f.t.Context(), f.h.srv.obHandler,
				orchestrator.DestinationScope{IncludePrefixes: []string{prefix}})
			if err != nil {
				f.t.Fatalf("dispatch %s: %v", prefix, err)
			}
			busy = busy || dispatched
		}
		executed, err := agentrelay.RunOnceWithSelfUpgradeAndHostRollback(f.t.Context(), f.channel,
			http.DefaultClient, f.profile, nil, nil, f.state, 1, 120)
		if err != nil {
			f.t.Fatalf("agent pass: %v", err)
		}
		if executed > 0 && (!f.channel.lastAccepted || f.channel.lastOutcome == transport.JobOutcomeFailed ||
			f.channel.lastOutcome == transport.JobOutcomeVerifyFailed) {
			f.t.Fatalf("agent job: outcome %q accepted %v detail %q sign %v report %v", f.channel.lastOutcome,
				f.channel.lastAccepted, f.channel.lastDetail, f.channel.lastSignErr, f.channel.lastReportErr)
		}
		if !busy && executed == 0 {
			return
		}
	}
	f.t.Fatal("work did not settle")
}

// issuedBy reads the site's listener as a client that trusts the root does, and names the
// CA that signed what it answers. An answer that does not verify fails the read.
func (f *compromiseFixture) issuedBy(ctx context.Context, name string) (string, error) {
	res, err := tlsprobe.Probe(ctx, f.addresses[name], tlsprobe.WithServerName(name))
	if err != nil {
		return "", err
	}
	rootDER, err := certinfo.LeafDER([]byte(f.root.CertificatePEM))
	if err != nil {
		return "", err
	}
	chain := res.PeerCertificates
	if len(chain) == 0 {
		return "", errors.New("no certificate")
	}
	if len(chain) == 1 || crypto.VerifyCertificateChainLinks([][]byte{chain[len(chain)-1], rootDER}, time.Now()) != nil {
		return "", fmt.Errorf("%s presents no chain to the root (%d certificates)", name, len(chain))
	}
	if err := crypto.VerifyCertificateChainLinks(append(slices.Clone(chain), rootDER), time.Now()); err != nil {
		return "", err
	}
	info, err := certinfo.Inspect(chain[0])
	if err != nil {
		return "", err
	}
	if !slices.Contains(info.DNSNames, name) {
		return "", fmt.Errorf("%s answers for %v", name, info.DNSNames)
	}
	for _, ca := range []servedCAAuthority{f.old, f.next} {
		der, err := certinfo.LeafDER([]byte(ca.CertificatePEM))
		if err != nil {
			return "", err
		}
		if crypto.VerifyLeafSignedByCA(chain[0], der) == nil {
			return ca.ID, nil
		}
	}
	return "", fmt.Errorf("%s serves a certificate of neither CA", name)
}

func (f *compromiseFixture) assertServing(wantNew ...string) {
	f.t.Helper()
	for _, name := range f.sites {
		want := f.old.ID
		if slices.Contains(wantNew, name) {
			want = f.next.ID
		}
		got, err := f.issuedBy(f.t.Context(), name)
		if err != nil || got != want {
			f.t.Fatalf("%s serves a certificate of %s (%v), want %s", name, got, err, want)
		}
	}
}

// watch asks every site again and again until stop, and reports each answer that did not
// verify.
func (f *compromiseFixture) watch() (stop func() (int, []string)) {
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var asked int
	var failures []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			for _, name := range f.sites {
				_, err := f.issuedBy(ctx, name)
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				asked++
				if err != nil {
					failures = append(failures, name+": "+err.Error())
				}
				mu.Unlock()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	return func() (int, []string) {
		cancel()
		<-done
		return asked, failures
	}
}

func newCompromiseFixture(t *testing.T, sites []string, owners map[string]string) *compromiseFixture {
	t.Helper()
	auditKey, err := jose.GenerateRSASigningKey("compromise-evidence")
	if err != nil {
		t.Fatal(err)
	}
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost},
		[]string{agentrelay.KindTrustDistribute, agentrelay.KindEndpointRenew, agentrelay.KindConnectorRollback}, withIsolatedTenant,
		func(d *Deps) { d.AuditSigningKey = auditKey })
	agentID := registeredRoleAgentID(t, h)
	f := &compromiseFixture{t: t, h: h, sites: sites, addresses: map[string]string{}, targets: map[string]string{}}
	f.operator = seedScopedTokenSubject(t, h.store, h.tenant, "compromise-operator", "identities:read", "identities:write", "certs:issue",
		"certs:read", "certs:write", "certs:revoke", "connectors:read", "connectors:write", "owners:read", "owners:write", "profiles:read",
		"issuers:read", "issuers:write", "keys:read", "keys:write", "incidents:read", "incidents:write", "discovery:read", "lifecycle:read")
	f.custodian = seedScopedTokenSubject(t, h.store, h.tenant, "compromise-custodian", "issuers:read", "issuers:write")
	spec := func(name string, pathLen int) map[string]any {
		return map[string]any{"common_name": name, "max_path_len": pathLen, "ttl_seconds": int64((200 * 24 * time.Hour).Seconds()),
			"permitted_dns_domains": []string{"lab.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	}
	rootSpec := spec("lab root", 1)
	rootSpec["ttl_seconds"] = int64((365 * 24 * time.Hour).Seconds())
	ceremony := createCACeremony(t, h.servedHarness, f.operator, "create_root", "", rootSpec, 1, "compromise-root-ceremony")
	approveCACeremony(t, h.servedHarness, f.custodian, ceremony.ID, 1, "compromise-root-approve")
	f.root = createRootCA(t, h.servedHarness, f.operator, ceremony.ID, rootSpec, "compromise-root")
	for i, name := range []string{"lab issuing 1", "lab issuing 2"} {
		key := fmt.Sprintf("compromise-inter-%d", i)
		ceremony := createCACeremony(t, h.servedHarness, f.operator, "create_intermediate", f.root.ID, spec(name, 0), 1, key+"-ceremony")
		approveCACeremony(t, h.servedHarness, f.custodian, ceremony.ID, 1, key+"-approve")
		ca := createIntermediateCA(t, h.servedHarness, f.operator, ceremony.ID, f.root.ID, spec(name, 0), key)
		if i == 0 {
			f.old = ca
		} else {
			f.next = ca
		}
	}

	dir := t.TempDir()
	f.dir, f.agentID = dir, agentID
	rollback, err := agentrelay.NewHostRollbackStore(filepath.Join(dir, "rollback"), h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	f.state = rollback
	f.profile = connector.LocalOpsConfig{AllowedRoots: []string{dir},
		Actions: []connector.LocalAction{{LogicalName: "nginx", Command: regularHostCommand(t, "/usr/bin/true"), Timeout: 5 * time.Second}}}
	f.channel = &servedHostRelayChannel{client: h.client, identity: h.identity}
	ownerIDs := map[string]string{}
	for _, name := range sites {
		if ownerIDs[owners[name]] == "" {
			ownerIDs[owners[name]] = f.id(f.call(http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": owners[name]}, http.StatusCreated))
		}
		certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		certPEM, keyPEM := issueHostPair(t, h, name)
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		secret.Wipe(keyPEM)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server, err := mtls.ServerCertFromFiles(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		server.SetReloadCheckInterval(time.Millisecond)
		httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})} // #nosec G112 -- loopback fixture is closed below (CWE-400)
		done := make(chan error, 1)
		go func() { done <- server.ServeHTTPS(httpServer, listener) }()
		t.Cleanup(func() { _ = httpServer.Close(); <-done })
		f.addresses[name] = listener.Addr().String()
		f.targets[name] = f.id(f.call(http.MethodPost, "/api/v1/connectors/targets", map[string]any{"name": name, "connector": "nginx", "enabled": true,
			"config": map[string]any{"executor": "agent", "required_agent_role": "host", "required_agent_id": agentID, "profile": "default",
				"cert_path": certPath, "key_path": keyPath, "verify_address": listener.Addr().String(), "verify_server_name": name}}, http.StatusCreated))
		request := map[string]any{"owner_id": ownerIDs[owners[name]], "identity_name": name, "target_id": f.targets[name],
			"issuer": map[string]any{"source": "private", "id": f.old.ID}, "reason": "first issuance"}
		var preview struct {
			Fingerprint string `json:"request_fingerprint"`
		}
		f.into(f.call(http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/preview", request, http.StatusOK), &preview)
		request["preview_fingerprint"] = preview.Fingerprint
		f.call(http.MethodPost, "/api/v1/lifecycle/endpoint-bindings", request, http.StatusCreated)
		f.drain()
	}
	f.assertServing()
	return f
}

type compromiseRunView struct {
	ID                   string `json:"id"`
	Status               string `json:"status"`
	HaltedReason         string `json:"halted_reason"`
	AwaitingConfirmation string `json:"awaiting_confirmation"`
	CanRevokeReplaced    bool   `json:"can_revoke_replaced"`
	RevocationStarted    bool   `json:"revocation_started"`
	Sites                []struct {
		IdentityID  string     `json:"identity_id"`
		Name        string     `json:"name"`
		Group       string     `json:"group"`
		State       string     `json:"state"`
		MovedAt     *time.Time `json:"moved_at"`
		TakenBackAt *time.Time `json:"taken_back_at"`
		RevokedAt   *time.Time `json:"revoked_at"`
		CanTakeBack bool       `json:"can_take_back"`
		Cannot      string     `json:"cannot_take_back"`
	} `json:"sites"`
}

// The whole day of a compromised issuing CA: the plan finds every service by the signature,
// one site moves first, the rest in groups that wait for a person, the run stops and goes
// on, one group goes back and moves again, and only then are the replaced certificates and
// the CA revoked. At no moment does a site answer with a certificate that does not verify.
func TestServedCompromisedCAMovesInGroupsGoesBackAndRevokesOnCommand(t *testing.T) {
	sites := []string{"a.lab.test", "b.lab.test", "c.lab.test", "d.lab.test", "e.lab.test", "f.lab.test"}
	owners := map[string]string{"a.lab.test": "web", "b.lab.test": "web", "c.lab.test": "web",
		"d.lab.test": "payments", "e.lab.test": "payments", "f.lab.test": "payments"}
	f := newCompromiseFixture(t, sites, owners)
	stop := f.watch()

	request := map[string]any{"issuer_id": f.old.ID, "replacement_authority_id": f.next.ID, "mode": "live",
		"reason": "the key of issuing CA 1 was copied", "group_by": "owner", "confirm_groups": true}
	var preview struct {
		Ready    bool     `json:"ready"`
		Blockers []string `json:"blockers"`
		Sites    []struct {
			Name    string `json:"name"`
			Movable bool   `json:"movable"`
		} `json:"sites"`
		Unmovable []any `json:"unmovable_certificates"`
		Cohorts   []struct {
			ID      string `json:"id"`
			Confirm bool   `json:"confirm"`
			Members []any  `json:"members"`
		} `json:"cohorts"`
	}
	raw := f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs/preview", request, http.StatusOK)
	f.into(raw, &preview)
	var sized struct {
		SitesPerRun int `json:"sites_per_run"`
		Counts      struct {
			Certificates, Sites, Hosts int
		} `json:"counts"`
	}
	f.into(raw, &sized)
	if sized.SitesPerRun != maxSitesOfOneRun || sized.Counts.Sites != 6 || sized.Counts.Certificates != 6 || sized.Counts.Hosts != 1 {
		t.Fatalf("counts: %s", raw)
	}
	// Whoever may not read owners sees the groups without the names.
	nameless := *f
	nameless.operator = seedScopedTokenSubject(t, f.h.store, f.h.tenant, "responder@example.test", "incidents:read", "incidents:write", "certs:read", "certs:issue", "identities:read", "connectors:read")
	if unnamed := string(nameless.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs/preview", request, http.StatusOK)); strings.Contains(unnamed, "payments") ||
		!strings.Contains(string(raw), "payments") {
		t.Fatalf("the preview for a reader without owners:read: %s", unnamed)
	}
	f.seq = nameless.seq
	if !preview.Ready || len(preview.Sites) != 6 || len(preview.Cohorts) != 3 || preview.Cohorts[0].ID != "first" ||
		len(preview.Cohorts[0].Members) != 1 || !preview.Cohorts[1].Confirm || !preview.Cohorts[2].Confirm {
		t.Fatalf("plan: %s", raw)
	}

	var run compromiseRunView
	read := func() compromiseRunView {
		var out compromiseRunView
		f.into(f.call(http.MethodGet, "/api/v1/incidents/fleet-reissuance-runs/"+run.ID, nil, http.StatusOK), &out)
		return out
	}
	step := func(action string, body map[string]any, want int) []byte {
		return f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs/"+run.ID+"/"+action, body, want)
	}
	f.into(f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs", request, http.StatusCreated), &run)
	f.drain()
	run = read()
	if run.Status != "paused" || run.AwaitingConfirmation != "owner payments" && run.AwaitingConfirmation != "owner web" {
		t.Fatalf("after the first site: %+v", run)
	}
	moved := []string{"a.lab.test"}
	f.assertServing(moved...)
	firstGroup := run.AwaitingConfirmation

	// Go on, and stop at once: the group's jobs are called back before a host takes them.
	step("resume", map[string]any{"reason": "the first site is good"}, http.StatusOK)
	step("pause", map[string]any{"reason": "a phone call"}, http.StatusOK)
	f.drain()
	f.assertServing(moved...)
	step("resume", map[string]any{"reason": "go on"}, http.StatusOK)
	f.drain()
	run = read()
	var group []string
	for _, site := range run.Sites {
		if site.Group == firstGroup {
			group = append(group, site.Name)
		}
	}
	moved = append(moved, group...)
	f.assertServing(moved...)

	// That group breaks something: take it back, and only it.
	step("take-back", map[string]any{"group": firstGroup, "reason": "an old client fails"}, http.StatusOK)
	f.drain()
	f.assertServing("a.lab.test")
	run = read()
	for _, site := range run.Sites {
		if slices.Contains(group, site.Name) != (site.State == "taken_back") {
			t.Fatalf("after the take-back: %+v", run.Sites)
		}
	}
	step("revoke-replaced", map[string]any{"reason": "too early"}, http.StatusConflict)

	// Go on: the group that had not moved, then, after one more word, the one taken back.
	step("resume", map[string]any{"reason": "go on with the rest"}, http.StatusOK)
	f.drain()
	run = read()
	if run.Status != "paused" || run.AwaitingConfirmation != firstGroup {
		t.Fatalf("the taken-back group must wait: %+v", run)
	}
	step("resume", map[string]any{"reason": "the old client is repaired"}, http.StatusOK)
	f.drain()
	f.assertServing(sites...)
	run = read()
	if run.Status != "moved" || !run.CanRevokeReplaced {
		t.Fatalf("after every site moved: %+v", run)
	}
	// One run records itself whole in each event: a hundred services of this size fit in one.
	held, err := f.h.store.GetMigrationRun(t.Context(), f.h.tenant, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(held.Run)
	if err != nil {
		t.Fatal(err)
	}
	if perSite := len(encoded) / len(sites); perSite*maxSitesOfOneRun > 700<<10 {
		t.Fatalf("%d bytes for each site: %d sites do not fit in one event", perSite, maxSitesOfOneRun)
	} else {
		t.Logf("%d bytes of run for each site", perSite)
	}
	for _, site := range run.Sites {
		if site.State != "moved" || site.MovedAt == nil || !site.CanTakeBack || site.RevokedAt != nil {
			t.Fatalf("site %+v", site)
		}
	}

	step("revoke-replaced", map[string]any{"reason": "every site is on the new CA"}, http.StatusOK)
	f.drain()
	run = read()
	if run.Status != "executed" || !run.RevocationStarted {
		t.Fatalf("after revocation: %+v", run)
	}
	for _, site := range run.Sites {
		if site.State != "replaced_revoked" || site.RevokedAt == nil {
			t.Fatalf("site %+v", site)
		}
	}
	refused := step("take-back", map[string]any{"group": firstGroup, "reason": "too late"}, http.StatusConflict)
	if !strings.Contains(string(refused), "irreversible") {
		t.Fatalf("refusal without the reason: %s", refused)
	}
	step("rollback", map[string]any{"reason": "too late"}, http.StatusConflict)
	var evidence struct {
		Bundle string `json:"evidence_bundle"`
	}
	f.into(f.call(http.MethodGet, "/api/v1/incidents/fleet-reissuance-runs/"+run.ID+"/evidence", nil, http.StatusOK), &evidence)
	if _, err := audit.VerifyBundle(evidence.Bundle, f.h.srv.audit.VerificationKeys()); err != nil {
		t.Fatalf("the signed evidence of the run does not verify: %v", err)
	}

	ceremony := startCARevokeCeremony(t, f.h.servedHarness, f.operator, f.old.ID, "key_compromise", "compromise-revoke-ceremony")
	approveCACeremony(t, f.h.servedHarness, f.custodian, ceremony.ID, 1, "compromise-revoke-approve")
	f.call(http.MethodPost, "/api/v1/ca/authorities/"+f.old.ID+"/revoke", map[string]any{"ceremony_id": ceremony.ID, "reason": "key_compromise"}, http.StatusOK)

	// A revocation that is delivered again, after the CA is revoked as well, settles: the
	// issuer takes one decision for a serial, and a revoked CA signs no list any more.
	const revoke = `destination = 'incident.fleet_reissuance.revoke' AND idempotency_key LIKE 'migration:' || $2 || ':%'`
	again, err := f.h.store.SystemPool().Exec(t.Context(), `UPDATE outbox SET status = 'pending', delivered_at = NULL, attempts = 0, next_attempt_at = now()
		WHERE tenant_id = $1 AND `+revoke, f.h.tenant, run.ID)
	if err != nil || again.RowsAffected() != int64(len(sites)) {
		t.Fatalf("redeliver the revocations: %d %v", again.RowsAffected(), err)
	}
	f.drain()
	var unsettled int
	if err := f.h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND status <> 'delivered' AND `+revoke,
		f.h.tenant, run.ID).Scan(&unsettled); err != nil || unsettled != 0 {
		t.Fatalf("%d redelivered revocations did not settle: %v", unsettled, err)
	}

	// The run is recorded under names that a release without it skips, and its host jobs
	// and revocations are ones that such a release never claims.
	assertLedRunIsItsOwn(t, f, run.ID)

	// Nothing serves a certificate of the revoked CA, and the list of what remains is empty.
	f.assertServing(sites...)
	var after struct {
		Sites     []any `json:"sites"`
		Unmovable []any `json:"unmovable_certificates"`
	}
	f.into(f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs/preview", request, http.StatusOK), &after)
	if len(after.Sites) != 0 || len(after.Unmovable) != 0 {
		t.Fatalf("left on the revoked CA: %+v", after)
	}
	asked, failures := stop()
	if asked < 50 || len(failures) != 0 {
		t.Fatalf("%d answers were read, %d did not verify: %v", asked, len(failures), failures)
	}
	t.Logf("%d answers read, all verified", asked)
}

// A move to another CA can be taken back on a destination that the lifecycle manages, the
// host restores what the replaced identity served, and a command that takes nothing back
// says why and fails.
func TestServedIssuerMoveOfManagedSiteRollsBackAndSaysWhenItCannot(t *testing.T) {
	f := newCompromiseFixture(t, []string{"a.lab.test"}, map[string]string{"a.lab.test": "web"})
	move := func(to, from servedCAAuthority) string {
		var list struct {
			Items []struct {
				Key string `json:"key"`
			} `json:"items"`
		}
		f.into(f.call(http.MethodGet, "/api/v1/lifecycle/issuer-moves/sites?authority_id="+from.ID, nil, http.StatusOK), &list)
		site := ""
		for _, item := range list.Items {
			if strings.HasPrefix(item.Key, "identity:") {
				site = item.Key
			}
		}
		if site == "" {
			t.Fatalf("sites of %s: %+v", from.ID, list)
		}
		request := map[string]any{"authority_id": from.ID, "to_issuer": map[string]any{"source": "private", "id": to.ID},
			"sites": []any{map[string]any{"key": site}}, "reason": "move"}
		var preview struct {
			Digest string `json:"digest"`
		}
		f.into(f.call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", request, http.StatusOK), &preview)
		request["preview_digest"] = preview.Digest
		id := f.id(f.call(http.MethodPost, "/api/v1/lifecycle/issuer-moves", request, http.StatusCreated))
		f.drain()
		return id
	}
	first := move(f.next, f.old)
	f.assertServing("a.lab.test")
	f.call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/"+first+"/rollback", map[string]any{"reason": "back"}, http.StatusOK)
	f.drain()
	f.assertServing()
	// Two finished moves of one site, one after the other, and the newer one is taken back:
	// the host keeps one earlier certificate, so the older move cannot be taken back.
	second := move(f.next, f.old)
	third := move(f.old, f.next)
	f.assertServing()
	f.call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/"+third+"/rollback", map[string]any{"reason": "back"}, http.StatusOK)
	f.drain()
	f.assertServing("a.lab.test")
	refused := f.call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/"+second+"/rollback", map[string]any{"reason": "back again"}, http.StatusConflict)
	if !strings.Contains(string(refused), "nothing was taken back") || !strings.Contains(string(refused), "later change") {
		t.Fatalf("refusal: %s", refused)
	}
}

func assertLedRunIsItsOwn(t *testing.T, f *compromiseFixture, runID string) {
	t.Helper()
	recorded := map[string]int{}
	if err := f.h.log.Replay(t.Context(), 0, func(e events.Event) error {
		var run projections.MigrationRunRecorded
		switch e.Type {
		case projections.EventMigrationRunRecorded, projections.EventMigrationLedRunStarted, projections.EventMigrationLedRunAdvanced:
			if err := json.Unmarshal(e.Data, &run); err != nil {
				return err
			}
			if run.Run.ID == runID {
				recorded[e.Type]++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if recorded[projections.EventMigrationRunRecorded] != 0 || recorded[projections.EventMigrationLedRunStarted] != 1 ||
		recorded[projections.EventMigrationLedRunAdvanced] == 0 {
		t.Fatalf("records of the run by name: %v", recorded)
	}
	var all, claimableBefore int
	if err := f.h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (
			WHERE NOT (required_agent_role = 'host_led' OR required_agent_id = $3::uuid))
		  FROM outbox WHERE tenant_id = $1 AND idempotency_key LIKE 'migration:' || $2 || ':%'`,
		f.h.tenant, runID, orchestrator.LedRunControlPlaneID).Scan(&all, &claimableBefore); err != nil {
		t.Fatal(err)
	}
	if all == 0 || claimableBefore != 0 {
		t.Fatalf("%d jobs of the run, %d that an earlier release would claim", all, claimableBefore)
	}
}

// root makes a second root through its ceremony.
func (f *compromiseFixture) newRoot(name string) servedCAAuthority {
	f.t.Helper()
	spec := map[string]any{"common_name": name, "max_path_len": 1, "ttl_seconds": int64((300 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"lab.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(f.t, f.h.servedHarness, f.operator, "create_root", "", spec, 1, name+"-ceremony")
	approveCACeremony(f.t, f.h.servedHarness, f.custodian, ceremony.ID, 1, name+"-approve")
	return createRootCA(f.t, f.h.servedHarness, f.operator, ceremony.ID, spec, name+"-create")
}

// A trust file that a run of trstctl wrote for a CA that is later compromised is removed by
// the host on a person's command, and not while a service on that host still needs it.
func TestServedCompromisedCARemovesTheAnchorThatTrstctlWrote(t *testing.T) {
	f := newCompromiseFixture(t, []string{"a.lab.test"}, map[string]string{"a.lab.test": "web"})
	other := f.newRoot("lab other root")
	identities, err := f.h.store.ListIdentities(t.Context(), f.h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	identityID := ""
	for _, identity := range identities {
		if identity.Name == "a.lab.test" {
			identityID = identity.ID
		}
	}
	anchor := filepath.Join(f.dir, "other-root.pem")
	f.call(http.MethodPost, "/api/v1/migrations/runs", map[string]any{"plan_id": "onto-the-other-root", "new_authority_id": other.ID,
		"waves": []any{map[string]any{"id": "one", "ordinal": 1, "members": []any{map[string]any{
			"identity_id": identityID, "agent_id": f.agentID, "trust_anchor_path": anchor}}}}}, http.StatusCreated)
	f.drain()
	if _, err := os.Stat(anchor); err != nil {
		t.Fatalf("the run did not write the anchor: %v", err)
	}

	// The other root is compromised: move back below the first one, then remove its anchor.
	request := map[string]any{"issuer_id": other.ID, "replacement_authority_id": f.next.ID, "mode": "live", "reason": "its key was copied",
		"trust_anchor_path": filepath.Join(f.dir, "first-root.pem")}
	var run compromiseRunView
	f.into(f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs", request, http.StatusCreated), &run)
	type anchors struct {
		Anchors []struct {
			Path, State, Detail string
		} `json:"anchors"`
	}
	read := func(query string) anchors {
		var out anchors
		f.into(f.call(http.MethodGet, "/api/v1/incidents/fleet-reissuance-runs/"+run.ID+query, nil, http.StatusOK), &out)
		return out
	}
	if got := read(""); len(got.Anchors) != 1 || got.Anchors[0].Path != anchor || got.Anchors[0].State != "blocked" {
		t.Fatalf("while the service still serves it: %+v", got)
	}
	if got := read("?estate=false"); len(got.Anchors) != 0 {
		t.Fatalf("a read of the run alone reads the estate: %+v", got)
	}
	remove := "/api/v1/incidents/fleet-reissuance-runs/" + run.ID + "/remove-anchors"
	f.call(http.MethodPost, remove, map[string]any{"reason": "too early"}, http.StatusConflict)
	f.drain()
	f.call(http.MethodPost, remove, map[string]any{"reason": "nothing needs it"}, http.StatusOK)
	f.drain()
	if _, err := os.Stat(anchor); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the anchor is still there: %v", err)
	}
	if got := read(""); len(got.Anchors) != 1 || got.Anchors[0].State != "removed" {
		t.Fatalf("after the removal: %+v", got)
	}
	f.call(http.MethodPost, remove, map[string]any{"reason": "again"}, http.StatusConflict)
}
