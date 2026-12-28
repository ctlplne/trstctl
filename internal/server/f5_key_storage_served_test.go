// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
	"trstctl.com/trstctl/internal/connector/f5/f5test"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// f5Lab is one served control plane, one network relay and one or two BIG-IP
// stand-ins: every renewal goes API to outbox to relay to device.
type f5Lab struct {
	t       *testing.T
	h       *roleHarness
	devices map[string]*f5test.Server // management host -> stand-in
	client  *http.Client
	token   string
	target  string
	id      string
	cfg     map[string]any
}

// config is the destination's saved configuration with changes.
func (f *f5Lab) config(changes map[string]any) map[string]any {
	out := maps.Clone(f.cfg)
	maps.Copy(out, changes)
	return out
}

type f5Route map[string]*f5test.Server

func (r f5Route) RoundTrip(req *http.Request) (*http.Response, error) {
	to, err := url.Parse(r[req.URL.Host].URL())
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.URL.Scheme, out.URL.Host, out.Host = to.Scheme, to.Host, ""
	return http.DefaultTransport.RoundTrip(out)
}

const (
	f5Profile = "clientssl-edge"
	f5Active  = "f5-a.example.internal"
	f5Standby = "f5-b.example.internal"
)

func newF5Lab(t *testing.T, config map[string]any, hosts ...string) *f5Lab {
	t.Helper()
	return newSeededF5Lab(t, config, nil, hosts...)
}

// newSeededF5Lab is newF5Lab over devices that an operator has already set up.
func newSeededF5Lab(t *testing.T, config map[string]any, seed func(*f5test.Server), hosts ...string) *f5Lab {
	t.Helper()
	ctx := t.Context()
	f := &f5Lab{t: t, devices: map[string]*f5test.Server{}}
	route := f5Route{}
	for _, host := range hosts {
		device := f5test.New("admin", "appliance-secret", f5Profile)
		t.Cleanup(device.Close)
		f.devices[host], route[host] = device, device
		if seed != nil {
			seed(device)
		}
	}
	f.client = &http.Client{Transport: route, Timeout: 30 * time.Second}
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(f.client) })
	registry.Register(f5.New("https://"+hosts[0], f5Profile))
	if err := registry.DeclareTargetVantage("f5", connector.VantageNetworkRelay); err != nil {
		t.Fatal(err)
	}
	f.h = newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork},
		[]string{"connector.deploy", "connector.test", "connector.rollback", agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) {
			d.DefaultProfile, d.ConnectorRegistry = "appliance-api", registry
			d.LifecycleRenewBefore = 7 * 24 * time.Hour
		})
	h := f.h
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "f5-relay", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	spec, _ := json.Marshal(map[string]any{"name": "appliance-api", "max_validity": "720h", "allowed_protocols": []string{"api"}})
	if _, err := h.srv.orch.CreateProfile(ctx, h.tenant, "appliance-api", spec); err != nil {
		t.Fatal(err)
	}
	operator := events.ContextWithActor(ctx, events.Actor{Subject: "ops@example.test"})
	if _, err := h.srv.orch.SetControlPlaneKeygen(operator, h.tenant, projections.ControlPlaneKeygenSet{
		Enabled: true, Source: store.ControlPlaneKeygenSourceOperator, Reason: "appliances take control-plane keys", SetBy: "ops@example.test",
	}); err != nil {
		t.Fatal(err)
	}
	sealed, err := h.srv.sealTenantSecretForTest(ctx, h.tenant, "connectors/f5", []byte("appliance-secret"))
	if err != nil {
		t.Fatal(err)
	}
	seedApplicationSecretFixture(t, h.store, h.tenant, "connectors/f5", sealed)
	f.token = seedScopedTokenSubject(t, h.store, h.tenant, "alex", "*")
	cfg := map[string]any{"endpoint": "https://" + hosts[0], "client_ssl_profile": f5Profile, "username": "admin",
		"password_ref": "secret://connectors/f5", "required_agent_id": agentRowID(h.tenant, h.agent)}
	if len(hosts) > 1 {
		cfg["peer_endpoint"] = "https://" + hosts[1]
	}
	for k, v := range config {
		cfg[k] = v
	}
	f.cfg = cfg
	var created struct {
		ID string `json:"id"`
	}
	f.call(http.MethodPost, "/api/v1/connectors/targets", map[string]any{"name": "edge-vip", "connector": "f5", "config": cfg, "enabled": true}, http.StatusCreated, &created)
	f.target = created.ID
	target, err := h.store.GetDeploymentTarget(ctx, h.tenant, f.target)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, string(store.OwnerTeam), "Edge Team", "edge@example.test")
	if err != nil {
		t.Fatal(err)
	}
	ident, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "edge.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	f.id = ident.ID
	if _, err := h.srv.orch.BindIdentityDeploymentTarget(ctx, h.tenant, ident.ID, target); err != nil {
		t.Fatal(err)
	}
	f.transition("issued")
	f.work()
	return f
}

func (f *f5Lab) call(method, path string, body any, want int, out any) string {
	f.t.Helper()
	code, raw := secretsReq(f.t, f.h.servedHarness, method, path, f.token, body)
	if code != want {
		f.t.Fatalf("%s %s = %d %s, want %d", method, path, code, raw, want)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			f.t.Fatal(err)
		}
	}
	return string(raw)
}

func (f *f5Lab) transition(to string) {
	f.t.Helper()
	f.call(http.MethodPost, "/api/v1/identities/"+f.id+"/transitions", map[string]any{"to": to, "reason": "certificate work"}, http.StatusOK, nil)
}

// work drains the outbox and lets the relay take every job that is waiting.
func (f *f5Lab) work() {
	f.t.Helper()
	for range 6 {
		if err := f.h.srv.Drain(f.t.Context()); err != nil {
			f.t.Fatal(err)
		}
		channel := &servedHostRelayChannel{client: f.h.client, identity: f.h.identity}
		n, err := relay.RunOnce(context.Background(), channel, f.client, 1, 120)
		if err != nil {
			f.t.Fatal(err)
		}
		if n == 0 && channel.lastOutcome == "" {
			return
		}
	}
}

func (f *f5Lab) bound(host string) f5test.Chain {
	chain, _ := f.devices[host].Profile(f5Profile)
	return chain
}

// refused renews and requires that no device changed, and that the delivery
// and the identity say why.
func (f *f5Lab) refused(act func(), want ...string) {
	f.t.Helper()
	before := map[string][]f5test.Chain{}
	changes := map[string]int{}
	for host, device := range f.devices {
		before[host], changes[host] = device.Chains(f5Profile), len(device.Changes())
	}
	act()
	f.work()
	for host, device := range f.devices {
		if after := device.Chains(f5Profile); !slices.Equal(after, before[host]) {
			f.t.Fatalf("%s: the profile changed from %+v to %+v", host, before[host], after)
		}
		if made := device.Changes()[changes[host]:]; len(made) != 0 {
			f.t.Fatalf("%s: changed the device although the key may not be replaced: %v", host, made)
		}
	}
	deliveries := f.call(http.MethodGet, "/api/v1/connectors/deliveries?limit=100", nil, http.StatusOK, nil)
	for _, text := range append([]string{"the key in use may not be replaced by a software key", "Nothing was changed"}, want...) {
		if !strings.Contains(deliveries, text) {
			f.t.Fatalf("no delivery record says %q: %s", text, deliveries)
		}
	}
}

// A renewal never replaces a key that the device holds in hardware, whichever
// path would bind the new one.
func TestServedF5RenewalNeverReplacesAKeyInHardware(t *testing.T) {
	renew := func(f *f5Lab) func() { return func() { f.transition("renewing") } }
	for _, held := range []struct{ name, word, partition, said string }{
		{"FIPS card", "fips", "", "FIPS card"},
		{"network HSM", "nethsm", "partition_1", "network HSM"},
	} {
		t.Run(held.name, func(t *testing.T) {
			f := newF5Lab(t, nil, f5Active)
			f.devices[f5Active].SetKeyStorage(f.bound(f5Active).Key, held.word, held.partition)
			f.refused(renew(f), held.said)

			// The destination shows what was read, the renewal preview and the
			// plan say that it is held, and no further certificate is ordered.
			shown := f.call(http.MethodGet, "/api/v1/connectors/targets/"+f.target, nil, http.StatusOK, nil)
			if !strings.Contains(shown, `"storage":"hardware"`) || !strings.Contains(shown, `"said":"`+held.word+`"`) {
				t.Fatalf("destination = %s", shown)
			}
			identity := f.call(http.MethodGet, "/api/v1/identities/"+f.id, nil, http.StatusOK, nil)
			if !strings.Contains(identity, `"renewal_blocked":"the destination edge-vip takes no software key.`) {
				t.Fatalf("identity = %s", identity)
			}
			certificates := f.certificates()
			if _, err := f.h.srv.runLifecycleOnceAt(t.Context(), f.due()); err != nil {
				t.Fatal(err)
			}
			f.work()
			if got := f.certificates(); got != certificates {
				t.Fatalf("a held renewal ordered %d more certificates", got-certificates)
			}

			// The device's test says the same, and once the key is a software
			// key again the renewal goes on.
			f.call(http.MethodPost, "/api/v1/connectors/targets/"+f.target+"/test", nil, http.StatusAccepted, nil)
			f.work()
			deliveries := f.call(http.MethodGet, "/api/v1/connectors/deliveries?limit=100", nil, http.StatusOK, nil)
			if !strings.Contains(deliveries, "dry_run_blocked") || !strings.Contains(deliveries, "key-storage:") {
				t.Fatalf("the test did not report the key: %s", deliveries)
			}
			f.devices[f5Active].SetKeyStorage(f.bound(f5Active).Key, "normal", "")
			f.call(http.MethodPost, "/api/v1/connectors/targets/"+f.target+"/test", nil, http.StatusAccepted, nil)
			f.work()
			old := f.bound(f5Active)
			f.transition("renewing")
			f.work()
			if now := f.bound(f5Active); now.Cert == old.Cert {
				t.Fatalf("the renewal did not go on after the key became a software key: %+v", now)
			}
		})
	}

	t.Run("key made on the device", func(t *testing.T) {
		f := newF5Lab(t, map[string]any{"key_generation": "appliance"}, f5Active)
		if !f.devices[f5Active].DeviceKey(f.bound(f5Active).Key) {
			t.Fatalf("the first certificate did not use a key made on the device: %+v", f.bound(f5Active))
		}
		f.devices[f5Active].SetKeyStorage(f.bound(f5Active).Key, "fips", "")
		certificates := f.certificates()
		f.refused(renew(f), "FIPS card")
		if got := f.certificates(); got != certificates {
			t.Fatalf("a certificate was signed for a renewal that may not be installed: %d more", got-certificates)
		}
	})

	for name, hardware := range map[string]string{"pair, the active unit": f5Active, "pair, the standby unit": f5Standby} {
		t.Run(name, func(t *testing.T) {
			f := newF5Lab(t, nil, f5Active, f5Standby)
			f.devices[hardware].SetKeyStorage(f.bound(hardware).Key, "nethsm", "partition_1")
			f.refused(renew(f), "network HSM")
		})
	}

	t.Run("one slot of a dual profile", func(t *testing.T) {
		// The other slot's key is in hardware and stays: it does not stop this one.
		f := newSeededF5Lab(t, map[string]any{"cert_key_chain_name": "rsa"}, func(device *f5test.Server) {
			device.SeedSlot(f5Profile, "rsa", "site.crt", "site.key", "normal", "")
			device.SeedSlot(f5Profile, "ecdsa", "ecdsa.crt", "ecdsa.key", "fips", "")
		}, f5Active)
		old := f.bound(f5Active)
		f.transition("renewing")
		f.work()
		chains := f.devices[f5Active].Chains(f5Profile)
		if len(chains) != 2 || chains[0].Key == old.Key || chains[1].Key != "ecdsa.key" {
			t.Fatalf("the software slot did not renew beside the hardware slot: %+v", chains)
		}
		f.devices[f5Active].SetKeyStorage(chains[0].Key, "fips", "")
		f.refused(renew(f), "FIPS card", "(slot rsa)")
	})

	t.Run("retry after an interruption", func(t *testing.T) {
		f := newF5Lab(t, nil, f5Active)
		f.devices[f5Active].FailNext(http.MethodPatch, "/mgmt/tm/ltm/profile/client-ssl/")
		f.transition("renewing")
		f.work()
		f.devices[f5Active].SetKeyStorage(f.bound(f5Active).Key, "fips", "")
		f.refused(func() { f.retryNow() }, "FIPS card")
	})

	t.Run("rollback", func(t *testing.T) {
		f := newF5Lab(t, nil, f5Active)
		f.transition("renewing")
		f.work()
		f.devices[f5Active].SetKeyStorage(f.bound(f5Active).Key, "fips", "")
		f.refused(func() {
			f.call(http.MethodPost, "/api/v1/connectors/targets/"+f.target+"/rollback",
				map[string]any{"identity_id": f.id, "reason": "the new certificate broke a client"}, http.StatusOK, nil)
		}, "nothing was restored")
	})
}

func (f *f5Lab) certificates() int {
	f.t.Helper()
	var n int
	if err := f.h.store.SystemPool().QueryRow(f.t.Context(), `SELECT count(*) FROM certificates WHERE tenant_id = $1`, f.h.tenant).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// retryNow ends the wait before a failed job is offered again.
func (f *f5Lab) retryNow() {
	f.t.Helper()
	if _, err := f.h.store.SystemPool().Exec(f.t.Context(),
		`UPDATE outbox SET agent_next_attempt_at = now() - interval '1 second', next_attempt_at = now() - interval '1 second'
		  WHERE tenant_id = $1 AND destination = 'connector.deploy' AND status = 'pending'`, f.h.tenant); err != nil {
		f.t.Fatal(err)
	}
}

// Where the device does not tell, an administrator may allow a software key for
// exactly this destination. It never counts for a key that is known to be in
// hardware, ends when the address changes, and can be withdrawn.
func TestServedF5SoftwareKeyPermission(t *testing.T) {
	f := newF5Lab(t, nil, f5Active)
	device := f.devices[f5Active]
	path := "/api/v1/connectors/targets/" + f.target + "/software-key-permission"
	reason := map[string]any{"reason": "the service account may not read key objects"}
	renew := func() { f.transition("renewing") }

	device.RefuseKeyReads(http.StatusForbidden)
	f.refused(renew, "the account may not read it")
	f.call(http.MethodPost, path, map[string]any{"reason": " "}, http.StatusBadRequest, nil)
	f.call(http.MethodPost, path, reason, http.StatusOK, nil)
	shown := f.call(http.MethodGet, "/api/v1/connectors/targets/"+f.target, nil, http.StatusOK, nil)
	for _, want := range []string{`"why":"forbidden"`, `"allowed_by":"alex"`, `"allowed_at":`, `"reason":"the service account may not read key objects"`} {
		if !strings.Contains(shown, want) {
			t.Fatalf("destination does not show %s: %s", want, shown)
		}
	}
	old := f.bound(f5Active)
	f.transition("renewing")
	f.work()
	if f.bound(f5Active).Cert == old.Cert {
		t.Fatalf("the allowed renewal did not arrive: %+v", f.bound(f5Active))
	}
	deliveries := f.call(http.MethodGet, "/api/v1/connectors/deliveries?limit=100", nil, http.StatusOK, nil)
	if !strings.Contains(deliveries, "a software key is allowed here") {
		t.Fatalf("the delivery record does not name the permission: %s", deliveries)
	}

	// A key that is known to be in hardware is refused all the same.
	device.RefuseKeyReads(0)
	device.SetKeyStorage(f.bound(f5Active).Key, "fips", "")
	f.refused(renew, "FIPS card")
	f.call(http.MethodPost, path, reason, http.StatusConflict, nil)

	// Withdrawn, or given for another address, it counts no more.
	f.call(http.MethodDelete, path, nil, http.StatusOK, nil)
	if shown := f.call(http.MethodGet, "/api/v1/connectors/targets/"+f.target, nil, http.StatusOK, nil); strings.Contains(shown, "software_key_permission") {
		t.Fatalf("a withdrawn permission is still shown: %s", shown)
	}
	var target struct {
		Name      string         `json:"name"`
		Connector string         `json:"connector"`
		Config    map[string]any `json:"config"`
	}
	f.call(http.MethodPut, "/api/v1/connectors/targets/"+f.target, map[string]any{"name": "edge-vip", "connector": "f5", "enabled": true,
		"config": f.config(map[string]any{})}, http.StatusOK, nil)
	f.call(http.MethodPost, path, reason, http.StatusOK, &target)
	f.call(http.MethodPut, "/api/v1/connectors/targets/"+f.target, map[string]any{"name": "edge-vip", "connector": "f5", "enabled": true,
		"config": f.config(map[string]any{"cert_key_chain_name": f5Profile})}, http.StatusOK, nil)
	if shown := f.call(http.MethodGet, "/api/v1/connectors/targets/"+f.target, nil, http.StatusOK, nil); strings.Contains(shown, "software_key_permission") {
		t.Fatalf("the permission outlived a change of the slot: %s", shown)
	}
}

// Where a second person decides changes of security, one decides this.
func TestServedSoftwareKeyPermissionTakesASecondPerson(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) { d.RequireApproval, d.RequiredApprovals = true, 1 })
	registerServedTenant(t, h, "software key permission")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "alex", "*")
	second := seedScopedTokenSubject(t, h.store, h.tenant, "sam", "*")
	call := func(token, method, path, key string, body any, want int) string {
		t.Helper()
		code, raw := secretsReqKey(t, h, method, path, token, key, body)
		if code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, code, raw, want)
		}
		return string(raw)
	}
	var created struct {
		ID string `json:"id"`
	}
	raw := call(admin, http.MethodPost, "/api/v1/connectors/targets", "create", map[string]any{"name": "edge-vip", "connector": "f5", "enabled": true,
		"config": map[string]any{"endpoint": "https://f5.example.internal", "client_ssl_profile": f5Profile}}, http.StatusCreated)
	if err := json.Unmarshal([]byte(raw), &created); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/connectors/targets/" + created.ID + "/software-key-permission"
	reason := map[string]any{"reason": "this account may not read key objects"}
	parked := call(admin, http.MethodPost, path, "allow", reason, http.StatusForbidden)
	match := regexp.MustCompile(`request_id=([0-9a-f-]{36}) intent_digest=([0-9a-f:a-z0-9]+[0-9a-f])`).FindStringSubmatch(parked)
	if len(match) != 3 {
		t.Fatalf("no approval was asked for: %s", parked)
	}
	if shown := call(admin, http.MethodGet, "/api/v1/connectors/targets/"+created.ID, "", nil, http.StatusOK); strings.Contains(shown, "software_key_permission") {
		t.Fatalf("the permission stands before anybody approved it: %s", shown)
	}
	call(second, http.MethodPost, "/api/v1/approval-requests/"+match[1]+"/approvals", "approve", map[string]any{"reason": "checked on the device", "intent_digest": match[2]}, http.StatusOK)
	shown := call(admin, http.MethodPost, path, "allow-again", reason, http.StatusOK)
	if !strings.Contains(shown, `"allowed_by":"alex"`) || !strings.Contains(shown, `"approved_by":["sam"]`) {
		t.Fatalf("who and with whom is not recorded: %s", shown)
	}
}

// Where a relay takes destination tests, the device is read before a
// certificate is ordered, so that a change on the device since the last
// delivery orders none.
func TestServedF5IsReadBeforeACertificateIsOrdered(t *testing.T) {
	f := newF5Lab(t, nil, f5Active)
	old := f.bound(f5Active)
	due := f.due()
	sweep := func() int {
		t.Helper()
		n, err := f.h.srv.runLifecycleOnceAt(t.Context(), due)
		if err != nil {
			t.Fatal(err)
		}
		f.work()
		return n
	}
	// The key moved into the card after the last delivery: nothing on file says so.
	f.devices[f5Active].SetKeyStorage(old.Key, "fips", "")
	certificates := f.certificates()
	for range 3 {
		if n := sweep(); n != 0 {
			t.Fatalf("a renewal was queued for a destination that takes none: %d", n)
		}
	}
	if got := f.certificates(); got != certificates {
		t.Fatalf("%d certificates were ordered for a destination that takes none", got-certificates)
	}
	identity := f.call(http.MethodGet, "/api/v1/identities/"+f.id, nil, http.StatusOK, nil)
	if !strings.Contains(identity, `"renewal_blocked":"the destination edge-vip takes no software key.`) {
		t.Fatalf("identity = %s", identity)
	}
}

// due is a time at which the certificate that the profile serves is due.
func (f *f5Lab) due() time.Time {
	f.t.Helper()
	var notAfter time.Time
	if err := f.h.store.SystemPool().QueryRow(f.t.Context(), `SELECT max(not_after) FROM certificates WHERE tenant_id = $1`, f.h.tenant).Scan(&notAfter); err != nil {
		f.t.Fatal(err)
	}
	return notAfter.Add(-12 * time.Hour)
}
