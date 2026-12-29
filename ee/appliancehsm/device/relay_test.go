// SPDX-License-Identifier: LicenseRef-trstctl-EE

package device_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/ee/appliancehsm/device"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5/f5test"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
)

const (
	targetID = "0f3c9a71-2d4e-4b8a-9c1d-5e6f7a8b9c0d"
	profile  = "vip-ssl"
	secretID = "secret://connectors/f5"
)

// lab is one destination: a BIG-IP or a pair, and the control plane's half of a
// job: it signs one request for each job and keeps the job's reference.
type lab struct {
	t       *testing.T
	a, b    *f5test.Server
	hsm     *f5test.NetworkHSM
	ca      *crypto.LockedSigner
	caDER   []byte
	config  map[string]any
	plan    connector.HSMPlan
	client  *http.Client
	mu      sync.Mutex
	signed  map[int64][]byte
	refs    map[int64]string
	jobs    []relay.Job
	reports []report
}

type report struct {
	outcome, detail, fingerprint string
	record                       custody.Record
	hsm                          connector.HSMReport
}

type option func(*lab)

func newLab(t *testing.T, plan connector.HSMPlan, options ...option) *lab {
	t.Helper()
	relay.AttachApplianceHSM(device.Relay{})
	relay.SetConnectorsInProcess(true)
	ca, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.Destroy)
	caDER, err := crypto.SelfSignedCACert(ca, "Lab CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t, ca: ca, caDER: caDER, plan: plan, signed: map[int64][]byte{}, refs: map[int64]string{}, client: http.DefaultClient}
	l.a = f5test.New("admin", "lab-password", profile)
	t.Cleanup(l.a.Close)
	l.a.WithModel("BIG-IP i5800", "17.1.1")
	l.config = map[string]any{"endpoint": l.a.URL(), "username": "admin", "password_ref": secretID, "client_ssl_profile": profile,
		"configuration_save": "exclusive_device", "key_storage": plan.Storage}
	if plan.Storage == connector.KeyStorageOnboardHSM {
		l.a.WithFIPSCard(100)
	} else {
		vendor := map[string]string{"nshield": "thales", "luna": "safenet", "dpod": "safenet"}[plan.Vendor]
		if vendor == "" {
			vendor = "auto"
		}
		l.hsm = f5test.NewNetworkHSM(vendor, "part1", "part2")
		l.a.WithNetworkHSM(l.hsm)
	}
	l.a.SeedSlot(profile, "default", "old.crt", "old.key", "normal", "")
	for _, o := range options {
		o(l)
	}
	return l
}

// paired adds a second unit that holds the same profile.
func paired(autoSync, cardSynced bool) option {
	return func(l *lab) {
		l.b = f5test.New("admin", "lab-password", profile)
		l.t.Cleanup(l.b.Close)
		l.b.WithModel("BIG-IP i5800", "17.1.1")
		if l.plan.Storage == connector.KeyStorageOnboardHSM {
			l.b.WithFIPSCard(100)
		} else {
			l.b.WithNetworkHSM(l.hsm)
		}
		l.b.SeedSlot(profile, "default", "old.crt", "old.key", "normal", "")
		f5test.Pair(l.a, l.b, "dg-failover", autoSync, cardSynced)
		l.plan.DeviceGroup = "dg-failover"
		l.plan.DeviceCommands = true
		l.config["peer_endpoint"] = l.b.URL()
	}
}

func (l *lab) ClaimJobs(context.Context, []string, int, int) ([]relay.Job, error) {
	jobs := l.jobs
	l.jobs = nil
	return jobs, nil
}

func (l *lab) RedeemJobCredential(context.Context, int64, int) (map[string][]byte, error) {
	return map[string][]byte{secretID: []byte("lab-password")}, nil
}

func (l *lab) ReportJobResult(_ context.Context, _ int64, _ int, outcome, detail, _ string) (bool, error) {
	if outcome == "authorize_rollback" {
		return true, nil
	}
	detail, r := connector.SplitHSMReport(detail)
	out := report{outcome: outcome, detail: detail}
	if r != nil {
		out.hsm = *r
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reports = append(l.reports, out)
	return true, nil
}

func (l *lab) ReportJobResultWithCustody(ctx context.Context, id int64, attempt int, outcome, detail, evidence, fingerprint string, record custody.Record) (bool, error) {
	ok, err := l.ReportJobResult(ctx, id, attempt, outcome, detail, evidence)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reports[len(l.reports)-1].fingerprint, l.reports[len(l.reports)-1].record = fingerprint, record
	return ok, err
}

// SignJobCSR signs one request for each job, as the control plane does.
func (l *lab) SignJobCSR(_ context.Context, id int64, _ int, csrDER []byte) ([]byte, []byte, string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	certPEM, done := l.signed[id]
	if !done {
		leaf, err := crypto.SignLeafFromCSR(l.caDER, l.ca, csrDER, time.Hour)
		if err != nil {
			return nil, nil, "", err
		}
		certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})
		l.signed[id] = certPEM
	}
	return certPEM, nil, connector.CertificateFingerprint(certPEM), nil
}

func (l *lab) RecordJobApplianceReference(_ context.Context, id int64, _ int, reference string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refs[id] = reference
	return nil
}

func (l *lab) payload(plan *connector.HSMPlan, fields map[string]any) []byte {
	l.t.Helper()
	intent := map[string]any{"connector": "f5", "target": profile, "target_id": targetID, "identity_id": "identity-vip",
		"subject_common_name": "vip.example.test", "subject_dns_names": []string{"vip.example.test"},
		"target_config": l.config, "credential_refs": []string{secretID}, "needs_appliance_hsm": true}
	if plan != nil {
		intent["appliance_hsm"] = plan
	}
	for k, v := range fields {
		intent[k] = v
	}
	body, err := json.Marshal(intent)
	if err != nil {
		l.t.Fatal(err)
	}
	return body
}

func (l *lab) run(kind string, id int64, payload []byte) report {
	l.t.Helper()
	l.mu.Lock()
	l.jobs = []relay.Job{{JobID: id, Kind: kind, Attempt: 1, Payload: payload, ApplianceReference: l.refs[id]}}
	before := len(l.reports)
	l.mu.Unlock()
	if _, err := relay.RunOnce(context.Background(), l, l.client, 1, 60); err != nil {
		l.t.Fatal(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.reports) == before {
		return report{}
	}
	return l.reports[len(l.reports)-1]
}

func (l *lab) renew(id int64) report {
	l.t.Helper()
	return l.run(relay.KindEndpointRenew, id, l.payload(&l.plan, nil))
}

func object(id int64) string { return connector.ApplianceKeyObjectName(targetID, id) + ".key" }

// hsmKeys counts the keys in every HSM of the lab.
func (l *lab) hsmKeys() []int {
	if l.hsm != nil {
		return []int{len(l.hsm.Keys())}
	}
	counts := []int{len(l.a.CardKeys())}
	if l.b != nil {
		counts = append(counts, len(l.b.CardKeys()))
	}
	return counts
}

func (l *lab) wantKeys(what string, n int) {
	l.t.Helper()
	for _, got := range l.hsmKeys() {
		if got != n {
			l.t.Errorf("%s: keys in the HSM(s) = %v, want %d in each", what, l.hsmKeys(), n)
			return
		}
	}
}

func (l *lab) servers() []*f5test.Server {
	if l.b == nil {
		return []*f5test.Server{l.a}
	}
	return []*f5test.Server{l.a, l.b}
}

func (l *lab) wantServes(what, key string) {
	l.t.Helper()
	for i, s := range l.servers() {
		if chain, _ := s.Profile(profile); chain.Key != key {
			l.t.Errorf("%s: unit %d serves key %q, want %q", what, i, chain.Key, key)
		}
	}
}

// combinations are every kind of destination that the table offers.
func combinations() map[string]func(t *testing.T) *lab {
	onboard := connector.HSMPlan{Storage: connector.KeyStorageOnboardHSM, Key: "rsa-2048"}
	network := func(vendor, partition, key string) connector.HSMPlan {
		return connector.HSMPlan{Storage: connector.KeyStorageNetworkHSM, Vendor: vendor, Partition: partition, Key: key, DeviceCommands: partition != ""}
	}
	out := map[string]func(t *testing.T) *lab{
		"onboard, single, no commands":  func(t *testing.T) *lab { return newLab(t, onboard) },
		"onboard, pair, manual sync":    func(t *testing.T) *lab { return newLab(t, onboard, paired(false, true)) },
		"onboard, pair, automatic sync": func(t *testing.T) *lab { return newLab(t, onboard, paired(true, true)) },
		"nshield, single, partition":    func(t *testing.T) *lab { return newLab(t, network("nshield", "part1", "rsa-2048")) },
		"nshield, pair":                 func(t *testing.T) *lab { return newLab(t, network("nshield", "", "rsa-2048"), paired(false, false)) },
	}
	for _, vendor := range []string{"luna", "dpod", "cloudhsm", "smartkey", "azure", "atos", "ibm"} {
		key := "ecdsa-p256"
		if vendor == "dpod" {
			key = "rsa-2048"
		}
		out[vendor+", single, no commands"] = func(t *testing.T) *lab { return newLab(t, network(vendor, "", key)) }
	}
	return out
}

func TestEveryOfferedCombinationRenewsWithAKeyMadeInTheHSM(t *testing.T) {
	for name, build := range combinations() {
		t.Run(name, func(t *testing.T) {
			l := build(t)
			got := l.renew(7)
			if got.outcome != "executed" {
				t.Fatalf("renewal = %+v", got)
			}
			l.wantServes(name, object(7))
			l.wantKeys(name, 1)
			if !got.hsm.Bound || got.hsm.Made == nil || got.hsm.Previous == nil || got.hsm.Previous.Key != "old.key" {
				t.Errorf("report = %+v", got.hsm)
			}
			if got.record.Exportable != custody.NonExportable || got.record.Origin != custody.OriginAppliance {
				t.Errorf("custody = %+v", got.record)
			}
			if !l.plan.DeviceCommands && len(l.a.Commands()) != 0 {
				t.Errorf("commands ran without consent: %v", l.a.Commands())
			}
			for _, s := range l.servers() {
				if left := s.Left(); len(left) != 0 {
					t.Errorf("files left in the download folder: %d", len(left))
				}
			}
		})
	}
}

// changes counts what a job changed on the devices.
func (l *lab) changedProfiles() int {
	n := 0
	for _, s := range l.servers() {
		for _, c := range s.Changes() {
			if strings.HasPrefix(c, "PATCH ") {
				n++
			}
		}
	}
	return n
}

func TestWhatStopsBeforeTheProfileChangesLeavesNothingBehind(t *testing.T) {
	onboard := connector.HSMPlan{Storage: connector.KeyStorageOnboardHSM, Key: "rsa-2048"}
	net := connector.HSMPlan{Storage: connector.KeyStorageNetworkHSM, Vendor: "nshield", Key: "rsa-2048"}
	for name, c := range map[string]struct {
		plan   connector.HSMPlan
		opts   []option
		break_ func(l *lab)
		says   string
	}{
		"full card":              {onboard, nil, func(l *lab) { l.a.WithFIPSCard(0) }, "did not make the key"},
		"create fails":           {net, nil, func(l *lab) { l.a.FailCreate(true) }, "did not make the key"},
		"network HSM away":       {net, nil, func(l *lab) { l.hsm.Down(true) }, "did not make the key"},
		"network HSM full":       {net, nil, func(l *lab) { l.hsm.Full() }, "did not make the key"},
		"made outside the HSM":   {onboard, nil, func(l *lab) { l.a.MakeKeysOutsideHSM() }, "not in the HSM"},
		"no card":                {onboard, []option{func(l *lab) {}}, func(l *lab) { l.a.WithNetworkHSM(f5test.NewNetworkHSM("thales")) }, "network HSM"},
		"other vendor":           {connector.HSMPlan{Storage: connector.KeyStorageNetworkHSM, Vendor: "luna", Key: "rsa-2048"}, nil, func(l *lab) { l.a.WithNetworkHSM(f5test.NewNetworkHSM("thales")) }, "vendor"},
		"no such partition":      {connector.HSMPlan{Storage: connector.KeyStorageNetworkHSM, Vendor: "nshield", Partition: "absent", Key: "rsa-2048", DeviceCommands: true}, nil, nil, "no network HSM partition"},
		"account without shell":  {connector.HSMPlan{Storage: connector.KeyStorageNetworkHSM, Vendor: "nshield", Partition: "part1", Key: "rsa-2048", DeviceCommands: true}, nil, func(l *lab) { l.a.DenyBash() }, "advanced shell"},
		"pair, others waiting":   {onboard, []option{paired(false, true)}, func(l *lab) { l.a.OtherChange() }, "waiting to be synchronized"},
		"pair, cards not synced": {onboard, []option{paired(false, false)}, nil, "does not hold the key"},
		"pair, not offered":      {connector.HSMPlan{Storage: connector.KeyStorageNetworkHSM, Vendor: "luna", Key: "rsa-2048"}, []option{paired(false, false)}, nil, "pair is refused"},
		"key type not offered":   {connector.HSMPlan{Storage: connector.KeyStorageNetworkHSM, Vendor: "nshield", Key: "ecdsa-p256"}, nil, nil, "ECDSA is refused"},
		"size not on the model":  {connector.HSMPlan{Storage: connector.KeyStorageOnboardHSM, Key: "rsa-4096"}, nil, nil, "not offered for the onboard card of this model"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, c.plan, c.opts...)
			if c.break_ != nil {
				c.break_(l)
			}
			got := l.renew(9)
			if got.outcome != "failed" || !strings.Contains(got.detail+got.hsm.Refusal, c.says) {
				t.Fatalf("renewal = %s %q, want a refusal that says %q", got.outcome, got.detail, c.says)
			}
			l.wantServes(name, "old.key")
			if n := l.changedProfiles(); n != 0 {
				t.Errorf("%d profile changes", n)
			}
			// The keys of a network HSM stay there; none may have been made.
			if l.a.InstalledKey(object(9)) {
				t.Errorf("the key object of the stopped job is still there")
			}
			for _, s := range l.servers() {
				if got := s.CardKeys(); len(got) != 0 {
					t.Errorf("keys left in a card: %v", got)
				}
			}
		})
	}
}

func TestAnAnswerThatGetsLostIsFoundOutByReading(t *testing.T) {
	l := newLab(t, connector.HSMPlan{Storage: connector.KeyStorageOnboardHSM, Key: "rsa-2048"})
	l.a.LoseNextCreateAnswer()
	if got := l.renew(3); got.outcome != "executed" {
		t.Fatalf("renewal = %+v", got)
	}
	l.wantKeys("lost answer", 1)
	l.wantServes("lost answer", object(3))
}

func TestADestinationOfTheHSMTakesNoSoftwareKeyAndNoJobWithoutPlanOrCode(t *testing.T) {
	plan := connector.HSMPlan{Storage: connector.KeyStorageOnboardHSM, Key: "rsa-2048"}
	l := newLab(t, plan)
	unchanged := func(what string, got report, says string) {
		t.Helper()
		if got.outcome != "failed" || !strings.Contains(got.detail, says) {
			t.Errorf("%s = %s %q, want %q", what, got.outcome, got.detail, says)
		}
		if changes := l.a.Changes(); len(changes) != 0 {
			t.Errorf("%s changed the device: %v", what, changes)
		}
	}
	unchanged("renewal without a plan", l.run(relay.KindEndpointRenew, 1, l.payload(nil, nil)), "Enterprise license")
	relay.AttachApplianceHSM(nil)
	unchanged("renewal without the code", l.renew(2), "Enterprise build")
	relay.AttachApplianceHSM(device.Relay{})
}

// cut answers the first n requests and then none, as for an agent that stops.
type cut struct {
	mu   sync.Mutex
	left int
	used int
}

func (c *cut) RoundTrip(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.left == 0 {
		return nil, errors.New("the agent stopped")
	}
	c.left--
	c.used++
	return http.DefaultTransport.RoundTrip(r)
}

// syncByHand is the administrator synchronizing the group from a unit.
func syncByHand(t *testing.T, s *f5test.Server) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, s.URL()+"/mgmt/tm/cm", strings.NewReader(`{"command":"run","utilCmdArgs":"config-sync to-group dg-failover"}`))
	req.SetBasicAuth("admin", "lab-password")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sync: %v", err)
	}
	_ = resp.Body.Close()
}

func TestAnAgentThatStopsAfterAnyCallIsFollowedByAnotherAttempt(t *testing.T) {
	for name, build := range combinations() {
		if strings.Contains(name, "no commands") && !strings.HasPrefix(name, "onboard") && !strings.HasPrefix(name, "luna") {
			continue // these differ only in the vendor's name
		}
		t.Run(name, func(t *testing.T) {
			whole := build(t)
			count := &cut{left: 10000}
			whole.client = &http.Client{Transport: count}
			if got := whole.renew(5); got.outcome != "executed" {
				t.Fatalf("renewal = %+v", got)
			}
			waited := 0
			for n := 0; n < count.used; n++ {
				l := build(t)
				l.client = &http.Client{Transport: &cut{left: n}}
				l.renew(5)
				l.client = http.DefaultClient
				got := l.renew(5)
				if got.outcome != "executed" && l.b != nil && strings.Contains(got.hsm.Refusal+got.detail, "waiting to be synchronized") {
					waited++
					syncByHand(t, l.a)
					got = l.renew(5)
				}
				if got.outcome != "executed" {
					t.Fatalf("after %d calls: second attempt = %s %q %q", n, got.outcome, got.detail, got.hsm.Refusal)
				}
				l.wantServes(fmt.Sprintf("after %d calls", n), object(5))
				l.wantKeys(fmt.Sprintf("after %d calls", n), 1)
				if keys := l.a.KeyObjects(); !slices.Equal(keys, []string{"old.key", object(5)}) {
					t.Fatalf("after %d calls: key objects %v", n, keys)
				}
			}
			t.Logf("%s: %d points of interruption, %d needed the administrator to synchronize", name, count.used, waited)
		})
	}
}

func TestAFailoverAtAnyStepEndsWithBothUnitsServingAKeyThatTheyCanUse(t *testing.T) {
	for name, build := range combinations() {
		if !strings.Contains(name, "pair") {
			continue
		}
		t.Run(name, func(t *testing.T) {
			whole := build(t)
			calls := 0
			var mu sync.Mutex
			for _, s := range whole.servers() {
				s.OnRequest(func(string, string, string) { mu.Lock(); calls++; mu.Unlock() })
			}
			if got := whole.renew(5); got.outcome != "executed" {
				t.Fatalf("renewal = %+v", got)
			}
			done, stopped := 0, 0
			for n := 0; n < calls; n++ {
				l := build(t)
				seen := 0
				for _, s := range l.servers() {
					s.OnRequest(func(string, string, string) {
						mu.Lock()
						defer mu.Unlock()
						if seen == n {
							f5test.Failover(l.a, l.b)
						}
						seen++
					})
				}
				got := l.renew(5)
				if got.outcome == "executed" {
					done++
					l.wantServes(fmt.Sprintf("failover before call %d", n), object(5))
					l.wantKeys("failover", 1)
					continue
				}
				stopped++
				// A job that stops leaves the profile serving a key that both units
				// can use: the old one, or the new one on the unit that was changed.
				for _, s := range l.servers() {
					if chain, _ := s.Profile(profile); chain.Key != "old.key" && !slices.Contains(s.CardKeys(), chain.Key) && l.hsm == nil {
						t.Errorf("failover before call %d: a unit serves %s without the key in its card", n, chain.Key)
					}
				}
			}
			t.Logf("%s: failover before each of %d calls: %d finished, %d stopped", name, calls, done, stopped)
		})
	}
}

func TestADualProfileKeepsItsOtherSlot(t *testing.T) {
	l := newLab(t, connector.HSMPlan{Storage: connector.KeyStorageOnboardHSM, Key: "ecdsa-p256"}, paired(true, true))
	for _, s := range l.servers() {
		s.SeedSlot(profile, "ec", "ec.crt", "ec.key", "normal", "")
		s.SetKeyType("ec.key", "ec-private")
	}
	l.config["cert_key_chain_name"] = "default"
	got := l.renew(11)
	if got.outcome != "failed" || !strings.Contains(got.hsm.Refusal, "two certificates of one kind") {
		t.Fatalf("an ECDSA key for the RSA slot = %s %q", got.outcome, got.hsm.Refusal)
	}
	l.plan.Key = "rsa-2048"
	if got := l.renew(12); got.outcome != "executed" {
		t.Fatalf("renewal = %+v", got)
	}
	for _, s := range l.servers() {
		chains := s.Chains(profile)
		if len(chains) != 2 || chains[0].Key != object(12) || chains[1].Key != "ec.key" {
			t.Errorf("slots = %+v", chains)
		}
	}
	// With both slots in the HSM each is still a renewal of its own.
	l.plan.Key, l.config["cert_key_chain_name"] = "ecdsa-p256", "ec"
	if got := l.renew(13); got.outcome != "executed" {
		t.Fatalf("renewal of the ECDSA slot = %+v", got)
	}
	l.plan.Key, l.config["cert_key_chain_name"] = "rsa-2048", "default"
	if got := l.renew(14); got.outcome != "executed" {
		t.Fatalf("second renewal of the RSA slot = %+v", got)
	}
	for _, s := range l.servers() {
		chains := s.Chains(profile)
		if len(chains) != 2 || chains[0].Key != object(14) || chains[1].Key != object(13) {
			t.Errorf("slots = %+v", chains)
		}
	}
	l.wantKeys("dual profile: two replaced or serving RSA keys and one ECDSA key", 3)
}

func TestTwoRenewalsOfOneDeviceAtOnceBothEndWithTheirOwnKey(t *testing.T) {
	l := newLab(t, connector.HSMPlan{Storage: connector.KeyStorageOnboardHSM, Key: "rsa-2048"}, paired(false, true))
	for _, s := range l.servers() {
		s.SeedSlot(profile, "second", "second.crt", "second.key", "normal", "")
	}
	l.config["cert_key_chain_name"] = "default"
	first := l.payload(&l.plan, nil)
	l.config["cert_key_chain_name"] = "second"
	second := l.payload(&l.plan, nil)
	other := &lab{t: t, a: l.a, b: l.b, ca: l.ca, caDER: l.caDER, plan: l.plan, client: l.client,
		signed: map[int64][]byte{}, refs: map[int64]string{}}
	var wg sync.WaitGroup
	results := make([]report, 2)
	wg.Add(2)
	go func() { defer wg.Done(); results[0] = l.run(relay.KindEndpointRenew, 21, first) }()
	go func() { defer wg.Done(); results[1] = other.run(relay.KindEndpointRenew, 22, second) }()
	wg.Wait()
	for i, r := range results {
		if r.outcome != "executed" {
			t.Fatalf("renewal %d = %s %q %q", i, r.outcome, r.detail, r.hsm.Refusal)
		}
	}
	for _, s := range l.servers() {
		chains := s.Chains(profile)
		if len(chains) != 2 || chains[0].Key != object(21) || chains[1].Key != object(22) {
			t.Errorf("slots = %+v", chains)
		}
	}
	l.wantKeys("two renewals", 2)
}

func (l *lab) rollback(id int64, back *connector.HSMObjects, fingerprint string) report {
	l.t.Helper()
	plan := l.plan
	plan.Rollback = back
	return l.run(relay.KindConnectorRollback, id, l.payload(&plan, map[string]any{"predecessor_fingerprint": fingerprint}))
}

func (l *lab) remove(id int64, keys ...connector.HSMObjects) report {
	l.t.Helper()
	plan := l.plan
	plan.Remove = keys
	return l.run(connector.ApplianceHSMRemoveKind, id, l.payload(&plan, nil))
}

func objectsOf(r report, id int64) connector.HSMObjects {
	base := connector.DeployedObjectName(profile, r.fingerprint)
	out := *r.hsm.Made
	out.Cert = base + ".crt"
	return out
}

func TestRollbackBindsTheEarlierKeyAndRemovalTakesOnlyWhatTrstctlMadeAndNothingUses(t *testing.T) {
	for _, name := range []string{"onboard, single, no commands", "onboard, pair, manual sync", "nshield, pair", "luna, single, no commands"} {
		t.Run(name, func(t *testing.T) {
			l := combinations()[name](t)
			one, two := l.renew(31), report{}
			// The software key of the first state is never put back.
			if got := l.rollback(33, one.hsm.Previous, "aaaa"); got.outcome != "failed" || !strings.Contains(got.detail, "not in an HSM") {
				t.Fatalf("rollback to a software key = %s %q", got.outcome, got.detail)
			}
			if two = l.renew(32); two.outcome != "executed" {
				t.Fatalf("second renewal = %+v", two)
			}
			first, second := objectsOf(one, 31), objectsOf(two, 32)
			l.wantKeys("before removal", 2)
			if got := l.remove(40, second); got.outcome != "executed" || len(got.hsm.Kept) != 1 || !strings.Contains(got.hsm.Kept[0].Why, "still named") {
				t.Fatalf("removal of the key in service = %s %+v", got.outcome, got.hsm)
			}
			got := l.rollback(34, &first, one.fingerprint)
			if got.outcome != "executed" || got.hsm.Restored == nil {
				t.Fatalf("rollback = %s %q %+v", got.outcome, got.detail, got.hsm)
			}
			l.wantServes("after rollback", object(31))
			l.wantKeys("after rollback", 2)

			l.a.UseKeyInMonitor("check-https", object(32))
			if got := l.remove(41, second); len(got.hsm.Kept) != 1 || !strings.Contains(got.hsm.Kept[0].Why, "monitor") && !strings.Contains(got.hsm.Kept[0].Why, "https check-https") {
				t.Fatalf("removal of a key that a monitor names = %+v", got.hsm)
			}
			l.a.UseKeyInMonitor("check-https", "old.key")
			stranger := connector.HSMObjects{Key: "old.key", Cert: "old.crt"}
			if got := l.remove(42, stranger); len(got.hsm.Kept) != 1 || !strings.Contains(got.hsm.Kept[0].Why, "did not make") || !l.a.InstalledKey("old.key") {
				t.Fatalf("removal of a key that trstctl did not make = %+v", got.hsm)
			}
			got = l.remove(43, second)
			if got.outcome != "executed" || len(got.hsm.Kept) != 0 {
				t.Fatalf("removal = %s %q %+v", got.outcome, got.detail, got.hsm)
			}
			for _, s := range l.servers() {
				if s.InstalledKey(object(32)) || s.InstalledCert(second.Cert) {
					t.Errorf("the removed objects are still on a unit")
				}
			}
			if l.hsm != nil {
				if len(got.hsm.Remained) != 1 || len(l.hsm.Keys()) != 2 {
					t.Errorf("remained = %+v, keys in the network HSM %v", got.hsm.Remained, l.hsm.Keys())
				}
			} else {
				if len(got.hsm.Removed) != 1 {
					t.Errorf("removed = %+v", got.hsm)
				}
				l.wantKeys("after removal", 1)
			}
			if got := l.rollback(44, &second, two.fingerprint); got.outcome != "failed" || !strings.Contains(got.detail, "no longer on") {
				t.Errorf("rollback to a removed key = %s %q", got.outcome, got.detail)
			}
		})
	}
}

func TestThePreviewSaysWhatItWouldMakeAndChangesNothing(t *testing.T) {
	l := newLab(t, connector.HSMPlan{Storage: connector.KeyStorageOnboardHSM, Key: "rsa-2048"}, paired(false, true))
	got := l.run(relay.KindConnectorTest, 50, l.payload(&l.plan, nil))
	var plan relay.Plan
	if err := json.Unmarshal([]byte(got.detail), &plan); err != nil {
		t.Fatalf("plan: %v in %q", err, got.detail)
	}
	text := got.detail
	if !plan.Ready {
		t.Fatalf("not ready: %s", text)
	}
	for _, want := range []string{"BIG-IP i5800", "17.1.1", "active", "room for 100 more keys of 100", "bigip-b.example", "old.key, a software key", "a new rsa-2048 key"} {
		if !strings.Contains(text, want) {
			t.Errorf("preview does not say %q: %s", want, text)
		}
	}
	for _, s := range l.servers() {
		for _, c := range s.Changes() {
			if c != "POST /mgmt/tm/util/bash" {
				t.Errorf("the preview changed %s", c)
			}
		}
	}
}

// A removal deletes a certificate only under a name that trstctl gives at the
// destination; whatever else a plan names stays on the device.
func TestRemovalDeletesOnlyCertificatesThatTrstctlNamed(t *testing.T) {
	l := newLab(t, connector.HSMPlan{Storage: connector.KeyStorageOnboardHSM, Key: "rsa-2048"})
	one := l.renew(31)
	if two := l.renew(32); one.outcome != "executed" || two.outcome != "executed" {
		t.Fatalf("renewals = %s, %s", one.outcome, two.outcome)
	}
	stranger := objectsOf(one, 31)
	stranger.Cert, stranger.Chain = "payroll-wildcard.crt", profile+"-wildcard.crt"
	for _, name := range []string{stranger.Cert, stranger.Chain} {
		l.a.SeedSlot("spare", name, name, "spare.key", "normal", "")
	}
	l.a.BindProfile("spare", "another.crt")
	if got := l.remove(40, stranger); got.outcome != "executed" {
		t.Fatalf("removal = %s %q %+v", got.outcome, got.detail, got.hsm)
	}
	for _, name := range []string{stranger.Cert, stranger.Chain} {
		if !l.a.InstalledCert(name) {
			t.Errorf("the relay deleted %s, which trstctl never installed", name)
		}
	}
	if l.a.InstalledKey(object(31)) {
		t.Errorf("the key whose overlap ended is still there")
	}
}
