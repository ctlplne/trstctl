// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto/infratest"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/pluginhost"
)

const (
	siteName = "web.example.test"
	siteRule = "inbound-web"
)

var siteRulePath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='" + siteRule + "']"

// site is a web server behind a stand-in firewall that inspects it.
type site struct {
	t           *testing.T
	fw          *paloaltotest.Server
	server      *infratest.EchoServer
	stopTraffic func()
	address     string // where the clients connect: through the firewall
	current     *orderedrollout.Certificate
	key         []byte
	config      []byte
	runs        int
	retry       time.Duration // before a failed push is tried again
}

func certificate(chain []byte) *orderedrollout.Certificate {
	return &orderedrollout.Certificate{Fingerprint: connector.CertificateFingerprint(chain), ChainPEM: chain}
}

func newSite(t *testing.T, options paloaltotest.Options) *site {
	t.Helper()
	s := &site{t: t, fw: paloaltotest.NewWith(testAPIKey, options)}
	noKeyReads(t, s.fw)
	t.Cleanup(s.fw.Close)
	chain, key := serverCertificate(siteName)
	s.current, s.key = certificate(chain), key
	var err error
	if s.server, err = infratest.StartEchoServer("127.0.0.1:0", chain, key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.server.Close)
	// What the administrator set up by hand: the certificate and the rule.
	if err := deploy(t, s.fw, testAPIKey, connector.NewDeployment("by-hand", chain, key)); err != nil {
		t.Fatal(err)
	}
	if err := s.fw.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: siteRule, Destination: []string{"203.0.113.10"},
		Certificates: []string{"by-hand"}, LogSuccess: true}); err != nil {
		t.Fatal(err)
	}
	proxy, address, err := s.fw.StartTraffic("127.0.0.1:0", s.server.Addr(), "vsys1", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	s.stopTraffic = sync.OnceFunc(proxy.Close)
	t.Cleanup(s.stopTraffic)
	s.address = address
	s.config, err = json.Marshal(map[string]string{"endpoint": s.fw.URL(), "api_key_ref": "secret://connectors/fw",
		"commit_admin": paloaltotest.Administrator, "inspection_rule": siteRule})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// run is one call of one phase, through the sandbox that an agent gives it.
type destinationRun struct {
	d       *paloalto.Inspection
	request orderedrollout.Request
	answer  orderedrollout.Answer
}

func (r *destinationRun) Name() string                   { return "paloalto" }
func (r *destinationRun) Capabilities() pluginhost.Grant { return r.d.Capabilities() }
func (r *destinationRun) Deploy(ctx context.Context, sb connector.Sandbox, _ connector.Deployment) error {
	answer, err := r.d.Run(ctx, sb, r.request)
	r.answer = answer
	return err
}

func (s *site) ask(request orderedrollout.Request) orderedrollout.Unit {
	s.t.Helper()
	request.Config, request.Units = s.config, []string{"007000000000001"}
	answer := s.run(request, 0)
	if len(answer.Units) != 1 {
		s.t.Fatalf("%s: answer %+v", request.Phase, answer)
	}
	return answer.Units[0]
}

// run does one call of one phase.
func (s *site) run(request orderedrollout.Request, retry time.Duration) orderedrollout.Answer {
	s.t.Helper()
	d, closeDestination, err := paloalto.OpenInspection(request.Config, testAPIKey)
	if err != nil {
		s.t.Fatal(err)
	}
	defer closeDestination()
	d.Wait, d.RetryPush = 50*time.Millisecond, retry
	// A request that names no unit here stands for a destination's first check.
	request.AllUnits = len(request.Units) == 0
	run := &destinationRun{d: d, request: request}
	if _, err := connector.Run(context.Background(), run, connector.NewHTTPOps(s.fw.Client()), connector.Deployment{}); err != nil {
		s.t.Fatalf("%s: %v", request.Phase, err)
	}
	return run.answer
}

func (s *site) want(request orderedrollout.Request, state orderedrollout.UnitState) orderedrollout.Unit {
	s.t.Helper()
	unit := s.ask(request)
	if unit.State != state {
		s.t.Fatalf("%s: state %s, want %s (%s %s)", request.Phase, unit.State, state, unit.Why, unit.Next)
	}
	return unit
}

// renewal is the request of a new run.
type renewal struct {
	old, new *orderedrollout.Certificate
	key      []byte
	run      string
}

func (s *site) next() renewal {
	s.runs++
	chain, key := serverCertificate(siteName)
	return renewal{old: s.current, new: certificate(chain), key: key, run: "run-" + "abcdefghijklmnopqrstuvwxyz"[s.runs:s.runs+1]}
}

func (r renewal) request(phase orderedrollout.Phase) orderedrollout.Request {
	request := orderedrollout.Request{RolloutID: "rollout-1", RunID: r.run, Phase: phase, TargetID: "target-1", New: r.new, Old: r.old}
	if phase == orderedrollout.PhaseAdd {
		request.Key = append([]byte(nil), r.key...)
	}
	return request
}

// connect is a client that goes through the firewall.
func (s *site) connect() (fingerprint, from string, err error) {
	return infratest.EchoThrough(s.address, siteName, issuer.RootPEM)
}

func (s *site) probe(r renewal) orderedrollout.Request {
	s.t.Helper()
	seen, from, err := s.connect()
	if err != nil {
		s.t.Fatalf("connect through the firewall: %v", err)
	}
	request := r.request(orderedrollout.PhaseObserve)
	request.Probes = []orderedrollout.Probe{{From: "agent", FromAddress: from, To: s.address, ServerName: siteName, Fingerprint: seen, At: time.Now()}}
	return request
}

func (s *site) switchServer(r renewal) {
	s.t.Helper()
	if err := s.server.SetCertificate(r.new.ChainPEM, r.key); err != nil {
		s.t.Fatal(err)
	}
}

// clients connects in a loop until stop, which returns how many connections
// worked and the failures.
func (s *site) clients() (stop func() (int, []error)) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []error
	count := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
			}
			_, _, err := s.connect()
			mu.Lock()
			if err != nil {
				failures = append(failures, err)
			} else {
				count++
			}
			mu.Unlock()
		}
	}()
	return func() (int, []error) {
		close(done)
		wg.Wait()
		return count, failures
	}
}

func (s *site) everySessionInspected() {
	s.t.Helper()
	logs := s.fw.Logs()
	if len(logs) == 0 {
		s.t.Fatal("the decryption log is empty")
	}
	for _, e := range logs {
		if e.Error != "" || e.Rule != siteRule {
			s.t.Fatalf("a session was not inspected: %+v", e)
		}
	}
}

func (s *site) renew(r renewal) {
	s.t.Helper()
	s.want(r.request(orderedrollout.PhaseCheck), orderedrollout.UnitDone)
	added := s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
	if len(added.Active) != 2 {
		s.t.Fatalf("after add the rule holds %d certificates", len(added.Active))
	}
	commits := s.fw.Commits()
	s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
	if s.fw.Commits() != commits {
		s.t.Fatal("asking for add again committed again")
	}
	s.switchServer(r)
	s.want(s.probe(r), orderedrollout.UnitDone)
	removed := s.want(r.request(orderedrollout.PhaseRemove), orderedrollout.UnitDone)
	if len(removed.Active) != 1 || removed.Active[0] != r.new.Fingerprint {
		s.t.Fatalf("after remove the rule holds %v, want %s", removed.Active, r.new.Fingerprint)
	}
	commits = s.fw.Commits()
	s.want(r.request(orderedrollout.PhaseRemove), orderedrollout.UnitDone)
	if s.fw.Commits() != commits {
		s.t.Fatal("asking for remove again committed again")
	}
	s.current, s.key = r.new, r.key
}

func TestInspectionRenewsThreeTimesWithoutAFailedConnection(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	stop := s.clients()
	for i := 0; i < 3; i++ {
		s.renew(s.next())
	}
	count, failures := stop()
	if len(failures) != 0 {
		t.Fatalf("%d of %d connections failed: %v", len(failures), count+len(failures), failures[0])
	}
	s.everySessionInspected()
	// The objects that trstctl made are gone again, but the one in use; what the
	// administrator made stays.
	if n := s.fw.ObjectCount(); n != 2 {
		t.Fatalf("certificate objects = %d, want the hand-made one and the one in use", n)
	}
	for _, admin := range s.fw.CommitAdmins() {
		if admin != paloaltotest.Administrator {
			t.Fatalf("a commit of %q", admin)
		}
	}
	t.Logf("%d connections", count)
}

// Installing on the server first is what breaks inspection: the stand-in shows it.
func TestAServerChangedByHandBeforeTheFirewallLosesItsSessions(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	r := s.next()
	s.switchServer(r)
	if _, _, err := s.connect(); err == nil {
		t.Fatal("a certificate that the rule does not hold was inspected")
	}
	// The client can receive the TLS alert before the firewall records
	// the failed handshake. Wait for that session to finish before reading.
	s.stopTraffic()
	logs := s.fw.Logs()
	if len(logs) != 1 || logs[0].Rule != siteRule || logs[0].Fingerprint != r.new.Fingerprint ||
		!strings.Contains(logs[0].Error, "mismatch") {
		t.Fatalf("log = %+v", logs)
	}
}

func TestInspectionFailedCommitTakesItsChangeBackAndCanBeRetried(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	r := s.next()
	s.fw.FailCommitJobs(1)
	stop := s.clients()
	unit := s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitFailed)
	if unit.Proof["job"] == "" || len(unit.Active) != 1 {
		t.Fatalf("unit = %+v", unit)
	}
	if s.fw.Candidate(siteRulePath) != s.fw.Active(siteRulePath) || s.fw.ObjectCount() != 1 {
		t.Fatalf("the failed step left a change behind: %d objects\n%s", s.fw.ObjectCount(), s.fw.Candidate(siteRulePath))
	}
	s.renew(r)
	if _, failures := stop(); len(failures) != 0 {
		t.Fatal(failures[0])
	}
	s.everySessionInspected()
}

// A call that ends while the commit runs, as when the relay stops, is picked up
// by the next one.
func TestInspectionWaitsForARunningCommit(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	r := s.next()
	s.fw.SetCommitTime(time.Second)
	unit := s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitWorking)
	s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitWorking)
	imports := len(s.fw.Imports())
	time.Sleep(1100 * time.Millisecond)
	s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
	if unit.Proof["job"] == "" || len(s.fw.Imports()) != imports || s.fw.Commits() != 2 {
		t.Fatalf("job %q, imports %d->%d, commits %d", unit.Proof["job"], imports, len(s.fw.Imports()), s.fw.Commits())
	}
}

// A call that stopped after the import, or after the write, goes on from there.
func TestInspectionGoesOnAfterAnInterruption(t *testing.T) {
	for _, stopAt := range []string{"after the import", "after the write"} {
		t.Run(stopAt, func(t *testing.T) {
			s := newSite(t, paloaltotest.Options{})
			r := s.next()
			name := connector.DeployedObjectName("trstctl", r.new.Fingerprint)
			if err := deploy(t, s.fw, testAPIKey, connector.NewDeployment(name, r.new.ChainPEM, r.key)); err != nil {
				t.Fatal(err)
			}
			if stopAt == "after the write" {
				if err := s.fw.Change(paloaltotest.Administrator, "set", siteRulePath+"/type/ssl-inbound-inspection/certificates",
					"<member>"+name+"</member>"); err != nil {
					t.Fatal(err)
				}
			}
			s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
			s.switchServer(r)
			s.want(s.probe(r), orderedrollout.UnitDone)
		})
	}
}

func TestInspectionLeavesOtherAdministratorsAlone(t *testing.T) {
	const other = "alex"
	for name, tc := range map[string]struct {
		disturb func(*site)
		clear   func(*site)
		state   orderedrollout.UnitState
	}{
		"holds a commit lock": {
			disturb: func(s *site) { s.fw.LockCommit(other, true) },
			clear:   func(s *site) { s.fw.LockCommit(other, false) },
			state:   orderedrollout.UnitWaiting,
		},
		"holds a configuration lock": {
			disturb: func(s *site) { s.fw.LockConfig(other, true) },
			clear:   func(s *site) { s.fw.LockConfig(other, false) },
			state:   orderedrollout.UnitWaiting,
		},
		"has an uncommitted change of the same rule": {
			disturb: func(s *site) {
				if err := s.fw.Change(other, "set", siteRulePath+"/destination", "<member>198.51.100.7</member>"); err != nil {
					s.t.Fatal(err)
				}
			},
			clear: func(s *site) {
				if err := s.fw.Commit(other); err != nil {
					s.t.Fatal(err)
				}
			},
			state: orderedrollout.UnitRefused,
		},
		"left a change of trstctl's account uncommitted": {
			disturb: func(s *site) {
				if err := s.fw.Change(paloaltotest.Administrator, "set", "/config/shared/address/entry[@name='x']", "<ip-netmask>192.0.2.1</ip-netmask>"); err != nil {
					s.t.Fatal(err)
				}
			},
			clear: func(s *site) {
				if err := s.fw.Commit(paloaltotest.Administrator); err != nil {
					s.t.Fatal(err)
				}
			},
			state: orderedrollout.UnitRefused,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(t, paloaltotest.Options{})
			s.fw.AddAdministrator(other, []byte("other-key"))
			r := s.next()
			tc.disturb(s)
			before := s.fw.Active(siteRulePath)
			commits, imports := s.fw.Commits(), len(s.fw.Imports())
			unit := s.want(r.request(orderedrollout.PhaseAdd), tc.state)
			if unit.Why == "" || unit.Next == "" {
				t.Fatalf("no sentences: %+v", unit)
			}
			if s.fw.Commits() != commits || len(s.fw.Imports()) != imports || s.fw.Active(siteRulePath) != before {
				t.Fatal("the firewall was changed")
			}
			tc.clear(s)
			s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
		})
	}
}

// Another administrator's uncommitted work elsewhere is neither committed nor a
// reason to stop.
func TestInspectionCommitsOnlyItsOwnChanges(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	s.fw.AddAdministrator("alex", []byte("other-key"))
	const object = "/config/shared/address/entry[@name='theirs']"
	if err := s.fw.Change("alex", "set", object, "<ip-netmask>192.0.2.9</ip-netmask>"); err != nil {
		t.Fatal(err)
	}
	s.renew(s.next())
	if s.fw.Active(object) != "" || s.fw.Candidate(object) == "" {
		t.Fatal("another administrator's change was committed or lost")
	}
}

func TestInspectionUndoFromAfterAddAndAfterSwitch(t *testing.T) {
	for _, switched := range []bool{false, true} {
		s := newSite(t, paloaltotest.Options{})
		r := s.next()
		stop := s.clients()
		s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
		if switched {
			s.switchServer(r)
			// The server goes back first, then the firewall.
			if err := s.server.SetCertificate(r.old.ChainPEM, s.key); err != nil {
				t.Fatal(err)
			}
		}
		unit := s.want(r.request(orderedrollout.PhaseUndo), orderedrollout.UnitDone)
		if len(unit.Active) != 1 || unit.Active[0] != r.old.Fingerprint || s.fw.ObjectCount() != 1 {
			t.Fatalf("after undo: %+v, %d objects", unit, s.fw.ObjectCount())
		}
		s.want(r.request(orderedrollout.PhaseUndo), orderedrollout.UnitDone)
		if _, failures := stop(); len(failures) != 0 {
			t.Fatal(failures[0])
		}
		s.everySessionInspected()
	}
}

func TestInspectionUndoTakesAnUncommittedHalfStepBack(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	r := s.next()
	name := connector.DeployedObjectName("trstctl", r.new.Fingerprint)
	if err := deploy(t, s.fw, testAPIKey, connector.NewDeployment(name, r.new.ChainPEM, r.key)); err != nil {
		t.Fatal(err)
	}
	if err := s.fw.Change(paloaltotest.Administrator, "set", siteRulePath+"/type/ssl-inbound-inspection/certificates",
		"<member>"+name+"</member>"); err != nil {
		t.Fatal(err)
	}
	s.want(r.request(orderedrollout.PhaseUndo), orderedrollout.UnitDone)
	if s.fw.Candidate(siteRulePath) != s.fw.Active(siteRulePath) || s.fw.ObjectCount() != 1 {
		t.Fatal("a half step stayed on the firewall")
	}
}

func TestInspectionRuleTakesTwelveCertificates(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	for i := 0; i < 11; i++ {
		name := "other-" + string(rune('a'+i))
		chain, key := serverCertificate(name + ".example.test")
		if err := deploy(t, s.fw, testAPIKey, connector.NewDeployment(name, chain, key)); err != nil {
			t.Fatal(err)
		}
		if err := s.fw.Change(paloaltotest.Administrator, "set", siteRulePath+"/type/ssl-inbound-inspection/certificates",
			"<member>"+name+"</member>"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.fw.Commit(paloaltotest.Administrator); err != nil {
		t.Fatal(err)
	}
	r := s.next()
	imports := len(s.fw.Imports())
	for _, phase := range []orderedrollout.Phase{orderedrollout.PhaseCheck, orderedrollout.PhaseAdd} {
		unit := s.want(r.request(phase), orderedrollout.UnitRefused)
		if !strings.Contains(unit.Why, "12") {
			t.Fatal(unit.Why)
		}
	}
	if len(s.fw.Imports()) != imports {
		t.Fatal("something was imported before the count")
	}
}

func TestInspectionBeforePANOS102NeedsAWindow(t *testing.T) {
	s := newSite(t, paloaltotest.Options{Version: "10.1.9"})
	r := s.next()
	unit := s.want(r.request(orderedrollout.PhaseCheck), orderedrollout.UnitRefused)
	if !strings.Contains(unit.Why, "10.1.9") {
		t.Fatal(unit.Why)
	}
	s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitRefused)
	request := r.request(orderedrollout.PhaseAdd)
	request.WindowOpen = true
	added := s.want(request, orderedrollout.UnitDone)
	if len(added.Active) != 1 || added.Active[0] != r.new.Fingerprint {
		t.Fatalf("active = %v", added.Active)
	}
	// The announced gap: until the server follows, sessions end.
	if _, _, err := s.connect(); err == nil {
		t.Fatal("no gap on a version that holds one certificate")
	}
	s.switchServer(r)
	s.want(s.probe(r), orderedrollout.UnitDone)
	s.want(r.request(orderedrollout.PhaseRemove), orderedrollout.UnitDone)
}

func TestInspectionOfflineUnknownAndUnloggedFirewalls(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	r := s.next()
	s.fw.SetOffline(true)
	s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitWaiting)
	s.fw.SetOffline(false)

	// Nothing shows an inspection until a client has connected.
	s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
	s.switchServer(r)
	s.want(r.request(orderedrollout.PhaseObserve), orderedrollout.UnitWaiting)
	probed := r.request(orderedrollout.PhaseObserve)
	probed.Probes = []orderedrollout.Probe{{ServerName: siteName, Fingerprint: r.new.Fingerprint, At: time.Now()}}
	s.want(probed, orderedrollout.UnitWaiting)

	if err := s.fw.Change(paloaltotest.Administrator, "delete", siteRulePath+"/log-success", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.fw.Commit(paloaltotest.Administrator); err != nil {
		t.Fatal(err)
	}
	unit := s.want(s.next().request(orderedrollout.PhaseCheck), orderedrollout.UnitRefused)
	if !strings.Contains(unit.Why, "log") {
		t.Fatal(unit.Why)
	}
}

func TestInspectionSettings(t *testing.T) {
	good := `{"endpoint":"https://fw.example","api_key_ref":"secret://k","commit_admin":"trstctl","inspection_rule":"web","verify_address":"web:443"}`
	if _, err := paloalto.ParseInspectionSettings([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"no commit_admin":  `{"endpoint":"https://fw.example","api_key_ref":"secret://k","inspection_rule":"web"}`,
		"quote in rule":    strings.Replace(good, `"web"`, `"we'b"`, 1),
		"both bindings":    strings.Replace(good, `"web:443"`, `"web:443","ssl_tls_profile":"p"`, 1),
		"unknown vsys":     strings.Replace(good, `"web:443"`, `"web:443","vsys":"shared']/x"`, 1),
		"clear text":       strings.Replace(good, "https://", "http://", 1),
		"unknown location": strings.Replace(good, `"web:443"`, `"web:443","certificate_location":"panorama"`, 1),
	} {
		if _, err := paloalto.ParseInspectionSettings([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInspectionDiscoveryNamesTheServerOfEachCertificate(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	c := paloalto.New(s.fw.URL(), testAPIKey)
	defer c.Close()
	var rules []paloalto.InspectionRule
	if _, err := connector.Run(context.Background(), &discoveryRun{c: c, found: &rules}, connector.NewHTTPOps(s.fw.Client()), connector.Deployment{}); err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Name != siteRule || rules[0].Vsys != "vsys1" || !rules[0].LogsSuccess ||
		len(rules[0].Certificates) != 1 || rules[0].Certificates[0].Fingerprint != s.current.Fingerprint ||
		rules[0].Certificates[0].Names[0] != siteName || rules[0].Destinations[0] != "203.0.113.10" {
		t.Fatalf("rules = %+v", rules)
	}
	soon := 24 * time.Hour
	matched := paloalto.AssociateServers(rules, []paloalto.ServerCertificate{
		{Address: "203.0.113.10:443", Name: siteName, Fingerprint: s.current.Fingerprint},
	}, time.Now(), soon)
	if len(matched) != 1 || matched[0].MatchedBy != "certificate" || matched[0].Servers[0] != siteName ||
		len(matched[0].Findings) != 1 || matched[0].Findings[0] != paloalto.FindingEndsSoon {
		t.Fatalf("matched = %+v", matched)
	}
	// The server was changed by hand: the rule's certificate is unused and the
	// server's is not in the rule.
	changed := paloalto.AssociateServers(rules, []paloalto.ServerCertificate{
		{Address: "203.0.113.10:443", Name: siteName, Fingerprint: s.next().new.Fingerprint},
	}, time.Now(), 0)
	if len(changed) != 2 || changed[0].MatchedBy != "address" || changed[0].Findings[0] != paloalto.FindingCertificateUnused ||
		changed[1].Findings[0] != paloalto.FindingServerNotInRule {
		t.Fatalf("changed = %+v", changed)
	}
}

type discoveryRun struct {
	c     *paloalto.Connector
	found *[]paloalto.InspectionRule
}

func (r *discoveryRun) Name() string                   { return "paloalto" }
func (r *discoveryRun) Capabilities() pluginhost.Grant { return r.c.Capabilities() }
func (r *discoveryRun) Deploy(ctx context.Context, sb connector.Sandbox, _ connector.Deployment) error {
	_, rules, err := r.c.DiscoverInspection(ctx, sb)
	*r.found = rules
	return err
}

// tryOnce asks without expecting anything: the call may be cut off.
func (s *site) tryOnce(request orderedrollout.Request) {
	request.Config = s.config
	d, closeDestination, err := paloalto.OpenInspection(request.Config, testAPIKey)
	if err != nil {
		s.t.Fatal(err)
	}
	defer closeDestination()
	d.Wait = 50 * time.Millisecond
	_, _ = connector.Run(context.Background(), &destinationRun{d: d, request: request}, connector.NewHTTPOps(s.fw.Client()), connector.Deployment{})
}

func deploymentOf(name string, chain, key []byte) connector.Deployment {
	return connector.NewDeployment(name, chain, key)
}

// A rule of the second virtual system, with its certificates in that system.
func TestInspectionInASecondVirtualSystem(t *testing.T) {
	s := newSite(t, paloaltotest.Options{Vsys: []string{"vsys1", "vsys2"}})
	chain, key := serverCertificate(siteName)
	if err := s.server.SetCertificate(chain, key); err != nil {
		t.Fatal(err)
	}
	if err := deploy(t, s.fw, testAPIKey, connector.NewDeployment("in-vsys2", chain, key)); err != nil {
		t.Fatal(err)
	}
	if err := s.fw.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: "second", Vsys: "vsys2", Destination: []string{"203.0.113.20"},
		Certificates: []string{"in-vsys2"}, LogSuccess: true}); err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]string{"endpoint": s.fw.URL(), "api_key_ref": "secret://connectors/fw",
		"commit_admin": paloaltotest.Administrator, "inspection_rule": "second", "vsys": "vsys2", "certificate_location": "vsys"})
	if err != nil {
		t.Fatal(err)
	}
	s.config, s.current, s.key = config, certificate(chain), key
	r := s.next()
	s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
	unit := s.want(r.request(orderedrollout.PhaseRemove), orderedrollout.UnitDone)
	name := connector.DeployedObjectName("trstctl", r.new.Fingerprint)
	if len(unit.Active) != 1 || unit.Active[0] != r.new.Fingerprint || !strings.Contains(s.fw.Active("/config/devices/entry/vsys/entry[@name='vsys2']/certificate"), name) {
		t.Fatalf("%+v", unit)
	}
}
