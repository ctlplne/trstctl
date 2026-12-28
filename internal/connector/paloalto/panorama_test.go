// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto/infratest"
	"trstctl.com/trstctl/internal/orderedrollout"
)

const (
	webGroup    = "web"
	webTemplate = "tpl-web"
	firstFW     = "007000000000001"
	secondFW    = "007000000000002"
)

// estate is a Panorama that manages two firewalls, both inspecting one server.
type estate struct {
	*site
	panorama  *paloaltotest.Server
	firewalls map[string]*paloaltotest.Server
	through   map[string]string // where clients reach the server, per firewall
}

type estateOptions struct {
	panorama string // Panorama's version
	versions map[string]string
	group    string // the group of the firewalls; the rule stays in "web"

	ruleGroup, rulebase, templateVsys string
	vsys                              []string // of the first firewall
}

func newEstate(t *testing.T, options estateOptions) *estate {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	chain, key := serverCertificate(siteName)
	server, err := infratest.StartEchoServer("127.0.0.1:0", chain, key)
	must(err)
	t.Cleanup(server.Close)
	pano := paloaltotest.NewPanorama(testAPIKey, paloaltotest.Options{Version: options.panorama})
	t.Cleanup(pano.Close)
	noKeyReads(t, pano)
	must(pano.AddDeviceGroup(webGroup, ""))
	group := webGroup
	if options.group != "" {
		group = options.group
		must(pano.AddDeviceGroup(group, webGroup))
	}
	must(pano.AddTemplate(webTemplate))
	must(pano.AddTemplateStack("stack", []string{webTemplate}, []string{firstFW, secondFW}))
	e := &estate{panorama: pano, firewalls: map[string]*paloaltotest.Server{}, through: map[string]string{}}
	for _, serial := range []string{firstFW, secondFW} {
		var systems []string
		if serial == firstFW {
			systems = options.vsys
		}
		fw := paloaltotest.NewDevice(testAPIKey, paloaltotest.Options{Serial: serial, Hostname: "fw-" + serial[len(serial)-1:], Version: options.versions[serial], Vsys: systems})
		t.Cleanup(fw.Close)
		noKeyReads(t, fw)
		must(pano.Manage(fw, group))
		proxy, address, err := fw.StartTraffic("127.0.0.1:0", server.Addr(), "vsys1", "203.0.113.10")
		must(err)
		t.Cleanup(proxy.Close)
		e.firewalls[serial], e.through[serial] = fw, address
	}
	must(pano.AddTemplateCertificate(webTemplate, "by-hand", chain, key))
	ruleGroup, rulebase := webGroup, "pre-rulebase"
	if options.ruleGroup != "" {
		ruleGroup = options.ruleGroup
	}
	if options.rulebase != "" {
		rulebase = options.rulebase
	}
	must(pano.AddPanoramaRule(ruleGroup, rulebase, paloaltotest.Rule{Name: siteRule, Destination: []string{"203.0.113.10"},
		Certificates: []string{"by-hand"}, LogSuccess: true}))
	must(pano.Push())
	config, err := json.Marshal(map[string]string{"endpoint": pano.URL(), "api_key_ref": "secret://connectors/panorama",
		"commit_admin": paloaltotest.Administrator, "inspection_rule": siteRule, "manager": "panorama",
		"device_group": ruleGroup, "rulebase": rulebase, "template": webTemplate, "template_vsys": options.templateVsys})
	must(err)
	e.site = &site{t: t, fw: pano, server: server, address: e.through[firstFW], current: certificate(chain), key: key, config: config}
	return e
}

// askAll runs one phase and returns the units by serial number.
func (e *estate) askAll(request orderedrollout.Request) map[string]orderedrollout.Unit {
	e.t.Helper()
	request.Config = e.config
	answer := e.run(request, e.retry)
	out := map[string]orderedrollout.Unit{}
	for _, u := range answer.Units {
		out[u.ID] = u
	}
	return out
}

func (e *estate) expect(request orderedrollout.Request, states map[string]orderedrollout.UnitState) map[string]orderedrollout.Unit {
	e.t.Helper()
	units := e.askAll(request)
	if len(units) != len(states) {
		e.t.Fatalf("%s: units %+v", request.Phase, units)
	}
	for serial, state := range states {
		if units[serial].State != state {
			e.t.Fatalf("%s: %s is %s, want %s (%s %s)", request.Phase, serial, units[serial].State, state, units[serial].Why, units[serial].Next)
		}
	}
	return units
}

func (e *estate) both(state orderedrollout.UnitState) map[string]orderedrollout.UnitState {
	return map[string]orderedrollout.UnitState{firstFW: state, secondFW: state}
}

// observed is the observe request with one client connection through serial.
func (e *estate) observed(r renewal, serial string) orderedrollout.Request {
	e.t.Helper()
	e.address = e.through[serial]
	return e.probe(r)
}

// loop connects through every firewall until stopped.
func (e *estate) loop() func() (int, []error) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []error
	count := 0
	for _, address := range e.through {
		wg.Add(1)
		go func(address string) {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				case <-time.After(5 * time.Millisecond):
				}
				_, _, err := infratest.EchoThrough(address, siteName, issuer.RootPEM)
				mu.Lock()
				if err != nil {
					failures = append(failures, err)
				} else {
					count++
				}
				mu.Unlock()
			}
		}(address)
	}
	return func() (int, []error) { close(done); wg.Wait(); return count, failures }
}

func (e *estate) allInspected() {
	e.t.Helper()
	for serial, fw := range e.firewalls {
		for _, entry := range fw.Logs() {
			if entry.Error != "" {
				e.t.Fatalf("%s: a session was not inspected: %+v", serial, entry)
			}
		}
	}
}

func (e *estate) renewEstate(r renewal) {
	e.t.Helper()
	done := e.both(orderedrollout.UnitDone)
	e.expect(r.request(orderedrollout.PhaseCheck), done)
	for _, u := range e.expect(r.request(orderedrollout.PhaseAdd), done) {
		if len(u.Active) != 2 {
			e.t.Fatalf("after add %s holds %v", u.ID, u.Active)
		}
	}
	pushes := len(e.panorama.PushedSerials())
	e.expect(r.request(orderedrollout.PhaseAdd), done)
	if len(e.panorama.PushedSerials()) != pushes {
		e.t.Fatal("asking again pushed again")
	}
	e.switchServer(r)
	units := e.expect(e.observed(r, secondFW), done)
	if units[secondFW].Proof["log_entry"] == "" || units[firstFW].Proof["traffic"] != noTraffic || !strings.EqualFold(strings.TrimSuffix(units[firstFW].Why, "."), noTraffic) {
		e.t.Fatalf("observation: %+v", units)
	}
	for _, u := range e.expect(r.request(orderedrollout.PhaseRemove), done) {
		if len(u.Active) != 1 || u.Active[0] != r.new.Fingerprint {
			e.t.Fatalf("after remove %s holds %v", u.ID, u.Active)
		}
	}
	e.current, e.key = r.new, r.key
}

func TestPanoramaRenewsThreeTimesWithoutAFailedConnection(t *testing.T) {
	e := newEstate(t, estateOptions{})
	stop := e.loop()
	for i := 0; i < 3; i++ {
		e.renewEstate(e.next())
	}
	count, failures := stop()
	if len(failures) != 0 {
		t.Fatalf("%d of %d connections failed: %v", len(failures), count+len(failures), failures[0])
	}
	e.allInspected()
	for _, admin := range e.panorama.CommitAdmins() {
		if admin != paloaltotest.Administrator {
			t.Fatalf("a commit of %q", admin)
		}
	}
	t.Logf("%d connections", count)
}

func TestPanoramaRuleInheritedByAChildGroup(t *testing.T) {
	e := newEstate(t, estateOptions{group: "web-branches"})
	units := e.expect(e.next().request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
	if units[firstFW].Proof["device_group"] != "web-branches" {
		t.Fatalf("%+v", units[firstFW])
	}
}

// A firewall that is away waits; the others are done; when it is back, the push
// is for it alone.
func TestPanoramaFirewallThatIsAway(t *testing.T) {
	e := newEstate(t, estateOptions{})
	r := e.next()
	stop := e.loop()
	e.panorama.SetConnected(secondFW, false)
	states := map[string]orderedrollout.UnitState{firstFW: orderedrollout.UnitDone, secondFW: orderedrollout.UnitWaiting}
	e.expect(r.request(orderedrollout.PhaseAdd), states)
	e.expect(r.request(orderedrollout.PhaseAdd), states)
	e.panorama.SetConnected(secondFW, true)
	request := r.request(orderedrollout.PhaseAdd)
	request.Only = []string{secondFW}
	e.expect(request, map[string]orderedrollout.UnitState{secondFW: orderedrollout.UnitDone})
	pushes := e.panorama.PushedSerials()
	if last := pushes[len(pushes)-1]; !slices.Equal(last, []string{secondFW}) {
		t.Fatalf("the last push went to %v", last)
	}
	if _, failures := stop(); len(failures) != 0 {
		t.Fatal(failures[0])
	}
	e.allInspected()
}

func TestPanoramaPushThatReachesOneOfTwo(t *testing.T) {
	e := newEstate(t, estateOptions{})
	r := e.next()
	stop := e.loop()
	e.panorama.FailPush(secondFW, 1)
	units := e.expect(r.request(orderedrollout.PhaseAdd), map[string]orderedrollout.UnitState{firstFW: orderedrollout.UnitDone, secondFW: orderedrollout.UnitFailed})
	if !strings.Contains(units[secondFW].Why, "Push job") || len(units[secondFW].Active) != 1 {
		t.Fatalf("%+v", units[secondFW])
	}
	e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
	if _, failures := stop(); len(failures) != 0 {
		t.Fatal(failures[0])
	}
	e.allInspected()
}

// A push that failed in a job that ran on after the call is told before it is
// tried again.
func TestPanoramaTellsAFailedPushBeforeTryingItAgain(t *testing.T) {
	e := newEstate(t, estateOptions{})
	e.retry = time.Hour
	r := e.next()
	e.panorama.FailPush(secondFW, 1)
	e.expect(r.request(orderedrollout.PhaseAdd), map[string]orderedrollout.UnitState{firstFW: orderedrollout.UnitDone, secondFW: orderedrollout.UnitFailed})
	pushes := len(e.panorama.PushedSerials())
	units := e.askAll(r.request(orderedrollout.PhaseAdd))
	if units[secondFW].State != orderedrollout.UnitFailed || len(e.panorama.PushedSerials()) != pushes {
		t.Fatalf("%+v", units[secondFW])
	}
	e.retry = 0
	e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
}

func TestPanoramaFailedCommitIsTakenBack(t *testing.T) {
	e := newEstate(t, estateOptions{})
	r := e.next()
	e.panorama.FailCommitJobs(1)
	pushes := len(e.panorama.PushedSerials())
	e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitFailed))
	if len(e.panorama.PushedSerials()) != pushes || e.panorama.Candidate(e.ruleOnPanorama()) != e.panorama.Active(e.ruleOnPanorama()) {
		t.Fatal("a failed commit left a change or a push behind")
	}
	e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
}

func (e *estate) ruleOnPanorama() string {
	return "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='web']/pre-rulebase/decryption/rules/entry[@name='" + siteRule + "']"
}

// Other administrators' work, in the rule's group and in another one, is neither
// committed nor pushed.
func TestPanoramaLeavesOtherAdministratorsChanges(t *testing.T) {
	const theirs = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='web']/address/entry[@name='theirs']"
	const elsewhere = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='other']/address/entry[@name='elsewhere']"
	for name, committed := range map[string]bool{"uncommitted": false, "committed and not pushed": true} {
		t.Run(name, func(t *testing.T) {
			e := newEstate(t, estateOptions{})
			e.panorama.AddAdministrator("alex", []byte("other-key"))
			if err := e.panorama.AddDeviceGroup("other", ""); err != nil {
				t.Fatal(err)
			}
			if err := e.panorama.Push(); err != nil {
				t.Fatal(err)
			}
			for _, xpath := range []string{theirs, elsewhere} {
				if err := e.panorama.Change("alex", "set", xpath, "<ip-netmask>192.0.2.9</ip-netmask>"); err != nil {
					t.Fatal(err)
				}
			}
			if committed {
				if err := e.panorama.Commit("alex"); err != nil {
					t.Fatal(err)
				}
			}
			e.expect(e.next().request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
			if committed != (e.panorama.Active(theirs) != "") {
				t.Fatal("their change was committed, or their commit undone")
			}
			for _, fw := range e.firewalls {
				if strings.Contains(fw.Active("/config/panorama"), "192.0.2.9") {
					t.Fatal("their change reached a firewall")
				}
			}
		})
	}
}

// A Panorama before 10.2 pushes everything, so trstctl does not push while
// others' changes wait.
func TestPanoramaBefore102RefusesWhileOthersChangesWait(t *testing.T) {
	e := newEstate(t, estateOptions{panorama: "10.1.9", versions: map[string]string{firstFW: "10.1.9", secondFW: "10.1.9"}})
	e.panorama.AddAdministrator("alex", []byte("other-key"))
	if err := e.panorama.Change("alex", "set", "/config/shared/address/entry[@name='theirs']", "<ip-netmask>192.0.2.9</ip-netmask>"); err != nil {
		t.Fatal(err)
	}
	if err := e.panorama.Commit("alex"); err != nil {
		t.Fatal(err)
	}
	r := e.next()
	request := r.request(orderedrollout.PhaseCheck)
	request.WindowOpen = true
	units := e.expect(request, e.both(orderedrollout.UnitRefused))
	if !strings.Contains(units[firstFW].Why, "behind Panorama") {
		t.Fatal(units[firstFW].Why)
	}
	if err := e.panorama.Push(); err != nil {
		t.Fatal(err)
	}
	e.expect(request, e.both(orderedrollout.UnitDone))
}

func TestPanoramaGroupWithOldAndNewFirewalls(t *testing.T) {
	e := newEstate(t, estateOptions{versions: map[string]string{secondFW: "10.1.9"}})
	r := e.next()
	states := map[string]orderedrollout.UnitState{firstFW: orderedrollout.UnitDone, secondFW: orderedrollout.UnitRefused}
	units := e.expect(r.request(orderedrollout.PhaseCheck), states)
	// Both ways out, and what leaving one out means for the traffic.
	for _, want := range []string{"device group of their own", "leave them out of this run", "sessions through it", "end"} {
		if !strings.Contains(units[secondFW].Next, want) {
			t.Fatalf("missing %q: %s", want, units[secondFW].Next)
		}
	}
	pushes, commits := len(e.panorama.PushedSerials()), e.panorama.Commits()
	states[firstFW] = orderedrollout.UnitWaiting
	e.expect(r.request(orderedrollout.PhaseAdd), states)
	if len(e.panorama.PushedSerials()) != pushes || e.panorama.Commits() != commits {
		t.Fatal("something was changed while a firewall could not take it")
	}
	// Left out by a person, the rest goes on.
	request := r.request(orderedrollout.PhaseAdd)
	request.Units = []string{firstFW}
	e.expect(request, map[string]orderedrollout.UnitState{firstFW: orderedrollout.UnitDone})
}

func TestPanoramaAllOldFirewallsInAWindow(t *testing.T) {
	e := newEstate(t, estateOptions{versions: map[string]string{firstFW: "10.1.9", secondFW: "10.1.9"}})
	r := e.next()
	e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitRefused))
	request := r.request(orderedrollout.PhaseAdd)
	request.WindowOpen = true
	for _, u := range e.expect(request, e.both(orderedrollout.UnitDone)) {
		if len(u.Active) != 1 || u.Active[0] != r.new.Fingerprint {
			t.Fatalf("%+v", u)
		}
	}
	e.switchServer(r)
	e.expect(e.observed(r, firstFW), e.both(orderedrollout.UnitDone))
}

func TestPanoramaFindsALocalObjectThatHidesThePushedOne(t *testing.T) {
	e := newEstate(t, estateOptions{})
	r := e.next()
	name := "trstctl-" + r.new.Fingerprint[:12]
	fw := e.firewalls[secondFW]
	for _, candidate := range []string{name, "trstctl-" + r.new.Fingerprint[:16]} {
		if err := fw.Change(paloaltotest.Administrator, "set", "/config/shared/certificate/entry[@name='"+candidate+"']",
			"<public-key>"+string(e.current.ChainPEM)+"</public-key>"); err != nil {
			t.Fatal(err)
		}
	}
	if err := fw.Commit(paloaltotest.Administrator); err != nil {
		t.Fatal(err)
	}
	units := e.expect(r.request(orderedrollout.PhaseAdd), map[string]orderedrollout.UnitState{firstFW: orderedrollout.UnitDone, secondFW: orderedrollout.UnitRefused})
	if !strings.Contains(units[secondFW].Why, "its own certificate") {
		t.Fatal(units[secondFW].Why)
	}
}

func TestPanoramaTemplateThatDoesNotReach(t *testing.T) {
	e := newEstate(t, estateOptions{})
	if err := e.panorama.Change(paloaltotest.Administrator, "delete",
		"/config/devices/entry[@name='localhost.localdomain']/template-stack/entry[@name='stack']/devices/entry[@name='"+secondFW+"']", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.panorama.Commit(paloaltotest.Administrator); err != nil {
		t.Fatal(err)
	}
	units := e.askAll(e.next().request(orderedrollout.PhaseCheck))
	if units[secondFW].State != orderedrollout.UnitRefused || !strings.Contains(units[secondFW].Why, "template") {
		t.Fatalf("%+v", units[secondFW])
	}
}

func TestPanoramaUndoAfterAddAndAfterSwitch(t *testing.T) {
	for _, switched := range []bool{false, true} {
		e := newEstate(t, estateOptions{})
		r := e.next()
		stop := e.loop()
		e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
		if switched {
			e.switchServer(r)
			if err := e.server.SetCertificate(r.old.ChainPEM, e.key); err != nil {
				t.Fatal(err)
			}
		}
		for _, u := range e.expect(r.request(orderedrollout.PhaseUndo), e.both(orderedrollout.UnitDone)) {
			if len(u.Active) != 1 || u.Active[0] != r.old.Fingerprint {
				t.Fatalf("%+v", u)
			}
		}
		if _, failures := stop(); len(failures) != 0 {
			t.Fatal(failures[0])
		}
		e.allInspected()
	}
}

// The relay may stop at any request to Panorama, a push among them, while it
// adds, removes or takes back. The next call goes on and no client loses a
// connection.
func TestPanoramaSurvivesBeingStoppedAtEveryRequest(t *testing.T) {
	for _, phase := range []orderedrollout.Phase{orderedrollout.PhaseAdd, orderedrollout.PhaseRemove, orderedrollout.PhaseUndo} {
		t.Run(string(phase), func(t *testing.T) {
			stopped := 0
			for at := 0; ; at++ {
				e := newEstate(t, estateOptions{})
				// A certificate that trstctl put there, so that remove deletes an object.
				e.renewEstate(e.next())
				r := e.next()
				if phase != orderedrollout.PhaseAdd {
					e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
				}
				if phase == orderedrollout.PhaseRemove {
					e.switchServer(r)
				}
				var mu sync.Mutex
				seen, hit := 0, false
				e.panorama.Before(func(url.Values) bool {
					mu.Lock()
					defer mu.Unlock()
					seen++
					hit = hit || seen > at
					return seen > at
				})
				e.tryOnce(r.request(phase))
				e.panorama.Before(nil)
				mu.Lock()
				reached := hit
				mu.Unlock()
				for serial, address := range e.through {
					if _, _, err := infratest.EchoThrough(address, siteName, issuer.RootPEM); err != nil {
						t.Fatalf("stopped at request %d: %s lost its connection: %v", at, serial, err)
					}
				}
				e.expect(r.request(phase), e.both(orderedrollout.UnitDone))
				for _, u := range e.expect(r.request(phase), e.both(orderedrollout.UnitDone)) {
					want := map[orderedrollout.Phase][]string{
						orderedrollout.PhaseAdd:    {r.old.Fingerprint, r.new.Fingerprint},
						orderedrollout.PhaseRemove: {r.new.Fingerprint},
						orderedrollout.PhaseUndo:   {r.old.Fingerprint},
					}[phase]
					got := slices.Clone(u.Active)
					slices.Sort(got)
					slices.Sort(want)
					if !slices.Equal(got, want) {
						t.Fatalf("stopped at request %d: %s holds %v, want %v", at, u.ID, got, want)
					}
				}
				if e.panorama.Candidate(e.ruleOnPanorama()) != e.panorama.Active(e.ruleOnPanorama()) {
					t.Fatalf("stopped at request %d: the rule is left uncommitted", at)
				}
				if !reached {
					break
				}
				stopped++
			}
			t.Logf("%d places", stopped)
		})
	}
}

func TestPanoramaConfigurationLockOfAnotherAdministrator(t *testing.T) {
	e := newEstate(t, estateOptions{})
	r := e.next()
	commits, pushes := e.panorama.Commits(), len(e.panorama.PushedSerials())
	e.panorama.LockConfig("alex", true)
	units := e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitWaiting))
	if !strings.Contains(units[firstFW].Why, "alex") || e.panorama.Commits() != commits || len(e.panorama.PushedSerials()) != pushes {
		t.Fatalf("%+v", units[firstFW])
	}
	e.panorama.LockConfig("alex", false)
	e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
}

// The rule in the shared rulebase, in a post-rulebase, and a certificate in a
// virtual system of the template.
func TestPanoramaOtherPlaces(t *testing.T) {
	for name, options := range map[string]estateOptions{
		"shared rule":          {ruleGroup: "shared"},
		"post-rulebase":        {rulebase: "post-rulebase"},
		"template vsys":        {templateVsys: "vsys1"},
		"shared post-rulebase": {ruleGroup: "shared", rulebase: "post-rulebase"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEstate(t, options)
			stop := e.loop()
			e.renewEstate(e.next())
			e.renewEstate(e.next())
			if _, failures := stop(); len(failures) != 0 {
				t.Fatal(failures[0])
			}
			e.allInspected()
		})
	}
}

// A firewall with two virtual systems in the group is two units; one push
// reaches both.
func TestPanoramaFirewallWithSeveralVirtualSystems(t *testing.T) {
	e := newEstate(t, estateOptions{vsys: []string{"vsys1", "vsys2"}})
	r := e.next()
	states := map[string]orderedrollout.UnitState{firstFW + "/vsys1": orderedrollout.UnitDone,
		firstFW + "/vsys2": orderedrollout.UnitDone, secondFW: orderedrollout.UnitDone}
	for _, u := range e.expect(r.request(orderedrollout.PhaseAdd), states) {
		if len(u.Active) != 2 {
			t.Fatalf("%+v", u)
		}
	}
	for _, serials := range e.panorama.PushedSerials() {
		if len(serials) > 2 {
			t.Fatalf("a firewall was listed twice: %v", serials)
		}
	}
	e.switchServer(r)
	units := e.expect(e.observed(r, secondFW), states)
	if units[firstFW+"/vsys2"].Proof["traffic"] != noTraffic || units[secondFW].Proof["traffic"] != "" {
		t.Fatalf("%+v", units)
	}
	e.expect(r.request(orderedrollout.PhaseRemove), states)
}

const noTraffic = "active configuration confirmed; no connection of ours went through this firewall"

// Discovery reads a firewall, also the rules and certificates that a Panorama
// pushed to it.
func TestDiscoveryOnAManagedFirewallSeesWhatPanoramaPushed(t *testing.T) {
	e := newEstate(t, estateOptions{})
	managed := httptest.NewServer(e.firewalls[firstFW].Handler())
	defer managed.Close()
	c := paloalto.New(managed.URL, testAPIKey)
	defer c.Close()
	var rules []paloalto.InspectionRule
	if _, err := connector.Run(context.Background(), &discoveryRun{c: c, found: &rules}, connector.NewHTTPOps(managed.Client()), connector.Deployment{}); err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Name != siteRule || len(rules[0].Certificates) != 1 || rules[0].Certificates[0].Fingerprint != e.current.Fingerprint {
		t.Fatalf("rules = %+v", rules)
	}
}
