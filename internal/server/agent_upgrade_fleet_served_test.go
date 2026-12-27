// SPDX-License-Identifier: BUSL-1.1

package server

// A whole fleet taken to a new release through a running control plane. Every
// simulated machine holds its own identity and speaks the agent channel as the
// agent binary does: it heartbeats, renews its certificate, claims its upgrade
// order and answers the self-check. A simulated build behaves as the upgrade
// guard would leave the machine: a good one comes back on the new release, one
// that crashes or cannot connect comes back on the old one and says so, and a
// silent one never returns.
//
// The default run is small. For the fleet of the acceptance criterion:
//
//	TRSTCTL_FLEET_SIM_AGENTS=1000 go test ./internal/server -run TestServedFleetUpgrade -v -timeout 40m

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/transport"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

type simMachine struct {
	name    string
	rowID   string
	agent   *agent.Agent
	conn    *grpc.ClientConn
	client  *transport.AgentClient
	version string
	off     bool
	gone    bool // took an update and never came back
	last    *fleet.Outcome
	// renewal bookkeeping
	renewalDue    bool
	renewed, owed int
}

type simFleet struct {
	t        *testing.T
	h        *servedHarness
	deps     Deps
	address  string
	stop     func()
	machines []*simMachine
	// builds says how each release behaves once installed.
	builds map[string]string
	ticks  int
	// orders counts upgrade orders fetched per release.
	mu                    sync.Mutex
	orders                map[string]int
	errors, sweepFailures int
	// grace is how long a machine may stay quiet. It grows with the time one
	// poll of the whole fleet takes, so that a loaded computer does not make
	// healthy machines look silent.
	floor, grace time.Duration
}

func (f *simFleet) serve() {
	f.t.Helper()
	ln, err := net.Listen("tcp", f.address)
	if err != nil {
		f.t.Fatal(err)
	}
	f.address = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	srv := f.h.srv
	go func() { defer close(done); srv.serveAgentChannel(ctx, ln) }()
	f.stop = func() { cancel(); <-done }
}

// restart replaces the control plane with a new one over the same database,
// event log and signer, on the same agent address.
func (f *simFleet) restart() {
	f.t.Helper()
	f.stop()
	srv, err := Build(context.Background(), f.deps)
	if err != nil {
		f.t.Fatalf("restart the control plane: %v", err)
	}
	cleanupServedServer(f.t, srv)
	srv.upgradeVerifyGrace = f.grace
	f.h.srv = srv
	f.serve()
}

func (f *simFleet) each(do func(*simMachine)) {
	work := make(chan *simMachine)
	var wg sync.WaitGroup
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for m := range work {
				do(m)
			}
		}()
	}
	for _, m := range f.machines {
		work <- m
	}
	close(work)
	wg.Wait()
}

func (f *simFleet) dial(m *simMachine) error {
	if m.conn != nil {
		_ = m.conn.Close()
		m.conn = nil
	}
	creds, err := m.agent.Credentials()
	if err != nil {
		return err
	}
	conn, err := transport.Dial(f.address, creds)
	if err != nil {
		return err
	}
	m.conn, m.client = conn, transport.NewAgentClient(conn)
	return nil
}

func (f *simFleet) beat(ctx context.Context, m *simMachine) error {
	_, err := m.client.Heartbeat(ctx, &transport.HeartbeatRequest{
		AgentID: m.name, Version: m.version, Status: "active",
		Executors: &transport.ExecutorReport{Version: m.version, Kinds: []transport.ExecutorKind{},
			Upgrade: &transport.UpgradeReport{Ready: true, Last: m.last}},
	})
	return err
}

func (f *simFleet) failed(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errors++
	if f.errors < 10 {
		f.t.Logf(format, args...)
	}
}

// step is one poll of one machine.
func (f *simFleet) step(ctx context.Context, m *simMachine) {
	if m.off || m.gone {
		return
	}
	if err := f.beat(ctx, m); err != nil {
		f.failed("%s heartbeat: %v", m.name, err)
		return
	}
	if m.renewalDue {
		if err := m.agent.RenewOverChannel(ctx, channelClientAdapter{m.client}); err != nil {
			f.failed("%s renewal: %v", m.name, err)
		} else {
			m.renewalDue = false
			m.renewed++
			if err := f.dial(m); err != nil {
				f.failed("%s reconnect: %v", m.name, err)
				return
			}
		}
	}
	claimed, err := m.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"agent.upgrade", "agent.self_check"}, Limit: 4, LeaseSeconds: 120})
	if err != nil {
		f.failed("%s claim: %v", m.name, err)
		return
	}
	for _, job := range claimed.Jobs {
		var intent fleet.UpgradeIntent
		if err := json.Unmarshal(job.Payload, &intent); err != nil {
			f.failed("%s payload: %v", m.name, err)
			continue
		}
		id := m.agent.Identity()
		report, err := transport.SignedReport(id, id.TenantID(), id.CommonName(), job.JobID, job.Attempt,
			transport.JobOutcomeExecuted, "", "", time.Now().UTC().Unix())
		if err != nil {
			f.failed("%s sign: %v", m.name, err)
			continue
		}
		if _, err := m.client.ReportJobResult(ctx, report); err != nil {
			f.failed("%s report: %v", m.name, err)
			continue
		}
		if job.Kind != "agent.upgrade" || intent.TargetVersion == m.version {
			continue
		}
		f.mu.Lock()
		f.orders[intent.TargetVersion]++
		build := f.builds[intent.TargetVersion]
		f.mu.Unlock()
		switch build {
		case "good":
			m.version = intent.TargetVersion
			m.last = &fleet.Outcome{Status: "upgraded", CampaignID: intent.CampaignID, Round: intent.Round, Version: intent.TargetVersion}
		case "crashes", "cannot connect":
			m.last = &fleet.Outcome{Status: "rolled_back", CampaignID: intent.CampaignID, Round: intent.Round,
				Version: intent.TargetVersion, Reason: "the new build " + build}
		case "silent":
			m.gone = true
		}
	}
}

func (f *simFleet) tick() {
	f.ticks++
	// A tenth of the fleet comes due for renewal on every tick.
	for i, m := range f.machines {
		if !m.off && !m.gone && !m.renewalDue && (i+f.ticks)%10 == 0 {
			m.renewalDue = true
			m.owed++
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	began := time.Now()
	f.each(func(m *simMachine) { f.step(ctx, m) })
	f.grace = max(f.floor, 4*time.Since(began))
	f.h.srv.upgradeVerifyGrace = f.grace
}

// sweep runs one step of the rollout. As the running control plane does, it
// tries again after a passing refusal, such as an event index that is catching
// up after thousands of events.
func (f *simFleet) sweep() {
	f.t.Helper()
	if err := f.h.srv.RunAgentUpgradeCampaignOnce(f.t.Context(), f.h.tenant); err != nil {
		f.sweepFailures++
		f.t.Logf("sweep refused: %v", err)
		if f.sweepFailures > 20 {
			f.t.Fatal(err)
		}
		return
	}
	f.sweepFailures = 0
}

func (f *simFleet) campaign() store.AgentUpgradeCampaign {
	f.t.Helper()
	c, _, err := f.h.store.LatestAgentUpgradeCampaign(f.t.Context(), f.h.tenant)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *simFleet) running(version string) (on, total int) {
	for _, m := range f.machines {
		if !m.gone {
			total++
			if m.version == version {
				on++
			}
		}
	}
	return on, total
}

// drive ticks and sweeps until done says so, and fails after the deadline.
func (f *simFleet) drive(what string, deadline time.Duration, done func() bool) {
	f.t.Helper()
	until := time.Now().Add(deadline)
	began, logged := time.Now(), time.Now()
	defer func() {
		f.t.Logf("%s: %s (grace %s)", what, time.Since(began).Round(time.Second), f.grace.Round(time.Second))
	}()
	for !done() {
		if time.Since(logged) > time.Minute {
			logged = time.Now()
			c := f.campaign()
			f.t.Logf("%s: campaign %s at %s: %s", what, c.Status, c.CurrentRing, c.Reason)
		}
		if time.Now().After(until) {
			c := f.campaign()
			f.t.Fatalf("%s: still not after %s; campaign %s at %s: %s", what, deadline, c.Status, c.CurrentRing, c.Reason)
		}
		f.tick()
		f.sweep()
		time.Sleep(200 * time.Millisecond)
	}
}

// newSimFleet starts a control plane and enrolls size machines on 1.0.0. It
// returns the fleet, the signed builds of a release and an operator's token.
func newSimFleet(t *testing.T, size int, floor time.Duration, builds map[string]string) (*simFleet, func(string) []fleet.Artifact, string) {
	t.Helper()
	private, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "publisher.pub")
	if err := os.WriteFile(keyFile, public, 0o600); err != nil {
		t.Fatal(err)
	}
	artifacts := func(version string) []fleet.Artifact {
		a := fleet.Artifact{OS: "linux", Arch: "amd64", URL: "https://dl.example/" + version, SHA256: crypto.SHA256Hex([]byte(version))}
		a.Signature, err = fleet.SignArtifact(a, version, private)
		if err != nil {
			t.Fatal(err)
		}
		return []fleet.Artifact{a}
	}
	f := &simFleet{t: t, floor: floor, grace: floor, address: "127.0.0.1:0", orders: map[string]int{}, builds: builds}
	var deps *Deps
	f.h = newServedHarness(t, config.Protocols{}, withAgentChannel, func(d *Deps) {
		d.AgentClaimableJobKinds = []string{agentJobKindUpgrade, "agent.self_check"}
		d.AgentUpgradePublisherKeyFile = keyFile
		d.AgentHeartbeatInterval = time.Second
		deps = d
	})
	// The options ran on the harness's own Deps, which Build then received.
	f.deps = *deps
	f.h.srv.upgradeVerifyGrace = floor
	tok := seedScopedToken(t, f.h.store, f.h.tenant, "agents:read", "agents:write", "agents:relay.grant")
	f.serve()
	t.Cleanup(func() { f.stop() })
	for i := range size {
		name := fmt.Sprintf("fleet-%04d", i)
		m := &simMachine{name: name, rowID: agentRowID(f.h.tenant, name), version: "1.0.0",
			agent: enrollAgent(t, f.h, name, "agent.trstctl.local")}
		f.machines = append(f.machines, m)
	}
	f.each(func(m *simMachine) {
		if err := f.dial(m); err != nil {
			f.failed("%s: %v", m.name, err)
		}
	})
	t.Cleanup(func() {
		for _, m := range f.machines {
			if m.conn != nil {
				_ = m.conn.Close()
			}
		}
	})
	return f, artifacts, tok
}

func TestServedFleetUpgrade(t *testing.T) {
	size, floor := 30, 8*time.Second
	if raw := os.Getenv("TRSTCTL_FLEET_SIM_AGENTS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 20 {
			t.Fatalf("TRSTCTL_FLEET_SIM_AGENTS=%q: want a number of at least 20", raw)
		}
		size = n
		if n > 200 {
			floor = 2 * time.Minute
		}
	}
	batch := max(size/8, 4)
	began := time.Now()
	f, artifacts, tok := newSimFleet(t, size, floor, map[string]string{
		"1.0.0": "good", "2.0.0": "good", "3.0.0": "crashes", "4.0.0": "cannot connect", "5.0.0": "silent",
	})
	f.tick()
	// Rings: 1% canary, 10% early, the rest broad.
	canary, early := max(size/100, 2), max(size/10, 3)
	for i, m := range f.machines {
		ring := "broad"
		if i < canary {
			ring = "canary"
		} else if i < canary+early {
			ring = "early"
		}
		if err := f.h.srv.orch.AssignAgentUpgradeRing(t.Context(), f.h.tenant, m.rowID, ring); err != nil {
			t.Fatal(err)
		}
	}
	// Five percent are switched off before the rollout starts, one per ring
	// at least.
	var switchedOff []*simMachine
	for i, m := range f.machines {
		if i == canary-1 || i == canary || i%20 == 19 {
			m.off = true
			switchedOff = append(switchedOff, m)
		}
	}
	t.Logf("%d machines enrolled in %s; %d switched off", size, time.Since(began).Round(time.Second), len(switchedOff))
	// Let the switched-off machines be quiet for longer than the grace.
	f.tick()
	time.Sleep(f.grace + time.Second)

	open := func(key string, body map[string]any) {
		t.Helper()
		status, raw := secretsReqKey(t, f.h, http.MethodPost, "/api/v1/agents/upgrade-campaign", tok, key, body)
		if status != http.StatusCreated {
			t.Fatalf("open %s: %d %s", key, status, raw)
		}
	}
	control := func(action, key string) {
		t.Helper()
		if status, raw := secretsReqKey(t, f.h, http.MethodPost, "/api/v1/agents/upgrade-campaign/"+action, tok, key, nil); status != http.StatusOK {
			t.Fatalf("%s: %d %s", action, status, raw)
		}
	}
	long := 30 * time.Minute

	// A good build: pause, resume and a control plane restart on the way.
	began = time.Now()
	open("good", map[string]any{"target_version": "2.0.0", "artifacts": artifacts("2.0.0"), "batch_size": batch})
	f.drive("canary", long, func() bool { return f.campaign().CurrentRing != "canary" && f.campaign().CurrentRing != "" })
	control("pause", "pause")
	before := f.orders["2.0.0"]
	// Orders that machines fetched before the pause may still land.
	for range 3 {
		f.tick()
		f.sweep()
	}
	if f.orders["2.0.0"] != before {
		t.Fatalf("a paused rollout handed out %d more orders", f.orders["2.0.0"]-before)
	}
	control("resume", "resume")
	f.drive("early ring", long, func() bool { return f.campaign().CurrentRing == "broad" })
	f.drive("half of the fleet", long, func() bool { on, _ := f.running("2.0.0"); return on > size/2 })
	f.restart()
	most := 0
	f.drive("completion", long, func() bool {
		c := f.campaign()
		if c.Status == fleet.StateHalted {
			t.Fatalf("a good build halted: %s", c.Reason)
		}
		on, _ := f.running("2.0.0")
		rows, err := f.h.store.AgentUpgradeMachines(t.Context(), f.h.tenant, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		changing := 0
		for _, row := range rows {
			if row.Round > 0 && row.Version != "2.0.0" && time.Since(row.DispatchedAt) < f.grace {
				changing++
			}
		}
		most = max(most, changing)
		return c.Status == fleet.StateComplete && on == size-len(switchedOff)
	})
	if most > batch {
		t.Fatalf("%d machines changed at once, limit %d", most, batch)
	}
	for _, m := range switchedOff {
		if m.version != "1.0.0" {
			t.Fatalf("%s upgraded while switched off", m.name)
		}
		m.off = false
	}
	f.drive("returning machines", long, func() bool { on, total := f.running("2.0.0"); return on == total })
	t.Logf("good build: %d machines on 2.0.0 in %s; at most %d changing at once (limit %d)", size, time.Since(began).Round(time.Second), most, batch)

	// Builds that do not work. Each halts at the canary and reaches nobody else.
	for _, bad := range []string{"3.0.0", "4.0.0", "5.0.0"} {
		open("bad-"+bad, map[string]any{"target_version": bad, "artifacts": artifacts(bad), "batch_size": batch})
		f.drive(bad+" halt", long, func() bool { return f.campaign().Status == fleet.StateHalted })
		c := f.campaign()
		if c.HaltedAtRing != "canary" {
			t.Fatalf("%s halted at %q: %s", bad, c.HaltedAtRing, c.Reason)
		}
		for range 3 {
			f.tick()
			f.sweep()
		}
		if f.orders[bad] > canary {
			t.Fatalf("%s reached %d machines, canary is %d", bad, f.orders[bad], canary)
		}
		t.Logf("%s (%s): halted after %d orders: %s", bad, f.builds[bad], f.orders[bad], c.Reason)
		// A person repairs the machines that the silent build took down.
		for _, m := range f.machines {
			if m.gone {
				m.gone, m.renewalDue, m.owed = false, false, m.renewed
			}
		}
		open("back-"+bad, map[string]any{"go_back": true, "artifacts": artifacts("2.0.0"), "batch_size": batch})
		if got := f.campaign().TargetVersion; got != "2.0.0" {
			t.Fatalf("going back targets %s", got)
		}
		f.drive("back from "+bad, long, func() bool {
			c := f.campaign()
			if c.Status == fleet.StateHalted {
				t.Fatalf("going back halted: %s", c.Reason)
			}
			return c.Status == fleet.StateComplete
		})
		if on, total := f.running("2.0.0"); on != total {
			t.Fatalf("after going back from %s: %d of %d on 2.0.0", bad, on, total)
		}
	}

	// No renewal missed: finish those that came due on the last tick.
	f.tick()
	owed, renewed, lost := 0, 0, 0
	for _, m := range f.machines {
		owed, renewed = owed+m.owed, renewed+m.renewed
		if m.gone {
			lost++
		} else if m.renewalDue || m.renewed != m.owed {
			t.Errorf("%s: %d renewals due, %d done", m.name, m.owed, m.renewed)
		}
	}
	t.Logf("renewals: %d due, %d done; %d machines lost to the silent build; %d ticks, %d refused or failed calls", owed, renewed, lost, f.ticks, f.errors)
	if renewed == 0 {
		t.Error("no renewal ran")
	}
}

// Machines that somebody upgrades further, or back, after a rollout are left as
// they are: not ordered again, not halted for, and left alone by going back.
func TestServedRolloutLeavesMachinesChangedByPackage(t *testing.T) {
	f, artifacts, tok := newSimFleet(t, 5, 6*time.Second, map[string]string{"1.0.0": "good", "2.0.0": "good"})
	f.tick()
	for i, ring := range []string{"canary", "early", "broad", "broad", "broad"} {
		if err := f.h.srv.orch.AssignAgentUpgradeRing(t.Context(), f.h.tenant, f.machines[i].rowID, ring); err != nil {
			t.Fatal(err)
		}
	}
	downgraded, upgraded, away := f.machines[0], f.machines[2], f.machines[3]
	away.off = true
	f.tick()
	time.Sleep(f.grace + time.Second)
	open := func(key string, body map[string]any) {
		t.Helper()
		if status, raw := secretsReqKey(t, f.h, http.MethodPost, "/api/v1/agents/upgrade-campaign", tok, key, body); status != http.StatusCreated {
			t.Fatalf("open %s: %d %s", key, status, raw)
		}
	}
	complete := func() bool {
		c := f.campaign()
		if c.Status == fleet.StateHalted {
			t.Fatalf("halted: %s", c.Reason)
		}
		return c.Status == fleet.StateComplete
	}
	long := 10 * time.Minute
	open("forward", map[string]any{"target_version": "2.0.0", "artifacts": artifacts("2.0.0")})
	f.drive("rollout", long, func() bool { on, _ := f.running("2.0.0"); return complete() && on == 4 })
	ordered := f.orders["2.0.0"]

	downgraded.version, upgraded.version = "1.0.0", "2.1.0"
	away.off, away.version = false, "3.0.0"
	// Long enough for a silence to be called one.
	until := time.Now().Add(2 * f.grace)
	f.drive("after the changes", long, func() bool { complete(); return time.Now().After(until) })
	if f.orders["2.0.0"] != ordered {
		t.Fatalf("%d more orders after the changes", f.orders["2.0.0"]-ordered)
	}

	show := func(query string) (out struct {
		Machines     map[string]int `json:"machines"`
		HoldingTotal int            `json:"holding_total"`
		Previous     string         `json:"previous_version"`
		Holding      []struct {
			Name   string `json:"name"`
			State  string `json:"state"`
			Reason string `json:"reason"`
		} `json:"holding"`
	}) {
		t.Helper()
		status, raw := secretsReq(t, f.h, http.MethodGet, "/api/v1/agents/upgrade-campaign"+query, tok, nil)
		if status != http.StatusOK {
			t.Fatalf("show: %d %s", status, raw)
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	view := show("")
	if view.Machines["newer"] != 2 || view.Machines["held"] != 1 || view.HoldingTotal != 3 {
		t.Fatalf("view %+v", view)
	}
	held := show("?holding_state=held")
	if len(held.Holding) != 1 || held.Holding[0].Name != downgraded.name || !strings.Contains(held.Holding[0].Reason, "changed on the machine") {
		t.Fatalf("held %+v", held)
	}
	second := show("?holding_state=newer&holding_offset=1&holding_limit=1")
	if second.HoldingTotal != 2 || len(second.Holding) != 1 || second.Holding[0].Name != away.name || second.Holding[0].Reason != "runs a newer release" {
		t.Fatalf("second page %+v", second)
	}
	for _, bad := range []string{"?holding_state=lost", "?holding_limit=0", "?holding_limit=201", "?holding_offset=-1"} {
		if status, _ := secretsReq(t, f.h, http.MethodGet, "/api/v1/agents/upgrade-campaign"+bad, tok, nil); status != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, status)
		}
	}

	open("back", map[string]any{"go_back": true, "artifacts": artifacts("1.0.0")})
	if got := show("").Previous; got != "2.0.0" {
		t.Fatalf("going back leaves %q, want the release of the ended rollout", got)
	}
	f.drive("going back", long, func() bool {
		return complete() && f.machines[1].version == "1.0.0" && f.machines[4].version == "1.0.0"
	})
	if upgraded.version != "2.1.0" || away.version != "3.0.0" {
		t.Fatalf("going back pulled machines down: %s %s", upgraded.version, away.version)
	}
}
