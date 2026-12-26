// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Re-verifying endpoints on a schedule (epic D2).
//
// A post-deploy check proves the reload took effect at the moment of deploy.
// It says nothing about the weeks afterward, and the failure this epic exists
// to catch does not only happen at deploy time: a config reload elsewhere, a
// failover to a node that never got the file, an operator restoring an old
// backup — each leaves a listener serving a certificate nobody deployed, with
// every trstctl record still truthfully green.
//
// So verification has to be a loop, not an event. Without this the epic's own
// acceptance criterion — "detected within one verification interval" — has no
// interval to be within.

// defaultEndpointVerificationInterval is how often a relay re-probes.
//
// An hour rather than minutes: a probe is a real TCP+TLS handshake against
// production listeners, and a fleet of them every minute is a load pattern an
// operator did not ask for. An hour bounds the worst case — a certificate that
// stopped serving correctly is found within an hour — against a cost nobody
// notices.
const defaultEndpointVerificationInterval = time.Hour

// endpointVerificationBatch bounds how many endpoints ride in one job.
//
// A sweep amortises one claim over many endpoints, but an unbounded list would
// let one tenant's job hold a relay for an arbitrarily long time while other
// tenants' work waits behind it (AN-7).
const endpointVerificationBatch = 50

// RunEndpointVerificationScheduler enqueues periodic re-verification sweeps.
//
// It re-probes endpoints the estate already knows about, and probes, for the
// first time, a destination whose deployment target names the endpoint it
// serves (verify_address) once it has delivered an active certificate there
// (A244-L1). It never guesses a listener address from a target: a target that
// names none is left alone, and the application view says nothing observes it.
func (s *Server) RunEndpointVerificationScheduler(ctx context.Context) {
	if s.store == nil || s.outbox == nil {
		return
	}
	interval := s.endpointVerificationInterval
	if interval <= 0 {
		interval = defaultEndpointVerificationInterval
	}
	_, _ = s.RunEndpointVerificationOnce(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.RunEndpointVerificationOnce(ctx)
		}
	}
}

// RunEndpointVerificationOnce queues one re-verification sweep per tenant that
// has endpoints to re-probe, and returns how many endpoints were queued.
//
// Exported for served-path tests: the acceptance criterion is that a renewal
// which never lands is detected within one interval, and a test has to be able
// to run exactly one interval on demand.
func (s *Server) RunEndpointVerificationOnce(ctx context.Context) (int, error) {
	if s.store == nil || s.outbox == nil {
		return 0, nil
	}
	tenants, err := s.store.TenantsWithVerifiableEndpoints(ctx)
	if err != nil {
		return 0, err
	}
	queued := 0
	for _, tenantID := range tenants {
		n, err := s.queueEndpointVerificationSweep(ctx, tenantID)
		if err != nil {
			// One tenant's failure does not stop the others. A sweep that could
			// not be queued is retried on the next tick, which is a better
			// outcome than a scheduler that stops at the first bad tenant.
			continue
		}
		queued += n
	}
	return queued, nil
}

// queueEndpointVerificationSweep enqueues one tenant's sweep.
func (s *Server) queueEndpointVerificationSweep(ctx context.Context, tenantID string) (int, error) {
	rows, err := s.store.ListEndpointVerifications(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	reviewed, err := s.store.ReviewedApplicationDestinations(ctx, tenantID)
	if err != nil {
		return 0, err
	}

	// Display ordering puts mismatches first. It must not select the expected
	// certificate: a relay can observe a newer deployment while still comparing
	// it with the expectation captured by an earlier sweep. Post-deploy and
	// rollback observations are local-vantage records and carry that operation's
	// expected identity, including when the listener failed to serve it.
	// Keep the display priority for endpoints, but resolve each expectation from
	// its deployment observation before falling back to relay-only history.
	local := make(map[string]store.EndpointVerification)
	for _, row := range rows {
		if row.Vantage == "local" && row.Address != "" && row.ExpectedFingerprint != "" {
			local[row.EndpointID] = row
		}
	}
	sweep := endpointSweep{server: s, tenantID: tenantID, agents: map[string]bool{}, local: map[string][]relay.EndpointExpectation{}}
	seen := map[string]bool{}
	// The completed, route-bound delivery supersedes an older relay
	// expectation, including after rollback. Reserve the ordinary batch
	// for unrelated work so a large review cannot displace it.
	for _, target := range reviewed {
		seen[target.EndpointID] = true
	}
	// A site whose installation nobody confirmed is looked at on its own schedule.
	unconfirmed, err := s.store.ListUnconfirmedInstallations(ctx, tenantID, nil, installationCheckBatch)
	if err != nil {
		return 0, err
	}
	for _, site := range unconfirmed {
		seen[site.TargetID] = true
	}
	intent := relay.EndpointVerifyIntent{}
	for _, r := range rows {
		if store.IsApplicationReading(r.EndpointID) {
			continue
		}
		if deployed, ok := local[r.EndpointID]; ok {
			r = deployed
		}
		if seen[r.EndpointID] || r.Address == "" || r.ExpectedFingerprint == "" || sweep.full(r.Address, len(intent.Endpoints)) {
			continue
		}
		seen[r.EndpointID] = true
		expectation := relay.EndpointExpectation{
			EndpointID: r.EndpointID,
			Address:    r.Address,
			// The expectation is the control plane's own record of what should
			// be there, never the agent's last observation. Re-probing against
			// what was last SEEN would ratify a divergence: an endpoint serving
			// the wrong certificate would be re-verified as correct on the
			// second sweep, and the alarm would silence itself.
			Fingerprint: r.ExpectedFingerprint,
		}
		target, err := s.addEndpointVerificationTargetContext(ctx, tenantID, &expectation)
		if err != nil {
			return 0, err
		}
		own, err := sweep.byHost(ctx, target, expectation)
		if err != nil {
			return 0, err
		}
		if own {
			continue
		}
		if len(intent.Endpoints) < endpointVerificationBatch {
			intent.Endpoints = append(intent.Endpoints, expectation)
		}
	}
	// A244-L1: a destination nothing has observed yet. Its target names the
	// endpoint it serves (verify_address); the first probe expects the
	// certificate it delivered. Without this a destination whose connector
	// reads nothing back (a cloud certificate store) stayed "delivered" for
	// good, because the loop above only re-probes endpoints already observed.
	if room := endpointVerificationBatch - len(intent.Endpoints); room > 0 {
		destinations, err := s.store.DestinationsAwaitingVerification(ctx, tenantID, room)
		if err != nil {
			return 0, err
		}
		for _, d := range destinations {
			if seen[d.TargetID] {
				continue
			}
			seen[d.TargetID] = true
			expectation := relay.EndpointExpectation{EndpointID: d.TargetID, Address: d.Address, Fingerprint: d.Fingerprint}
			target, err := s.addEndpointVerificationTargetContext(ctx, tenantID, &expectation)
			if err != nil {
				return 0, err
			}
			own, err := sweep.byHost(ctx, target, expectation)
			if err != nil {
				return 0, err
			}
			if own {
				continue
			}
			intent.Endpoints = append(intent.Endpoints, expectation)
		}
	}
	for _, target := range reviewed {
		intent.Endpoints = append(intent.Endpoints, relay.EndpointExpectation{
			EndpointID: target.EndpointID, Address: target.Address, ServerName: target.ServerName,
			Connector: target.Connector, Fingerprint: target.Fingerprint,
		})
	}
	if len(intent.Endpoints) == 0 && len(sweep.local) == 0 {
		return 0, nil
	}

	// The idempotency key carries the interval bucket, so a scheduler that runs
	// twice inside one interval — a restart, an overlapping tick — enqueues one
	// sweep rather than two. Without it a flapping process would queue work
	// faster than relays could drain it.
	bucket := time.Now().UTC().Truncate(s.effectiveEndpointVerificationInterval()).Format(time.RFC3339)
	idem := "endpoint-verify-sweep:" + bucket
	err = s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// The ordinary sweep plus at most 100 reviewed destinations fit
		// in three bounded jobs. Commit them together or queue none.
		for start := 0; start < len(intent.Endpoints); start += endpointVerificationBatch {
			key := idem
			if start != 0 {
				key += ":" + strconv.Itoa(start/endpointVerificationBatch)
			}
			end := min(start+endpointVerificationBatch, len(intent.Endpoints))
			payload, err := json.Marshal(relay.EndpointVerifyIntent{Endpoints: intent.Endpoints[start:end]})
			if err != nil {
				return err
			}
			if _, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: tenantID, Destination: relay.KindEndpointVerify,
				IdempotencyKey: key, Payload: payload,
			}); err != nil {
				return err
			}
		}
		return sweep.queueLocal(ctx, tx, bucket)
	})
	if err != nil {
		return 0, err
	}
	return len(intent.Endpoints) + sweep.localCount, nil
}

// endpointSweep collects the listeners that only their own machine can reach. Such an address,
// 127.0.0.1:443 for example, means another machine to a relay, which then reports a healthy
// server as unreachable. The host's own agent repeats these checks, each about its own listeners.
type endpointSweep struct {
	server     *Server
	tenantID   string
	agents     map[string]bool // whether an agent can take the work, by agent
	local      map[string][]relay.EndpointExpectation
	localCount int
	looked     int
}

// full reports whether this sweep has no room for one more listener at address. Both halves
// have the bound of one job. The list starts with what was not seen well for longest, so the
// next sweeps take what this one leaves.
func (e *endpointSweep) full(address string, relayed int) bool {
	if relay.LocalAddress(address) {
		return e.localCount >= endpointVerificationBatch || e.looked >= 4*endpointVerificationBatch
	}
	return relayed >= endpointVerificationBatch
}

// byHost takes a listener that only the destination's own host can reach and reports whether
// it is one. Without an agent that can look, nobody does until the next delivery.
func (e *endpointSweep) byHost(ctx context.Context, target *store.DeploymentTarget, want relay.EndpointExpectation) (bool, error) {
	if target == nil || !relay.LocalAddress(want.Address) {
		return false, nil
	}
	e.looked++
	agentID := hostAgentOf(*target)
	if agentID == "" {
		return false, nil // a relay delivers there and means its own machine
	}
	able, known := e.agents[agentID]
	if !known {
		agent, err := e.server.store.GetAgent(ctx, e.tenantID, agentID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		able = err == nil && agent.OffboardedAt == nil && agentTakes(agent, relay.KindEndpointLocalVerify)
		e.agents[agentID] = able
	}
	if able {
		e.local[agentID] = append(e.local[agentID], want)
		e.localCount++
	}
	return true, nil
}

// queueLocal asks each host once. A host that still has the last question, because it is off,
// gets no second one.
func (e *endpointSweep) queueLocal(ctx context.Context, tx pgx.Tx, bucket string) error {
	for _, agentID := range slices.Sorted(maps.Keys(e.local)) {
		open, err := e.server.store.AgentHasOpenWorkTx(ctx, tx, e.tenantID, relay.KindEndpointLocalVerify, agentID)
		if err != nil {
			return err
		}
		if open {
			continue
		}
		payload, err := json.Marshal(relay.EndpointVerifyIntent{Vantage: transport.VantageLocal, Endpoints: e.local[agentID]})
		if err != nil {
			return err
		}
		if _, err := e.server.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: e.tenantID, Destination: relay.KindEndpointLocalVerify,
			IdempotencyKey: "endpoint-local-verify:" + bucket + ":" + agentID, Payload: payload,
			EffectLane: "endpoint-local-verify:" + agentID, RequiredAgentRole: mtls.AgentRoleHost, RequiredAgentID: agentID,
		}); err != nil {
			return err
		}
	}
	return nil
}

// hostAgentOf names the agent that does a destination's work on its own machine. It is empty
// where a relay or the control plane does it.
func hostAgentOf(target store.DeploymentTarget) string {
	if vantage, known := connector.EffectiveTargetVantage(target.Type, target.Config); !known || vantage != connector.VantageHostAgent {
		return ""
	}
	id, err := connector.TargetHostAgentID(target.Config)
	if err != nil {
		return ""
	}
	return id
}

// agentTakes reports whether an agent says that it ships a kind of work and was started with
// what the kind needs. An older agent says nothing about a kind it does not know.
func agentTakes(agent store.Agent, kind string) bool {
	if !slices.Contains(agent.Roles, mtls.AgentRoleHost) {
		return false
	}
	var report transport.ExecutorReport
	if len(agent.Executors) == 0 || json.Unmarshal(agent.Executors, &report) != nil {
		return false
	}
	return slices.ContainsFunc(report.Kinds, func(k transport.ExecutorKind) bool {
		return k.Kind == kind && len(k.MissingFlags) == 0
	})
}

// A retained fingerprint does not describe the connection protocol. Registered
// connector targets supply that context and the configured SNI, confined to this
// tenant. Legacy observations without a target retain their direct-TLS contract.
// The expected fingerprint remains the control plane's expectation, never the
// last observed certificate. Each sweep is bounded to 50 target lookups.
//
// It returns the target, or nil for an observation without one.
func (s *Server) addEndpointVerificationTargetContext(ctx context.Context, tenantID string, want *relay.EndpointExpectation) (*store.DeploymentTarget, error) {
	if _, err := uuid.Parse(want.EndpointID); err != nil {
		return nil, nil
	}
	target, err := s.store.GetDeploymentTarget(ctx, tenantID, want.EndpointID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var config struct {
		Address    string `json:"verify_address"`
		ServerName string `json:"verify_server_name"`
		Protocol   string `json:"verify_protocol"`
	}
	if err := json.Unmarshal(target.Config, &config); err != nil {
		return nil, err
	}
	want.Connector, want.ServerName, want.Protocol = target.Type, config.ServerName, config.Protocol
	// A corrected check address is where the listener is now.
	if address := strings.TrimSpace(config.Address); address != "" {
		want.Address = address
	}
	return &target, nil
}

func (s *Server) effectiveEndpointVerificationInterval() time.Duration {
	if s.endpointVerificationInterval > 0 {
		return s.endpointVerificationInterval
	}
	return defaultEndpointVerificationInterval
}

var _ = store.EndpointVerification{}
