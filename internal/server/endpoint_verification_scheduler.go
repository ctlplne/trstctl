// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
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
	seen := map[string]bool{}
	// The completed, route-bound delivery supersedes an older relay
	// expectation, including after rollback. Reserve the ordinary batch
	// for unrelated work so a large review cannot displace it.
	for _, target := range reviewed {
		seen[target.EndpointID] = true
	}
	intent := relay.EndpointVerifyIntent{}
	for _, r := range rows {
		if store.IsApplicationReading(r.EndpointID) {
			continue
		}
		if deployed, ok := local[r.EndpointID]; ok {
			r = deployed
		}
		if seen[r.EndpointID] || r.Address == "" || r.ExpectedFingerprint == "" {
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
		if err := s.addEndpointVerificationTargetContext(ctx, tenantID, &expectation); err != nil {
			return 0, err
		}
		intent.Endpoints = append(intent.Endpoints, expectation)
		if len(intent.Endpoints) >= endpointVerificationBatch {
			break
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
			if err := s.addEndpointVerificationTargetContext(ctx, tenantID, &expectation); err != nil {
				return 0, err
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
	if len(intent.Endpoints) == 0 {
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
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(intent.Endpoints), nil
}

// A retained fingerprint does not describe the connection protocol. Registered
// connector targets supply that context and the configured SNI, confined to this
// tenant. Legacy observations without a target retain their direct-TLS contract.
// The expected fingerprint remains the control plane's expectation, never the
// last observed certificate. Each sweep is bounded to 50 target lookups.
func (s *Server) addEndpointVerificationTargetContext(ctx context.Context, tenantID string, want *relay.EndpointExpectation) error {
	if _, err := uuid.Parse(want.EndpointID); err != nil {
		return nil
	}
	target, err := s.store.GetDeploymentTarget(ctx, tenantID, want.EndpointID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var config struct {
		ServerName string `json:"verify_server_name"`
	}
	if err := json.Unmarshal(target.Config, &config); err != nil {
		return err
	}
	want.Connector, want.ServerName = target.Type, config.ServerName
	return nil
}

func (s *Server) effectiveEndpointVerificationInterval() time.Duration {
	if s.endpointVerificationInterval > 0 {
		return s.endpointVerificationInterval
	}
	return defaultEndpointVerificationInterval
}

var _ = store.EndpointVerification{}
