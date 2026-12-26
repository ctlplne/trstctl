// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/store"
)

// WithAgentJobClaimability checks the assembled channel at request time. It
// exposes only runtime claim authority, not another tenant's queue contents.
// An absent provider refuses agent-owned endpoint work.
func WithAgentJobClaimability(provider func(string) bool) Option {
	return func(c *config) { c.agentJobClaimable = provider }
}

// Preview and durable execution must require the same job kind the dispatcher
// will enqueue. Host key generation uses endpoint.renew even for first issuance;
// connector.deploy alone cannot execute that CSR-and-install workflow.
func (a *API) validateEndpointExecutionReady(ctx context.Context, tenantID string, target endpointBindingTargetSummary) error {
	kind := ""
	if custody.TargetGeneratesKeyOnHost(target.Connector, target.Config) {
		kind = "endpoint.renew"
	} else if a.connectorRegistry.TargetVantageFor(target.Connector) != connector.VantageControlPlane {
		kind = "connector.deploy"
		// A59: a cloud store's deploy runs on the control plane's own client
		// while the tenant has no network relay enrolled, so no claimable
		// agent kind is required for it then.
		if connector.ControlPlaneCarriesNatively(target.Connector) && a.store != nil {
			if hasRelay, err := a.store.TenantHasNetworkRelay(ctx, tenantID); err == nil && !hasRelay {
				kind = ""
			}
		}
	}
	if kind == "" && a.store != nil {
		// A63: a plugin-backed target whose plugin a network relay reports
		// carrying is relay work and needs the deploy kind claimable.
		if _, shipped := connector.ShippedTargetVantage(target.Connector); !shipped && !a.connectorRegistry.Has(target.Connector) {
			if carries, err := a.store.TenantNetworkRelayCarriesPlugin(ctx, tenantID, target.Connector); err == nil && carries {
				kind = "connector.deploy"
			}
		}
	}
	if kind == "" {
		return nil
	}
	if a.agentJobClaimable == nil || !a.agentJobClaimable(kind) {
		return errStatus(http.StatusServiceUnavailable,
			"endpoint execution requires an assembled agent channel with "+kind+
				" enabled in agent_channel.claimable_job_kinds; ask the control-plane operator to enable that exact job kind, then preview again")
	}
	return nil
}

// reviewedHostDeployment pins rollback, containment and purge to a finished
// host job. The receipt can be visible before the report handler completes
// the claim. Allow one retry outside the read transaction, then let the API
// return Retry-After if the host is still changing the certificate.
func (a *API) reviewedHostDeployment(ctx context.Context, tenantID, targetID string) (store.HostDeployEvidence, bool, error) {
	evidence, found, err := a.store.SettledHostDeployEvidence(ctx, tenantID, targetID)
	if !errors.Is(err, store.ErrHostDeliveryUnsettled) {
		return evidence, found, err
	}
	select {
	case <-ctx.Done():
		return store.HostDeployEvidence{}, false, ctx.Err()
	case <-time.After(time.Second):
		return a.store.SettledHostDeployEvidence(ctx, tenantID, targetID)
	}
}

// A containment preview is an operator promise that an enrolled host can claim
// the stop job. Check the mounted channel and its explicit allowlist before
// showing a ready review or accepting either the standalone or compound command.
func (a *API) validateContainmentExecutionReady() error {
	if a.agentJobClaimable == nil || !a.agentJobClaimable("endpoint.contain") {
		return errStatus(http.StatusServiceUnavailable,
			"host containment requires an assembled agent channel with endpoint.contain enabled in agent_channel.claimable_job_kinds; ask the control-plane operator to enable that exact job kind, then preview again")
	}
	return nil
}

// requireAgentJobKind refuses work that only an agent can carry out while no
// agent may claim it: queued, it would stand still without saying why.
func (a *API) requireAgentJobKind(kind, work string) error {
	if a.agentJobClaimable == nil || a.agentJobClaimable(kind) {
		return nil
	}
	return errStatus(http.StatusServiceUnavailable, work+" needs "+kind+
		" enabled in agent_channel.claimable_job_kinds; ask the control-plane operator to enable it, then try again")
}

// A purge preview promises that an enrolled host can claim the removal job.
func (a *API) validatePurgeExecutionReady() error {
	if a.agentJobClaimable == nil || !a.agentJobClaimable("endpoint.purge") {
		return errStatus(http.StatusServiceUnavailable,
			"host material removal requires an assembled agent channel with endpoint.purge enabled in agent_channel.claimable_job_kinds; ask the control-plane operator to enable that exact job kind, then preview again")
	}
	return nil
}

// requireHostProbeForPostQuantum refuses to preview a post-quantum binding for a host whose
// agent reports that it cannot check a served ML-DSA certificate: an earlier version without
// tls_probe_openssl. It would refuse the job after the control plane queued it; saying so now
// saves an identity that cannot issue.
func (a *API) requireHostProbeForPostQuantum(ctx context.Context, tenantID, algorithm string, target endpointBindingTargetSummary) error {
	if !strings.HasPrefix(algorithm, "ML-DSA") || !custody.TargetGeneratesKeyOnHost(target.Connector, target.Config) {
		return nil
	}
	var cfg struct {
		RequiredAgentID string `json:"required_agent_id"`
	}
	if json.Unmarshal(target.Config, &cfg) != nil || cfg.RequiredAgentID == "" {
		return nil
	}
	agent, err := a.store.GetAgent(ctx, tenantID, cfg.RequiredAgentID)
	if err != nil {
		return nil
	}
	if probe := agentReportedHostTLSProbe(agent); probe != nil && !*probe {
		return errStatus(http.StatusUnprocessableEntity,
			"agent "+agent.Name+" cannot check an "+algorithm+" certificate that a service serves. Install the present version of the agent on that host, "+
				"start it with its host profile and preview again; an older version needs tls_probe_openssl in its host profile, set to an OpenSSL that supports ML-DSA")
	}
	return nil
}
