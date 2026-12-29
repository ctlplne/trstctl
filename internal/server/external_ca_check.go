// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/projections"
)

// externalCACheckTimeout bounds one whole connection check.
const externalCACheckTimeout = 30 * time.Second

// externalCAProbeFromConfig asks a configured CA's address for any answer
// through the same client, trust and outbound rules that orders use. Kinds that
// call no URL of their own have none.
func externalCAProbeFromConfig(item config.ExternalCAConfig, guard *egress.Guard) func(context.Context) error {
	endpoint := externalCAConfigEndpoint(item)
	if item.Type == "shellca" || item.Type == "azurekv" || endpoint == "" {
		return nil
	}
	return func(ctx context.Context) error {
		client, cleanup, err := externalCAHTTPClient(endpoint, item.Network, guard)
		if err != nil {
			return err
		}
		defer cleanup()
		defer client.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		// Any status shows that the address answers and its certificate is
		// trusted; what the CA lets this account do is asked next.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return resp.Body.Close()
	}
}

// unreachableReason says in plain words why no answer came, and what to do.
func unreachableReason(err error) string {
	var lookup *net.DNSError
	switch {
	case errors.Is(err, netsec.ErrSSRFBlocked), errors.Is(err, egress.ErrBlocked):
		return "The outbound network rules refuse this address. For a CA with a private address, set network.allow_private_endpoint and network.private_egress_cidrs."
	case errors.As(err, &lookup):
		return "The host name in the endpoint does not resolve. Check the endpoint."
	case crypto.IsCertificateTrustFailure(err):
		return "The TLS certificate of the CA is not trusted or does not match the name. Set network.root_ca_file to the CA's root, and network.server_name if the certificate uses another name."
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Nothing listens at this address and port. Check the endpoint and that the CA is running."
	case errors.Is(err, context.DeadlineExceeded):
		return "The CA did not answer in time. Check the address, the firewall and that the CA is running."
	default:
		return "No answer came from the CA. Check the endpoint, the network path and network.root_ca_file."
	}
}

// checkSteps runs the connection check of one CA. It issues, revokes and
// registers nothing.
func (e externalCAEntry) checkSteps(ctx context.Context) []api.ExternalCACheckStep {
	var steps []api.ExternalCACheckStep
	if e.probe != nil {
		if err := e.probe(ctx); err != nil {
			return []api.ExternalCACheckStep{{Name: "address and TLS", Detail: unreachableReason(err)}}
		}
		steps = append(steps, api.ExternalCACheckStep{Name: "address and TLS", OK: true, Detail: "The CA answers and its certificate is trusted."})
	}
	var found []ca.CheckStep
	switch implementation := e.revocationCA.(type) {
	case diagnosticExternalCA:
		found = checkExternalImplementation(ctx, implementation.inner)
	default:
		found = checkExternalImplementation(ctx, implementation)
	}
	for _, step := range found {
		steps = append(steps, api.ExternalCACheckStep{Name: step.Name, OK: step.OK, Detail: step.Detail})
	}
	return steps
}

func checkExternalImplementation(ctx context.Context, implementation ca.CA) []ca.CheckStep {
	if factory, ok := implementation.(factoryExternalCA); ok {
		built, cleanup, err := factory.factory(ctx)
		if cleanup != nil {
			defer cleanup()
		}
		if err != nil {
			return []ca.CheckStep{{Name: "settings and credential files",
				Detail: "The CA could not be set up from its settings. Check that every file reference exists, is readable only by trstctl and is not empty."}}
		}
		implementation = built
	}
	if checker, ok := implementation.(ca.Checker); ok {
		if steps := checker.Check(ctx); len(steps) > 0 {
			return steps
		}
	}
	return []ca.CheckStep{{Name: "credential", OK: true,
		Detail: "The credential files load. This kind of CA has no request that checks them without issuing; the first order does."}}
}

// CheckExternalCA checks one CA of the tenant and records the outcome.
func (r *externalCARegistry) CheckExternalCA(ctx context.Context, tenantID, id, idempotencyKey string) (api.ExternalCACheckResult, error) {
	entry, ok := r.byID[id]
	if !ok || !entry.boundTo(tenantID) {
		return api.ExternalCACheckResult{}, fmt.Errorf("%w: %s", api.ErrExternalCANotFound, id)
	}
	checkCtx, cancel := context.WithTimeout(ctx, externalCACheckTimeout)
	defer cancel()
	result := api.ExternalCACheckResult{ID: id, OK: true, CheckedAt: time.Now().UTC(), Steps: entry.checkSteps(checkCtx)}
	reason := "Every check passed."
	for _, step := range result.Steps {
		if !step.OK {
			result.OK, reason = false, step.Detail
			break
		}
	}
	if r.orch != nil {
		if err := r.orch.RecordExternalCAChecked(ctx, tenantID, idempotencyKey,
			projections.ExternalCAChecked{AuthorityID: id, OK: result.OK, Reason: ca.CleanSentence(reason)}); err != nil {
			return api.ExternalCACheckResult{}, err
		}
	}
	return result, nil
}
