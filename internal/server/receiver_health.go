// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	dnsrfc2136 "trstctl.com/trstctl/internal/dns/rfc2136"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
)

// receiverHealth records what one delivery showed about the CA or DNS server it
// called: whether it answered, and whether it failed as a whole.
type receiverHealth struct{ answered, unwell atomic.Bool }

type receiverHealthKey struct{}

// watchReceiver returns a context under which watched HTTP clients report.
func watchReceiver(ctx context.Context) (context.Context, *receiverHealth) {
	health := &receiverHealth{}
	return context.WithValue(ctx, receiverHealthKey{}, health), health
}

// judge marks a failure as the command's own unless the delivery showed that the
// receiver does not work: no connection, a server error or a refused credential.
func (h *receiverHealth) judge(err error) error {
	if err == nil || h.unwell.Load() {
		return err
	}
	var network net.Error
	var rcode *dnsrfc2136.RcodeError
	switch {
	case errors.As(err, &rcode):
		if rcode.ServerFault() {
			return err
		}
		return orchestrator.CommandFailure(err, true)
	case errors.As(err, &network) && !h.answered.Load():
		return err
	}
	return orchestrator.CommandFailure(err, h.answered.Load())
}

// watchedTransport reports each exchange to the delivery that made it.
type watchedTransport struct{ next http.RoundTripper }

func (t watchedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	health, _ := req.Context().Value(receiverHealthKey{}).(*receiverHealth)
	if health == nil {
		return resp, err
	}
	switch {
	case err != nil:
		// A canceled delivery says nothing about the receiver.
		if !errors.Is(err, context.Canceled) {
			health.unwell.Store(true)
		}
	case resp.StatusCode >= http.StatusInternalServerError || resp.StatusCode == http.StatusUnauthorized:
		health.unwell.Store(true)
	default:
		health.answered.Store(true)
	}
	return resp, err
}

// CloseIdleConnections keeps the client's own method working.
func (t watchedTransport) CloseIdleConnections() {
	if closer, ok := t.next.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// dnsAPIClient is the guarded client for a DNS provider's HTTP API.
func dnsAPIClient(opts netsec.SafeClientOptions) *http.Client {
	opts.AllowPrivateCIDRs = append([]netip.Prefix(nil), opts.AllowPrivateCIDRs...)
	client := netsec.SafeClientWithOptions(30*time.Second, opts)
	client.Transport = watchedTransport{client.Transport}
	return client
}

// publishRevocation delivers a revocation. One identity's revocation that fails
// says nothing about another's, so only an authority's own lane keeps a circuit.
func (d *issuanceDispatcher) publishRevocation(ctx context.Context, m orchestrator.Message) error {
	ctx, health := watchReceiver(ctx)
	err := health.judge(d.handleRevoke(ctx, m))
	if err != nil && m.EffectLane == m.Destination {
		return orchestrator.CommandFailure(err, false)
	}
	return err
}
