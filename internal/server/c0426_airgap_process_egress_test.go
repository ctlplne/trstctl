// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/netsec"
)

// C0426: with air-gap mode on, outbound paths that were never handed the
// guard (CT, audit feeds, observers, DNS updates, TLS probes) are refused the
// same public destinations, and each refusal moves the trip counter.
func TestC0426AirGapCoversClientsBuiltWithoutTheGuard(t *testing.T) {
	guard, err := egressGuardFromConfig(config.AirGap{
		Enabled: true, AllowPrivate: true,
		AllowHosts: []string{"collector.allowed.invalid"},
		AllowCIDRs: []string{"203.0.113.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	netsec.SetProcessEgressPolicy(guard)
	t.Cleanup(func() { netsec.SetProcessEgressPolicy(nil) })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// The shared tenant-endpoint client (CT submission, audit feed HTTP,
	// cloud discovery) is an SSRF-safe client with no guard wrapper.
	client, err := cloudHTTPClient("https://ct.public.invalid/ct/v1/add-chain", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get("https://ct.public.invalid/ct/v1/add-chain"); !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("public host through an unguarded client: %v, want egress.ErrBlocked", err)
	}
	if got := guard.Trips(); got != 1 {
		t.Fatalf("trips after the refused request = %d, want 1", got)
	}
	// An allowlisted name passes the policy; the request then fails on its own
	// (the name does not resolve), without a trip.
	if _, err := client.Get("https://collector.allowed.invalid/"); err == nil || errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("allowlisted host: %v, want a failure that is not the egress refusal", err)
	}
	if got := guard.Trips(); got != 1 {
		t.Fatalf("an allowlisted host moved the trip counter to %d", got)
	}

	// A syslog audit feed dials raw TLS: the resolved address is judged.
	_, err = deliverSyslogBatch(ctx, auditsink.FeedBatch{EndpointURL: "syslog+tls://198.51.100.7:6514"}, []byte("x"), nil)
	if !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("syslog feed to a public address: %v, want egress.ErrBlocked", err)
	}
	if got := guard.Trips(); got != 2 {
		t.Fatalf("trips after the refused syslog dial = %d, want 2", got)
	}
	// Dial controls (TLS probes, custom transports) see only the address.
	if err := netsec.SafeDialControl("tcp", "198.51.100.8:443", nil); !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("dial control on a public address: %v, want egress.ErrBlocked", err)
	}
	if err := netsec.SafeDialControl("tcp", "203.0.113.9:443", nil); err != nil {
		t.Fatalf("dial control on an allowlisted range: %v", err)
	}
	// A name-aware raw dial (RFC 2136, KMIP, a source database).
	if _, err := netsec.SafeDialContext(time.Second, netsec.SafeClientOptions{})(ctx, "udp", "ns.public.invalid:53"); !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("raw dial to a public name: %v, want egress.ErrBlocked", err)
	}

	// With the policy removed the same client is only SSRF-checked again.
	netsec.SetProcessEgressPolicy(nil)
	if _, err := client.Get("https://ct.public.invalid/"); errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("no policy installed, still refused: %v", err)
	}
}
