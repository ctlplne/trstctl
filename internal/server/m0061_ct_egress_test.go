// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/netsec"
)

func TestM0061CTLogClientHonorsAirGapGuard(t *testing.T) {
	guard, err := egress.NewGuard(egress.Config{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	client := netsec.SafeClient(0)
	logs := []string{"https://ct.attacker.example/log"}
	if err := guardCTLogClient(guard, logs, client); !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("air-gapped guard let a tenant-named CT log through: %v", err)
	}
	allowed, err := egress.NewGuard(egress.Config{Enabled: true, AllowHosts: []string{"ct.attacker.example"}})
	if err != nil {
		t.Fatal(err)
	}
	client = netsec.SafeClient(0)
	before := client.Transport
	if err := guardCTLogClient(allowed, logs, client); err != nil {
		t.Fatal(err)
	}
	if client.Transport == before {
		t.Fatal("allowlisted CT client transport was not wrapped by the guard")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://other.example/ct/v1/get-sth", nil)
	if _, err := client.Transport.RoundTrip(req); !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("wrapped transport allowed an off-list host: %v", err)
	}
	if err := guardCTLogClient(nil, logs, netsec.SafeClient(0)); err != nil {
		t.Fatalf("disabled guard must be a no-op: %v", err)
	}
}
