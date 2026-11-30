// SPDX-License-Identifier: BUSL-1.1

package mdmevidence_test

import (
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/mdmevidence"
	"trstctl.com/trstctl/internal/protocols/scep"
)

func TestLatestSCEPAttemptRequiresEnrollmentAuthority(t *testing.T) {
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const tenant = "11111111-1111-4111-8111-111111111111"
	when := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	appendAttempt := func(eventType string, evidence scep.AttemptEvidence) {
		t.Helper()
		payload, err := json.Marshal(evidence)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(t.Context(), events.Event{
			Type: eventType, TenantID: tenant, Time: when, Data: payload,
		}); err != nil {
			t.Fatal(err)
		}
		when = when.Add(time.Minute)
	}
	appendAttempt(scep.EventRequestObserved, scep.AttemptEvidence{
		TransactionID: "authorized", DeviceSerial: "DEVICE-1", Outcome: "ok", EnrollmentAuthorized: true,
	})
	appendAttempt(scep.EventRequestObserved, scep.AttemptEvidence{
		TransactionID: "historical-unverified", DeviceSerial: "DEVICE-1", Outcome: "ok",
	})
	latest, found, err := mdmevidence.Latest(t.Context(), log, tenant, "device-1")
	if err != nil || !found || latest.TransactionID != "authorized" {
		t.Fatalf("latest authorized attempt = %+v, found=%t err=%v", latest, found, err)
	}
	appendAttempt(scep.EventIssuanceObserved, scep.AttemptEvidence{
		TransactionID: "historical-issued", DeviceSerial: "DEVICE-1", Outcome: "ok", CertificateSerial: "1234",
	})
	latest, found, err = mdmevidence.Latest(t.Context(), log, tenant, "device-1")
	if err != nil || !found || latest.TransactionID != "historical-issued" {
		t.Fatalf("latest minted attempt = %+v, found=%t err=%v", latest, found, err)
	}
}
