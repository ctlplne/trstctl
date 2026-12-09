// SPDX-License-Identifier: BUSL-1.1

package mdmevidence_test

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/eventstest/serving"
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
	latest, found, err := mdmevidence.Latest(t.Context(), log, tenant, 0, "device-1")
	if err != nil || !found || latest.TransactionID != "authorized" {
		t.Fatalf("latest authorized attempt = %+v, found=%t err=%v", latest, found, err)
	}
	appendAttempt(scep.EventIssuanceObserved, scep.AttemptEvidence{
		TransactionID: "historical-issued", DeviceSerial: "DEVICE-1", Outcome: "ok", CertificateSerial: "1234",
	})
	latest, found, err = mdmevidence.Latest(t.Context(), log, tenant, 0, "device-1")
	if err != nil || !found || latest.TransactionID != "historical-issued" {
		t.Fatalf("latest minted attempt = %+v, found=%t err=%v", latest, found, err)
	}
}

var deviceDatabases serving.Databases

func TestMain(m *testing.M) { os.Exit(deviceDatabases.Run(m)) }

func TestLoadSerialsKeepsDeviceEvidenceSeparate(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	log := deviceDatabases.TenantLog(t, tenant)
	for _, row := range []struct{ serial, certificate string }{
		{"DEVICE-A", "a1"}, {"DEVICE-B", "b2"}, {"DEVICE-C", "c3"},
	} {
		payload, err := json.Marshal(scep.AttemptEvidence{
			TransactionID: "shared", DeviceSerial: row.serial, Outcome: "ok", CertificateSerial: row.certificate,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(t.Context(), events.Event{Type: scep.EventIssuanceObserved, TenantID: tenant, Data: payload}); err != nil {
			t.Fatal(err)
		}
	}
	attempts, err := mdmevidence.LoadSerials(t.Context(), log, tenant, 0, []string{"device-a", "device-b"})
	if err != nil || len(attempts) != 2 {
		t.Fatalf("selected attempts = %+v, err=%v", attempts, err)
	}
	got := map[string]string{}
	for _, attempt := range attempts {
		got[attempt.DeviceSerial] = attempt.CertificateSerial
	}
	if got["DEVICE-A"] != "a1" || got["DEVICE-B"] != "b2" || len(got) != 2 {
		t.Fatalf("device evidence = %v", got)
	}
}
