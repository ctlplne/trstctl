// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/ctlog"
	"trstctl.com/trstctl/internal/discovery/ctmonitor"
	"trstctl.com/trstctl/internal/orchestrator"
)

type ctTestLogs map[string][]ctlog.Entry

func (l ctTestLogs) TreeSize(_ context.Context, url string) (int64, error) {
	return int64(len(l[url])), nil
}

func (l ctTestLogs) Entries(_ context.Context, url string, start, end int64) ([]ctlog.Entry, error) {
	return append([]ctlog.Entry(nil), l[url][start:min(end, int64(len(l[url])))]...), nil
}

// A certificate that is already alerted and then appears in a second log must not stop that log:
// its checkpoint moves and the certificates after it are read.
func TestACertificateAlreadyAlertedInAnotherLogDoesNotStopTheSecondLog(t *testing.T) {
	s, _, _ := recordingSpine(t)
	outbox := orchestrator.NewOutbox(s)
	at := func(index int64, name, serial string) ctlog.Entry {
		return ctlog.Entry{Index: index, Subject: "CN=" + name, Issuer: "CN=Public CA", AuthorityKeyID: "a1b2", SerialHex: serial,
			FingerprintSHA256: "fp-" + serial, DNSNames: []string{name}, NotAfter: time.Now().Add(90 * 24 * time.Hour).UTC().Truncate(time.Second)}
	}
	first := at(0, "shadow.example.com", "01")
	logs := ctTestLogs{"https://log-a": {first}, "https://log-b": nil}
	monitor := ctmonitor.New(logs, ctmonitor.KnownGoodFunc(func(context.Context, string, ctlog.Entry) (bool, error) { return false, nil }),
		ctmonitor.NewStoreAlerter(s, outbox), ctmonitor.Config{WatchedDomains: []string{"example.com"}, MaxBatch: 2})
	states := []ctmonitor.LogState{{URL: "https://log-a"}, {URL: "https://log-b"}}
	poll := func() {
		outcomes, _, err := monitor.PollAllDetailed(t.Context(), tenantA, states)
		if err != nil {
			t.Fatalf("poll: %v", err)
		}
		for i, o := range outcomes {
			if o.Status != ctmonitor.LogPollSucceeded {
				t.Fatalf("%s: status %s: %s", o.URL, o.Status, o.Error)
			}
			states[i].Checkpoint = o.Checkpoint
		}
	}
	poll()
	logs["https://log-b"] = []ctlog.Entry{first, at(1, "www.example.com", "02"), at(2, "vpn.example.com", "03")}
	for i := 0; i < 3; i++ {
		poll()
	}
	if states[1].Checkpoint != 3 {
		t.Fatalf("checkpoint of the second log is %d, want 3", states[1].Checkpoint)
	}
	var alerts int
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND idempotency_key LIKE 'ct-cert:%'`, tenantA).Scan(&alerts); err != nil {
		t.Fatal(err)
	}
	if alerts != 3 {
		t.Fatalf("alerts %d, want one for each of the three certificates", alerts)
	}
}
