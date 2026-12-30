// SPDX-License-Identifier: LicenseRef-trstctl-EE

package device_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

// Override one management read. Both simulated units still perform their own
// writes and keep independent profile state.
type deviceRead struct {
	url, body string
}

func (d deviceRead) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet && r.URL.String() == d.url {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(d.body)), Header: make(http.Header)}, nil
	}
	return http.DefaultTransport.RoundTrip(r)
}

func (l *lab) requireRenewal(id int64) report {
	l.t.Helper()
	got := l.renew(id)
	if got.outcome != "executed" || !got.hsm.Bound || got.hsm.Made == nil {
		l.t.Fatalf("initial renewal %d = %q, %s", id, got.outcome, got.detail)
	}
	return got
}

func TestHSMRollbackRetryChecksBothProfiles(t *testing.T) {
	l := combinations()["onboard, pair, manual sync"](t)
	first := l.requireRenewal(31)
	l.requireRenewal(32)
	back := *first.hsm.Made
	l.a.FailNext("POST", "/mgmt/tm/cm")
	if got := l.rollback(33, &back, first.fingerprint); got.outcome == "executed" || got.hsm.Restored != nil {
		t.Fatal("reported restored after sync failed")
	}
	a, _ := l.a.Profile(profile)
	b, _ := l.b.Profile(profile)
	if a.Key != back.Key || b.Key != object(32) {
		t.Fatalf("expected an interrupted rollback, got active %q, standby %q", a.Key, b.Key)
	}
	if got := l.rollback(33, &back, first.fingerprint); got.outcome == "executed" || got.hsm.Restored != nil {
		t.Fatalf("reported %q and restored=%v while standby still uses the successor", got.outcome, got.hsm.Restored != nil)
	}
	syncByHand(t, l.a)
	if got := l.rollback(33, &back, first.fingerprint); got.outcome != "executed" || got.hsm.Restored == nil {
		t.Fatalf("retry after reviewed sync = %q, %s", got.outcome, got.detail)
	}
	l.wantServes("reviewed repair", back.Key)
}

func TestHSMSameKeyDoesNotProveTheBinding(t *testing.T) {
	for _, tc := range []struct{ action, unit, field string }{
		{"renew", "active", "cert"}, {"renew", "standby", "chain"},
		{"rollback", "active", "chain"}, {"rollback", "standby", "cert"},
	} {
		t.Run(tc.action+"/"+tc.unit+"/"+tc.field, func(t *testing.T) {
			l := combinations()["onboard, pair, automatic sync"](t)
			first := l.requireRenewal(31)
			back := *first.hsm.Made
			host := l.a.URL()
			if tc.unit == "standby" {
				host = l.b.URL()
			}
			slot := map[string]string{"name": "default", "cert": back.Cert, "key": back.Key, "chain": back.Chain}
			slot[tc.field] = "old.crt"
			body, err := json.Marshal(map[string]any{"certKeyChain": []map[string]string{slot}})
			if err != nil {
				t.Fatal(err)
			}
			l.client = &http.Client{Transport: deviceRead{host + "/mgmt/tm/ltm/profile/client-ssl/" + profile, string(body)}}
			var got report
			if tc.action == "renew" {
				got = l.renew(31)
			} else {
				got = l.rollback(33, &back, first.fingerprint)
			}
			if got.outcome == "executed" || got.hsm.Restored != nil || got.hsm.Bound {
				t.Fatalf("accepted stale %s on %s, outcome=%q bound=%v restored=%v", tc.field, tc.unit, got.outcome, got.hsm.Bound, got.hsm.Restored != nil)
			}
			l.client = http.DefaultClient
			l.wantServes("no key removed", back.Key)
			l.wantKeys("no key removed", 1)
		})
	}
}

func TestHSMRenewalRetryConfirmsTheSave(t *testing.T) {
	l := combinations()["onboard, single, no commands"](t)
	for attempt := 1; attempt <= 2; attempt++ {
		l.a.FailNext("POST", "/mgmt/tm/sys/config")
		if got := l.renew(31); got.outcome == "executed" {
			t.Fatalf("attempt %d reported success without a confirmed save", attempt)
		}
		l.wantServes("running after failed save", object(31))
	}
	l.requireRenewal(31)
	l.wantKeys("resume without minting another key", 1)
}

func TestHSMReusedKeyMustBelongToRequestedPartition(t *testing.T) {
	l := combinations()["nshield, single, partition"](t)
	first := l.requireRenewal(31)
	if first.hsm.Made.Partition != "part1" {
		t.Fatal("missing partition on original receipt")
	}
	l.plan.Partition = "part2" // Both partitions exist. The original key stayed in part1.
	writes := l.changedProfiles()
	got := l.renew(31)
	if got.outcome == "executed" || got.hsm.Made != nil || got.hsm.Bound || l.changedProfiles() != writes {
		t.Fatalf("accepted a key on another partition, outcome=%q claimed=%+v", got.outcome, got.hsm.Made)
	}
	l.wantKeys("do not delete the key on the other partition", 1)
	l.plan.Partition = "part1"
	l.requireRenewal(31)
}

func TestHSMPreviewRejectsAmbiguousHAEvidence(t *testing.T) {
	const status = `{"nestedStats":{"entries":{"status":{"description":"In Sync"}}}}`
	for _, tc := range []struct{ name, path, body string }{
		{"unknown peer role", "/mgmt/tm/cm/device", `{"items":[{"selfDevice":"true","name":"bigip-b.example","failoverState":"unknown"}]}`},
		{"two self devices", "/mgmt/tm/cm/device", `{"items":[{"selfDevice":true,"name":"bigip-b.example","failoverState":"standby"},{"selfDevice":true,"name":"other","failoverState":"standby"}]}`},
		{"missing mode", "/mgmt/tm/cm/device-group/~Common~dg-failover", `{"name":"dg-failover","type":"sync-failover"}`},
		{"ambiguous sync status", "/mgmt/tm/cm/sync-status", fmt.Sprintf(`{"entries":{"a":%s,"b":%s}}`, status, status)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := combinations()["onboard, pair, manual sync"](t)
			host := l.a.URL()
			if tc.path == "/mgmt/tm/cm/device" {
				host = l.b.URL()
			}
			l.client = &http.Client{Transport: deviceRead{host + tc.path, tc.body}}
			got := l.run(relay.KindConnectorTest, 51, l.payload(&l.plan, nil))
			var plan relay.Plan
			if err := json.Unmarshal([]byte(got.detail), &plan); err != nil || plan.Ready {
				t.Fatalf("preview did not refuse %s, ready=%v err=%v", tc.name, plan.Ready, err)
			}
			l.wantKeys("preview", 0)
		})
	}
}

func TestHSMMissingKeyPartitionCannotConfirmCustody(t *testing.T) {
	l := combinations()["nshield, single, partition"](t)
	l.requireRenewal(31)
	l.a.SetKeyStorage(object(31), "nethsm", "")
	got := l.renew(31)
	if got.outcome == "executed" || got.hsm.Made != nil || got.hsm.Bound {
		t.Fatalf("unknown partition became a verified key, outcome=%q", got.outcome)
	}
	l.wantKeys("preserve unconfirmed key", 1)
}

func TestHSMPendingStandbyChangeBlocksRenewal(t *testing.T) {
	l := combinations()["onboard, pair, manual sync"](t)
	l.b.OtherChange()
	got := l.renew(31)
	if got.outcome == "executed" || got.hsm.Bound || l.changedProfiles() != 0 {
		t.Fatalf("proceeded while the standby had a pending change, outcome=%q", got.outcome)
	}
	l.wantKeys("refused before key generation", 0)
}

// A command accepted by the device does not establish what key remains in the
// saved slot. Change the standby's key metadata during its save, after sync.
func TestHSMKeyStorageChangeDuringSave(t *testing.T) {
	for _, action := range []string{"renew", "rollback"} {
		t.Run(action, func(t *testing.T) {
			l := combinations()["onboard, pair, automatic sync"](t)
			var first report
			if action == "rollback" {
				first = l.requireRenewal(31)
				l.requireRenewal(32)
			}
			l.b.OnRequest(func(method, path, _ string) {
				if method == http.MethodPost && path == "/mgmt/tm/sys/config" {
					l.b.SetKeyStorage(object(31), "normal", "")
				}
			})
			var got report
			if action == "renew" {
				got = l.renew(31)
			} else {
				got = l.rollback(33, first.hsm.Made, first.fingerprint)
			}
			if got.outcome == "executed" || got.hsm.Restored != nil || got.hsm.Bound {
				t.Fatalf("confirmed hardware binding after standby reported software, outcome=%q", got.outcome)
			}
		})
	}
}

func TestHSMRollbackRetryConfirmsBothSaves(t *testing.T) {
	l := combinations()["onboard, pair, automatic sync"](t)
	first := l.requireRenewal(31)
	l.requireRenewal(32)
	for i, s := range l.servers() {
		s.FailNext("POST", "/mgmt/tm/sys/config")
		if got := l.rollback(33, first.hsm.Made, first.fingerprint); got.outcome == "executed" || got.hsm.Restored != nil {
			t.Fatalf("claimed rollback after an unconfirmed save on unit %d", i)
		}
	}
	got := l.rollback(33, first.hsm.Made, first.fingerprint)
	if got.outcome != "executed" || got.hsm.Restored == nil {
		t.Fatalf("rollback after recovery = %q, %s", got.outcome, got.detail)
	}
	l.wantServes("retried rollback", object(31))
}

func TestHSMRemovalRequiresMatchingEvidence(t *testing.T) {
	for _, name := range []string{"onboard, pair, manual sync", "nshield, single, partition", "onboard, single, no commands"} {
		t.Run(name, func(t *testing.T) {
			l := combinations()[name](t)
			first := *l.requireRenewal(31).hsm.Made
			l.requireRenewal(32)
			switch {
			case l.b != nil:
				l.b.OtherChange()
			case l.hsm != nil:
				first.KeyID = "" // A retained record without an ID still identifies the partition.
				l.a.SetKeyStorage(first.Key, "nethsm", "part2")
			default:
				l.a.SetKeyStorage(first.Key, "normal", "")
			}
			got := l.remove(41, first)
			if len(got.hsm.Kept) != 1 || !l.a.InstalledKey(first.Key) || !l.a.InstalledCert(first.Cert) {
				t.Fatalf("removed objects despite ambiguous evidence, kept=%d", len(got.hsm.Kept))
			}
			l.wantServes("removal stopped", object(32))
		})
	}
}
