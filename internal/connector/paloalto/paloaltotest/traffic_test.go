// SPDX-License-Identifier: BUSL-1.1

package paloaltotest

import (
	"testing"
	"testing/synctest"
	"time"

	"trstctl.com/trstctl/internal/crypto/infratest"
)

// Pause between the policy lookup and the upstream TLS handshake. If the
// device reports a finished commit here, a caller can switch the backend
// while this connection still has only the old certificate.
func TestCommitAccountsForHandshakesUsingTheOldPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fw := NewDevice(nil, Options{})
		defer fw.Close()
		add := func(name string) {
			t.Helper()
			if err := fw.Change(Administrator, "set", sharedPath+"/certificate/entry[@name='"+name+"']", "<public-key>"+name+"</public-key>"); err != nil {
				t.Fatal(err)
			}
		}
		add("old")
		rule := Rule{Name: "inspect", Destination: []string{"any"}, Certificates: []string{"old"}, LogSuccess: true}
		if err := fw.AddRule(Administrator, rule); err != nil {
			t.Fatal(err)
		}
		name, held, record := fw.match("vsys1", "203.0.113.10")
		if name != rule.Name || record == nil || len(held) != 1 || string(held[0].ChainPEM) != "old" {
			t.Fatal("the handshake did not start under the old policy")
		}
		add("new")
		path := deviceEntry + "/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='inspect']"
		if err := fw.Change(Administrator, "delete", path+"/log-success", ""); err != nil {
			t.Fatal(err)
		}
		rule.LogSuccess = false
		rule.Certificates = append(rule.Certificates, "new")
		done := make(chan error, 1)
		go func() { done <- fw.AddRule(Administrator, rule) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("commit returned during certificate selection: %v", err)
		default:
		}
		// Advance the virtual clock while the previous negotiation is open.
		time.Sleep(time.Second)
		released := time.Now()
		record(infratest.InspectedSession{Rule: name, Serial: "old"})
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if fw.jobs[len(fw.jobs)-1].finished.Before(released) {
			t.Error("commit time precedes the last selection under the old policy")
		}
		name, held, record = fw.match("vsys1", "203.0.113.10")
		if name != rule.Name || record == nil || len(held) != 2 {
			t.Fatal("the next handshake did not see both certificates")
		}
		record(infratest.InspectedSession{Rule: name, Serial: "new"})
		if logs := fw.Logs(); len(logs) != 1 || logs[0].Serial != "old" {
			t.Fatalf("only the first policy logged successful sessions, got %+v", logs)
		}
	})
}
