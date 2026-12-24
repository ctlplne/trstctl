// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"bytes"
	"encoding/pem"
	"testing"
	"time"
)

func TestEarlierLeafOfAccountNeedsTheSameAccountAndNames(t *testing.T) {
	leaf := func(b byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{b, b, b}})
	}
	now := time.Now()
	s := &Server{
		orders: map[string]*order{
			"old":   {id: "old", accountURL: "acct/1", status: statusValid, certID: "c1", domains: []string{"a.test", "b.test"}, createdAt: now.Add(-48 * time.Hour)},
			"newer": {id: "newer", accountURL: "acct/1", status: statusValid, certID: "c2", domains: []string{"b.test", "a.test"}, createdAt: now.Add(-24 * time.Hour)},
			"other": {id: "other", accountURL: "acct/2", status: statusValid, certID: "c3", domains: []string{"a.test", "b.test"}, createdAt: now.Add(-time.Hour)},
			"names": {id: "names", accountURL: "acct/1", status: statusValid, certID: "c4", domains: []string{"a.test"}, createdAt: now.Add(-time.Hour)},
			"now":   {id: "now", accountURL: "acct/1", domains: []string{"a.test", "b.test"}, createdAt: now},
		},
		certs: map[string][]byte{"c1": leaf(1), "c2": leaf(2), "c3": leaf(3), "c4": leaf(4)},
	}
	got := s.earlierLeafOfAccount(s.orders["now"])
	if !bytes.Equal(got, []byte{2, 2, 2}) {
		t.Fatalf("earlier leaf = %v; want the latest one the same account got for the same names", got)
	}
	s.orders["lone"] = &order{id: "lone", accountURL: "acct/3", domains: []string{"a.test", "b.test"}}
	if got := s.earlierLeafOfAccount(s.orders["lone"]); got != nil {
		t.Fatalf("an account with no earlier certificate has no proof, got %v", got)
	}
}
