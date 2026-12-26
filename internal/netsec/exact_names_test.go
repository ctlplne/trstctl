// SPDX-License-Identifier: BUSL-1.1

package netsec

import "testing"

func TestExactNameLeavesNoRoomForASearchDomain(t *testing.T) {
	for name, want := range map[string]string{
		"app.example.com":                 "app.example.com.",
		"app.example.com.":                "app.example.com.",
		"_acme-challenge.app.example.com": "_acme-challenge.app.example.com.",
		"mail._domainkey.example.com":     "mail._domainkey.example.com.",
		// A host of one label exists only in a search domain.
		"fileserver":                 "fileserver",
		"_acme-challenge.fileserver": "_acme-challenge.fileserver",
		"192.0.2.7":                  "192.0.2.7",
		"2001:db8::7":                "2001:db8::7",
		"":                           "",
	} {
		if got := ExactName(name); got != want {
			t.Errorf("ExactName(%q) = %q, want %q", name, got, want)
		}
	}
	for address, want := range map[string]string{
		"app.example.com:80": "app.example.com.:80",
		"[2001:db8::7]:443":  "[2001:db8::7]:443",
		"192.0.2.7:443":      "192.0.2.7:443",
		"no-port":            "no-port",
	} {
		if got := ExactAddress(address); got != want {
			t.Errorf("ExactAddress(%q) = %q, want %q", address, got, want)
		}
	}
}
