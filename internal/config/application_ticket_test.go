// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

func TestApplicationTicketBindingIsDedicatedAndTenantScoped(t *testing.T) {
	row := ApplicationTicketBinding{TenantID: "11111111-1111-1111-1111-111111111111", System: "operations", ApplicationID: "payments", Endpoint: "https://tickets.example.test/changes", TokenRef: "secret://tickets/bridge", Enabled: true}
	if err := ValidateApplicationTickets([]ApplicationTicketBinding{row}); len(err) != 0 {
		t.Fatal(err)
	}
	if err := ValidateApplicationTickets([]ApplicationTicketBinding{row, row}); len(err) == 0 {
		t.Fatal("duplicate binding accepted")
	}
	for kind, change := range map[string]func(*ApplicationTicketBinding){
		"unscoped":          func(b *ApplicationTicketBinding) { b.TenantID = "" },
		"missing app":       func(b *ApplicationTicketBinding) { b.ApplicationID = "" },
		"plaintext":         func(b *ApplicationTicketBinding) { b.Endpoint = "http://tickets.example.test" },
		"inline query":      func(b *ApplicationTicketBinding) { b.Endpoint += "?other=1" },
		"invalid reference": func(b *ApplicationTicketBinding) { b.TokenRef = "no-reference" },
		"unbounded private": func(b *ApplicationTicketBinding) { b.AllowPrivateEndpoint = true },
	} {
		b := row
		change(&b)
		if err := ValidateApplicationTickets([]ApplicationTicketBinding{b}); len(err) == 0 {
			t.Fatalf("%s accepted", kind)
		}
	}
}
