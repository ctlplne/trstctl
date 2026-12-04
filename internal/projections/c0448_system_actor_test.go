// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
)

// C0448: only the fixed host-command actor is exempt from "minted for another";
// a tenant subject that merely starts with "trstctl:" is an ordinary minter.
func TestC0448OnlyTheNamedSystemActorIsNotDelegation(t *testing.T) {
	if apiTokenMintedForAnother(&events.Actor{Subject: eventspec.LocalTokenCreateActor}, "alice") {
		t.Fatal("the host token command was treated as delegation")
	}
	if !apiTokenMintedForAnother(&events.Actor{Subject: "trstctl:mallory"}, "bundle-run:bob") {
		t.Fatal("a trstctl:-prefixed tenant subject was treated as a system actor")
	}
	if !apiTokenMintedForAnother(&events.Actor{Subject: "carol"}, "alice") {
		t.Fatal("an ordinary minter for another subject was not delegation")
	}
	if apiTokenMintedForAnother(nil, "alice") {
		t.Fatal("an absent actor was treated as delegation")
	}
}
