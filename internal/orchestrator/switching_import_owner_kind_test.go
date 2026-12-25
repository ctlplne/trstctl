// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestImportedOwnerKindTellsAPersonFromATeamMailbox(t *testing.T) {
	for email, want := range map[string]store.OwnerKind{
		"ana.silva@example.test":   store.OwnerUser,
		"ops-billing@example.test": store.OwnerTeam,
		"pki@example.test":         store.OwnerTeam,
		"team.2@example.test":      store.OwnerTeam,
		"web.team@example.test":    store.OwnerTeam,
		"Ops.Zurich@example.test":  store.OwnerTeam,
		"a.b@example.test":         store.OwnerTeam,
		"first.middle.last@x.test": store.OwnerTeam,
		"":                         store.OwnerTeam,
	} {
		if got := importedOwnerKind(email); got != want {
			t.Errorf("importedOwnerKind(%q) = %q, want %q", email, got, want)
		}
	}
}
