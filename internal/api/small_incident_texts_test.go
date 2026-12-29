// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/projections"
)

// Pausing a run that already waits says what it waits for, and a moved key file says that it
// may have been copied.
func TestPauseOfAWaitingRunAndAMovedKeySayWhatToDo(t *testing.T) {
	_, err := migration.PauseRun(migration.Run{Status: migration.RunPaused, AwaitingConfirmation: "host web2"}, "a phone call")
	if err == nil || !strings.Contains(err.Error(), `waits for a person to confirm group "host web2"`) {
		t.Errorf("pause of a waiting run: %v", err)
	}
	if got := projections.HostFileConsequence([]string{transport.ManagedFileMissing}, true); !strings.Contains(got, "may have copied it") {
		t.Errorf("a moved key: %s", got)
	}
	if got := projections.HostFileConsequence([]string{transport.ManagedFileMissing}, false); strings.Contains(got, "copied") {
		t.Errorf("a moved certificate: %s", got)
	}
}
