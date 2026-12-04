// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"math"
	"testing"

	"trstctl.com/trstctl/internal/agent/sshkrl"
	"trstctl.com/trstctl/internal/api"
)

func TestC0463AdoptionRefusesWholeSerialSpace(t *testing.T) {
	_, err := sshKRLAdoptionParts("a", 1, sshkrl.Carried{Serials: []sshkrl.SerialRange{{Lo: 1, Hi: math.MaxUint64}}})
	if !errors.Is(err, api.ErrSSHWorkflowInvalid) {
		t.Fatalf("whole serial space was adopted: %v", err)
	}
	if _, err := sshKRLAdoptionParts("a", 1, sshkrl.Carried{Serials: []sshkrl.SerialRange{{Lo: 10, Hi: 5000}, {Lo: 7, Hi: 7}}}); err != nil {
		t.Fatalf("a narrow range was refused: %v", err)
	}
}
