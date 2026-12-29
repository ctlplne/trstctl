// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"os"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/projections"
)

// A rotation or a promotion appends an event that the deployment staged under its protected
// receipt key, and projects it at once. The first call after an approval fails when that
// projector lacks the key, so the handlers of these commands take the deployment's projector
// and never build a bare one.
func TestSecretRotationAndPromotionProjectWithTheDeploymentProjector(t *testing.T) {
	for _, file := range []string{
		"secrets_static_rotation.go", "secrets_static_reference.go", "service_account_prepared_rotation.go", "secret_promotion.go",
	} {
		source, err := os.ReadFile(file) // #nosec G304 -- this package's own source files (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(source), "\n") {
			if strings.Contains(line, "projections.New(") {
				t.Errorf("%s:%d builds a projector without the receipt key; use a.eventProjector()", file, i+1)
			}
		}
	}
}

func TestEventProjectorIsTheDeploymentsWhenThereIsOne(t *testing.T) {
	deployment := projections.New(nil)
	a := New(nil, nil, nil, WithProjector(deployment))
	if got := a.eventProjector(); got != deployment {
		t.Fatalf("eventProjector returned another projector than the deployment's")
	}
}
