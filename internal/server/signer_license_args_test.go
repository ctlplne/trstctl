// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"reflect"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

func TestAUD56SupervisedSignerReceivesControlPlaneDeploymentBinding(t *testing.T) {
	got := appendSignerLicenseArgs(nil, config.License{
		File: "/etc/trstctl/license.json", InstallID: "tci-00000000000000000000000000000002", Environment: "non_production",
		ClockFloor: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
	})
	want := []string{
		"--license", "/etc/trstctl/license.json",
		"--license-install-id", "tci-00000000000000000000000000000002",
		"--license-environment", "non_production",
		"--license-clock-floor", "2026-12-05T10:00:00Z",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("signer license args = %#v, want %#v", got, want)
	}
}
