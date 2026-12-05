// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestAUD56LicenseDeploymentBindingConfiguration(t *testing.T) {
	base := map[string]string{
		"TRSTCTL_LICENSE_FILE":        "/etc/trstctl/license.json",
		"TRSTCTL_LICENSE_ENVIRONMENT": "non_production",
	}
	cfg, err := Load(func(key string) string { return base[key] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.License.Environment != "non_production" {
		t.Fatalf("license environment = %+v", cfg.License)
	}

	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		// C0432: an operator can no longer choose the ID a license binds.
		"a configured deployment id is refused": {
			env: map[string]string{
				"TRSTCTL_LICENSE_FILE":          "/etc/trstctl/license.json",
				"TRSTCTL_LICENSE_DEPLOYMENT_ID": "acme-stage",
			},
			want: "license.deployment_id is retired",
		},
		"environment without a license file": {
			env:  map[string]string{"TRSTCTL_LICENSE_ENVIRONMENT": "non_production"},
			want: "license.file is required",
		},
		"unknown environment": {
			env: map[string]string{
				"TRSTCTL_LICENSE_FILE":        "/etc/trstctl/license.json",
				"TRSTCTL_LICENSE_ENVIRONMENT": "staging",
			},
			want: "license.environment must be production or non_production",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(func(key string) string { return tc.env[key] })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() error = %v, want %q", err, tc.want)
			}
		})
	}
}
