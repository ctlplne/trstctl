// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// A command that starts its own signer passes it the installation ID that the
// license names, and passes no license to a database that has no ID yet.
func TestSignerLicenseConfigNamesTheInstallation(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	cfg := &config.Config{License: config.License{File: "license.lic"}}
	if got := signerLicenseConfig(ctx, cfg, st); got.License.File != "" || cfg.License.File != "license.lic" {
		t.Fatalf("a database without an ID: %+v", got.License)
	}
	identity, err := st.EnsureInstallationIdentity(ctx, "tci-0123456789abcdef0123456789abcdef", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := signerLicenseConfig(ctx, cfg, st); got.License.File != "license.lic" || got.License.InstallID != identity.InstallID {
		t.Fatalf("license = %+v", got.License)
	}
}
