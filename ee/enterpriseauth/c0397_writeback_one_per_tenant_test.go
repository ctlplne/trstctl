// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// C0397: two write-back tokens for one tenant are refused instead of the
// second silently replacing the first directory's target.
func TestC0397SecondWritebackTokenForATenantIsRefused(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.token", "b.token", "wa.token", "wb.token"} {
		if err := writeSecretFile(dir+"/"+name, []byte("token-"+name)); err != nil {
			t.Fatal(err)
		}
	}
	const tenant = "11111111-1111-4111-8111-111111111111"
	cfg := config.SCIM{Enabled: true, Tokens: []config.SCIMToken{
		{Name: "a", TenantID: tenant, TokenFile: dir + "/a.token", WritebackEndpoint: "https://a.example/scim/v2", WritebackTokenFile: dir + "/wa.token"},
		{Name: "b", TenantID: tenant, TokenFile: dir + "/b.token", WritebackEndpoint: "https://b.example/scim/v2", WritebackTokenFile: dir + "/wb.token"},
	}}
	_, err := buildSCIMConfig(cfg)
	if err == nil || !strings.Contains(err.Error(), "may have only one SCIM token") {
		t.Fatalf("buildSCIMConfig err = %v, want a one-writeback-per-tenant refusal", err)
	}
}
