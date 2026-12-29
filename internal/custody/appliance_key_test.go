// SPDX-License-Identifier: BUSL-1.1

package custody_test

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/custody"
)

// A122: an appliance target opts into keys generated on the appliance with
// key_generation=appliance. Only a family whose connector can ask its
// appliance for a key may declare it, and the value must be exactly that
// string: anything else is refused rather than read as consent or ignored.
func TestKeyGenerationOnTheApplianceIsDeclaredExactly(t *testing.T) {
	t.Parallel()
	if err := custody.ValidateKeyGeneration("f5", []byte(`{"endpoint":"https://bigip.example.test","key_generation":"appliance"}`)); err != nil {
		t.Fatalf("a single BIG-IP generating its key was refused: %v", err)
	}
	if err := custody.ValidateKeyGeneration("paloalto", []byte(`{"endpoint":"https://fw.example.test","ssl_tls_profile":"web",`+
		`"commit_admin":"trstctl","key_generation":"appliance"}`)); err != nil {
		t.Fatalf("a firewall with an SSL/TLS service profile generating its key was refused: %v", err)
	}
	if err := custody.ValidateKeyGeneration("cisco", []byte(`{"endpoint":"https://ise.example.test","node_hostname":"ise-01",`+
		`"certificate_roles":["eap"],"key_generation":"appliance"}`)); err != nil {
		t.Fatalf("an ISE node with roles generating its key was refused: %v", err)
	}
	marked := []byte(`{"endpoint":"https://ns.example.test","key_generation":"appliance",` +
		`"csr_country":"US","csr_state":"Ohio","csr_organization":"Example"}`)
	// Without them the destination is refused when saved, and one saved before
	// they existed still has its key made on the appliance, never elsewhere.
	bare := []byte(`{"key_generation":"appliance"}`)
	if custody.ValidateKeyGeneration("netscaler", bare) == nil || !custody.TargetGeneratesKeyOnAppliance("netscaler", bare) {
		t.Fatal("a NetScaler target without request fields must be refused on save and must not fall back")
	}
	if !custody.TargetGeneratesKeyOnAppliance("netscaler", marked) {
		t.Fatal("a NetScaler target marked key_generation=appliance does not generate on the appliance")
	}
	if err := custody.ValidateKeyGeneration("netscaler", marked); err != nil {
		t.Fatalf("a NetScaler target marked key_generation=appliance was refused: %v", err)
	}
	for _, unmarked := range [][]byte{nil, []byte(`{}`), []byte(`{"key_generation":""}`), []byte(`not json`)} {
		if custody.TargetGeneratesKeyOnAppliance("netscaler", unmarked) {
			t.Fatalf("config %q generates on the appliance without saying so", unmarked)
		}
		if err := custody.ValidateKeyGeneration("netscaler", unmarked); err != nil {
			t.Fatalf("config %q without a declaration was refused: %v", unmarked, err)
		}
	}
	for name, tc := range map[string]struct {
		family string
		cfg    string
		want   string
	}{
		"a family that cannot":         {"kemp", `{"key_generation":"appliance"}`, "kemp"},
		"a host family":                {"nginx", `{"key_generation":"appliance"}`, "nginx"},
		"another value":                {"netscaler", `{"key_generation":"device"}`, `"appliance"`},
		"a boolean is not consent":     {"netscaler", `{"key_generation":true}`, "string"},
		"control plane is not a mode":  {"netscaler", `{"key_generation":"control_plane"}`, `"appliance"`},
		"an F5 HA pair":                {"f5", `{"key_generation":"appliance","peer_endpoint":"https://bigip-b.example.test"}`, "HA pair"},
		"a firewall without a profile": {"paloalto", `{"key_generation":"appliance","commit_admin":"trstctl"}`, "ssl_tls_profile"},
		"a profile without its admin":  {"paloalto", `{"key_generation":"appliance","ssl_tls_profile":"web"}`, "commit_admin"},
		"an ISE target without a node": {"cisco", `{"key_generation":"appliance","certificate_roles":["eap"]}`, "node_hostname"},
		"an ISE node without roles":    {"cisco", `{"key_generation":"appliance","node_hostname":"ise-01"}`, "certificate_roles"},
	} {
		if custody.TargetGeneratesKeyOnAppliance(tc.family, []byte(tc.cfg)) {
			t.Errorf("%s: generates on the appliance", name)
		}
		err := custody.ValidateKeyGeneration(tc.family, []byte(tc.cfg))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ValidateKeyGeneration = %v, want a refusal naming %s", name, err, tc.want)
		}
	}
}
