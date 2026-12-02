// SPDX-License-Identifier: BUSL-1.1
package windependents

import "testing"

func TestPersistedIISPoolProviderUsesNamedConfigurationEntry(t *testing.T) {
	const protected = `[enc:IISWASOnlyRsaProvider:stored-value:enc]`
	base := func(entries string) []byte {
		return []byte(`<?xml version="1.0"?><configuration><system.applicationHost><applicationPools>` + entries + `</applicationPools></system.applicationHost></configuration>`)
	}
	for _, tc := range []struct {
		name, pool, entries, want string
		valid                     bool
	}{
		{"protected named pool", "owned-pool", `<add name="other"><processModel password="unset"/></add><add name="owned-pool"><processModel password="` + protected + `"/></add>`, "IISWASOnlyRsaProvider", true},
		{"escaped public name", "owned&pool", `<add name="owned&amp;pool"><processModel password="` + protected + `"/></add>`, "IISWASOnlyRsaProvider", true},
		{"missing pool", "owned-pool", `<add name="other"><processModel password="` + protected + `"/></add>`, "", false},
		{"missing credential", "owned-pool", `<add name="owned-pool"><processModel identityType="SpecificUser"/></add>`, "", false},
		{"unprotected credential", "owned-pool", `<add name="owned-pool"><processModel password="plain-value"/></add>`, "", false},
		{"duplicate named pool", "owned-pool", `<add name="owned-pool"><processModel password="` + protected + `"/></add><add name="owned-pool"><processModel password="` + protected + `"/></add>`, "", false},
		{"duplicate credential", "owned-pool", `<add name="owned-pool"><processModel password="` + protected + `" password="` + protected + `"/></add>`, "", false},
		{"commented entry", "owned-pool", `<!-- <add name="owned-pool"><processModel password="` + protected + `"/></add> --><add name="other"><processModel password="` + protected + `"/></add>`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := persistedIISPoolProvider(base(tc.entries), tc.pool)
			if tc.valid && (err != nil || got != tc.want) {
				t.Fatalf("persisted provider = %q, %v; want %q", got, err, tc.want)
			}
			if !tc.valid && err == nil {
				t.Fatalf("incomplete persisted credential binding accepted provider %q", got)
			}
		})
	}
}
