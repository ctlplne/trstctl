// SPDX-License-Identifier: BUSL-1.1

package switchkit

import (
	"strings"
	"testing"
)

func TestSourceRouteNamesSurviveMatchingDuplicatesAndFlagDisagreement(t *testing.T) {
	fp := fingerprintOf(1)
	for _, tc := range []struct {
		name, extra string
		conflict    bool
	}{
		{"matching", "Edge,Public account,Payments target", false},
		{"different policy", "Other,Public account,Payments target", true},
		{"different account", "Edge,Private account,Payments target", true},
		{"different target", "Edge,Public account,Another target", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := "fingerprint_sha256,source_policy,source_ca_account,source_deployment_target\n" + fp + ",Edge,,\n" + fp + ",,Public account,Payments target\n" + fp + "," + tc.extra
			rows, err := Parse([]byte(data), nil)
			if err != nil {
				t.Fatal(err)
			}
			items := Map(rows, nil, now).Items
			want := SourceRoute{PolicyNamed: true, CAAccountNamed: true, Policy: "Edge", CAAccount: "Public account", DeploymentTarget: "Payments target", Conflict: tc.conflict}
			if len(items) != 3 || items[0].SourceRoute == nil || *items[0].SourceRoute != want || items[1].Outcome != OutcomeDuplicate || items[2].Outcome != OutcomeDuplicate {
				t.Fatalf("merged routes: %+v", items)
			}
		})
	}
	for _, name := range []string{strings.Repeat("x", 513), "one\ttwo"} {
		rows, err := Parse([]byte("fingerprint_sha256,source_policy\n"+fp+","+name), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := Map(rows, nil, now).Items[0]; got.Outcome != OutcomeUnparseable {
			t.Fatalf("unusable policy name returned %s", got.Outcome)
		}
	}
}
