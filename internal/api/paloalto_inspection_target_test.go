// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// A Palo Alto destination that keeps an inspection rule current is checked when
// it is saved, not at the first renewal.
func TestAnInspectionDestinationIsCheckedWhenSaved(t *testing.T) {
	save := func(config string) error {
		_, err := validateDeploymentTargetRequest(deploymentTargetRequest{Name: "fw", Connector: "paloalto", Config: json.RawMessage(config)})
		return err
	}
	good := `{"endpoint":"https://fw.example","api_key_ref":"secret://connectors/fw","commit_admin":"trstctl","inspection_rule":"inbound-web"}`
	if err := save(good); err != nil {
		t.Fatal(err)
	}
	err := save(strings.Replace(good, `"commit_admin":"trstctl",`, "", 1))
	if err == nil || !strings.Contains(err.Error(), "commit_admin") {
		t.Fatalf("a destination without commit_admin was saved: %v", err)
	}
}
