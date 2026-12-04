// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
)

func TestC0259JavaKeystoreReloadCannotNameContainmentAction(t *testing.T) {
	profile := connector.LocalOpsConfig{Containments: []connector.LocalContainment{{
		TargetID: "t1", Address: "127.0.0.1:8443", Action: "stop-listener", RecoveryAction: "start-listener",
	}}}
	for _, name := range []string{"stop-listener", "start-listener"} {
		target := HostTargetConfig{KeystorePath: "/k/store.p12", KeystorePasswordRef: "secret://p", ReloadAction: name}
		if err := refuseContainmentReloadAction(profile, "java-keystore", target); err == nil {
			t.Fatalf("reload_action %q must be refused", name)
		}
		config, _ := json.Marshal(target)
		_, err := ExecuteOnHost(context.Background(), profile, DeployIntent{Connector: "java-keystore", TargetConfig: config}, Material{})
		if err == nil || !strings.Contains(err.Error(), "containment action") {
			t.Fatalf("deploy with reload_action %q was not refused for containment: %v", name, err)
		}
		plan, _ := DryRunOnHost(context.Background(), nil, profile, DeployIntent{Connector: "java-keystore", TargetConfig: config}, Material{})
		if plan.Ready {
			t.Fatalf("dry run ready for containment reload action %q", name)
		}
	}
	ok := HostTargetConfig{ReloadAction: "reload-tomcat"}
	if err := refuseContainmentReloadAction(profile, "java-keystore", ok); err != nil {
		t.Fatalf("ordinary reload action refused: %v", err)
	}
	if err := refuseContainmentReloadAction(profile, "nginx", HostTargetConfig{ReloadAction: "stop-listener"}); err != nil {
		t.Fatalf("other connectors unaffected: %v", err)
	}
}
