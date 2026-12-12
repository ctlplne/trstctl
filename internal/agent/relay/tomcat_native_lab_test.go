//go:build trstctl_tomcat_lab

// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"fmt"
	"os/exec"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
)

// scripts/labs/tomcat-tls.sh supplies an isolated stock server and three
// CA-signed certificates. The connector and both verification clients run in
// the server's network namespace. No customer endpoint or credential is used.
func TestTomcatNativeRenewalAndRollback(t *testing.T) {
	cfg := connector.LocalOpsConfig{
		AllowedRoots: []string{"/proof/live"},
		CertificateTrust: &connector.CertificateTrustConfig{
			PinnedRootsPEM:  hostLabFile(t, "ca.crt"),
			AllowedDNSNames: []string{"web.example.test"},
		},
		Actions: []connector.LocalAction{{
			LogicalName: "tomcat-tls-reload",
			LogicalArgs: []string{},
			Command:     "/proof/trstctl-agent",
			Args: []string{
				"--tomcat-reload-url", "http://127.0.0.1:8080/manager/text/sslReload",
				"--tomcat-reload-user", "trstctl-reload",
				"--tomcat-reload-password-file", "/proof/manager.pw",
				"--tomcat-reload-tls-host", "_default_",
			},
			Timeout: 15 * time.Second,
		}},
	}
	intent := DeployIntent{
		Connector: "tomcat", Target: "local-tomcat", TargetID: "beta-tomcat",
		VerifyAddress: "127.0.0.1:8443", VerifyServerName: "web.example.test",
		TargetConfig: []byte(`{"cert_path":"/proof/live/server.crt","key_path":"/proof/live/server.key"}`),
	}

	checkStockHostTLS(t, cfg, intent, func() error {
		got, err := exec.CommandContext(t.Context(), "/usr/bin/curl",
			"--noproxy", "*", "--silent", "--show-error", "--fail", "--max-time", "5",
			"--cacert", "/proof/ca.crt", "https://web.example.test:8443/proof.txt",
		).CombinedOutput()
		if err != nil || !bytes.Equal(bytes.TrimSpace(got), []byte("served-by-tomcat")) {
			return fmt.Errorf("stock HTTPS application check: %v: %s", err, got)
		}
		return nil
	})
}
