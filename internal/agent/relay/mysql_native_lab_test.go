//go:build trstctl_mysql_lab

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

// scripts/labs/mysql-tls.sh supplies an isolated stock server and three
// CA-signed certificates. The connector and both verification clients run in
// the server's network namespace. No customer endpoint or credential is used.
func TestMySQLNativeRenewalAndRollback(t *testing.T) {
	cfg := connector.LocalOpsConfig{
		AllowedRoots: []string{"/proof/live"},
		CertificateTrust: &connector.CertificateTrustConfig{
			PinnedRootsPEM:  hostLabFile(t, "ca.crt"),
			AllowedDNSNames: []string{"db.example.test"},
		},
		Actions: []connector.LocalAction{{
			LogicalName: "mysql-tls-reload",
			LogicalArgs: []string{},
			Command:     "/usr/bin/mysql",
			Args: []string{
				"--defaults-file=/proof/client.cnf", "--protocol=SOCKET",
				"--socket=/var/run/mysqld/mysqld.sock", "--execute=ALTER INSTANCE RELOAD TLS",
			},
			Timeout: 15 * time.Second,
		}},
	}
	intent := DeployIntent{
		Connector: "mysql", Target: "database", TargetID: "beta-mysql",
		VerifyAddress: "127.0.0.1:3306", VerifyServerName: "db.example.test",
		TargetConfig: []byte(`{"cert_path":"/proof/live/server.crt","key_path":"/proof/live/server.key"}`),
	}
	checkStockHostTLS(t, cfg, intent, func() error {
		got, err := exec.CommandContext(t.Context(), "/usr/bin/mysql",
			"--defaults-file=/proof/client.cnf", "--protocol=TCP", "--host=db.example.test",
			"--ssl-mode=VERIFY_IDENTITY", "--ssl-ca=/proof/ca.crt",
			"--batch", "--skip-column-names", "--execute=SELECT 37",
		).CombinedOutput()
		if err != nil || !bytes.Equal(bytes.TrimSpace(got), []byte("37")) {
			return fmt.Errorf("stock verified SQL query failed: %v: %s", err, got)
		}
		return nil
	})
}
