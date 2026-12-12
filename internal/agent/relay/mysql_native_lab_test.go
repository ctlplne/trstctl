//go:build trstctl_mysql_lab

// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// scripts/labs/mysql-tls.sh supplies an isolated stock server and three
// CA-signed certificates. The connector and both verification clients run in
// the server's network namespace. No customer endpoint or credential is used.
func TestMySQLNativeRenewalAndRollback(t *testing.T) {
	files, err := os.OpenRoot("/proof")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = files.Close() })
	read := func(path string) []byte {
		t.Helper()
		b, err := files.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	root := read("ca.crt")
	cfg := connector.LocalOpsConfig{
		AllowedRoots: []string{"/proof/live"},
		CertificateTrust: &connector.CertificateTrustConfig{
			PinnedRootsPEM:  root,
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
	apply := func(cert, key []byte) error {
		info, err := certinfo.Inspect(cert)
		if err != nil {
			return err
		}
		intent.Fingerprint = info.SHA256Fingerprint
		material := Material{"credential.cert_pem": cert, "credential.key_pem": key}
		if _, err := ExecuteOnHost(t.Context(), cfg, intent, material); err != nil {
			return err
		}
		outcome, detail, receipt := postDeployVerification(t.Context(), intent, material)
		// A separate stock client both verifies the issuing CA and runs a query.
		got, err := exec.CommandContext(t.Context(), "/usr/bin/mysql",
			"--defaults-file=/proof/client.cnf", "--protocol=TCP", "--host=db.example.test",
			"--ssl-mode=VERIFY_IDENTITY", "--ssl-ca=/proof/ca.crt",
			"--batch", "--skip-column-names", "--execute=SELECT 37",
		).CombinedOutput()
		if err != nil || !bytes.Equal(bytes.TrimSpace(got), []byte("37")) {
			return fmt.Errorf("stock verified SQL query failed: %v: %s; agent: %s", err, got, detail)
		}
		if outcome != transport.OutcomeVerified || receipt == "" {
			return fmt.Errorf("endpoint verification: %s, %s", outcome, detail)
		}
		t.Logf("Observed %s on the MySQL listener and verified an authenticated SQL query", info.SHA256Fingerprint)
		return nil
	}
	ledger, err := NewHostRollbackStore("/proof/rollback", "beta-tenant")
	if err != nil {
		t.Fatal(err)
	}
	var predecessor string
	for _, name := range []string{"first", "renewal1", "renewal2"} {
		cert, key := read(name+".crt"), read(name+".key")
		err = apply(cert, key)
		if err == nil {
			err = ledger.RecordDeploy(intent.Connector, intent.TargetID, intent.Fingerprint, cert, key)
		}
		secret.Wipe(key)
		if err != nil {
			t.Fatal(err)
		}
		if name == "renewal1" {
			predecessor = intent.Fingerprint
		}
	}
	recovered, err := NewHostRollbackStore("/proof/rollback", "beta-tenant")
	if err != nil {
		t.Fatal(err)
	}
	if err = recovered.Restore(intent.Connector, intent.TargetID, predecessor, func(cert, key []byte) (bool, error) {
		err := apply(cert, key)
		return err == nil, err
	}); err != nil {
		t.Fatal(err)
	}
	if intent.Fingerprint != predecessor {
		t.Fatal("restored another certificate")
	}
}
