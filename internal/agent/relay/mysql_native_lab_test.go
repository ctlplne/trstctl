//go:build trstctl_mysql_lab

// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// scripts/labs/mysql-tls.sh prepares a stock server and a host profile for
// each issuer scenario. The connector and both verification clients run in
// the server's network namespace. No customer endpoint or credential is used.
func mysqlLabTarget(t *testing.T) (connector.LocalOpsConfig, DeployIntent) {
	t.Helper()
	cfg, err := LoadHostProfile("/proof/host.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CertificateTrust == nil || !bytes.Equal(cfg.CertificateTrust.PinnedRootsPEM, hostLabFile(t, "ca.crt")) {
		t.Fatal("agent must pin the incoming issuer")
	}
	intent := DeployIntent{
		Connector: "mysql", Target: "database", TargetID: "beta-mysql",
		VerifyAddress: "127.0.0.1:3306", VerifyServerName: "db.example.test",
		TargetConfig: []byte(`{"cert_path":"/proof/live/server.crt","key_path":"/proof/live/server.key"}`),
	}
	return cfg, intent
}

func TestMySQLNativeRenewalAndRollback(t *testing.T) {
	cfg, intent := mysqlLabTarget(t)
	checkStockHostTLS(t, cfg, intent, func() error { return verifiedMySQLQuery(t) })
}

func verifiedMySQLQuery(t *testing.T) error {
	t.Helper()
	got, err := exec.CommandContext(t.Context(), "/usr/bin/mysql",
		"--defaults-file=/proof/client.cnf", "--protocol=TCP", "--host=db.example.test",
		"--ssl-mode=VERIFY_IDENTITY", "--ssl-ca=/proof/ca.crt",
		"--batch", "--skip-column-names", "--execute=SELECT 37",
	).CombinedOutput()
	if err != nil || !bytes.Equal(bytes.TrimSpace(got), []byte("37")) {
		return fmt.Errorf("stock verified SQL query failed: %v: %s", err, got)
	}
	return nil
}

// The lab starts with the previous issuer only. The connector must leave the
// server trust file alone, even if that makes recovery activation fail too.
func TestMySQLNativeIssuerChangeRefusal(t *testing.T) {
	checkMySQLRefusal(t, "reported a successful reload of the previous files")
}

func TestMySQLNativeRecoveryReloadFailure(t *testing.T) {
	checkMySQLRefusal(t, "previous files were restored but their reload failed")
}

func checkMySQLRefusal(t *testing.T, want string) {
	t.Helper()
	cfg, intent := mysqlLabTarget(t)
	plan, err := DryRunOnHost(t.Context(), nil, cfg, intent, nil)
	if err != nil || !plan.Ready {
		t.Fatalf("existing listener and profile: %v %+v", err, plan.Steps)
	}
	var trustWarning bool
	for _, step := range plan.Steps {
		if step.Name == "host-authority" && strings.Contains(step.Detail, "ssl_ca") {
			trustWarning = true
		}
	}
	if !trustWarning {
		t.Fatal("host preview omitted the server trust requirement")
	}
	cert, key := hostLabFile(t, "first.crt"), hostLabFile(t, "first.key")
	defer secret.Wipe(key)
	info, err := certinfo.Inspect(cert)
	if err != nil {
		t.Fatal(err)
	}
	intent.Fingerprint = info.SHA256Fingerprint
	trust := hostLabFile(t, "server-trust.pem")
	_, err = ExecuteOnHost(t.Context(), cfg, intent, Material{"credential.cert_pem": cert, "credential.key_pem": key})
	if err == nil {
		t.Fatal("MySQL accepted a replacement without the approved issuer in the server CA file")
	}
	path := filepath.Join(t.TempDir(), "history")
	log, openErr := OpenDeployFailureLog(path, 3)
	if openErr != nil {
		t.Fatal(openErr)
	}
	old := deployFailureLog.Swap(log)
	t.Cleanup(func() { SetDeployFailureLog(old) })
	recordHostInstallFailure(Job{JobID: 1}, intent, err)
	records, readErr := ReadDeployFailures(path)
	if readErr != nil || len(records) != 1 || records[0].Step != DeployStepReload || !strings.Contains(records[0].Reason, want) || !strings.Contains(records[0].Reason, "ssl_ca") {
		t.Fatalf("incorrect recovery record: %v %+v", readErr, records)
	}
	if !bytes.Equal(trust, hostLabFile(t, "server-trust.pem")) {
		t.Fatal("deployment modified server trust")
	}
	for _, ext := range []string{".crt", ".key"} {
		original, live := hostLabFile(t, "initial"+ext), hostLabFile(t, "live/server"+ext)
		same := bytes.Equal(original, live)
		secret.Wipe(original)
		secret.Wipe(live)
		if !same {
			t.Fatalf("predecessor %s changed after refusal", ext)
		}
	}
}

// Check exactly the first renewal again after a real database restart.
func TestMySQLNativeRestoredListenerAfterRestart(t *testing.T) {
	_, intent := mysqlLabTarget(t)
	pem := hostLabFile(t, "renewal1.crt")
	info, err := certinfo.Inspect(pem)
	if err != nil {
		t.Fatal(err)
	}
	intent.Fingerprint = info.SHA256Fingerprint
	outcome, detail, receipt := postDeployVerification(t.Context(), intent, Material{"credential.cert_pem": pem})
	if outcome != transport.OutcomeVerified || receipt == "" {
		t.Fatalf("restored listener after restart: %s %s", outcome, detail)
	}
	if err := verifiedMySQLQuery(t); err != nil {
		t.Fatal(err)
	}
	t.Logf("MySQL served %s after restart and the stock client completed a verified query", intent.Fingerprint)
}
