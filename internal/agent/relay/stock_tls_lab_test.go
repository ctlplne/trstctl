//go:build trstctl_mysql_lab || trstctl_tomcat_lab

// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"fmt"
	"os"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

func hostLabFile(t *testing.T, name string) []byte {
	t.Helper()
	files, err := os.OpenRoot("/proof")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = files.Close() }()
	data, err := files.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Check the actual listener after each of three installs and a restart of the
// rollback store. Each protocol supplies a stock client with hostname and CA
// verification and an application-level response check.
func checkStockHostTLS(t *testing.T, cfg connector.LocalOpsConfig, intent DeployIntent, verifyApplication func() error) {
	t.Helper()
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
		if outcome != transport.OutcomeVerified || receipt == "" {
			return fmt.Errorf("endpoint verification: %s, %s", outcome, detail)
		}
		if err := verifyApplication(); err != nil {
			return err
		}
		t.Logf("%s listener fingerprint %s matched and the independent client completed its application request", intent.Connector, info.SHA256Fingerprint)
		return nil
	}
	ledger, err := NewHostRollbackStore("/proof/rollback", "beta-tenant")
	if err != nil {
		t.Fatal(err)
	}
	var predecessor string
	for _, name := range []string{"first", "renewal1", "renewal2"} {
		cert, key := hostLabFile(t, name+".crt"), hostLabFile(t, name+".key")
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
