// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"context"
	"strings"
	"testing"
	"time"
)

// leaseUser is the user name inside a target-bound lease reference.
func leaseUser(ref string) string {
	parts := strings.SplitN(ref, ":", 4)
	if len(parts) != 4 {
		return ref
	}
	return parts[3]
}

// N0178: a ClickHouse lease issued against one server is not revoked, and
// not recorded revoked, by a provider re-pointed at another server.
func TestN0178ClickHouseRevokeRefusesARepointedTarget(t *testing.T) {
	now := time.Date(2026, 11, 2, 14, 0, 0, 0, time.UTC)
	_, srvA := newClickHouseLab(t)
	labB, srvB := newClickHouseLab(t)
	a := newLabClickHouse(t, srvA, now)
	ref, _, err := a.CreateCredential(context.Background(), GenerateRequest{Role: "reader", TTL: 10 * time.Minute, LeaseID: "lease-n0178", PrincipalSuffix: testPrincipalSuffix("lease-n0178")})
	if err != nil {
		t.Fatal(err)
	}
	b := newLabClickHouse(t, srvB, now)
	before := len(labB.statements)
	if err := b.Revoke(context.Background(), ref); err == nil {
		t.Fatal("a provider re-pointed at another server reported the old server's user revoked")
	}
	if err := b.Revoke(context.Background(), leaseUser(ref)); err == nil {
		t.Fatal("a legacy bare user name was revoked without a target binding")
	}
	if len(labB.statements) != before {
		t.Fatal("the wrong server received a statement")
	}
}

func TestN0178SnowflakeRevokeRefusesARepointedTarget(t *testing.T) {
	adminKey, adminSPKI := snowflakeTestKey(t)
	_, srvA := newSnowflakeStandIn(t, adminSPKI)
	_, srvB := newSnowflakeStandIn(t, adminSPKI)
	a := newLabSnowflake(t, srvA, adminKey)
	ref, _, err := a.CreateCredential(context.Background(), GenerateRequest{Role: "analyst", LeaseID: "lease-n0178", PrincipalSuffix: testPrincipalSuffix("lease-n0178")})
	if err != nil {
		t.Fatal(err)
	}
	b := newLabSnowflake(t, srvB, adminKey)
	if err := b.Revoke(context.Background(), ref); err == nil {
		t.Fatal("a provider re-pointed at another endpoint reported the old endpoint's user revoked")
	}
	if err := a.Revoke(context.Background(), ref); err != nil {
		t.Fatalf("the issuing target must still revoke: %v", err)
	}
}

func TestN0178HANAAndOracleRevokeRefuseARepointedTarget(t *testing.T) {
	hanaFake := &fakeHANA{}
	hana := newTestHANA(t, hanaFake)
	ref, _, err := hana.CreateCredential(context.Background(), GenerateRequest{Role: "reader", LeaseID: "lease-n0178", PrincipalSuffix: testPrincipalSuffix("lease-n0178")})
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewHANABackend(hanaFake, HANAConfig{AdminDSN: []byte("hdb://LAB_ADMIN:admin@127.0.0.2:39041\n"),
		RoleBindings: map[string]string{"reader": "ORDERS_READER"}})
	if err != nil {
		t.Fatal(err)
	}
	calls := len(hanaFake.calls)
	if err := other.Revoke(context.Background(), ref); err == nil || len(hanaFake.calls) != calls {
		t.Fatalf("HANA re-pointed revoke: %v, calls %d -> %d", err, calls, len(hanaFake.calls))
	}
	if err := hana.Revoke(context.Background(), ref); err != nil {
		t.Fatal(err)
	}

	oracleFake := &fakeOracle{}
	oracle := newTestOracle(t, oracleFake)
	oref, _, err := oracle.CreateCredential(context.Background(), GenerateRequest{Role: "reader", LeaseID: "lease-n0178", PrincipalSuffix: testPrincipalSuffix("lease-n0178")})
	if err != nil {
		t.Fatal(err)
	}
	otherOracle, err := NewOracleBackend(oracleFake, OracleConfig{
		AdminDSN:     []byte("oracle://lab_admin:admin-password@127.0.0.2:1521/FREEPDB1?SSL=false\n"),
		RoleBindings: map[string]string{"reader": "ORDERS_READER"},
	})
	if err != nil {
		t.Fatal(err)
	}
	calls = len(oracleFake.calls)
	if err := otherOracle.Revoke(context.Background(), oref); err == nil || len(oracleFake.calls) != calls {
		t.Fatalf("Oracle re-pointed revoke: %v", err)
	}
}
