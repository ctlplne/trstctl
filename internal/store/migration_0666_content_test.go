// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"testing"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 0666 lets an invitation grant the two roles for people who work with secrets. An invitation from
// before it keeps its role.
func TestMigration0666KeepsInvitationsAndAdmitsTheSecretsRoles(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 666)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	applyMigrationFiles(t, ctx, pool, prefix)
	if _, err := pool.Exec(ctx, `INSERT INTO administrator_invitations
  (tenant_id,invitation_id,issuer_ref,subject_ref,issuer_member_sequence,issuer_credential_id,policy_disable_id,command_digest,code_hash,issued_sequence,issued_at,expires_at,invited_role)
  VALUES($1,$2,'sender','recipient',1,'original','',$3,$4,8,now(),now()+interval '1 hour','operator')`,
		tenantA, guuid.NewString(), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)); err != nil {
		t.Fatal(err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var role string
	if err := pool.QueryRow(ctx, `SELECT invited_role FROM administrator_invitations WHERE tenant_id=$1 AND code_hash=$2`, tenantA, bytes.Repeat([]byte{2}, 32)).Scan(&role); err != nil || role != "operator" {
		t.Fatalf("prior role=%q error=%v", role, err)
	}
	for _, ok := range []string{"secrets-developer", "secrets-reader"} {
		if _, err := pool.Exec(ctx, `UPDATE administrator_invitations SET invited_role=$2 WHERE tenant_id=$1`, tenantA, ok); err != nil {
			t.Errorf("role %s refused: %v", ok, err)
		}
	}
}
