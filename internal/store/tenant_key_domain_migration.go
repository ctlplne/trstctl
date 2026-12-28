// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
)

// tenantKeyDomainCiphertextStages is the fixed, ordered hot-state inventory for
// a tenant-domain migration. Each item names one column whose populated values
// may contain a CSL container directly or nested inside JSON. New persisted
// secret-bearing columns must join this list and the completeness test.
var tenantKeyDomainCiphertextStages = []string{
	"credentials.sealed",
	"secret_store.sealed",
	"secret_store_versions.sealed",
	"secret_store_tombstone_versions.sealed",
	"secret_shares.sealed",
	"vault_cubbyhole.sealed",
	"slack_installs.sealed_bot_token",
	"local_credentials.sealed_hash",
	"local_passkeys.sealed_verifier",
	"pam_recording_uploads.sealed",
	"dynamic_secret_leases.sealed_preparation",
	"dynamic_secret_leases.sealed_credential",
	"dynamic_secret_leases.revocation_sealed_credential",
	"secret_static_rotation_commands.sealed_new",
	"secret_static_rotation_commands.sealed_old",
	"secret_static_rotation_commands.sealed_preparation",
	"code_signing_operations.sealed_command",
	"idempotency_keys.result",
	"outbox.payload",
	// A tenant's shared transit keyring is sealed through its key domain
	// (the deployment KEK before migration) like every other tenant secret.
	"transit_keyrings.sealed",
	// The copies of a key that an open ordered rollout keeps for its destinations.
	"ordered_rollout_sealed_copies.sealed",
	// What an open session keeps to ask its identity provider again.
	"sign_in_tokens.sealed",
}

// TenantKeyDomainCiphertextMigrationStages returns a copy of the ordered
// inventory so callers cannot mutate the custody boundary at runtime.
func TenantKeyDomainCiphertextMigrationStages() []string {
	return append([]string(nil), tenantKeyDomainCiphertextStages...)
}

// TenantKeyDomainCiphertextTransform rewraps a persisted ciphertext container
// without opening its payload plaintext. unchanged is valid for public outbox
// payloads and for rows already authenticated under the destination domain.
type TenantKeyDomainCiphertextTransform func(before []byte) (after []byte, changed bool, err error)

// RewriteTenantKeyDomainCiphertextStage rewrites one fixed ciphertext column in
// one RLS-scoped transaction while holding the tenant's exclusive key-domain
// fence. A crash rolls back the complete column. A later retry is byte-safe
// because the transform must recognize already-migrated destination containers.
func (s *Store) RewriteTenantKeyDomainCiphertextStage(
	ctx context.Context,
	tenantID, stage string,
	transform TenantKeyDomainCiphertextTransform,
) (int64, error) {
	if tenantID == "" {
		return 0, errors.New("store: tenant key-domain migration requires tenant_id (AN-1)")
	}
	if transform == nil {
		return 0, errors.New("store: tenant key-domain migration transform is required")
	}
	selectSQL, updateSQL, ok := tenantKeyDomainCiphertextStageSQL(stage)
	if !ok {
		return 0, fmt.Errorf("store: unsupported tenant key-domain migration stage %q", stage)
	}

	var changed int64
	work := func(workCtx context.Context) error {
		return s.WithGlobalKeyStateAdmission(workCtx, KeyStateExclusive, func(admitted context.Context) error {
			return s.WithTenant(admitted, tenantID, func(tx pgx.Tx) error {
				if err := s.LockGlobalKeyStateCommitTx(admitted, tx, KeyStateExclusive); err != nil {
					return err
				}
				if err := s.LockTenantKeyDomainExclusiveTx(admitted, tx, tenantID); err != nil {
					return err
				}
				rows, err := tx.Query(ctx, selectSQL, tenantID)
				if err != nil {
					return fmt.Errorf("store: select tenant ciphertext stage %s: %w", stage, err)
				}
				type candidate struct {
					rowID  string
					before []byte
				}
				candidates := make([]candidate, 0)
				for rows.Next() {
					var item candidate
					if err := rows.Scan(&item.rowID, &item.before); err != nil {
						rows.Close()
						return fmt.Errorf("store: scan tenant ciphertext stage %s: %w", stage, err)
					}
					candidates = append(candidates, item)
				}
				if err := rows.Err(); err != nil {
					rows.Close()
					return fmt.Errorf("store: iterate tenant ciphertext stage %s: %w", stage, err)
				}
				rows.Close()

				for _, item := range candidates {
					after, rewrite, err := transform(append([]byte(nil), item.before...))
					if err != nil {
						return fmt.Errorf("store: transform tenant ciphertext stage %s: %w", stage, err)
					}
					if !rewrite {
						if !bytes.Equal(after, item.before) {
							return fmt.Errorf("store: unchanged tenant ciphertext stage %s returned different bytes", stage)
						}
						continue
					}
					if len(after) == 0 || bytes.Equal(after, item.before) {
						return fmt.Errorf("store: changed tenant ciphertext stage %s returned invalid bytes", stage)
					}
					args := []any{after, tenantID, item.rowID, item.before}
					if stage == "pam_recording_uploads.sealed" {
						// The uploader checks this exact ciphertext digest before it
						// stores a staged chunk. Keep it in the same fenced SQL write.
						args = append(args, crypto.SHA256Hex(after))
					}
					command, err := tx.Exec(ctx, updateSQL, args...)
					if err != nil {
						return fmt.Errorf("store: update tenant ciphertext stage %s: %w", stage, err)
					}
					if command.RowsAffected() != 1 {
						return fmt.Errorf("store: tenant ciphertext stage %s changed while fenced", stage)
					}
					changed++
				}
				return nil
			})
		})
	}
	// The coordinator already owns a durable restore activity spanning every
	// stage. A direct library call needs its own activity before key-state A.
	// Borrow only the live, exact tenant or deployment coordinator token.
	token, _ := ctx.Value(restoreActivityTokenContextKey{}).(*restoreActivityToken)
	borrowTenant := token != nil && token.tenantID == tenantID &&
		(token.lane == "tenant-domain-migrate" || token.lane == "tenant-domain-rotate")
	borrowDeployment := token != nil && token.tenantID == RestoreControlTenantID &&
		(token.lane == "deployment-kek-begin" || token.lane == "deployment-kek-step")
	var err error
	if token != nil && token.origin == s && token.lease != nil && token.lease.active.Load() &&
		token.active.Load() && token.kind == "maintenance" && (borrowTenant || borrowDeployment) {
		err = work(ctx)
	} else {
		err = s.WithRestoreActivity(ctx, tenantID, uuid.NewString(), "maintenance",
			"tenant-domain-ciphertext-stage", work)
	}
	return changed, err
}

func tenantKeyDomainCiphertextStageSQL(stage string) (selectSQL, updateSQL string, ok bool) {
	switch stage {
	case "credentials.sealed":
		return `SELECT ctid::text, sealed FROM credentials WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE credentials SET sealed = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	case "secret_store.sealed":
		return `SELECT ctid::text, sealed FROM secret_store WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE secret_store SET sealed = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	case "secret_store_versions.sealed":
		return `SELECT ctid::text, sealed FROM secret_store_versions WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE secret_store_versions SET sealed = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	case "secret_store_tombstone_versions.sealed":
		return `SELECT ctid::text, sealed FROM secret_store_tombstone_versions WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE secret_store_tombstone_versions SET sealed = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	case "secret_shares.sealed":
		return `SELECT ctid::text, sealed FROM secret_shares WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE secret_shares SET sealed = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	case "vault_cubbyhole.sealed":
		return `SELECT ctid::text, sealed FROM vault_cubbyhole WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE vault_cubbyhole SET sealed = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	case "slack_installs.sealed_bot_token":
		return `SELECT ctid::text, sealed_bot_token FROM slack_installs WHERE tenant_id = $1 AND octet_length(sealed_bot_token) > 0 FOR UPDATE`,
			`UPDATE slack_installs SET sealed_bot_token = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed_bot_token = $4`, true
	case "local_credentials.sealed_hash":
		return `SELECT ctid::text, sealed_hash FROM local_credentials WHERE tenant_id = $1 AND octet_length(sealed_hash) > 0 FOR UPDATE`,
			`UPDATE local_credentials SET sealed_hash = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed_hash = $4`, true
	case "local_passkeys.sealed_verifier":
		return `SELECT ctid::text, sealed_verifier FROM local_passkeys WHERE tenant_id = $1 AND octet_length(sealed_verifier) > 0 FOR UPDATE`,
			`UPDATE local_passkeys SET sealed_verifier = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed_verifier = $4`, true
	case "pam_recording_uploads.sealed":
		return `SELECT ctid::text, sealed FROM pam_recording_uploads WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE pam_recording_uploads SET sealed = $1, sealed_sha256 = $5 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	case "dynamic_secret_leases.sealed_preparation":
		return `SELECT ctid::text, sealed_preparation FROM dynamic_secret_leases WHERE tenant_id = $1 AND octet_length(sealed_preparation) > 0 FOR UPDATE`,
			`UPDATE dynamic_secret_leases SET sealed_preparation = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed_preparation = $4`, true
	case "dynamic_secret_leases.sealed_credential":
		return `SELECT ctid::text, sealed_credential FROM dynamic_secret_leases WHERE tenant_id = $1 AND octet_length(sealed_credential) > 0 FOR UPDATE`,
			`UPDATE dynamic_secret_leases SET sealed_credential = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed_credential = $4`, true
	case "dynamic_secret_leases.revocation_sealed_credential":
		return `SELECT ctid::text, revocation_sealed_credential FROM dynamic_secret_leases WHERE tenant_id = $1 AND octet_length(revocation_sealed_credential) > 0 FOR UPDATE`,
			`UPDATE dynamic_secret_leases SET revocation_sealed_credential = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND revocation_sealed_credential = $4`, true
	case "secret_static_rotation_commands.sealed_new":
		return `SELECT ctid::text, sealed_new FROM secret_static_rotation_commands WHERE tenant_id = $1 AND octet_length(sealed_new) > 0 FOR UPDATE`,
			`UPDATE secret_static_rotation_commands SET sealed_new = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed_new = $4`, true
	case "secret_static_rotation_commands.sealed_old":
		return `SELECT ctid::text, sealed_old FROM secret_static_rotation_commands WHERE tenant_id = $1 AND octet_length(sealed_old) > 0 FOR UPDATE`,
			`UPDATE secret_static_rotation_commands SET sealed_old = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed_old = $4`, true
	case "secret_static_rotation_commands.sealed_preparation":
		return `SELECT ctid::text, sealed_preparation FROM secret_static_rotation_commands WHERE tenant_id = $1 AND octet_length(sealed_preparation) > 0 FOR UPDATE`,
			`UPDATE secret_static_rotation_commands SET sealed_preparation = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed_preparation = $4`, true
	case "code_signing_operations.sealed_command":
		return `SELECT ctid::text, sealed_command FROM code_signing_operations WHERE tenant_id = $1 AND octet_length(sealed_command) > 0 FOR UPDATE`,
			`UPDATE code_signing_operations SET sealed_command = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed_command = $4`, true
	case "idempotency_keys.result":
		return `SELECT ctid::text, result FROM idempotency_keys WHERE tenant_id = $1 AND result IS NOT NULL AND octet_length(result) > 0 FOR UPDATE`,
			`UPDATE idempotency_keys SET result = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND result = $4`, true
	case "outbox.payload":
		return `SELECT ctid::text, payload FROM outbox WHERE tenant_id = $1 AND octet_length(payload) > 0 FOR UPDATE`,
			`UPDATE outbox SET payload = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND payload = $4`, true
	case "transit_keyrings.sealed":
		// Only the data key is re-wrapped, so the keyring's revision stays: a
		// replica holding this revision already holds the same keys.
		return `SELECT ctid::text, sealed FROM transit_keyrings WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE transit_keyrings SET sealed = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	case "ordered_rollout_sealed_copies.sealed":
		return `SELECT ctid::text, sealed FROM ordered_rollout_sealed_copies WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE ordered_rollout_sealed_copies SET sealed = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	case "sign_in_tokens.sealed":
		return `SELECT ctid::text, sealed FROM sign_in_tokens WHERE tenant_id = $1 AND octet_length(sealed) > 0 FOR UPDATE`,
			`UPDATE sign_in_tokens SET sealed = $1 WHERE tenant_id = $2 AND ctid = $3::tid AND sealed = $4`, true
	default:
		return "", "", false
	}
}
