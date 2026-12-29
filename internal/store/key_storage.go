// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
)

// SoftwareKeyPermission is an administrator's permission to replace, on one
// destination, a key whose place the device does not tell.
type SoftwareKeyPermission struct {
	AllowedBy  string
	ApprovedBy string
	Reason     string
	AllowedAt  time.Time
}

// TargetKeyStorage is what is known about the key in use of one destination.
type TargetKeyStorage struct {
	// Reading is the last answer of the device, nil where none was recorded.
	Reading *connector.KeyReading
	ReadAt  time.Time
	// Permission is nil unless one is in effect for the destination as it is
	// addressed now.
	Permission *SoftwareKeyPermission
	// Object is the object that a permission is for, as the settings name it
	// now, and empty where every work of the destination changes the same place.
	Object string
	place  string
}

// SoftwareKeyAllowed reports whether a permission is in effect.
func (s TargetKeyStorage) SoftwareKeyAllowed() bool { return s.Permission != nil }

// keyAddressFields are the settings of a destination that say which device,
// which profile and which slot a delivery changes; so does the setting that
// names the object. A change of one of them ends
// what was allowed for the destination and what was read about it.
var keyAddressFields = []string{"endpoint", "peer_endpoint", "client_ssl_profile", "cert_key_chain_name",
	"ssl_tls_profile", "vsys", "bind_to"}

// SoftwareKeyAllowedFor reports whether the permission in effect counts for work
// that changes this object.
func (s TargetKeyStorage) SoftwareKeyAllowedFor(object string) bool {
	return s.SoftwareKeyAllowed() && (s.Object == "" || s.Object == strings.TrimSpace(object))
}

// SameKeyPlace reports whether work made with these settings changes what the
// destination's settings name now. A permission is given for what they name now,
// and does not count for work that was made for another device or profile.
func (s TargetKeyStorage) SameKeyPlace(connectorName string, config json.RawMessage) bool {
	return s.place != "" && s.place == KeyAddressDigest(connectorName, config)
}

// TargetKeyAddress is keyAddress of a destination.
func TargetKeyAddress(t DeploymentTarget) string { return keyAddress(t.Type, t.Name, t.Config) }

// KeyAddressDigest names what a delivery to this destination changes.
func KeyAddressDigest(connectorName string, config json.RawMessage) string {
	var fields map[string]any
	_ = json.Unmarshal(config, &fields)
	parts := []any{strings.TrimSpace(connectorName), connector.RouteFromConfig(config)}
	for _, name := range keyAddressFields {
		value, _ := fields[name].(string)
		parts = append(parts, strings.TrimRight(strings.TrimSpace(value), "/"))
	}
	body, err := json.Marshal(parts)
	if err != nil {
		return ""
	}
	return crypto.SHA256Hex(body)
}

// keyAddress is the address of one destination. Outside F5, where the profile
// and slot are settings, the destination's name names what is changed: the
// certkey, the vault certificate, the template.
func keyAddress(connectorName, targetName string, config json.RawMessage) string {
	if connectorName != "f5" {
		connectorName += "\x00" + targetName
	}
	return KeyAddressDigest(connectorName, config)
}

// TargetKeyStorage reads it. A destination that is gone has nothing.
func (s *Store) TargetKeyStorage(ctx context.Context, tenantID, targetID string) (TargetKeyStorage, error) {
	var (
		out                                                                             TargetKeyStorage
		reading                                                                         connector.KeyReading
		storage, connectorName, targetName, allowedBy, approvedBy, reason, addressAllow string
		config                                                                          []byte
		readAt, allowedAt                                                               *time.Time
	)
	// A job written by hand or by an earlier release may name a destination by
	// something else; there is nothing recorded about that.
	if _, err := uuid.Parse(targetID); err != nil {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT type, name, config, key_storage, key_storage_said, key_storage_why, key_storage_device,
				key_storage_binding, key_storage_object, key_storage_read_at, software_key_allowed_by,
				software_key_approved_by, software_key_reason, software_key_allowed_at, software_key_address_sha256
			FROM deployment_targets WHERE tenant_id = $1 AND id = $2`, tenantID, targetID).Scan(&connectorName, &targetName, &config,
			&storage, &reading.Said, &reading.Why, &reading.Device, &reading.Binding, &reading.Object, &readAt,
			&allowedBy, &approvedBy, &reason, &allowedAt, &addressAllow)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.Object = connector.PermissionObject(connectorName, config, targetName)
	out.place = KeyAddressDigest(connectorName, config)
	if storage != "" && readAt != nil {
		reading.Storage = connector.KeyStorage(storage)
		out.Reading, out.ReadAt = &reading, *readAt
	}
	if allowedAt != nil && addressAllow == keyAddress(connectorName, targetName, config) {
		out.Permission = &SoftwareKeyPermission{AllowedBy: allowedBy, ApprovedBy: approvedBy, Reason: reason, AllowedAt: *allowedAt}
	}
	return out, nil
}

// ApplyTargetKeyStorageReadTx keeps the newest reading on its destination.
func (s *Store) ApplyTargetKeyStorageReadTx(ctx context.Context, tx pgx.Tx, tenantID, targetID string, r connector.KeyReading, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE deployment_targets SET key_storage = $3, key_storage_said = $4, key_storage_why = $5,
			key_storage_device = $6, key_storage_binding = $7, key_storage_object = $8, key_storage_read_at = $9
		WHERE tenant_id = $1 AND id = $2 AND (key_storage_read_at IS NULL OR key_storage_read_at <= $9)`,
		tenantID, targetID, string(r.Storage), r.Said, r.Why, r.Device, r.Binding, r.Object, at)
	return err
}

// ApplySoftwareKeyAllowedTx records a permission for the address it was given for.
func (s *Store) ApplySoftwareKeyAllowedTx(ctx context.Context, tx pgx.Tx, tenantID, targetID, addressSHA256 string, p SoftwareKeyPermission) error {
	_, err := tx.Exec(ctx, `UPDATE deployment_targets SET software_key_allowed_by = $3, software_key_approved_by = $4,
			software_key_reason = $5, software_key_allowed_at = $6, software_key_address_sha256 = $7
		WHERE tenant_id = $1 AND id = $2`, tenantID, targetID, p.AllowedBy, p.ApprovedBy, p.Reason, p.AllowedAt, addressSHA256)
	return err
}

// ApplySoftwareKeyWithdrawnTx ends it.
func (s *Store) ApplySoftwareKeyWithdrawnTx(ctx context.Context, tx pgx.Tx, tenantID, targetID string) error {
	_, err := tx.Exec(ctx, `UPDATE deployment_targets SET software_key_allowed_by = '', software_key_approved_by = '',
			software_key_reason = '', software_key_allowed_at = NULL, software_key_address_sha256 = ''
		WHERE tenant_id = $1 AND id = $2`, tenantID, targetID)
	return err
}

// keyStorageBlock holds a renewal whose delivery the key in use would stop, so
// that no certificate is ordered again and again for it.
func (s *Store) keyStorageBlock(ctx context.Context, tenantID string, target DeploymentTarget, bound string) (RenewalBlock, error) {
	if !connector.KeyStorageFamily(target.Type) {
		return RenewalBlock{}, nil
	}
	// A destination whose keys are made in the HSM replaces a key in hardware
	// only by another one, so what is in service does not hold it.
	if connector.KeysInHSM(target.Config) {
		return s.applianceHSMBlock(ctx, tenantID, target)
	}
	known, err := s.TargetKeyStorage(ctx, tenantID, target.ID)
	if err != nil || known.Reading == nil {
		return RenewalBlock{}, err
	}
	allowed := known.SoftwareKeyAllowedFor(bound)
	refused := connector.CheckKeyStorage(*known.Reading, allowed)
	if refused == nil {
		return RenewalBlock{}, nil
	}
	if known.SoftwareKeyAllowed() && !allowed {
		connector.NoteOtherObject(refused, known.Object, bound)
		var refusal *connector.KeyStorageError
		if errors.As(refused, &refusal) {
			known.Reading = &refusal.Reading
		}
	}
	code := BlockKeyInHardware
	if known.Reading.Storage == connector.KeyUnknown {
		code = BlockKeyStorageUnknown
	}
	return RenewalBlock{code, "the destination " + target.Name + " takes no software key. " + known.Reading.Words() +
		" This was read " + known.ReadAt.UTC().Format("2 January 2006 at 15:04 UTC") +
		". After a change on the device, test the destination, or save it again"}, nil
}

// IsKeyStorageBlock reports whether a renewal is held because of where the key
// in use lives, so that reading it again can end the hold.
func IsKeyStorageBlock(code string) bool {
	return code == BlockKeyInHardware || code == BlockKeyStorageUnknown
}
