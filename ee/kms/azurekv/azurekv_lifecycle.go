// SPDX-License-Identifier: LicenseRef-trstctl-EE

package azurekv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/cloudhttp"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/managedkeystate"
)

var _ crypto.RemoteKeyLifecycle = (*Backend)(nil)
var _ crypto.OperationAwareRemoteKeyLifecycle = (*Backend)(nil)
var _ crypto.RemoteKeyDigestSigner = (*Backend)(nil)
var _ crypto.RemoteKeyDater = (*Backend)(nil)

// GenerateManagedKey creates an Azure Key Vault / Managed HSM signing key and
// returns the opaque provider key id. The private key never leaves Azure; only the
// public SPKI travels back through the crypto boundary.
func (b *Backend) GenerateManagedKey(ctx context.Context, alg crypto.Algorithm) (crypto.Signer, crypto.KeyRef, error) {
	signer, err := b.GenerateKeyContext(ctx, alg)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	ks, ok := signer.(*kvSigner)
	if !ok {
		return nil, crypto.KeyRef{}, fmt.Errorf("azure-key-vault: unexpected signer type %T", signer)
	}
	return signer, crypto.KeyRef{ID: b.vaultURL + keyPath(ks.name, ks.version), Algorithm: alg}, nil
}

// RotateKey mints a successor Azure key. The caller re-points issuance before it
// retires the superseded key, matching the other remote-custody backends.
func (b *Backend) RotateKey(ctx context.Context, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	if _, _, err := b.keyIdentity(ref.ID, "", ""); err != nil {
		return nil, crypto.KeyRef{}, err
	}
	return b.GenerateManagedKey(ctx, ref.Algorithm)
}

// GenerateManagedKeyForOperation derives an Azure-safe key name from the durable
// signer command. Azure's create endpoint creates another VERSION when the same
// name is posted twice, so the GET-before-create is what turns an ambiguous first
// response into one provider key/version rather than a duplicate version.
func (b *Backend) GenerateManagedKeyForOperation(ctx context.Context, operationID string, alg crypto.Algorithm) (crypto.Signer, crypto.KeyRef, error) {
	return b.managedKeyForOperation(ctx, "generate", operationID, "", alg, "")
}

// tenantTagKey records, in the same create request, the tenant a key belongs
// to, so tenants sharing one vault tell their keys apart in a reconciliation
// round (A168-L1, as A168-L2 did for AWS).
const tenantTagKey = "trstctl-tenant"

// ForKeyTenant returns the backend's operation lifecycle that tags every key
// it creates with tenantID. Revoke and zeroize act on an existing key and are
// the backend's own.
func (b *Backend) ForKeyTenant(tenantID string) crypto.OperationAwareRemoteKeyLifecycle {
	return tenantKeyLifecycle{b: b, tenant: strings.TrimSpace(tenantID)}
}

type tenantKeyLifecycle struct {
	b      *Backend
	tenant string
}

func (l tenantKeyLifecycle) GenerateManagedKeyForOperation(ctx context.Context, operationID string, alg crypto.Algorithm) (crypto.Signer, crypto.KeyRef, error) {
	return l.b.managedKeyForOperation(ctx, "generate", operationID, "", alg, l.tenant)
}

func (l tenantKeyLifecycle) RotateKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	if _, _, err := l.b.keyIdentity(ref.ID, "", ""); err != nil {
		return nil, crypto.KeyRef{}, err
	}
	return l.b.managedKeyForOperation(ctx, "rotate", operationID, ref.ID, ref.Algorithm, l.tenant)
}

func (l tenantKeyLifecycle) RevokeKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) error {
	return l.b.RevokeKeyForOperation(ctx, operationID, ref)
}

func (l tenantKeyLifecycle) ZeroizeKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) error {
	return l.b.ZeroizeKeyForOperation(ctx, operationID, ref)
}

// RotateKeyForOperation gives the successor its own deterministic name. The old
// ref participates in the digest, so this command cannot resolve a different
// lifecycle action that reused the same operation id.
func (b *Backend) RotateKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	if _, _, err := b.keyIdentity(ref.ID, "", ""); err != nil {
		return nil, crypto.KeyRef{}, err
	}
	return b.managedKeyForOperation(ctx, "rotate", operationID, ref.ID, ref.Algorithm, "")
}

func (b *Backend) managedKeyForOperation(ctx context.Context, kind, operationID, source string, alg crypto.Algorithm, tenant string) (crypto.Signer, crypto.KeyRef, error) {
	if strings.TrimSpace(operationID) == "" {
		return nil, crypto.KeyRef{}, fmt.Errorf("azure-key-vault: durable operation id is required")
	}
	body, err := b.createBody(alg)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	name := azureOperationKeyName(kind, operationID, source, alg)
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	signer, ref, found, err := b.findManagedKey(ctx, name, alg, tenant)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	if found {
		return signer, ref, nil
	}
	if tenant != "" {
		var withTags map[string]any
		if err := json.Unmarshal(body, &withTags); err != nil {
			return nil, crypto.KeyRef{}, err
		}
		withTags["tags"] = map[string]string{tenantTagKey: tenant}
		if body, err = json.Marshal(withTags); err != nil {
			return nil, crypto.KeyRef{}, err
		}
	}
	var created keyResponse
	if err := b.call(ctx, http.MethodPost, fmt.Sprintf("/keys/%s/create", name), body, &created); err != nil {
		// Do not POST again here. If Azure applied the request and the response
		// was lost, the next invocation's GET resolves this exact name/version.
		return nil, crypto.KeyRef{}, fmt.Errorf("azure-key-vault: create operation-owned key: %w", err)
	}
	return b.signerFromManagedResource(ctx, name, alg, created, tenant)
}

func azureOperationKeyName(kind, operationID, source string, alg crypto.Algorithm) string {
	// The fixed alphabet is a subset of Azure Key Vault's [A-Za-z0-9-]
	// grammar, and 48 digest characters retain 192 bits while staying short.
	return "trstctl-" + kind + "-" + managedkeystate.OperationFingerprint(kind, operationID, source, string(alg))
}

func (b *Backend) findManagedKey(ctx context.Context, name string, alg crypto.Algorithm, tenant string) (crypto.Signer, crypto.KeyRef, bool, error) {
	var resource keyResponse
	if err := b.call(ctx, http.MethodGet, keyPath(name, ""), nil, &resource); err != nil {
		if isAzureStatus(err, http.StatusNotFound) {
			return nil, crypto.KeyRef{}, false, nil
		}
		return nil, crypto.KeyRef{}, false, fmt.Errorf("azure-key-vault: find operation-owned key: %w", err)
	}
	// M0016: the name is deterministic, so a key found under it is only ours
	// if it carries this tenant's tag.
	if tenant != "" && resource.Tags[tenantTagKey] != tenant {
		return nil, crypto.KeyRef{}, true, fmt.Errorf("azure-key-vault: operation-owned key %q does not carry this tenant's %s tag; refusing to adopt it", name, tenantTagKey)
	}
	signer, ref, err := b.signerFromManagedResource(ctx, name, alg, resource, tenant)
	return signer, ref, true, err
}

func (b *Backend) signerFromManagedResource(ctx context.Context, fallbackName string, alg crypto.Algorithm, resource keyResponse, tenant string) (crypto.Signer, crypto.KeyRef, error) {
	name, version, err := b.keyIdentity(resource.Key.Kid, fallbackName, "")
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	pub, err := b.publicKey(ctx, name, version, alg, resource, tenant)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	signer := &kvSigner{b: b, name: name, version: version, alg: alg, pub: pub}
	return signer, crypto.KeyRef{ID: b.vaultURL + keyPath(name, version), Algorithm: alg}, nil
}

// RevokeKey disables the Azure key version so the provider refuses future signing
// operations with it.
func (b *Backend) RevokeKey(ctx context.Context, ref crypto.KeyRef) error {
	name, version, err := b.keyIdentity(ref.ID, "", "")
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"attributes": map[string]bool{"enabled": false}})
	if err != nil {
		return err
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	var out map[string]any
	if err := b.call(ctx, http.MethodPatch, keyPath(name, version), body, &out); err != nil {
		return fmt.Errorf("azure-key-vault: disable (revoke) key: %w", err)
	}
	return nil
}

// ZeroizeKey deletes the Azure key so the provider schedules destruction of the
// remotely custodied material. The provider enforces its configured recovery/purge
// policy; after this call the active key can no longer sign.
func (b *Backend) ZeroizeKey(ctx context.Context, ref crypto.KeyRef) error {
	name, _, err := b.keyIdentity(ref.ID, "", "")
	if err != nil {
		return err
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	var out map[string]any
	if err := b.call(ctx, http.MethodDelete, keyPath(name, ""), nil, &out); err != nil {
		return fmt.Errorf("azure-key-vault: delete (zeroize) key: %w", err)
	}
	return nil
}

// RevokeKeyForOperation reads the exact Azure key version before and after the
// patch. A replay after Azure disabled the key but lost the response observes
// enabled=false and does not issue a second patch.
func (b *Backend) RevokeKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) error {
	if strings.TrimSpace(operationID) == "" {
		return fmt.Errorf("azure-key-vault: durable operation id is required")
	}
	name, version, err := b.keyIdentity(ref.ID, "", "")
	if err != nil {
		return err
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	exists, enabled, err := b.azureKeyState(ctx, name, version)
	if err != nil {
		return err
	}
	if !exists || !enabled {
		return nil
	}
	body, err := json.Marshal(map[string]any{"attributes": map[string]bool{"enabled": false}})
	if err != nil {
		return err
	}
	var out map[string]any
	if err := b.call(ctx, http.MethodPatch, keyPath(name, version), body, &out); err != nil {
		return fmt.Errorf("azure-key-vault: disable operation-owned key: %w", err)
	}
	exists, enabled, err = b.azureKeyState(ctx, name, version)
	if err != nil {
		return err
	}
	if exists && enabled {
		return fmt.Errorf("azure-key-vault: key %q remained enabled after revoke", ref.ID)
	}
	return nil
}

// ZeroizeKeyForOperation confirms that the active key name no longer exists.
// Azure soft-delete makes GET /keys/{name} return 404 immediately; that absence is
// the provider terminal state for signing even while Azure retains recovery data.
func (b *Backend) ZeroizeKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) error {
	if strings.TrimSpace(operationID) == "" {
		return fmt.Errorf("azure-key-vault: durable operation id is required")
	}
	name, _, err := b.keyIdentity(ref.ID, "", "")
	if err != nil {
		return err
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	exists, _, err := b.azureKeyState(ctx, name, "")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	var out map[string]any
	if err := b.call(ctx, http.MethodDelete, keyPath(name, ""), nil, &out); err != nil {
		return fmt.Errorf("azure-key-vault: delete operation-owned key: %w", err)
	}
	exists, _, err = b.azureKeyState(ctx, name, "")
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("azure-key-vault: key %q remained active after zeroize", ref.ID)
	}
	return nil
}

// KeyDates reads the key version's own creation time (attributes.created) and,
// once the key is deleted, the time Key Vault will purge it — the deleted
// key's scheduledPurgeDate, read from deletedkeys, where a soft-deleted key is
// kept until then (A168-L3).
func (b *Backend) KeyDates(ctx context.Context, ref crypto.KeyRef) (crypto.KeyDates, error) {
	name, version, err := b.keyIdentity(ref.ID, "", "")
	if err != nil {
		return crypto.KeyDates{}, err
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	var resource struct {
		Key        keyJWK `json:"key"`
		RecoveryID string `json:"recoveryId"`
		Attributes struct {
			Created int64 `json:"created"`
		} `json:"attributes"`
		ScheduledPurgeDate int64 `json:"scheduledPurgeDate"`
	}
	err = b.call(ctx, http.MethodGet, keyPath(name, version), nil, &resource)
	if isAzureStatus(err, http.StatusNotFound) {
		err = b.call(ctx, http.MethodGet, "/deletedkeys/"+name, nil, &resource)
	}
	if err != nil {
		return crypto.KeyDates{}, fmt.Errorf("azure-key-vault: read key dates: %w", err)
	}
	if _, _, err := b.keyIdentity(resource.Key.Kid, name, version); err != nil {
		return crypto.KeyDates{}, err
	}
	if resource.RecoveryID != "" && !strings.EqualFold(vaultObjectID(resource.RecoveryID), vaultObjectID(b.vaultURL)+"/deletedkeys/"+name) {
		return crypto.KeyDates{}, fmt.Errorf("azure-key-vault: recovery ID refers to another key")
	}
	var dates crypto.KeyDates
	if resource.Attributes.Created > 0 {
		dates.Created = time.Unix(resource.Attributes.Created, 0).UTC()
	}
	if resource.ScheduledPurgeDate > 0 {
		dates.DeletionScheduled = time.Unix(resource.ScheduledPurgeDate, 0).UTC()
	}
	return dates, nil
}

func (b *Backend) azureKeyState(ctx context.Context, name, version string) (exists, enabled bool, err error) {
	var resource struct {
		Key        keyJWK `json:"key"`
		Attributes struct {
			Enabled *bool `json:"enabled"`
		} `json:"attributes"`
	}
	if err := b.call(ctx, http.MethodGet, keyPath(name, version), nil, &resource); err != nil {
		if isAzureStatus(err, http.StatusNotFound) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("azure-key-vault: read key state: %w", err)
	}
	if _, _, err := b.keyIdentity(resource.Key.Kid, name, version); err != nil {
		return false, false, err
	}
	if resource.Attributes.Enabled == nil {
		return true, false, fmt.Errorf("azure-key-vault: key %q returned no enabled state", keyPath(name, version))
	}
	return true, *resource.Attributes.Enabled, nil
}

func isAzureStatus(err error, status int) bool {
	var statusErr *cloudhttp.StatusError
	return errors.As(err, &statusErr) && statusErr.StatusCode == status
}

// SignManagedDigest binds the provider ref to its real Azure key version and
// performs the digest signature inside the isolated signer process.
func (b *Backend) SignManagedDigest(ctx context.Context, ref crypto.KeyRef, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	name, version, err := b.keyIdentity(ref.ID, "", "")
	if err != nil {
		return nil, err
	}
	signer, err := b.SignerForKey(ctx, name, version)
	if err != nil {
		return nil, err
	}
	if signer.Algorithm() != ref.Algorithm {
		return nil, fmt.Errorf("azure-key-vault: provider key algorithm %q differs from ownership record %q", signer.Algorithm(), ref.Algorithm)
	}
	return signer.SignDigest(digest, opts)
}
