// SPDX-License-Identifier: LicenseRef-trstctl-EE

package awskms

// This file implements crypto.RemoteKeyLifecycle for AWS KMS (EXC-CRYPTO-01): the
// BYOK/HSM lifecycle for a key whose private material never leaves KMS. Rotate
// mints a successor KMS key; Revoke calls DisableKey so KMS refuses further
// signatures; Zeroize calls ScheduleKeyDeletion so KMS destroys the material after
// the (provider-enforced) pending window. The private key is never exported, so
// there is no local buffer to zeroize — the device/provider is the custodian, and
// this is the durable-custody story the in-process secret.Buffer path documents as
// its residual. Every op routes through the official AWS SDK v2 KMS client and the
// AN-3 crypto boundary (no crypto/*).

import (
	"context"
	"errors"
	"fmt"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awskmssdk "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/managedkeystate"
)

var _ crypto.RemoteKeyLifecycle = (*Backend)(nil)
var _ crypto.OperationAwareRemoteKeyLifecycle = (*Backend)(nil)
var _ crypto.RemoteKeyDigestSigner = (*Backend)(nil)

// pendingDeletionWindowDays is the KMS-enforced waiting period before a scheduled
// key deletion takes effect. KMS requires 7..30; trstctl asks for the minimum so
// a zeroize is as prompt as the provider allows while still being recoverable
// within the window (an operator can CancelKeyDeletion if a zeroize was in error).
const pendingDeletionWindowDays = 7

// operationTagKey is stamped in the same CreateKey request that creates the key.
// AWS KMS does not accept an idempotency token for CreateKey, so the tag is the
// durable recovery anchor: after an ambiguous response the replay scans KMS and
// binds the already-created key instead of issuing another CreateKey.
const operationTagKey = "trstctl-managed-key-operation"

// tenantTagKey records, in the same CreateKey request, the tenant a key belongs
// to (A168-L2), so a KMS account several tenants share tells their keys apart.
// The reconcile source reads the same tag (internal/reconcile awsKMSTenantTag).
const tenantTagKey = "trstctl-tenant"

var _ crypto.KeyTenantScoper = (*Backend)(nil)

// ForKeyTenant returns the backend's operation lifecycle that stamps tenantID
// on every key it creates (A168-L2). Revoke and zeroize act on an existing key
// and are the backend's own.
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
	if ref.ID == "" {
		return nil, crypto.KeyRef{}, fmt.Errorf("aws-kms: rotate requires a key ref")
	}
	return l.b.managedKeyForOperation(ctx, "rotate", operationID, ref.ID, ref.Algorithm, l.tenant)
}

func (l tenantKeyLifecycle) RevokeKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) error {
	return l.b.RevokeKeyForOperation(ctx, operationID, ref)
}

func (l tenantKeyLifecycle) ZeroizeKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) error {
	return l.b.ZeroizeKeyForOperation(ctx, operationID, ref)
}

// GenerateManagedKey creates an asymmetric signing key in KMS and returns a Signer
// plus a KeyRef for lifecycle management. It is the BYOK/HSM on-ramp: the key is
// born in KMS and never leaves it.
func (b *Backend) GenerateManagedKey(ctx context.Context, alg crypto.Algorithm) (crypto.Signer, crypto.KeyRef, error) {
	signer, err := b.GenerateKeyContext(ctx, alg)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	ks, ok := signer.(*kmsSigner)
	if !ok {
		return nil, crypto.KeyRef{}, fmt.Errorf("aws-kms: unexpected signer type %T", signer)
	}
	return signer, crypto.KeyRef{ID: ks.keyID, Algorithm: alg}, nil
}

// RotateKey mints a successor key in KMS of the same algorithm and returns a Signer
// and KeyRef for it. The prior key (ref) is left intact so the caller can re-point
// issuance before revoking/zeroizing it — the same supersede-then-retire ordering
// the in-process rotation uses.
func (b *Backend) RotateKey(ctx context.Context, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	if ref.ID == "" {
		return nil, crypto.KeyRef{}, fmt.Errorf("aws-kms: rotate requires a key ref")
	}
	return b.GenerateManagedKey(ctx, ref.Algorithm)
}

// GenerateManagedKeyForOperation creates exactly one KMS key for a durable signer
// command. The operation tag is part of CreateKey (not a later TagResource call),
// so even a process death immediately after the provider effect leaves enough
// provider state for the next process to find the key.
func (b *Backend) GenerateManagedKeyForOperation(ctx context.Context, operationID string, alg crypto.Algorithm) (crypto.Signer, crypto.KeyRef, error) {
	return b.managedKeyForOperation(ctx, "generate", operationID, "", alg, "")
}

// RotateKeyForOperation uses the same tagged-create recovery path, with the
// predecessor ref included in the tag digest so a rotate command cannot collide
// with a generate command that happens to reuse an operation id.
func (b *Backend) RotateKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	if ref.ID == "" {
		return nil, crypto.KeyRef{}, fmt.Errorf("aws-kms: rotate requires a key ref")
	}
	return b.managedKeyForOperation(ctx, "rotate", operationID, ref.ID, ref.Algorithm, "")
}

// ManagedAllocationScope binds a signer reservation to this configured
// provider location without copying endpoint details into its journal.
func (b *Backend) ManagedAllocationScope() string {
	return crypto.SHA256Hex([]byte(b.region + "\x00" + b.endpoint))
}

// AllocateManagedKey gives the isolated signer a checkpoint immediately
// before the one external create. An ambiguous replay may look up an existing
// object, but the checkpoint must succeed before any fresh allocation.
func (b *Backend) AllocateManagedKey(ctx context.Context, operationID, tenant string, source crypto.KeyRef, beforeCreate func() error) (crypto.Signer, crypto.KeyRef, error) {
	if beforeCreate == nil || strings.TrimSpace(tenant) == "" {
		return nil, crypto.KeyRef{}, fmt.Errorf("managed key allocation needs tenant and signer checkpoint")
	}
	kind := "generate"
	if source.ID != "" {
		kind = "rotate"
	}
	return b.guardedManagedKey(ctx, kind, operationID, source.ID, source.Algorithm, strings.TrimSpace(tenant), beforeCreate)
}

// managedKeyForOperation creates or finds the key an operation owns; tenant,
// when set, is stamped on a key it creates (A168-L2).
func (b *Backend) managedKeyForOperation(ctx context.Context, kind, operationID, source string, alg crypto.Algorithm, tenant string) (crypto.Signer, crypto.KeyRef, error) {
	return b.guardedManagedKey(ctx, kind, operationID, source, alg, tenant, nil)
}

func (b *Backend) guardedManagedKey(ctx context.Context, kind, operationID, source string, alg crypto.Algorithm, tenant string, beforeCreate func() error) (crypto.Signer, crypto.KeyRef, error) {
	if strings.TrimSpace(operationID) == "" {
		return nil, crypto.KeyRef{}, fmt.Errorf("aws-kms: durable operation id is required")
	}
	spec, err := keySpec(alg)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	tagValue := managedkeystate.OperationStamp(kind, operationID, source, string(alg))
	alias := operationAlias(tagValue)
	// The alias is the O(1) index; the tag scan below only runs when it is
	// missing and is bounded (see findKeyByOperationTag).
	keyID, found, err := b.findKeyByAlias(ctx, alias, tagValue, tenant)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	if !found {
		keyID, found, err = b.findKeyByOperationTag(ctx, tagValue, tenant)
		if err != nil {
			return nil, crypto.KeyRef{}, err
		}
		if found {
			// A key from before aliases existed, or from a crash between
			// CreateKey and CreateAlias: index it so the next retry is O(1).
			// Best effort; the tagged key is already the correct answer.
			_ = b.bindAlias(ctx, alias, keyID)
		}
	}
	if !found {
		tags := []types.Tag{{
			TagKey:   awssdk.String(operationTagKey),
			TagValue: awssdk.String(tagValue),
		}}
		if tenant != "" {
			tags = append(tags, types.Tag{TagKey: awssdk.String(tenantTagKey), TagValue: awssdk.String(tenant)})
		}
		if beforeCreate != nil {
			if err := beforeCreate(); err != nil {
				return nil, crypto.KeyRef{}, err
			}
		}
		created, createErr := b.client.CreateKey(ctx, &awskmssdk.CreateKeyInput{
			KeySpec:  spec,
			KeyUsage: types.KeyUsageTypeSignVerify,
			Tags:     tags,
		}, func(options *awskmssdk.Options) {
			// CreateKey has no idempotency token. A transparent SDK retry after the
			// provider applied the first request would create a second key before our
			// tag lookup could run, so durable creates are deliberately single-shot.
			options.Retryer = awssdk.NopRetryer{}
		})
		if createErr != nil {
			return nil, crypto.KeyRef{}, fmt.Errorf("aws-kms: create operation-owned key: %w", createErr)
		}
		if created.KeyMetadata == nil || awssdk.ToString(created.KeyMetadata.KeyId) == "" {
			return nil, crypto.KeyRef{}, fmt.Errorf("aws-kms: create operation-owned key returned no key id")
		}
		keyID = awssdk.ToString(created.KeyMetadata.KeyId)
		// A failure here leaves a tagged key with no alias; the retry finds it
		// through the bounded tag fallback and binds the alias then.
		if err := b.bindAlias(ctx, alias, keyID); err != nil {
			return nil, crypto.KeyRef{}, err
		}
	}
	metadata, err := b.describeKey(ctx, keyID)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	if awssdk.ToString(metadata.KeyId) != keyID {
		return nil, crypto.KeyRef{}, fmt.Errorf("aws-kms: operation key ID differs")
	}
	if metadata.KeySpec != spec || metadata.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, crypto.KeyRef{}, fmt.Errorf("aws-kms: operation-owned key %q has spec/usage %q/%q, want %q/%q", keyID, metadata.KeySpec, metadata.KeyUsage, spec, types.KeyUsageTypeSignVerify)
	}
	pub, err := b.publicKey(ctx, keyID, alg)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	signer := &kmsSigner{b: b, keyID: keyID, alg: alg, pub: pub}
	return signer, crypto.KeyRef{ID: keyID, Algorithm: alg}, nil
}

// operationAliasPrefix names the deterministic alias that indexes an
// operation-owned key, so a retry resolves it with one DescribeKey instead of
// scanning every key in the account.
const operationAliasPrefix = "alias/trstctl-op-"

// The tag scan is only a fallback for a key with no alias: one made before
// aliases existed, or one whose CreateKey reply or CreateAlias call was lost.
// A shared account can hold any number of keys and every operation waits on
// this lookup, so the scan looks at one page and then gives up. Giving up
// means "not found": the operation makes a new key. In an account past the
// cap, direct callers without a checkpoint may therefore leave an unused,
// tagged key behind. A signer retry cannot create on an inconclusive scan.
const (
	maxOperationScanPages = 1
	maxOperationScanKeys  = 100
)

func operationAlias(stamp string) string {
	return operationAliasPrefix + crypto.SHA256Hex([]byte(stamp))
}

// findKeyByAlias resolves the key an operation's alias names. The key's
// operation tag is checked too: aliases are account-wide and writable by any
// principal with kms:CreateAlias, so the alias alone is not proof of ownership.
func (b *Backend) findKeyByAlias(ctx context.Context, alias, tagValue, tenant string) (string, bool, error) {
	out, err := b.client.DescribeKey(ctx, &awskmssdk.DescribeKeyInput{KeyId: awssdk.String(alias)})
	if err != nil {
		if isAWSNotFound(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("aws-kms: resolve operation alias: %w", err)
	}
	keyID := ""
	if out.KeyMetadata != nil {
		keyID = awssdk.ToString(out.KeyMetadata.KeyId)
	}
	if keyID == "" {
		return "", false, fmt.Errorf("aws-kms: operation alias resolved to no key id")
	}
	owned, keyTenant, err := b.keyHasOperationTag(ctx, keyID, tagValue)
	if err != nil {
		return "", false, err
	}
	if !owned {
		return "", false, fmt.Errorf("aws-kms: operation alias points at key %q that does not carry the operation tag", keyID)
	}
	if err := checkAdoptedTenant(keyID, tenant, keyTenant); err != nil {
		return "", false, err
	}
	return keyID, true, nil
}

// bindAlias points alias at keyID. An alias that already names keyID is success
// (a replay); one naming another key is refused.
func (b *Backend) bindAlias(ctx context.Context, alias, keyID string) error {
	_, err := b.client.CreateAlias(ctx, &awskmssdk.CreateAliasInput{AliasName: awssdk.String(alias), TargetKeyId: awssdk.String(keyID)})
	if err == nil {
		return nil
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) && apiErr.ErrorCode() == "AlreadyExistsException" {
		out, descErr := b.client.DescribeKey(ctx, &awskmssdk.DescribeKeyInput{KeyId: awssdk.String(alias)})
		if descErr == nil && out.KeyMetadata != nil && awssdk.ToString(out.KeyMetadata.KeyId) == keyID {
			return nil
		}
		return fmt.Errorf("aws-kms: operation alias is already bound to a different key")
	}
	return fmt.Errorf("aws-kms: bind operation alias: %w", err)
}

// checkAdoptedTenant refuses to adopt a found key whose tenant tag differs from
// the tenant the operation runs for (M0016). A key found by the deterministic
// operation tag alone could have been planted by another principal.
func checkAdoptedTenant(keyID, want, got string) error {
	if want != "" && got != want {
		return fmt.Errorf("aws-kms: operation-owned key %q does not carry this tenant's %s tag; refusing to adopt it", keyID, tenantTagKey)
	}
	return nil
}

// keyHasOperationTag reports whether the key carries the operation tag with
// value, and the tenant tag it carries (empty if none).
func (b *Backend) keyHasOperationTag(ctx context.Context, keyID, value string) (bool, string, error) {
	tags := awskmssdk.NewListResourceTagsPaginator(b.client, &awskmssdk.ListResourceTagsInput{KeyId: awssdk.String(keyID)})
	owned, tenant := false, ""
	for tags.HasMorePages() {
		page, err := tags.NextPage(ctx)
		if err != nil {
			return false, "", fmt.Errorf("aws-kms: list tags for key %q: %w", keyID, err)
		}
		for _, tag := range page.Tags {
			switch awssdk.ToString(tag.TagKey) {
			case operationTagKey:
				if awssdk.ToString(tag.TagValue) == value {
					owned = true
				}
			case tenantTagKey:
				tenant = awssdk.ToString(tag.TagValue)
			}
		}
	}
	return owned, tenant, nil
}

// findKeyByOperationTag is the bounded fallback for keys with no alias. It stops
// at the first match and examines at most maxOperationScanKeys keys across
// maxOperationScanPages pages, under the caller's deadline; past that it
// reports no match.
func (b *Backend) findKeyByOperationTag(ctx context.Context, value, tenant string) (string, bool, error) {
	keys := awskmssdk.NewListKeysPaginator(b.client, &awskmssdk.ListKeysInput{Limit: awssdk.Int32(100)})
	examined, pages := 0, 0
	for keys.HasMorePages() {
		if pages >= maxOperationScanPages {
			return "", false, nil
		}
		pages++
		page, err := keys.NextPage(ctx)
		if err != nil {
			return "", false, fmt.Errorf("aws-kms: list keys for operation reconciliation: %w", err)
		}
		for _, entry := range page.Keys {
			keyID := awssdk.ToString(entry.KeyId)
			if keyID == "" {
				continue
			}
			if examined >= maxOperationScanKeys {
				return "", false, nil
			}
			examined++
			owned, keyTenant, err := b.keyHasOperationTag(ctx, keyID, value)
			if err != nil {
				if isAWSNotFound(err) {
					continue // deleted while scanning
				}
				return "", false, err
			}
			if owned {
				if err := checkAdoptedTenant(keyID, tenant, keyTenant); err != nil {
					return "", false, err
				}
				return keyID, true, nil
			}
		}
	}
	return "", false, nil
}

// RevokeKey disables the KMS key so KMS refuses further Sign calls with it
// (fail-closed at the provider). It is reversible (EnableKey) until the key is
// zeroized, mirroring the in-process revoked-then-zeroized two-step.
func (b *Backend) RevokeKey(ctx context.Context, ref crypto.KeyRef) error {
	if ref.ID == "" {
		return fmt.Errorf("aws-kms: revoke requires a key ref")
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	if _, err := b.client.DisableKey(ctx, &awskmssdk.DisableKeyInput{KeyId: awssdk.String(ref.ID)}); err != nil {
		return fmt.Errorf("aws-kms: disable (revoke) key: %w", err)
	}
	return nil
}

// ZeroizeKey schedules deletion of the KMS key material. KMS destroys the key after
// the pending-deletion window; until then the key is in PendingDeletion and cannot
// sign. This is the remote analog of wiping a locked buffer — the operator no
// longer holds, and cannot recover after the window, the private material.
func (b *Backend) ZeroizeKey(ctx context.Context, ref crypto.KeyRef) error {
	if ref.ID == "" {
		return fmt.Errorf("aws-kms: zeroize requires a key ref")
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	if _, err := b.client.ScheduleKeyDeletion(ctx, &awskmssdk.ScheduleKeyDeletionInput{
		KeyId:               awssdk.String(ref.ID),
		PendingWindowInDays: awssdk.Int32(pendingDeletionWindowDays),
	}); err != nil {
		return fmt.Errorf("aws-kms: schedule key deletion (zeroize): %w", err)
	}
	return nil
}

// RevokeKeyForOperation first reads provider state, applies DisableKey only when
// needed, and then reads it again. A replay after response loss observes Disabled
// (or the stronger deletion states) and does not repeat the mutation.
func (b *Backend) RevokeKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) error {
	if strings.TrimSpace(operationID) == "" {
		return fmt.Errorf("aws-kms: durable operation id is required")
	}
	if ref.ID == "" {
		return fmt.Errorf("aws-kms: revoke requires a key ref")
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	metadata, err := b.describeKey(ctx, ref.ID)
	if err != nil {
		if isAWSNotFound(err) {
			return nil
		}
		return err
	}
	if awsRevokedState(metadata.KeyState) {
		return nil
	}
	if _, err := b.client.DisableKey(ctx, &awskmssdk.DisableKeyInput{KeyId: awssdk.String(ref.ID)}, func(options *awskmssdk.Options) {
		options.Retryer = awssdk.NopRetryer{}
	}); err != nil {
		return fmt.Errorf("aws-kms: disable operation-owned key: %w", err)
	}
	metadata, err = b.describeKey(ctx, ref.ID)
	if err != nil {
		if isAWSNotFound(err) {
			return nil
		}
		return err
	}
	if !awsRevokedState(metadata.KeyState) {
		return fmt.Errorf("aws-kms: key %q state is %q after revoke, want Disabled or deletion terminal", ref.ID, metadata.KeyState)
	}
	return nil
}

// ZeroizeKeyForOperation confirms PendingDeletion (or completed deletion) before
// returning success. ScheduleKeyDeletion is single-shot for the same reason as
// CreateKey: an ambiguous response is reconciled by the next provider-state read.
func (b *Backend) ZeroizeKeyForOperation(ctx context.Context, operationID string, ref crypto.KeyRef) error {
	if strings.TrimSpace(operationID) == "" {
		return fmt.Errorf("aws-kms: durable operation id is required")
	}
	if ref.ID == "" {
		return fmt.Errorf("aws-kms: zeroize requires a key ref")
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	metadata, err := b.describeKey(ctx, ref.ID)
	if err != nil {
		if isAWSNotFound(err) {
			return nil
		}
		return err
	}
	if awsZeroizedState(metadata.KeyState) {
		return nil
	}
	if _, err := b.client.ScheduleKeyDeletion(ctx, &awskmssdk.ScheduleKeyDeletionInput{
		KeyId: awssdk.String(ref.ID), PendingWindowInDays: awssdk.Int32(pendingDeletionWindowDays),
	}, func(options *awskmssdk.Options) {
		options.Retryer = awssdk.NopRetryer{}
	}); err != nil {
		return fmt.Errorf("aws-kms: schedule deletion for operation-owned key: %w", err)
	}
	metadata, err = b.describeKey(ctx, ref.ID)
	if err != nil {
		if isAWSNotFound(err) {
			return nil
		}
		return err
	}
	if !awsZeroizedState(metadata.KeyState) {
		return fmt.Errorf("aws-kms: key %q state is %q after zeroize, want pending deletion", ref.ID, metadata.KeyState)
	}
	return nil
}

// KeyDates reads the key's own creation date and, once deletion is scheduled,
// its deletion date from DescribeKey (A168-L3).
func (b *Backend) KeyDates(ctx context.Context, ref crypto.KeyRef) (crypto.KeyDates, error) {
	if strings.TrimSpace(ref.ID) == "" {
		return crypto.KeyDates{}, fmt.Errorf("aws-kms: key dates require a key ref")
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	meta, err := b.describeKey(ctx, ref.ID)
	if err != nil {
		return crypto.KeyDates{}, err
	}
	var dates crypto.KeyDates
	if meta.CreationDate != nil {
		dates.Created = meta.CreationDate.UTC()
	}
	if meta.DeletionDate != nil {
		dates.DeletionScheduled = meta.DeletionDate.UTC()
	}
	return dates, nil
}

func (b *Backend) describeKey(ctx context.Context, keyID string) (*types.KeyMetadata, error) {
	out, err := b.client.DescribeKey(ctx, &awskmssdk.DescribeKeyInput{KeyId: awssdk.String(keyID)})
	if err != nil {
		return nil, fmt.Errorf("aws-kms: describe key %q: %w", keyID, err)
	}
	if out.KeyMetadata == nil {
		return nil, fmt.Errorf("aws-kms: describe key %q returned no metadata", keyID)
	}
	return out.KeyMetadata, nil
}

func awsRevokedState(state types.KeyState) bool {
	return state == types.KeyStateDisabled || awsZeroizedState(state)
}

func awsZeroizedState(state types.KeyState) bool {
	return state == types.KeyStatePendingDeletion || state == types.KeyStatePendingReplicaDeletion
}

func isAWSNotFound(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "NotFoundException"
}

// SignManagedDigest signs a precomputed digest with an existing KMS key. It is
// called only inside trstctl-signer after tenant/provider ownership validation.
func (b *Backend) SignManagedDigest(ctx context.Context, ref crypto.KeyRef, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	if ref.ID == "" {
		return nil, fmt.Errorf("aws-kms: sign requires a key ref")
	}
	if _, ok := crypto.MLDSAParameterSet(ref.Algorithm); ok {
		// For an ML-DSA key the bytes are the whole message (crypto.HashNone).
		if opts.Hash != crypto.HashNone {
			return nil, fmt.Errorf("aws-kms: %s signs the whole message; hash %q is refused", ref.Algorithm, opts.Hash)
		}
		ctx, cancel := b.opContext(ctx)
		defer cancel()
		return b.signMLDSA(ctx, ref.ID, ref.Algorithm, nil, digest, opts)
	}
	sa, err := signingAlgorithm(ref.Algorithm, opts)
	if err != nil {
		return nil, err
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	out, err := b.client.Sign(ctx, &awskmssdk.SignInput{
		KeyId: awssdk.String(ref.ID), Message: append([]byte(nil), digest...),
		MessageType: types.MessageTypeDigest, SigningAlgorithm: sa,
	})
	if err != nil {
		return nil, fmt.Errorf("aws-kms: sign managed digest: %w", err)
	}
	if len(out.Signature) == 0 {
		return nil, fmt.Errorf("aws-kms: sign managed digest returned no signature")
	}
	return append([]byte(nil), out.Signature...), nil
}
