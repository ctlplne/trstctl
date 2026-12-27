// SPDX-License-Identifier: BUSL-1.1

// Package secretsync pushes trstctl's secrets into external platforms (S19.4,
// F68): a sync template (push + drift detection) plus targets — Kubernetes,
// GitHub Actions, GitLab CI, Terraform Cloud/OpenTofu, Vault KV v2,
// Vercel/Netlify, AWS Parameter Store/Secrets Manager, and a generic webhook.
// Delivery is via the outbox so it
// is durable (AN-6) and idempotent / never half-writes (AN-5); syncs are audited
// (AN-2). (Read-only discovery of existing secrets is S20.1; this pushes outward.)
package secretsync

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/synctarget"
)

type operationIDContextKey struct{}

// WithOperationID binds one durable outbox/job identity to all receiver calls
// made by a pusher. Provider implementations use it for native request tokens,
// read-before-version reconciliation, and the standard Idempotency-Key header.
func WithOperationID(ctx context.Context, operationID string) context.Context {
	if operationID == "" {
		return ctx
	}
	return context.WithValue(ctx, operationIDContextKey{}, operationID)
}

func operationIDFromContext(ctx context.Context) string {
	value, _ := ctx.Value(operationIDContextKey{}).(string)
	return value
}

// OperationID returns the durable outbox identity bound by DeliverOperation.
// Production cloud-auth adapters use it as the provider session/idempotency
// identity without minting a second request identifier.
func OperationID(ctx context.Context) string { return operationIDFromContext(ctx) }

// Pusher delivers a key/value to one external platform.
type Pusher interface {
	Push(ctx context.Context, key string, value []byte) error
}

// ReceiverBoundaryPusher can commit the command's receiver-start authority
// after a transport connects but before it may send request bytes. A refused
// connection therefore never counts as a possible receiver write. Pushers that
// cannot offer this boundary keep the conservative pre-call authority path.
type ReceiverBoundaryPusher interface {
	Pusher
	PushWithReceiverBoundary(ctx context.Context, key string, value []byte, begin func(context.Context) error) error
}

// Target is a named sync destination (a Pusher with a name).
type Target struct {
	name                    string
	providerID              string
	workloadIdentityEnabled bool
	payloadSigned           bool
	pusher                  Pusher
}

// NewTarget wraps a Pusher as a named target.
func NewTarget(name string, p Pusher) *Target {
	return &Target{name: name, providerID: name, pusher: p}
}

// NewConfiguredTarget keeps the operator's target ID separate from the provider
// protocol it actually uses. A target named "ci" can still be an AWS receiver;
// catalog and workload-identity decisions must never infer its type from its ID.
func NewConfiguredTarget(name, providerType string, workloadIdentityEnabled bool, p Pusher) *Target {
	return &Target{
		name: name, providerID: CatalogProviderID(providerType),
		workloadIdentityEnabled: workloadIdentityEnabled, pusher: p,
	}
}

// CatalogProviderID maps the configuration types onto the public provider
// catalog IDs. Keep the aliases in one place for API and server callers.
func CatalogProviderID(providerType string) string {
	switch providerType {
	case "generic-ci-json":
		return "ci"
	case "kubernetes-secrets":
		return "kubernetes"
	case "vercel":
		return "vercel-netlify"
	default:
		return providerType
	}
}

// ProviderID identifies the configured wire protocol, not the target's name.
func (t *Target) ProviderID() string { return t.providerID }

// WithSignedPayload records that the operator gave this target an HMAC
// signing key (OD-12: a generic CI push with signing_key_ref), so the
// catalog reports its pushes as signed.
func (t *Target) WithSignedPayload(signed bool) *Target {
	t.payloadSigned = signed
	return t
}

// PayloadSigned reports whether every push to this target carries the HMAC
// signature: always for the signed webhook, and for a generic CI push the
// operator gave a signing key.
func (t *Target) PayloadSigned() bool {
	return t != nil && (t.payloadSigned || t.providerID == "webhook")
}

// WorkloadIdentityEnabled reports the operator's explicit per-target opt-in.
func (t *Target) WorkloadIdentityEnabled() bool { return t.workloadIdentityEnabled }

// Name returns the target name.
func (t *Target) Name() string { return t.name }

// ValidateKey lets API admission use the receiver's exact key grammar before
// it records an immutable sync intent. Push still checks again at dispatch.
func (t *Target) ValidateKey(key string) error {
	if t == nil || t.pusher == nil {
		return errors.New("secretsync: target is not configured")
	}
	if validator, ok := t.pusher.(interface{ ValidKey(string) error }); ok {
		return validator.ValidKey(key)
	}
	return nil
}

// Deliver performs one outbox-owned delivery. It is exported so the production
// dispatcher can drain secret.sync.* rows without reconstructing a registry or
// reaching into Target's private pusher field.
func (t *Target) Deliver(ctx context.Context, key string, value []byte) error {
	if t == nil || t.pusher == nil {
		return errors.New("secretsync: target is not configured")
	}
	return t.pusher.Push(withSent(ctx, value), key, value)
}

// DeliverOperation is the production/outbox path. The stable operation id must
// survive every redelivery so version-creating receivers can dedupe or reconcile
// a success whose local acknowledgment was interrupted.
func (t *Target) DeliverOperation(ctx context.Context, operationID, key string, value []byte) error {
	if operationID == "" {
		return errors.New("secretsync: durable delivery operation id is required")
	}
	return t.Deliver(WithOperationID(ctx, operationID), key, value)
}

// HasReceiverBoundary reports whether a target can place the durable start
// immediately before its first receiver request rather than before local setup.
func (t *Target) HasReceiverBoundary() bool {
	if t == nil {
		return false
	}
	_, ok := t.pusher.(ReceiverBoundaryPusher)
	return ok
}

// DeliverOperationAtReceiverBoundary preserves the same stable operation ID as
// DeliverOperation. The caller must supply a durable, fail-closed begin callback.
func (t *Target) DeliverOperationAtReceiverBoundary(ctx context.Context, operationID, key string, value []byte, begin func(context.Context) error) error {
	if t == nil || operationID == "" || begin == nil {
		return errors.New("secretsync: receiver-bound delivery requires target, operation id, and begin callback")
	}
	pusher, ok := t.pusher.(ReceiverBoundaryPusher)
	if !ok {
		return errors.New("secretsync: target cannot place receiver authority at the transport boundary")
	}
	return pusher.PushWithReceiverBoundary(withSent(WithOperationID(ctx, operationID), value), key, value, begin)
}

// ProviderCatalogEntry describes one built-in sync integration. It is metadata only:
// credentials and endpoint URLs stay in operator configuration, not the catalog.
type ProviderCatalogEntry struct {
	ID           string
	Name         string
	Platform     string
	DeliveryMode string
	AuthMode     string
	WireFormat   string
	Capabilities []string
	// ScopedSync reports whether a scoped sync (A237) can target it: the
	// destination lists, reads back (or is receipt-only) and deletes keys.
	ScopedSync bool
	// ReadBack is what a scoped sync reads back of a stored value; empty for
	// a target that takes no scoped sync.
	ReadBack ReadBack
	// Proof is ProofLocal or ProofStandIn.
	Proof string
	// Qualification is how far the target is proven (A242): served (proven
	// through the served path against a stand-in) or locally-proven.
	Qualification string
	// Generic marks a delivery any receiver of the format can take (the
	// signed webhook, generic CI JSON): never counted as native support.
	Generic bool
}

// DiscoveredTarget is an integration catalog target with no implementation,
// listed so the catalog says what each needs (A241, A242).
type DiscoveredTarget struct {
	ID, Name, Platform, Note string
}

// DiscoveredTargets are the catalog's sync targets not built, each with the
// outside input it waits for.
func DiscoveredTargets() []DiscoveredTarget {
	return []DiscoveredTarget{
		{ID: "snowflake-secrets", Name: "Snowflake secrets", Platform: "snowflake",
			Note: "a secret's value can only travel as a SQL literal; a Snowflake account must confirm SECRET_STRING stays out of query history"},
		{ID: "hasura-cloud", Name: "Hasura Cloud environment variables", Platform: "hasura",
			Note: "the API documents no delete and no response format for the variables"},
		{ID: "azure-devops", Name: "Azure DevOps variable groups", Platform: "azure-devops",
			Note: "each write replaces the whole group while secret values never come back; an organization must show the round trip keeps them"},
		{ID: "octopus-deploy", Name: "Octopus Deploy variable sets", Platform: "octopus",
			Note: "each write replaces the whole set while sensitive values never come back; the server image (awaiting approval) must show the round trip keeps them"},
		{ID: "entra-provisioning", Name: "Microsoft Entra ID provisioning secrets", Platform: "azure",
			Note: "write-only, with no list or delete, so it can't take a scoped sync"},
	}
}

// SyncItem is a queued sync delivery.
type SyncItem struct {
	ID     string
	Key    string
	Target string
	Value  []byte
}

// Outbox is the durable delivery queue (AN-6).
type Outbox interface {
	Enqueue(ctx context.Context, item SyncItem) error
	Pending(ctx context.Context) ([]SyncItem, error)
	Done(ctx context.Context, id string) error
}

// Engine syncs secrets to one target via the outbox and tracks drift.
type Engine struct {
	tenantID string
	target   *Target
	outbox   Outbox
	audit    auditsink.Auditor
	mu       sync.Mutex
	desired  map[string]string // key -> hash of last synced value
	n        int
}

// New constructs a sync Engine.
func New(tenantID string, target *Target, outbox Outbox, audit auditsink.Auditor) *Engine {
	if audit == nil {
		audit = auditsink.Nop{}
	}
	return &Engine{tenantID: tenantID, target: target, outbox: outbox, audit: audit, desired: map[string]string{}}
}

// Sync records the desired value and durably enqueues a delivery to the target.
func (e *Engine) Sync(ctx context.Context, key string, value []byte) error {
	nonce, err := crypto.RandomBytes(16)
	if err != nil {
		return err
	}
	id := "sync-" + hex.EncodeToString(nonce)
	secret.Wipe(nonce)
	e.mu.Lock()
	e.n++
	e.desired[key] = crypto.SHA256Hex(value)
	e.mu.Unlock()
	if err := e.outbox.Enqueue(ctx, SyncItem{ID: id, Key: key, Target: e.target.Name(), Value: value}); err != nil {
		return err
	}
	_ = auditsink.Emit(ctx, e.audit, nil, "secret.sync.enqueued", e.tenantID, []byte(fmt.Sprintf(`{"key":%q,"target":%q}`, key, e.target.Name())))
	return nil
}

// RunDeliveries drains the outbox, pushing each item to the target. A push failure
// leaves the item queued for retry (never a half-write); a success marks it done.
func (e *Engine) RunDeliveries(ctx context.Context) (int, error) {
	items, err := e.outbox.Pending(ctx)
	if err != nil {
		return 0, err
	}
	done := 0
	for _, it := range items {
		err := e.target.DeliverOperation(ctx, it.ID, it.Key, it.Value)
		secret.Wipe(it.Value)
		if err != nil {
			continue // fail-safe: keep queued, retry later
		}
		if err := e.outbox.Done(ctx, it.ID); err != nil {
			return done, err
		}
		_ = auditsink.Emit(ctx, e.audit, nil, "secret.sync.delivered", e.tenantID, []byte(fmt.Sprintf(`{"key":%q,"target":%q}`, it.Key, it.Target)))
		done++
	}
	return done, nil
}

// Drift reports whether the current value of key differs from the last synced one.
func (e *Engine) Drift(key string, current []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	want, ok := e.desired[key]
	if !ok {
		return false
	}
	return want != crypto.SHA256Hex(current)
}

// NewKubernetesTarget syncs secrets to Kubernetes (native / External Secrets Operator).
func NewKubernetesTarget(p Pusher) *Target { return NewTarget("kubernetes", p) }

// NewGitHubActionsTarget syncs secrets to GitHub Actions.
func NewGitHubActionsTarget(p Pusher) *Target { return NewTarget("github-actions", p) }

// NewGitLabCITarget syncs secrets to GitLab CI.
func NewGitLabCITarget(p Pusher) *Target { return NewTarget("gitlab-ci", p) }

// NewTerraformTarget syncs secrets to Terraform/OpenTofu.
func NewTerraformTarget(p Pusher) *Target { return NewTarget("terraform", p) }

// NewTerraformCloudTarget syncs secrets to Terraform Cloud/OpenTofu.
func NewTerraformCloudTarget(p Pusher) *Target { return NewTarget("terraform-cloud", p) }

// NewTerraformCloudOpenTofuTarget syncs sensitive workspace variables through
// the native Terraform Cloud Variables API used by Terraform and OpenTofu.
func NewTerraformCloudOpenTofuTarget(p Pusher) *Target {
	return NewTarget("terraform-cloud-opentofu", p)
}

// NewVaultKVV2Target syncs secrets through Vault/OpenBao's native KV v2 data API.
func NewVaultKVV2Target(p Pusher) *Target { return NewTarget("vault-kv-v2", p) }

// NewVercelTarget syncs secrets to Vercel/Netlify.
func NewVercelTarget(p Pusher) *Target { return NewTarget("vercel-netlify", p) }

// NewAWSParamStoreTarget syncs secrets to AWS Systems Manager Parameter Store.
func NewAWSParamStoreTarget(p Pusher) *Target { return NewTarget("aws-parameter-store", p) }

// NewAWSSecretsManagerTarget syncs secrets to AWS Secrets Manager.
func NewAWSSecretsManagerTarget(p Pusher) *Target { return NewTarget("aws-secrets-manager", p) }

// NewGCPSecretManagerTarget syncs secrets to GCP Secret Manager.
func NewGCPSecretManagerTarget(p Pusher) *Target { return NewTarget("gcp-secret-manager", p) }

// NewAzureKeyVaultTarget syncs secrets to Azure Key Vault.
func NewAzureKeyVaultTarget(p Pusher) *Target { return NewTarget("azure-key-vault", p) }

// NewCITarget syncs secrets to a generic CI/CD secret endpoint.
func NewCITarget(p Pusher) *Target { return NewTarget("ci", p) }

// NewWebhookTarget syncs secrets to a signed webhook: templated JSON over HTTPS
// with an HMAC-SHA256 signature over a timestamp and the body (WebhookPusher).
func NewWebhookTarget(p Pusher) *Target { return NewTarget("webhook", p) }

// NewNetlifyTarget syncs secrets to Netlify environment variables.
func NewNetlifyTarget(p Pusher) *Target { return NewTarget("netlify", p) }

// ProviderCatalog returns the built-in sync provider templates exposed by the API
// and UI. Configured targets have operator-chosen IDs and retain their provider
// kind separately; a template ID alone does not prove a target is configured.
func ProviderCatalog() []ProviderCatalogEntry {
	entries := []ProviderCatalogEntry{
		{
			ID:           "aws-secrets-manager",
			Name:         "AWS Secrets Manager",
			Platform:     "aws",
			DeliveryMode: "secretsmanager.PutSecretValue over HTTPS; GetSecretValue and ListSecrets read it back",
			AuthMode:     "AWS SigV4 access key, secret access key, optional session token",
			WireFormat:   "SecretString for a text, SecretBinary otherwise; an existing secret keeps its kind",
			Capabilities: []string{"cloud-secret-manager", "binary-secret", "sigv4", "scoped-sync", CapabilityReceiverReconcile, "outbox-delivery"},
			Proof:        ProofStandIn,
			ScopedSync:   true,
			ReadBack:     ReadBackValue,
		},
		{
			ID:           "gcp-secret-manager",
			Name:         "GCP Secret Manager",
			Platform:     "gcp",
			DeliveryMode: "projects.secrets.addVersion over HTTPS; versions.access and secrets.list read it back",
			AuthMode:     "Bearer token or workload-federated access token supplied by operator config",
			WireFormat:   "payload.data base64 secret bytes",
			Capabilities: []string{"cloud-secret-manager", "versioned-secret", "scoped-sync", CapabilityReceiverReconcile, "outbox-delivery"},
			Proof:        ProofStandIn,
			ScopedSync:   true,
			ReadBack:     ReadBackValue,
		},
		{
			ID:           "azure-key-vault",
			Name:         "Azure Key Vault",
			Platform:     "azure",
			DeliveryMode: "secrets set over HTTPS; get and list read it back",
			AuthMode:     "Bearer token supplied by operator config",
			WireFormat:   "base64 value with contentType application/octet-stream;base64",
			Capabilities: []string{"cloud-secret-manager", "versioned-secret", "scoped-sync", CapabilityReceiverReconcile, "outbox-delivery"},
			Proof:        ProofStandIn,
			ScopedSync:   true,
			ReadBack:     ReadBackValue,
		},
		{
			ID:           "github-actions",
			Name:         "GitHub Actions",
			Platform:     "github",
			DeliveryMode: "repository Actions secret upsert over HTTPS",
			AuthMode:     "Bearer token supplied by operator config",
			WireFormat:   "encoded_value payload accepted by the sync pusher boundary",
			Capabilities: []string{"ci-secret", "repository-secret", "outbox-delivery"},
			Proof:        ProofStandIn,
		},
		{
			ID:           "gitlab-ci",
			Name:         "GitLab CI",
			Platform:     "gitlab",
			DeliveryMode: "project CI/CD variable upsert over HTTPS",
			AuthMode:     "PRIVATE-TOKEN supplied by operator config",
			WireFormat:   "masked project variable payload",
			Capabilities: []string{"ci-secret", "project-variable", "outbox-delivery"},
			Proof:        ProofStandIn,
		},
		{
			ID:           "vercel-netlify",
			Name:         "Vercel",
			Platform:     "vercel",
			DeliveryMode: "project environment secret upsert over HTTPS",
			AuthMode:     "Bearer token supplied by operator config",
			WireFormat:   "encrypted environment variable payload",
			Capabilities: []string{"ci-secret", "deployment-env", "outbox-delivery"},
			Proof:        ProofStandIn,
		},
		{
			ID:           "ci",
			Name:         "Generic CI secret endpoint",
			Platform:     "ci",
			DeliveryMode: "JSON secret push over HTTPS; with a signing key, timestamped and HMAC-SHA256-signed like the signed webhook",
			AuthMode:     "Bearer token supplied by operator config, optional HMAC signing key reference",
			WireFormat:   "provider/key/encoded_value JSON envelope",
			Capabilities: []string{"ci-secret", "generic-json", "outbox-delivery"},
			Proof:        ProofLocal,
		},
		{
			ID:           "webhook",
			Name:         "Signed webhook",
			Platform:     "webhook",
			DeliveryMode: "timestamped, HMAC-SHA256-signed JSON POST over HTTPS; the receiver verifies X-Trstctl-Signature with the shared key",
			AuthMode:     "HMAC signing key reference, optional bearer token",
			WireFormat:   "operator JSON template with ${key}, ${value}, ${value_base64}, ${delivery_id} and ${timestamp}, or a value_base64 envelope",
			Capabilities: []string{"generic-json", "signed-payload", "templated-body", "outbox-delivery"},
			Proof:        ProofLocal,
		},
		{
			ID:           "aws-parameter-store",
			Name:         "AWS Systems Manager Parameter Store",
			Platform:     "aws",
			DeliveryMode: "ssm.PutParameter (SecureString, Overwrite) over HTTPS; GetParameter WithDecryption and GetParametersByPath read it back",
			AuthMode:     "AWS SigV4 access key, secret access key, optional session token",
			WireFormat:   "SecureString parameter at /<path_prefix>/<key>, optionally under a KMS key",
			Capabilities: []string{"cloud-parameter-store", "secure-string", "sigv4", "scoped-sync", CapabilityReceiverReconcile, "outbox-delivery"},
			Proof:        ProofStandIn,
			ScopedSync:   true,
			ReadBack:     ReadBackValue,
		},
		{
			ID:           "netlify",
			Name:         "Netlify",
			Platform:     "netlify",
			DeliveryMode: "account environment-variable read, then a value set or a secret variable create, over HTTPS",
			AuthMode:     "Bearer token supplied by operator config",
			WireFormat:   "secret environment variable with a deploy-context value and scopes",
			Capabilities: []string{"ci-secret", "deployment-env", "read-before-write", "outbox-delivery"},
			Proof:        ProofStandIn,
		},
		{
			ID:           "kubernetes",
			Name:         "Kubernetes Secret",
			Platform:     "kubernetes",
			DeliveryMode: "core v1 Secret upsert over HTTPS",
			AuthMode:     "Bearer token supplied by operator config",
			WireFormat:   "Opaque Secret data.value base64 payload",
			Capabilities: []string{"cluster-secret", "namespace-secret", CapabilityReceiverReconcile, "outbox-delivery"},
			Proof:        ProofStandIn,
		},
		{
			ID:           "terraform-cloud-opentofu",
			Name:         "Terraform Cloud / OpenTofu workspace variables",
			Platform:     "terraform-cloud",
			DeliveryMode: "native workspace Variables API read-before-create/update over HTTPS",
			AuthMode:     "Bearer team token supplied by operator config",
			WireFormat:   "JSON:API vars resource with sensitive=true and terraform/env category",
			Capabilities: []string{"workspace-variable", "opentofu", "sensitive-variable", "read-before-write", CapabilityReceiverReconcile, "outbox-delivery"},
			Proof:        ProofStandIn,
		},
		{
			ID:           "vault-kv-v2",
			Name:         "HashiCorp Vault / OpenBao KV v2",
			Platform:     "vault",
			DeliveryMode: "KV v2 data API read-before-write with options.cas over HTTPS",
			AuthMode:     "X-Vault-Token and optional X-Vault-Namespace supplied by operator config",
			WireFormat:   "KV v2 data field plus check-and-set metadata version",
			Capabilities: []string{"vault", "openbao", "kv-v2", "cas", "read-before-write", CapabilityReceiverReconcile, "outbox-delivery"},
			Proof:        ProofLocal,
			ScopedSync:   true,
			ReadBack:     ReadBackValue,
		},
	}
	for i := range entries {
		entries[i].Qualification = qualificationFor(entries[i].Proof)
		entries[i].Generic = entries[i].ID == "webhook" || entries[i].ID == "ci"
	}
	for _, typ := range synctarget.Types() {
		target, _ := synctarget.Lookup(typ)
		vendor := hostedVendors[typ]
		if vendor == nil {
			continue
		}
		capabilities := []string{"hosted-sync", "scoped-sync", "outbox-delivery"}
		if vendor.readBack == ReadBackReceiptOnly {
			capabilities = append(capabilities, "receipt-only")
		} else {
			capabilities = append(capabilities, CapabilityReceiverReconcile)
		}
		entries = append(entries, ProviderCatalogEntry{
			ID: typ, Name: vendor.name, Platform: target.Platform,
			DeliveryMode: vendor.deliveryMode, AuthMode: vendor.authMode, WireFormat: vendor.wireFormat,
			Capabilities: capabilities, ScopedSync: true, ReadBack: vendor.readBack, Proof: vendor.proof,
			Qualification: qualificationFor(vendor.proof),
		})
	}
	for i := range entries {
		entries[i].Capabilities = append([]string(nil), entries[i].Capabilities...)
	}
	return entries
}

// qualificationFor maps a target's proof onto the A242 ladder: every
// catalog target is served (the product delivers to it); one proven against
// the vendor's own software is locally-proven. None is vendor-qualified until
// a live account proof exists.
func qualificationFor(proof string) string {
	if proof == ProofLocal {
		return "locally-proven"
	}
	return "served"
}

// MemoryOutbox is an in-process durable-semantics Outbox for single-node and tests.
type MemoryOutbox struct {
	mu      sync.Mutex
	pending map[string]SyncItem
}

// NewMemoryOutbox constructs a MemoryOutbox.
func NewMemoryOutbox() *MemoryOutbox { return &MemoryOutbox{pending: map[string]SyncItem{}} }

// Enqueue implements Outbox.
func (o *MemoryOutbox) Enqueue(_ context.Context, item SyncItem) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	item.Value = secrettext.Clone(item.Value)
	o.pending[item.ID] = item
	return nil
}

// Pending implements Outbox.
func (o *MemoryOutbox) Pending(_ context.Context) ([]SyncItem, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]SyncItem, 0, len(o.pending))
	for _, it := range o.pending {
		it.Value = secrettext.Clone(it.Value)
		out = append(out, it)
	}
	return out, nil
}

// Done implements Outbox.
func (o *MemoryOutbox) Done(_ context.Context, id string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.pending, id)
	return nil
}
