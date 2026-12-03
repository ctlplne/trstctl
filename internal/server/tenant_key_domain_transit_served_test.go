// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
	transitpkg "trstctl.com/trstctl/internal/transit"
)

// TestServedTenantKeyDomainMigrationAndRotationRewrapTransitKeyrings: a
// tenant's shared transit keyring is sealed through its key domain like every
// other tenant secret, so migrating the tenant into its own domain and
// rotating that domain re-wrap the stored keyring row too. A replica that
// starts afterwards (a second transit service on the same database, with
// nothing cached) still decrypts what was encrypted before the migration.
func TestServedTenantKeyDomainMigrationAndRotationRewrapTransitKeyrings(t *testing.T) {
	ctx := context.Background()
	st := v2nd4CutoverStore(t)
	const tenantID = "57575757-5757-4575-8575-575757575757"
	if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenantID, Name: "tenant-transit-domain", EventSeq: 1}); err != nil {
		t.Fatal(err)
	}
	token := seedScopedToken(t, st, tenantID, "keys:read", "keys:write")

	cfg := config.Default()
	cfg.RateLimit.Enabled = false
	cfg.Audit.SigningKeyFile = filepath.Join(t.TempDir(), "audit-signing-key.pem")
	cfg.Secrets.KEKFile = filepath.Join(t.TempDir(), "deployment-kek")
	wrapperPath := filepath.Join(t.TempDir(), "transit-domain-wrapper.key")
	if err := os.WriteFile(wrapperPath, bytes.Repeat([]byte{0x6c}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	// The served-test database holds many tenants: give the operator grant
	// a shared deployment needs, and no wait between rotations.
	cfg.Secrets.TenantKeyDomainTenants = []string{"*"}
	cfg.Secrets.TenantKeyDomainMinRotationInterval = "0s"
	cfg.Secrets.TenantSealLocalWrappers = []config.TenantSealLocalWrapper{{ID: "transit-domain-wrapper", File: wrapperPath}}
	auditKey, err := jose.GenerateRSASigningKey("audit-export")
	if err != nil {
		t.Fatal(err)
	}
	guard, err := egressGuardFromConfig(cfg.AirGap)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := loadRunSecrets(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secrets.Close)
	registry, err := tenantseal.NewLocalWrapperRegistry([]tenantseal.LocalWrapper{{ID: "transit-domain-wrapper", Path: wrapperPath}})
	if err != nil {
		t.Fatal(err)
	}
	initialAccess, err := tenantseal.NewAccess(st, secrets.kek, registry)
	if err != nil {
		t.Fatal(err)
	}
	var admissionAccess tenantseal.Access = initialAccess
	admission := events.WithAppendAdmission(func(ctx context.Context, e events.Event,
		publish func(context.Context) (events.Event, error)) (events.Event, error) {
		if !events.SealedBearingEvent(e) {
			return publish(ctx)
		}
		return restoreEventIngressAdmissionWithCustody(st, func() tenantseal.Access { return admissionAccess })(ctx, e, publish)
	})
	log, err := openHistoryAwareEventLog(ctx,
		config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "nats")},
		st, auditKey, admission)
	if err != nil {
		t.Fatal(err)
	}
	deps, err := buildRunDeps(
		ctx, cfg, st, log, runSigner{}, secrets,
		slog.New(slog.NewTextHandler(t.Output(), nil)), guard, auditKey,
	)
	if err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	admissionAccess = deps.TenantCrypto
	srv, err := Build(ctx, deps)
	if err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	if rec := servedTenantSealRequest(t, srv, token, http.MethodPost, "/api/v1/transit/keys", "transit-domain-create",
		[]byte(`{"name":"payments","kind":"aead"}`)); rec.Code != http.StatusCreated {
		t.Fatalf("create transit key = %d body=%s", rec.Code, rec.Body.String())
	}
	plaintext := []byte("tokenized-before-the-migration")
	body, err := json.Marshal(map[string]any{"key": "payments", "plaintext": plaintext})
	if err != nil {
		t.Fatal(err)
	}
	rec := servedTenantSealRequest(t, srv, token, http.MethodPost, "/api/v1/transit/encrypt", "transit-domain-encrypt", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("encrypt = %d body=%s", rec.Code, rec.Body.String())
	}
	var encrypted struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &encrypted); err != nil || encrypted.Ciphertext == "" {
		t.Fatalf("encrypt response %s: %v", rec.Body.String(), err)
	}

	if rec := servedTenantSealRequest(t, srv, token, http.MethodPost, "/api/v1/platform/tenant-key-domain/migrate", "transit-domain-migrate",
		[]byte(`{"wrapper_kind":"local_file","wrapper_id":"transit-domain-wrapper"}`)); rec.Code != http.StatusOK {
		t.Fatalf("migrate = %d body=%s", rec.Code, rec.Body.String())
	}
	servedRequireTransitKeyringGeneration(t, st, deps, tenantID)
	servedRequireFreshReplicaDecrypts(t, st, log, deps, secrets, tenantID, encrypted.Ciphertext, plaintext)

	if rec := servedTenantSealRequest(t, srv, token, http.MethodPost, "/api/v1/platform/tenant-key-domain/rotate", "transit-domain-rotate", nil); rec.Code != http.StatusOK {
		t.Fatalf("rotate = %d body=%s", rec.Code, rec.Body.String())
	}
	servedRequireTransitKeyringGeneration(t, st, deps, tenantID)
	servedRequireFreshReplicaDecrypts(t, st, log, deps, secrets, tenantID, encrypted.Ciphertext, plaintext)

	// CR-044: this server already holds the tenant's transit keys in memory.
	// Sealing the domain must remove its authority on this warm replica too.
	requested, err := deps.TenantKeyDomains.RequestSeal(ctx, tenantID, "cr044-seal", "cr044-seal-binding")
	if err != nil || requested.OperationID == nil {
		t.Fatalf("request tenant seal: operation=%+v err=%v", requested, err)
	}
	if _, err := deps.TenantKeyDomains.CompleteSeal(ctx, tenantID, *requested.OperationID); err != nil {
		t.Fatalf("complete tenant seal: %v", err)
	}
	if err := deps.TenantCrypto.WithTenant(ctx, tenantID, func(tenantseal.Cipher) error { return nil }); err == nil {
		t.Fatal("control: tenant crypto still opens after the seal")
	} else if status, _ := tenantseal.StatusOf(err); status != tenantseal.StatusSealed {
		t.Fatalf("tenant crypto status = %v, want sealed", err)
	}
	decryptBody, err := json.Marshal(map[string]string{"key": "payments", "ciphertext": encrypted.Ciphertext})
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		path, key string
		body      []byte
	}{
		{"/api/v1/transit/encrypt", "cr044-sealed-encrypt", body},
		{"/api/v1/transit/decrypt", "cr044-sealed-decrypt", decryptBody},
		{"/api/v1/transit/rewrap", "cr044-sealed-rewrap", decryptBody},
	} {
		rec := servedTenantSealRequest(t, srv, token, http.MethodPost, check.path, check.key, check.body)
		if rec.Code != http.StatusLocked {
			t.Errorf("warm transit %s after seal = %d body=%s, want 423", check.path, rec.Code, rec.Body.String())
		}
	}
	// The HTTP gate already rejects a sealed tenant. Check the warm service
	// behind it too: internal and Vault-compatible callers share this keyring.
	if opened, err := srv.transit.Decrypt(ctx, tenantID, "payments", encrypted.Ciphertext, nil); err == nil {
		t.Errorf("warm transit service decrypted %d bytes after seal", len(opened))
	}
	if _, err := srv.transit.Encrypt(ctx, tenantID, "payments", []byte("new data"), nil); err == nil {
		t.Error("warm transit service encrypted after seal")
	}
	if _, err := srv.transit.Rewrap(ctx, tenantID, "payments", encrypted.Ciphertext, nil); err == nil {
		t.Error("warm transit service rewrapped after seal")
	}
}

// servedRequireTransitKeyringGeneration reads the stored keyring row back from
// PostgreSQL and requires it to carry the domain's current generation label.
func servedRequireTransitKeyringGeneration(t *testing.T, st *store.Store, deps Deps, tenantID string) {
	t.Helper()
	ctx := context.Background()
	domain, err := deps.TenantKeyDomains.Status(ctx, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	want, err := tenantseal.DomainBinding(tenantID, domain.DomainID, domain.Generation)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _, found, err := st.LoadTransitKeyring(ctx, tenantID)
	if err != nil || !found {
		t.Fatalf("load the transit keyring row: found=%v err=%v", found, err)
	}
	label, err := seal.Domain(sealed)
	if err != nil || !bytes.Equal(label, want) {
		t.Fatalf("transit keyring row domain = %q (err %v), want generation %d label %q", label, err, domain.Generation, want)
	}
}

// servedRequireFreshReplicaDecrypts starts a second transit service on the
// same database, as a replica that starts after the change would, and
// decrypts the earlier ciphertext with nothing cached.
func servedRequireFreshReplicaDecrypts(
	t *testing.T,
	st *store.Store,
	log *events.Log,
	deps Deps,
	secrets runSecrets,
	tenantID, ciphertext string,
	want []byte,
) {
	t.Helper()
	replica := transitpkg.NewService(audit.NewAuditor(log))
	t.Cleanup(replica.Destroy)
	if err := replica.SetSharedPersistence(st, transitTenantSealer{access: deps.TenantCrypto, legacy: secrets.kek}); err != nil {
		t.Fatal(err)
	}
	got, err := replica.Decrypt(context.Background(), tenantID, "payments", ciphertext, nil)
	defer secret.Wipe(got)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("a fresh replica could not decrypt after the key-domain change: %v", err)
	}
}
