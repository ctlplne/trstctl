// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
)

// With transparency logging off there is no log to reach: a signature completes,
// nothing is queued for publication, and every record of it says so.
func TestServedCodeSigningWithoutATransparencyLog(t *testing.T) {
	signingKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate code-signing key: %v", err)
	}
	t.Cleanup(signingKey.Destroy)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.CodeSigning = CodeSigningConfig{
			Keys:            codeSigningKeyMap{keys: map[string]crypto.DigestSigner{"release-key": testOperationDigestSigner{DigestSigner: signingKey}}},
			TransparencyOff: true,
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.RunDispatcher(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	token := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "release-bot", []string{
		string(authz.KeysRead), string(authz.KeysWrite), string(authz.CertsRead),
	})
	digest := crypto.SHA256Sum([]byte("release archive"))
	request := map[string]any{"key_id": "release-key", "artifact_type": "blob", "digest": digest}

	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/code-signing/preview", token, "", request)
	var plan api.CodeSigningPreview
	if code != http.StatusOK || json.Unmarshal(body, &plan) != nil || !plan.Ready || plan.Transparency != "not_logged" ||
		plan.TransparencyDestination != "" || strings.Contains(string(body), "Rekor entry") {
		t.Fatalf("preview = %d %s", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/code-signing/sign", token, "not-logged-sign", request)
	var signed api.CodeSigningResponse
	if code != http.StatusOK || json.Unmarshal(body, &signed) != nil || signed.Transparency != "not_logged" || signed.TransparencyDestination != "" {
		t.Fatalf("sign = %d %s", code, body)
	}
	if err := crypto.VerifyDigest(crypto.PublicKey{Algorithm: crypto.Algorithm(signed.Algorithm), DER: signed.PublicKeyDER}, digest,
		signed.Signature, crypto.SignOptions{Hash: crypto.SHA256, RSAPadding: crypto.RSAPKCS1v15}); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/code-signing/identities", token, "", nil)
	var list api.CodeSigningIdentityList
	if code != http.StatusOK || json.Unmarshal(body, &list) != nil || len(list.Items) != 1 || list.Items[0].Transparency != "not_logged" ||
		list.VerifiedCount != 0 || list.FailedCount != 0 {
		t.Fatalf("signing record = %d %s", code, body)
	}
	// The exported evidence is the event history: the completion says it too.
	recorded := false
	if err := h.log.Replay(context.Background(), 0, func(event events.Event) error {
		if event.Type == "codesign.completed_not_logged" && event.TenantID == h.tenant {
			recorded = strings.Contains(string(event.Data), `"transparency":"not_logged"`)
		}
		return nil
	}); err != nil || !recorded {
		t.Fatalf("completion event does not say not logged (replay error %v)", err)
	}
	var queued int
	if err := h.store.SystemPool().QueryRow(context.Background(),
		`SELECT count(*) FROM outbox WHERE tenant_id = $1 AND idempotency_key LIKE 'codesign.rekor:%'`, h.tenant).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("queued %d publications, want none (%v)", queued, err)
	}
}

// A company's own log on a private address is refused until its range is
// listed, and the refusal names the setting.
func TestRekorPrivateAddressNamesItsSetting(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	keyFile := filepath.Join(t.TempDir(), "log.pem")
	if err := os.WriteFile(keyFile, crypto.MarshalPublicKeyPEM(key.Public().DER), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.CodeSigningRekor{Endpoint: "https://10.11.12.13/api/v1/log/entries", LogPublicKeyFile: keyFile}
	if _, err := rekorHandlerFromConfig(cfg, nil); err == nil || !strings.Contains(err.Error(), "code_signing.rekor.allow_private_cidrs") {
		t.Fatalf("private log without permission: %v", err)
	}
	cfg.AllowPrivateCIDRs = []string{"10.11.12.0/24"}
	if _, err := rekorHandlerFromConfig(cfg, nil); err != nil {
		t.Fatalf("permitted private log: %v", err)
	}
}
