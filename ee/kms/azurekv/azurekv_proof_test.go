// SPDX-License-Identifier: LicenseRef-trstctl-EE

package azurekv

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/cloudhttp"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// Exercise the signer runtime in this test process with the native Azure
// REST backend, a software key, and a network-free transport.
func TestAzureCustodyProofResumesPinnedVersion(t *testing.T) {
	const host = "demo.vault.azure.net"
	const wire = signerpb.Algorithm_ALGORITHM_ECDSA_P256
	// Each case has its own clock. Journal writes still reach disk, but
	// a busy runner cannot spend the 500 ms deadline before the sign request.
	// Only the timeout case waits for that deadline inside the first sign call.
	exercise := func(t *testing.T, failure string) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			const version = "2dc686886cb748efb643d5929b7a71a4"
			key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(key.Destroy)
			jwk, err := crypto.PublicJWK(key.Public(), "")
			if err != nil {
				t.Fatal(err)
			}
			var name, kid string
			var cancel context.CancelFunc
			var firstDeadline time.Time
			var pinnedReads, requests int
			var owner = "tenant-a"
			var responseID string
			var creates, signs, deletes int
			var events []string
			defer func() { t.Logf("observed=%v create=%d sign=%d delete=%d", events, creates, signs, deletes) }()
			client := &http.Client{Transport: existingKeyRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.URL.Host != host || req.URL.RawQuery != "api-version=7.4" || req.Header.Get("Authorization") != "Bearer fixture" {
					t.Fatal("invalid authority, API version or authorization")
				}
				parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
				if len(parts) < 2 || parts[0] != "keys" {
					t.Fatal("wrong path")
				}
				resource := func() *http.Response {
					result := map[string]any{"key": map[string]any{"kid": responseID, "key_ops": []string{"sign", "verify"}, "kty": "EC", "n": jwk.N, "e": jwk.E, "crv": jwk.Crv, "x": jwk.X, "y": jwk.Y}, "tags": map[string]string{"trstctl-tenant": owner}, "attributes": map[string]any{"enabled": true, "created": 1700000000}}
					if strings.HasPrefix(failure, "create-readback-") && req.Method == http.MethodPost {
						result["key"] = map[string]string{"kid": responseID}
						delete(result, "tags")
					}
					if (failure == "create-no-tags" && req.Method == http.MethodPost) || failure == "create-readback-no-tags" {
						delete(result, "tags")
					}
					return existingKeyJSONResponse(req, result)
				}
				switch {
				case req.Method == "GET" && len(parts) == 2 && name != "" && deletes == 0:
					return resource(), nil
				case req.Method == "GET" && len(parts) == 2:
					return jsonResponse(req, 404, map[string]any{"error": map[string]any{"code": "KeyNotFound"}}), nil
				case req.Method == "POST" && len(parts) == 3 && parts[2] == "create":
					creates++
					if deletes > 0 {
						events = append(events, "409 name in soft-delete")
						return jsonResponse(req, 409, map[string]any{"error": map[string]any{"code": "ObjectIsDeletedButRecoverable"}}), nil
					}
					var body struct {
						Kty, Crv string
						Tags     map[string]string
					}
					if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
						t.Fatal(err)
					}
					events = append(events, "create "+body.Kty+" "+body.Crv)
					if body.Kty != "EC" || body.Crv != jwk.Crv || body.Tags["trstctl-tenant"] != "tenant-a" {
						return jsonResponse(req, 400, map[string]any{"error": map[string]any{"code": "BadParameter"}}), nil
					}
					name = parts[1]
					kid = "https://" + host + "/keys/" + name + "/" + version
					responseID = kid
					if failure == "create-other-tenant" || failure == "create-readback-other-tenant" {
						owner = "tenant-b"
					}
					return resource(), nil
				case req.Method == "GET" && len(parts) == 3 && parts[1] == name && parts[2] == version:
					pinnedReads++
					return resource(), nil
				case req.Method == "POST" && len(parts) == 4 && parts[1] == name && parts[2] == version && parts[3] == "sign":
					signs++
					if signs == 1 {
						if deadline, ok := req.Context().Deadline(); !ok || !deadline.Equal(firstDeadline) || req.Context().Err() != nil {
							t.Fatal("the first proof did not receive the live request deadline")
						}
						switch failure {
						case "create-other-tenant", "create-readback-other-tenant", "create-readback-no-tags", "create-no-tags", "create-matching-tag":
							// The provider is ready to sign immediately.
						case "timeout":
							<-req.Context().Done()
							if req.Context().Err() != context.DeadlineExceeded || !time.Now().Equal(firstDeadline) {
								t.Fatal("the first proof was not interrupted at its deadline")
							}
							return nil, req.Context().Err()
						case "cancel":
							cancel()
							if req.Context().Err() != context.Canceled {
								t.Fatal("cancellation did not interrupt the first proof")
							}
							return nil, req.Context().Err()
						case "response-lost":
							return nil, io.ErrUnexpectedEOF
						case "denied":
							return jsonResponse(req, 403, map[string]string{"error": "denied"}), nil
						case "wrong-signature": // return a real signature over the wrong challenge
						case "503":
							return jsonResponse(req, 503, nil), nil
						default:
							response := jsonResponse(req, 429, nil)
							response.Header = make(http.Header)
							response.Header.Set("Retry-After", "2")
							return response, nil
						}
					}
					var body struct{ Alg, Value string }
					if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
						t.Fatal(err)
					}
					digest, err := base64.RawURLEncoding.DecodeString(body.Value)
					if err != nil {
						t.Fatal(err)
					}
					events = append(events, fmt.Sprintf("sign %s %dB", body.Alg, len(digest)))
					if body.Alg != "ES256" || len(digest) != 32 {
						return jsonResponse(req, 400, map[string]any{"error": map[string]any{"code": "BadParameter"}}), nil
					}
					if failure == "wrong-signature" {
						digest[0] ^= 1
					}
					sig, err := key.SignDigest(digest, crypto.SignOptions{Hash: crypto.SHA256})
					if err != nil {
						t.Fatal(err)
					}
					return existingKeyJSONResponse(req, map[string]any{"kid": kid, "value": base64.RawURLEncoding.EncodeToString(sig)}), nil
				case req.Method == "DELETE" && parts[1] == name:
					deletes++
					events = append(events, "soft-delete")
					return existingKeyJSONResponse(req, map[string]any{}), nil
				default:
					t.Fatalf("unexpected %s %s", req.Method, req.URL.Path)
					return nil, nil
				}
			})}

			seed := bytes.Repeat([]byte{0x53}, 32)
			authorizer, err := crypto.NewSignAuthorizer(seed)
			secret.Wipe(seed)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(authorizer.Destroy)
			dir := t.TempDir()
			start := func() *signing.Server {
				b, err := NewSecure("https://"+host, Credentials{BearerToken: []byte("fixture")}, WithHTTPClient(client))
				if err != nil {
					t.Fatal(err)
				}
				return signing.NewServer(signing.WithAuthorizer(authorizer), signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{"azure-key-vault": b}), signing.WithManagedKeyTenantLimits(map[string]int{"azure-key-vault": 1}))
			}
			server := start()
			cmd := &signerpb.ManageKeyRequest{TenantId: "tenant-a", Provider: "azure-key-vault", OperationId: "generate-azure", Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE, Algorithm: wire}
			ctx := context.Background()
			initial, stop := context.WithTimeout(ctx, 500*time.Millisecond)
			cancel = stop
			firstDeadline, _ = initial.Deadline()
			defer stop()
			before := time.Now()
			first, err := server.ManageKey(initial, cmd)
			switch failure {
			case "create-other-tenant", "create-readback-other-tenant":
				if err == nil || first.GetKeyId() != "" || len(first.GetPublicKey()) != 0 || creates != 1 || signs != 0 || deletes != 0 || (failure == "create-readback-other-tenant" && pinnedReads != 1) {
					server.Shutdown()
					t.Fatalf("conflicting tenant tag on create reached state %q: %v", first.GetState(), err)
				}
				server.Shutdown()
				server = start()
				defer server.Shutdown()
				if replay, err := server.ManageKey(ctx, cmd); err == nil || replay.GetKeyId() != "" || creates != 1 || signs != 0 || deletes != 0 {
					t.Fatal("restart adopted, recreated, used or deleted another tenant's key")
				}
				return
			case "create-no-tags", "create-matching-tag", "create-readback-no-tags":
				defer server.Shutdown()
				if err != nil || first.GetKeyId() != kid || first.GetState() != "active" || len(first.GetPublicKey()) == 0 || creates != 1 || signs != 1 || deletes != 0 {
					t.Fatalf("expected first proof to complete: %v", err)
				}
				return
			}
			if err == nil || first.GetKeyId() != "" || len(first.GetPublicKey()) != 0 || creates != 1 || signs != 1 {
				t.Fatalf("expected unconfirmed create: %v", err)
			}
			server.Shutdown()
			server = start()
			defer server.Shutdown()
			count := requests
			_, err = server.ManageKey(ctx, cmd)
			if requests != count {
				t.Fatal("early restart repeated an external call")
			}
			if failure == "denied" || failure == "wrong-signature" {
				if status.Code(err) != codes.FailedPrecondition || deletes != 1 {
					t.Fatalf("terminal proof was not retired: %v", err)
				}
				return
			}
			until, paused := signing.ManagedKeyProofResumeAt(err)
			if !paused || deletes != 0 || !until.After(time.Now()) {
				t.Fatalf("missing hold after restart: %v", err)
			}
			if failure == "429" && until.Before(before.Add(2*time.Second)) {
				t.Fatalf("retry deadline ignored: %v", until)
			}
			t.Logf("after restart: %s, remaining %s", status.Code(err), time.Until(until).Round(time.Millisecond))
			probe := &signerpb.ManageKeyRequest{TenantId: cmd.TenantId, Provider: cmd.Provider, OperationId: "independent", Action: cmd.Action, Algorithm: cmd.Algorithm}
			if _, err = server.ManageKey(ctx, probe); err == nil || requests != count {
				t.Fatal("unconfirmed key did not count toward quota")
			}
			probe.OperationId = "verify-unconfirmed"
			probe.Action = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_VERIFY_CUSTODY
			probe.KeyId = kid
			if result, err := server.ManageKey(ctx, probe); err == nil || len(result.GetPublicKey()) != 0 || requests != count {
				t.Fatal("verification exposed unconfirmed key")
			}
			digest := bytes.Repeat([]byte{5}, 32)
			nonce := bytes.Repeat([]byte{8}, 32)
			expires := time.Now().Add(time.Minute).Unix()
			opts := crypto.SignOptions{Hash: crypto.SHA256, RSAPadding: crypto.RSAPKCS1v15}
			intent, err := signing.ManagedKeySignAuthorizationIntent(cmd.TenantId, cmd.Provider, kid, crypto.ECDSAP256, signing.PurposeCASign, expires, nonce, digest, opts)
			if err != nil {
				t.Fatal(err)
			}
			token, err := authorizer.Authorize(intent)
			if err != nil {
				t.Fatal(err)
			}
			defer secret.Wipe(token)
			_, err = server.SignManagedKey(ctx, &signerpb.SignManagedKeyRequest{TenantId: cmd.TenantId, Provider: cmd.Provider, KeyId: kid, Algorithm: wire, Digest: digest, Hash: signerpb.Hash_HASH_SHA256, RsaPadding: signerpb.RSAPadding_RSA_PADDING_PKCS1V15, Purpose: signing.PurposeCASign, AuthorizationExpiresUnix: expires, AuthorizationNonce: nonce, AuthorizationToken: token})
			if status.Code(err) != codes.FailedPrecondition || requests != count {
				t.Fatalf("unsigned custody check leaked key: %v", err)
			}
			if failure == "changed-owner" {
				owner = "tenant-b"
			}
			if failure == "changed-version" {
				responseID = kid + "2"
			}
			time.Sleep(time.Until(until) + time.Millisecond)
			if failure == "changed-owner" || failure == "changed-version" {
				if result, err := server.ManageKey(ctx, cmd); err == nil || result.GetKeyId() != "" || creates != 1 || signs != 1 || deletes != 0 || pinnedReads != 1 {
					t.Fatal("touched another owner's key or a different version")
				}
				return
			}
			created, err := server.ManageKey(context.Background(), cmd)
			if err != nil {
				t.Fatal(err)
			}
			if created.GetKeyId() != kid || kid == "" {
				t.Fatal("unexpected provider key identity")
			}
			cmd.OperationId = "verify-azure"
			cmd.Action = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_VERIFY_CUSTODY
			cmd.KeyId = kid
			if _, err = server.ManageKey(context.Background(), cmd); err != nil {
				t.Fatal(err)
			}
			if creates != 1 || signs != 3 || deletes != 0 || pinnedReads < 2 {
				t.Fatal("wrong side effects")
			}
		})
	}
	for _, failure := range []string{"429", "503", "timeout", "cancel", "response-lost", "denied", "wrong-signature", "changed-owner", "changed-version", "create-other-tenant", "create-readback-other-tenant", "create-readback-no-tags", "create-no-tags", "create-matching-tag"} {
		t.Run(failure, func(t *testing.T) { exercise(t, failure) })
	}
}

func TestAzureProofRetryPlanIsBounded(t *testing.T) {
	before := time.Now()
	b := &Backend{}
	until, ok := b.ProofRetryAt(&cloudhttp.StatusError{StatusCode: 429, RetryAfter: before.AddDate(40, 0, 0)})
	if !ok || until.Before(before.Add(15*time.Minute)) || until.After(time.Now().Add(15*time.Minute)) {
		t.Fatal("unbounded rate-limit pause")
	}
	if _, ok := b.ProofRetryAt(&cloudhttp.StatusError{StatusCode: 403, RetryAfter: until}); ok {
		t.Fatal("retry header overrode denial")
	}
}
