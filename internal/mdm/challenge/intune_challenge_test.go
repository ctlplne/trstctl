// SPDX-License-Identifier: BUSL-1.1

package challenge_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	mdmchallenge "trstctl.com/trstctl/internal/mdm/challenge"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestIntuneChallengeValidatesTenantAndCSRClaims(t *testing.T) {
	now := time.Unix(1_900_000_000, 0).UTC()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	trustDER, err := crypto.SelfSignedCACert(signer, "Intune Connector", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csrDER := newIntuneCSR(t, "device-1", []string{"device-1.example.test"})
	challenge := signedIntuneChallenge(t, signer, map[string]any{
		"iss":         "connector-1",
		"sub":         "device-guid-1",
		"aud":         "https://ca.example.test/scep",
		"iat":         now.Add(-time.Minute).Unix(),
		"exp":         now.Add(time.Minute).Unix(),
		"nonce":       "nonce-1",
		"device_name": "device-1",
		"san_dns":     []string{"device-1.example.test"},
	})

	validator := mdmchallenge.NewIntuneChallengeValidator("tenant-a", [][]byte{trustDER},
		mdmchallenge.WithIntuneAudience("https://ca.example.test/scep"),
		mdmchallenge.WithIntuneClock(func() time.Time { return now }),
		mdmchallenge.WithIntuneNonceConsumer(testIntuneNonceConsumer()),
	)
	if err := validator.Validate(context.Background(), mdmchallenge.IntuneChallengeRequest{
		TenantID:  "tenant-a",
		Challenge: challenge,
		CSRDER:    csrDER,
	}); err != nil {
		t.Fatalf("valid Intune challenge rejected: %v", err)
	}

	if err := validator.Validate(context.Background(), mdmchallenge.IntuneChallengeRequest{
		TenantID:  "tenant-b",
		Challenge: challenge,
		CSRDER:    csrDER,
	}); err == nil {
		t.Fatal("cross-tenant Intune challenge must be rejected")
	}
}

func TestIntuneChallengeReturnsProfileOfVerifiedPolicy(t *testing.T) {
	now := time.Unix(1_900_000_000, 0).UTC()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	trustDER, err := crypto.SelfSignedCACert(signer, "MDM Profile Signer", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csrDER := newIntuneCSR(t, "device-profile-1", nil)
	challenge := signedIntuneChallenge(t, signer, map[string]any{
		"aud": "https://mdm.example.test/scep", "iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(time.Minute).Unix(), "nonce": "profile-nonce",
		"device_name": "device-profile-1",
	})
	validator := mdmchallenge.NewIntuneChallengeValidator("tenant-a", nil,
		mdmchallenge.WithIntuneClock(func() time.Time { return now }),
		mdmchallenge.WithIntuneNonceConsumer(testIntuneNonceConsumer()),
		mdmchallenge.WithIntuneTrustConfigResolver(func(context.Context, mdmchallenge.IntuneChallengeRequest) ([]mdmchallenge.IntuneTrustConfig, error) {
			return []mdmchallenge.IntuneTrustConfig{{TrustAnchorsDER: [][]byte{trustDER}, ExpectedAudience: "https://mdm.example.test/scep", ProfileName: "scep-intune-mobile-7d"}}, nil
		}),
	)
	profile, err := validator.ValidateProfile(context.Background(), mdmchallenge.IntuneChallengeRequest{
		TenantID: "tenant-a", Challenge: challenge, CSRDER: csrDER,
	})
	if err != nil {
		t.Fatal(err)
	}
	if profile != "scep-intune-mobile-7d" {
		t.Fatalf("profile = %q", profile)
	}
	missingAudience := signedIntuneChallenge(t, signer, map[string]any{
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Minute).Unix(),
		"nonce": "missing-audience-nonce", "device_name": "device-profile-1",
	})
	if _, err := validator.ValidateProfile(context.Background(), mdmchallenge.IntuneChallengeRequest{
		TenantID: "tenant-a", Challenge: missingAudience, CSRDER: csrDER,
	}); !errors.Is(err, crypto.ErrIntuneChallengeWrongAudience) {
		t.Fatalf("missing required audience = %v, want ErrIntuneChallengeWrongAudience", err)
	}
	ambiguous := mdmchallenge.NewIntuneChallengeValidator("tenant-a", nil,
		mdmchallenge.WithIntuneClock(func() time.Time { return now }),
		mdmchallenge.WithIntuneNonceConsumer(testIntuneNonceConsumer()),
		mdmchallenge.WithIntuneTrustConfigResolver(func(context.Context, mdmchallenge.IntuneChallengeRequest) ([]mdmchallenge.IntuneTrustConfig, error) {
			return []mdmchallenge.IntuneTrustConfig{
				{TrustAnchorsDER: [][]byte{trustDER}, ExpectedAudience: "https://mdm.example.test/scep", ProfileName: "mobile-a"},
				{TrustAnchorsDER: [][]byte{trustDER}, ExpectedAudience: "https://mdm.example.test/scep", ProfileName: "mobile-b"},
			}, nil
		}),
	)
	if _, err := ambiguous.ValidateProfile(context.Background(), mdmchallenge.IntuneChallengeRequest{
		TenantID: "tenant-a", Challenge: challenge, CSRDER: csrDER,
	}); !errors.Is(err, mdmchallenge.ErrIntuneChallengeAmbiguousProfile) {
		t.Fatalf("ambiguous matching policies = %v, want refusal", err)
	}
}

func TestIntuneChallengeRejectsMissingInvalidAndMismatchedClaims(t *testing.T) {
	now := time.Unix(1_900_000_000, 0).UTC()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	trustDER, err := crypto.SelfSignedCACert(signer, "Intune Connector", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	validator := mdmchallenge.NewIntuneChallengeValidator("tenant-a", [][]byte{trustDER},
		mdmchallenge.WithIntuneClock(func() time.Time { return now }),
		mdmchallenge.WithIntuneNonceConsumer(testIntuneNonceConsumer()),
	)
	csrDER := newIntuneCSR(t, "device-1", []string{"device-1.example.test"})
	for _, req := range []mdmchallenge.IntuneChallengeRequest{
		{TenantID: "tenant-a", CSRDER: csrDER},
		{TenantID: "tenant-a", Challenge: "not.a.valid.jws", CSRDER: csrDER},
		{
			TenantID: "tenant-a",
			Challenge: signedIntuneChallenge(t, signer, map[string]any{
				"iat":         now.Add(-time.Minute).Unix(),
				"exp":         now.Add(time.Minute).Unix(),
				"nonce":       "nonce-2",
				"device_name": "other-device",
			}),
			CSRDER: csrDER,
		},
	} {
		if err := validator.Validate(context.Background(), req); err == nil {
			t.Fatalf("Intune request %+v must be rejected", req)
		}
	}
}

func TestIntuneChallengeBindsCompleteCSRIdentity(t *testing.T) {
	now := time.Unix(1_900_000_000, 0).UTC()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	trustDER, err := crypto.SelfSignedCACert(signer, "Intune Connector", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	validator := mdmchallenge.NewIntuneChallengeValidator("tenant-a", [][]byte{trustDER},
		mdmchallenge.WithIntuneClock(func() time.Time { return now }),
		mdmchallenge.WithIntuneNonceConsumer(testIntuneNonceConsumer()),
	)
	base := crypto.CertificateRequestTemplate{CommonName: "device-1"}
	for _, tc := range []struct {
		name     string
		csr      crypto.CertificateRequestTemplate
		claimSAN map[string]any
		noName   bool
		subOnly  bool
		wantErr  error
	}{
		{name: "exact subject", csr: base},
		{name: "subject claim", csr: base, subOnly: true},
		{name: "exact DNS and email", csr: crypto.CertificateRequestTemplate{CommonName: "device-1", DNSNames: []string{"device-1.example.test"}, EmailAddresses: []string{"device-1@example.test"}},
			claimSAN: map[string]any{"san_dns": []string{"device-1.example.test"}, "san_rfc822": []string{"device-1@example.test"}}},
		{name: "email domain case", csr: crypto.CertificateRequestTemplate{CommonName: "device-1", EmailAddresses: []string{"device-1@EXAMPLE.TEST"}},
			claimSAN: map[string]any{"san_rfc822": []string{"device-1@example.test"}}},
		{name: "email mailbox local part", csr: crypto.CertificateRequestTemplate{CommonName: "device-1", EmailAddresses: []string{"device-1@example.test"}},
			claimSAN: map[string]any{"san_rfc822": []string{"Device-1@example.test"}}, wantErr: crypto.ErrIntuneChallengeCSRSAN},
		{name: "unlisted DNS", csr: crypto.CertificateRequestTemplate{CommonName: "device-1", DNSNames: []string{"device-2.example.test"}}, wantErr: crypto.ErrIntuneChallengeCSRSAN},
		{name: "unlisted email", csr: crypto.CertificateRequestTemplate{CommonName: "device-1", EmailAddresses: []string{"device-2@example.test"}}, wantErr: crypto.ErrIntuneChallengeCSRSAN},
		{name: "unlisted IP", csr: crypto.CertificateRequestTemplate{CommonName: "device-1", IPAddresses: []net.IP{net.ParseIP("192.0.2.10")}}, wantErr: crypto.ErrIntuneChallengeCSRSAN},
		{name: "unlisted URI", csr: crypto.CertificateRequestTemplate{CommonName: "device-1", URIs: []string{"spiffe://example.test/device-2"}}, wantErr: crypto.ErrIntuneChallengeCSRSAN},
		{name: "unlisted other name", csr: crypto.CertificateRequestTemplate{CommonName: "device-1", SmtpUTF8Mailboxes: []string{"ålice@example.test"}}, wantErr: crypto.ErrIntuneChallengeCSRSAN},
		{name: "extra subject field", csr: crypto.CertificateRequestTemplate{CommonName: "device-1", Organization: []string{"other"}}, wantErr: crypto.ErrIntuneChallengeCSRSubject},
		{name: "missing named subject", csr: base, noName: true, wantErr: crypto.ErrIntuneChallengeCSRSubject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			csrSigner, err := crypto.GenerateLockedKey(crypto.RSA2048)
			if err != nil {
				t.Fatal(err)
			}
			defer csrSigner.Destroy()
			csrDER, err := crypto.CreateCertificateRequest(tc.csr, csrSigner)
			if err != nil {
				t.Fatal(err)
			}
			claims := map[string]any{
				"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Minute).Unix(),
				"nonce": tc.name,
			}
			if !tc.noName {
				if tc.subOnly {
					claims["sub"] = "device-1"
				} else {
					claims["device_name"] = "device-1"
				}
			}
			for key, value := range tc.claimSAN {
				claims[key] = value
			}
			err = validator.Validate(context.Background(), mdmchallenge.IntuneChallengeRequest{
				TenantID: "tenant-a", Challenge: signedIntuneChallenge(t, signer, claims), CSRDER: csrDER,
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("complete CSR identity validation = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestIntuneChallengeRecordsAcceptedNonceOnly(t *testing.T) {
	now := time.Unix(1_900_000_000, 0).UTC()
	const tenant = "82e7fa01-9caf-4de2-ad72-337a2cae5798"
	st := mdmDatabases.Open(t)
	log, _ := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}).Open(t)
	if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(t.Context(), tenant, "MDM enrollment", "register"); err != nil {
		t.Fatal(err)
	}
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	trustDER, err := crypto.SelfSignedCACert(signer, "Intune Connector", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csrDER := newIntuneCSR(t, "device-1", nil)
	validator := mdmchallenge.NewIntuneChallengeValidator(tenant, [][]byte{trustDER},
		mdmchallenge.WithIntuneClock(func() time.Time { return now }),
		mdmchallenge.WithIntuneEventLog(log),
		mdmchallenge.WithIntuneNonceConsumer(st.ConsumeMDMSCEPNonce),
	)
	challenge := signedIntuneChallenge(t, signer, map[string]any{
		"iat":         now.Add(-time.Minute).Unix(),
		"exp":         now.Add(time.Minute).Unix(),
		"nonce":       "replay-nonce",
		"device_name": "device-1",
	})
	req := mdmchallenge.IntuneChallengeRequest{TenantID: tenant, Challenge: challenge, CSRDER: csrDER, TransactionID: "txn-replay"}
	if err := validator.Validate(context.Background(), req); err != nil {
		t.Fatalf("first challenge use rejected: %v", err)
	}
	if !mdmEventExists(t, log, "mdm.intune_scep_challenge", tenant) {
		t.Fatal("accepted challenge did not emit a tenant-scoped decision event")
	}
	head, err := log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Validate(context.Background(), req); !errors.Is(err, mdmchallenge.ErrIntuneChallengeReplay) {
		t.Fatalf("replayed challenge error = %v, want ErrIntuneChallengeReplay", err)
	}
	if after, err := log.LastSequence(t.Context()); err != nil || after != head {
		t.Fatalf("unverified challenge changed retained head from %d to %d: %v", head, after, err)
	}

	distinct := signedIntuneChallenge(t, signer, map[string]any{
		"iat":         now.Add(-time.Minute).Unix(),
		"exp":         now.Add(time.Minute).Unix(),
		"nonce":       "fresh-nonce",
		"device_name": "device-1",
	})
	if err := validator.Validate(context.Background(), mdmchallenge.IntuneChallengeRequest{TenantID: tenant, Challenge: distinct, CSRDER: csrDER}); err != nil {
		t.Fatalf("distinct challenge rejected: %v", err)
	}
}

func TestIntuneChallengeFailsClosedWithoutDurableFenceOrExpiry(t *testing.T) {
	now := time.Unix(1_900_000_000, 0).UTC()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	trustDER, err := crypto.SelfSignedCACert(signer, "Intune Connector", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csrDER := newIntuneCSR(t, "device-1", nil)
	request := mdmchallenge.IntuneChallengeRequest{
		TenantID: "tenant-a", CSRDER: csrDER,
		Challenge: signedIntuneChallenge(t, signer, map[string]any{
			"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Minute).Unix(),
			"nonce": "unfenced", "device_name": "device-1",
		}),
	}
	unfenced := mdmchallenge.NewIntuneChallengeValidator("tenant-a", [][]byte{trustDER},
		mdmchallenge.WithIntuneClock(func() time.Time { return now }))
	if err := unfenced.Validate(context.Background(), request); !errors.Is(err, mdmchallenge.ErrIntuneChallengeNonceStoreUnavailable) {
		t.Fatalf("missing durable fence = %v", err)
	}
	request.Challenge = signedIntuneChallenge(t, signer, map[string]any{
		"iat": now.Add(-time.Minute).Unix(), "nonce": "no-expiry", "device_name": "device-1",
	})
	withFence := mdmchallenge.NewIntuneChallengeValidator("tenant-a", [][]byte{trustDER},
		mdmchallenge.WithIntuneClock(func() time.Time { return now }),
		mdmchallenge.WithIntuneNonceConsumer(testIntuneNonceConsumer()))
	if err := withFence.Validate(context.Background(), request); !errors.Is(err, mdmchallenge.ErrIntuneChallengeNoExpiry) {
		t.Fatalf("unbounded JWS lifetime = %v", err)
	}
}

func newIntuneCSR(t *testing.T, cn string, dns []string) []byte {
	t.Helper()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: cn,
		DNSNames:   dns,
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return csrDER
}

func signedIntuneChallenge(t *testing.T, signer crypto.DigestSigner, payload map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	mustJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return enc(b)
	}
	protected := mustJSON(map[string]any{"alg": "RS256", "typ": "JWT"})
	body := mustJSON(payload)
	signingInput := protected + "." + body
	sig, err := crypto.SignMessage(signer, []byte(signingInput))
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + enc(sig)
}

func testIntuneNonceConsumer() mdmchallenge.IntuneNonceConsumer {
	var mu sync.Mutex
	seen := map[string]struct{}{}
	return func(_ context.Context, tenantID, nonce string, _ time.Time) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		key := tenantID + "\x00" + nonce
		if _, exists := seen[key]; exists {
			return false, nil
		}
		seen[key] = struct{}{}
		return true, nil
	}
}

var mdmDatabases serving.Databases

func TestMain(m *testing.M) { os.Exit(mdmDatabases.Run(m)) }

func mdmEventExists(t *testing.T, log *events.Log, eventType, tenantID string) bool {
	t.Helper()
	found := false
	if err := log.Replay(context.Background(), 0, func(e events.Event) error {
		if e.Type == eventType && e.TenantID == tenantID {
			found = true
		}
		return nil
	}); err != nil {
		t.Fatalf("replay mdm events: %v", err)
	}
	return found
}
