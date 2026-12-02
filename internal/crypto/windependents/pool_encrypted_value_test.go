// SPDX-License-Identifier: BUSL-1.1

package windependents

import "testing"

func TestPersistedIISPasswordShapeExposesOnlyProtectionMarkers(t *testing.T) {
	raw := append(iisUTF16Bytes("[enc:IISWASOnlyAesProvider:ciphertext:enc]"), 0, 0)
	if got := persistedIISPasswordShape(raw, "IISWASOnlyAesProvider"); got != "encrypted_prefix=true encrypted_suffix=true provider_prefix=true terminator=true" {
		t.Fatalf("unexpected protected readback shape: %s", got)
	}
	if got := persistedIISPasswordShape(raw, "DifferentProvider"); got != "encrypted_prefix=true encrypted_suffix=true provider_prefix=false terminator=true" {
		t.Fatalf("unexpected provider readback shape: %s", got)
	}
}

func TestPersistedIISPasswordProtectionMatchesProviderAndCiphertext(t *testing.T) {
	provider := "IISWASOnlyAesProvider"
	protected := iisUTF16Bytes("[enc:" + provider + ":encrypted-data:enc]")
	if !persistedIISPasswordProtected(protected, provider) {
		t.Fatal("persisted encrypted IIS password was not recognized")
	}
	for name, raw := range map[string][]byte{
		"plain value":        iisUTF16Bytes("ordinary-value"),
		"missing ciphertext": iisUTF16Bytes("[enc:" + provider + "::enc]"),
		"missing suffix":     iisUTF16Bytes("[enc:" + provider + ":encrypted-data"),
		"truncated encoding": protected[:len(protected)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if persistedIISPasswordProtected(raw, provider) {
				t.Fatal("unprotected IIS password was accepted")
			}
		})
	}
	if persistedIISPasswordProtected(protected, "OtherProvider") ||
		persistedIISPasswordProtected(protected, "") {
		t.Fatal("persisted IIS password was accepted with a different provider")
	}
}

func TestPersistedIISPasswordProviderRequiresRecognizedProtectedReadback(t *testing.T) {
	for _, provider := range []string{"IISWASOnlyAesProvider", "IISWASOnlyRsaProvider"} {
		t.Run(provider, func(t *testing.T) {
			got, ok := persistedIISPasswordProvider(iisUTF16Bytes("[enc:" + provider + ":encrypted-data:enc]"))
			if !ok || got != provider {
				t.Fatalf("protected provider mismatch: %q, %t", got, ok)
			}
		})
	}
	for name, raw := range map[string][]byte{
		"plain value":          iisUTF16Bytes("ordinary-value"),
		"other provider":       iisUTF16Bytes("[enc:AesProvider:encrypted-data:enc]"),
		"missing ciphertext":   iisUTF16Bytes("[enc:IISWASOnlyAesProvider::enc]"),
		"missing closing form": iisUTF16Bytes("[enc:IISWASOnlyAesProvider:encrypted-data"),
		"truncated encoding":   iisUTF16Bytes("[enc:IISWASOnlyAesProvider:encrypted-data:enc]")[:3],
	} {
		t.Run(name, func(t *testing.T) {
			if got, ok := persistedIISPasswordProvider(raw); ok || got != "" {
				t.Fatalf("unrecognized protected readback yielded provider %q", got)
			}
		})
	}
}

func TestValidatedIISProtectionRequiresEncryptedWASAttribute(t *testing.T) {
	for _, provider := range []string{"IISWASOnlyAesProvider", "IISWASOnlyRsaProvider"} {
		if !validatedIISProtection(provider, true) {
			t.Fatalf("protected WAS attribute rejected: %s", provider)
		}
		if validatedIISProtection(provider, false) {
			t.Fatalf("unprotected WAS attribute accepted: %s", provider)
		}
	}
	for _, provider := range []string{"", "AesProvider", "DifferentProvider"} {
		if validatedIISProtection(provider, true) {
			t.Fatalf("unrecognized credential provider accepted: %s", provider)
		}
	}
}
