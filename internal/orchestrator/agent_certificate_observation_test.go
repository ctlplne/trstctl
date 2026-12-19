// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestHostCertificateObservationMetadataBoundary(t *testing.T) {
	const public = `{"subject":"CN=leaf","issuer":"CN=test","serial":"012a","key_algorithm":"ECDSA","not_after":"2030-01-01T01:02:03Z"}`
	f := store.DiscoveryFinding{Kind: "x509_certificate", Fingerprint: strings.Repeat("AB", 32), Metadata: json.RawMessage(public)}
	for _, source := range []string{"filesystem", "k8s-secret", "pkcs11", "windows-store", "trust-store"} {
		item := f
		if source == "trust-store" {
			item.Kind = source
		}
		got, ok := agentCertificateObservation(source, item)
		if !ok || got.NotBefore != nil || got.NotAfter == nil || got.Fingerprint != strings.ToLower(f.Fingerprint) || !got.ObservationOnly || got.Source != "discovery:agent:"+source {
			t.Errorf("lost or misclassified legacy certificate from %s", source)
		}
	}
	for _, tc := range []struct{ name, source, kind, fp, meta string }{
		{"private key", "filesystem", "private_key", f.Fingerprint, public},
		{"other collector", "manual", f.Kind, f.Fingerprint, public},
		{"mismatched trust store", "filesystem", "trust-store", f.Fingerprint, public},
		{"malformed fingerprint", "filesystem", f.Kind, strings.Repeat("z", 64), public},
		{"short fingerprint", "filesystem", f.Kind, "bb", public},
		{"invalid expiry", "filesystem", f.Kind, f.Fingerprint, strings.Replace(public, "2030-01", "2030-14", 1)},
		{"reversed bounds", "filesystem", f.Kind, f.Fingerprint, strings.Replace(public, "{", `{"not_before":"2031-01-01T00:00:00Z",`, 1)},
		{"invalid start", "filesystem", f.Kind, f.Fingerprint, strings.Replace(public, "{", `{"not_before":"invalid",`, 1)},
		{"incomplete", "filesystem", f.Kind, f.Fingerprint, `{"subject":"leaf"}`},
		{"header text", "filesystem", f.Kind, f.Fingerprint, strings.Replace(public, "CN=leaf", `CN=leaf\r\nReply-To: x`, 1)},
		{"non-hex serial", "filesystem", f.Kind, f.Fingerprint, strings.Replace(public, "012a", "X1", 1)},
	} {
		if _, ok := agentCertificateObservation(tc.source, store.DiscoveryFinding{Kind: tc.kind, Fingerprint: tc.fp, Metadata: json.RawMessage(tc.meta)}); ok {
			t.Errorf("%s unexpectedly created an inventory observation", tc.name)
		}
	}
}
