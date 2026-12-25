// SPDX-License-Identifier: BUSL-1.1

package mtls

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"slices"
	boundary "trstctl.com/trstctl/internal/crypto"
)

// An agent extends its trust only to later certificates of a CA that it trusts already.
// Another key, even under the same name, stays out.
func TestWithRenewedCAsTrustsNoNewKey(t *testing.T) {
	issue := func(key *boundary.LockedSigner, name string, life time.Duration) []byte {
		t.Helper()
		der, err := boundary.SelfSignedCACert(key, name, life)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	var keys [2]*boundary.LockedSigner
	for i := range keys {
		key, err := boundary.GenerateLockedKey(boundary.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		keys[i] = key
	}
	given := issue(keys[0], AgentCACommonName, time.Hour)
	renewed := issue(keys[0], AgentCACommonName, 48*time.Hour)
	for name, test := range map[string]struct {
		chain   []byte
		trusted bool
	}{
		"a renewed certificate of the same CA": {renewed, true},
		"another key under the same name":      {issue(keys[1], AgentCACommonName, 48*time.Hour), false},
		"the same key under another name":      {issue(keys[0], "Some other CA", 48*time.Hour), false},
		"nothing":                              {nil, false},
		"no certificate at all":                {[]byte("not PEM"), false},
	} {
		chain := append(bytes.Clone(test.chain), given...)
		extended := WithRenewedCAs(given, chain)
		if got := len(test.chain) > 0 && bytes.Contains(extended, bytes.TrimSpace(test.chain)); got != test.trusted {
			t.Errorf("%s: trusted=%t, want %t", name, got, test.trusted)
		}
		if !test.trusted && !bytes.Equal(extended, given) {
			t.Errorf("%s changed the trusted bundle", name)
		}
	}
}

// The built-in HTTPS certificate used to stop the server from starting once its year was
// over. Loading it near or past its end renews it for the same key, and the public file
// that clients copy follows.
func TestTheBuiltInHTTPSCertificateIsRenewed(t *testing.T) {
	const ttl = 365 * 24 * time.Hour
	for state, first := range map[string]time.Duration{"over": time.Second, "nearly over": 20 * 24 * time.Hour} {
		t.Run(state, func(t *testing.T) {
			dir := t.TempDir()
			stateFile, trustFile := filepath.Join(dir, "tls", "internal-server.pem"), filepath.Join(dir, "tls", "internal-server.crt")
			old, err := LoadOrCreateSelfSignedServerCert(stateFile, []string{"localhost", "127.0.0.1"}, first)
			if err != nil {
				t.Fatal(err)
			}
			if err := PublishServerTrust(trustFile, old.TrustPEM); err != nil {
				t.Fatal(err)
			}
			if first < time.Minute {
				time.Sleep(time.Until(old.cert.Leaf.NotAfter) + 100*time.Millisecond)
			}
			renewed, err := LoadOrCreateSelfSignedServerCert(stateFile, []string{"localhost", "new-name"}, ttl)
			if err != nil {
				t.Fatalf("the server does not start: %v", err)
			}
			was, is := old.cert.Leaf, renewed.cert.Leaf
			if !bytes.Equal(was.RawSubjectPublicKeyInfo, is.RawSubjectPublicKeyInfo) || time.Until(is.NotAfter) < ttl-time.Hour || !renewed.RenewedFrom.Equal(was.NotAfter) {
				t.Errorf("renewed to a certificate that ends %s, from %s, for the same key=%t", is.NotAfter, renewed.RenewedFrom, bytes.Equal(was.RawSubjectPublicKeyInfo, is.RawSubjectPublicKeyInfo))
			}
			if err := is.VerifyHostname("new-name"); err != nil {
				t.Error(err)
			}
			if err := is.VerifyHostname("127.0.0.1"); err != nil {
				t.Error(err)
			}
			if err := PublishServerTrust(trustFile, renewed.TrustPEM); err != nil {
				t.Fatalf("the public file did not follow: %v", err)
			}
			if raw, err := os.ReadFile(trustFile); err != nil || !bytes.Equal(raw, renewed.TrustPEM) { // #nosec G304 -- test-owned path (CWE-22)
				t.Errorf("the public file holds another certificate (%v)", err)
			}
			again, err := LoadOrCreateSelfSignedServerCert(stateFile, []string{"localhost"}, ttl)
			if err != nil || !bytes.Equal(again.TrustPEM, renewed.TrustPEM) || !again.RenewedFrom.IsZero() {
				t.Errorf("the next start changed the certificate again (%v)", err)
			}
			// The earlier certificate never comes back over the current one.
			if err := PublishServerTrust(trustFile, old.TrustPEM); err == nil {
				t.Error("an earlier certificate replaced the current one in the public file")
			}
		})
	}
}

// A name an operator adds, such as the name of a Kubernetes Service, reaches a certificate
// that exists already: it is made again for the same key. The machine's own names do not do
// that, because a container's host name changes with every start.
func TestAConfiguredNameRenewsTheServersOwnCertificate(t *testing.T) {
	state := filepath.Join(t.TempDir(), "tls", "server.pem")
	const service = "trstctl.trstctl.svc"
	first, err := LoadOrCreateSelfSignedServerCert(state, []string{"localhost", "pod-1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := LoadOrCreateSelfSignedServerCert(state, []string{"localhost", "pod-2"}, time.Hour)
	if err != nil || !bytes.Equal(restarted.TrustPEM, first.TrustPEM) {
		t.Fatalf("another host name changed the certificate: %v", err)
	}
	time.Sleep(time.Until(first.cert.Leaf.NotAfter.Add(-time.Hour + time.Second)))
	named, err := LoadOrCreateSelfSignedServerCert(state, []string{"localhost", "pod-2"}, time.Hour, service, "10.0.0.7")
	if err != nil {
		t.Fatal(err)
	}
	leaf := named.cert.Leaf
	if err := leaf.VerifyHostname(service); err != nil || leaf.VerifyHostname("10.0.0.7") != nil || !slices.Equal(named.AddedNames, []string{service, "10.0.0.7"}) {
		t.Fatalf("the configured names are not in the certificate (%v %v), added %v: %v", leaf.DNSNames, leaf.IPAddresses, named.AddedNames, err)
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, first.cert.Leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("the certificate was made for another key")
	}
	again, err := LoadOrCreateSelfSignedServerCert(state, []string{"localhost", "pod-3"}, time.Hour, service, "10.0.0.7")
	if err != nil || !bytes.Equal(again.TrustPEM, named.TrustPEM) || len(again.AddedNames) != 0 {
		t.Fatalf("a certificate with all configured names was made again: %v", err)
	}
}

// A client that trusts the file it was given before the certificate was made again, for a
// new name or because it neared its end, refuses the new certificate although the key is
// the same: the certificate is self-signed and not a CA, so an earlier copy cannot vouch for
// it. This is why the start names the new fingerprint, and the upgrade page says to give
// clients the new file.
func TestAClientTrustingTheEarlierFileRefusesTheRenewedCertificate(t *testing.T) {
	state := filepath.Join(t.TempDir(), "tls", "server.pem")
	first, err := LoadOrCreateSelfSignedServerCert(state, []string{"localhost"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	named, err := LoadOrCreateSelfSignedServerCert(state, []string{"localhost"}, 24*time.Hour, "added.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.TrustPEM, named.TrustPEM) || !bytes.Equal(first.cert.Leaf.RawSubjectPublicKeyInfo, named.cert.Leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("the certificate was not made again for the same key")
	}
	earlier := x509.NewCertPool()
	if !earlier.AppendCertsFromPEM(first.TrustPEM) {
		t.Fatal("the earlier file holds no certificate")
	}
	if _, err := named.cert.Leaf.Verify(x509.VerifyOptions{Roots: earlier, DNSName: "added.example.test"}); err == nil {
		t.Fatal("a client that trusts the earlier file accepts the renewed certificate: the start no longer needs to tell clients to replace it")
	}
	current := x509.NewCertPool()
	current.AppendCertsFromPEM(named.TrustPEM)
	if _, err := named.cert.Leaf.Verify(x509.VerifyOptions{Roots: current, DNSName: "added.example.test"}); err != nil {
		t.Fatalf("the new file does not verify the new certificate: %v", err)
	}
}

// A certificate made by 0.7.5 keeps its file when only the machine's own names changed:
// a pin made on it survives the upgrade. A name the operator asks for, or an end that is
// near, still renews it.
func TestACertificateOfAnEarlierReleaseKeepsItsFileUntilItsOrdinaryRenewal(t *testing.T) {
	const ttl = 365 * 24 * time.Hour
	state := filepath.Join(t.TempDir(), "tls", "server.pem")
	oldNames := []string{"localhost", "127.0.0.1", "::1", "trstctl", "old-host"}
	first, err := LoadOrCreateSelfSignedServerCert(state, oldNames, ttl)
	if err != nil {
		t.Fatal(err)
	}
	newNames := append(slices.Clone(oldNames[:4]), "new-host")
	kept, err := LoadOrCreateSelfSignedServerCert(state, newNames, ttl)
	if err != nil || !bytes.Equal(kept.TrustPEM, first.TrustPEM) || !kept.RenewedFrom.IsZero() {
		t.Fatalf("a changed host name replaced the certificate (%v)", err)
	}
	if !slices.Equal(kept.DeferredNames, []string{"new-host"}) {
		t.Fatalf("deferred names = %v, want the new host name said to wait", kept.DeferredNames)
	}
	named, err := LoadOrCreateSelfSignedServerCert(state, newNames, ttl, "operator.example.test")
	if err != nil || bytes.Equal(named.TrustPEM, first.TrustPEM) || !slices.Equal(named.AddedNames, []string{"operator.example.test"}) {
		t.Fatalf("a name the operator asked for did not renew the certificate (%v)", err)
	}
}
