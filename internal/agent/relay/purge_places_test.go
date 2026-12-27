// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"os"
	"path/filepath"
	"testing"
)

// A files destination that writes the certificate, the key and a bundle of both. The key is
// compromised, and somebody has deleted the bundle by hand. The purge looks at the pair as well.
func TestPurgeLooksAtEveryPlaceOfADestination(t *testing.T) {
	root := t.TempDir()
	tls := filepath.Join(root, "tls")
	cert, key, bundle := filepath.Join(tls, "site.crt"), filepath.Join(tls, "site.key"), filepath.Join(tls, "site.pem")
	f := newPurgeFixture(t, "files", map[string]string{"cert_path": cert, "key_path": key, "bundle_path": bundle, "profile": "default"})
	f.profile.AllowedRoots = []string{tls}
	writeFixtureFile(t, cert, f.compromised.LeafPEM)
	writeFixtureFile(t, key, []byte("-----BEGIN PRIVATE KEY-----\ncompromised\n-----END PRIVATE KEY-----\n"))

	got := executePurge(f.profile, f.intent, f.ledger, nil)
	left, err := os.ReadFile(key) // #nosec G304 -- a file that this test made in its own folder (CWE-22)
	if err != nil && os.IsNotExist(err) {
		return
	}
	if got.State == PurgeFailed {
		return
	}
	t.Errorf("the signed purge report says %q, and the compromised key (%d bytes) is still in %s", got.State, len(left), filepath.Base(key))
}

// The other way round: the certificate and key files are gone and the bundle is there.
func TestPurgeRemovesABundleWhosePairIsGone(t *testing.T) {
	root := t.TempDir()
	tls := filepath.Join(root, "tls")
	cert, key, bundle := filepath.Join(tls, "site.crt"), filepath.Join(tls, "site.key"), filepath.Join(tls, "site.pem")
	f := newPurgeFixture(t, "files", map[string]string{"cert_path": cert, "key_path": key, "bundle_path": bundle, "profile": "default"})
	f.profile.AllowedRoots = []string{tls}
	writeFixtureFile(t, bundle, append(append([]byte(nil), f.compromised.LeafPEM...), "-----BEGIN PRIVATE KEY-----\nY29tcHJvbWlzZWQ=\n-----END PRIVATE KEY-----\n"...))

	got := executePurge(f.profile, f.intent, f.ledger, nil)
	if _, err := os.Stat(bundle); !os.IsNotExist(err) || got.State != PurgeRemoved {
		t.Errorf("the signed purge report says %q (%s), and the bundle is still there: %v", got.State, got.Failure, err)
	}
}
