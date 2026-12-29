// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// Several listeners present the built-in HTTPS certificate, and any of them may renew it.
// Whoever does, the public file follows and the log says who needs a new copy: once.
func TestTheRenewedHTTPSCertificateIsPublishedAndAnnounced(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	settings := config.TLS{Mode: config.TLSInternal, InternalStateFile: filepath.Join(dir, "internal-server.pem"), InternalTrustFile: filepath.Join(dir, "internal-server.crt")}
	old, err := mtls.LoadOrCreateSelfSignedServerCert(settings.InternalStateFile, serverHosts(), 20*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := mtls.PublishServerTrust(settings.InternalTrustFile, old.TrustPEM); err != nil {
		t.Fatal(err)
	}
	other, err := controlPlaneServerCert(settings) // the EST listener, for example
	if err != nil || bytes.Equal(other.TrustPEM, old.TrustPEM) {
		t.Fatalf("a certificate with 20 days left was not renewed: %v", err)
	}
	for run, want := range []int{1, 0} {
		var log strings.Builder
		sc, err := publishedInternalServerCert(settings, &log)
		if err != nil {
			t.Fatal(err)
		}
		published, err := os.ReadFile(settings.InternalTrustFile)
		if err != nil || !bytes.Equal(published, sc.TrustPEM) || !bytes.Equal(sc.TrustPEM, other.TrustPEM) {
			t.Fatalf("run %d: the public file does not hold the certificate that is served (%v)", run, err)
		}
		if got := strings.Count(log.String(), "was renewed because the previous one ends"); got != want {
			t.Fatalf("run %d: %d announcements, want %d:\n%s", run, got, want, log.String())
		}
		if want == 1 {
			fingerprint := publishedCertificateFingerprint(sc.TrustPEM)
			for _, say := range []string{fingerprint, "--cacert", "--ca-bundle"} {
				if len(fingerprint) < 32 || !strings.Contains(log.String(), say) {
					t.Fatalf("the announcement does not say %q:\n%s", say, log.String())
				}
			}
		}
	}
}

// The start that finds a renewed certificate is often not the one that renewed it: a check in a
// container of its own ran before. The two files still tell the reason.
func TestTheReasonForANewHTTPSCertificateIsTheTrueOne(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	settings := config.TLS{Mode: config.TLSInternal, InternalStateFile: filepath.Join(dir, "internal-server.pem"), InternalTrustFile: filepath.Join(dir, "internal-server.crt")}
	old, err := mtls.LoadOrCreateSelfSignedServerCert(settings.InternalStateFile, serverHosts(), 200*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := mtls.PublishServerTrust(settings.InternalTrustFile, old.TrustPEM); err != nil {
		t.Fatal(err)
	}
	settings.InternalNames = []string{"trstctl.pki.svc"}
	if _, err := controlPlaneServerCert(settings); err != nil { // the check that ran before
		t.Fatal(err)
	}
	var log strings.Builder
	if _, err := publishedInternalServerCert(settings, &log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "was renewed because it lacked the names trstctl.pki.svc.") {
		t.Fatalf("the log says: %s", log.String())
	}
}
