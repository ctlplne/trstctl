// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// internalCertTTL is the validity of the self-signed internal server certificate.
const internalCertTTL = 365 * 24 * time.Hour

const defaultInternalTLSStateFile = "data/tls/internal-server.pem"

// serveControlPlane serves srv over ln according to the TLS configuration (B4).
// The default (internal) and file modes serve TLS, so no credential or session
// travels in cleartext; disabled serves plaintext and writes a loud warning to
// warn (local development only). It blocks until the server stops, and returns
// the serving error (nil on a clean shutdown via http.ErrServerClosed handling
// by the caller).
func serveControlPlane(srv *http.Server, ln net.Listener, tlsCfg config.TLS, warn io.Writer, presenting ...func(*mtls.ServerCert)) error {
	announce := func(sc *mtls.ServerCert) {
		for _, f := range presenting {
			f(sc)
		}
	}
	switch tlsCfg.Mode {
	case config.TLSDisabled:
		_, _ = fmt.Fprintln(warn, "WARNING: serving the control plane over PLAINTEXT HTTP (server.tls.mode=disabled); credentials, tokens, and sessions travel in the clear — use only for local development")
		return srv.Serve(ln)
	case config.TLSFile:
		sc, err := mtls.ServerCertFromFiles(tlsCfg.CertFile, tlsCfg.KeyFile)
		if err != nil {
			return err
		}
		sc.AllowTLS12 = tlsCfg.AllowsTLS12()
		announce(sc)
		return sc.ServeHTTPS(srv, ln)
	default: // TLSInternal, and the zero value defensively
		sc, err := publishedInternalServerCert(tlsCfg, warn)
		if err != nil {
			return err
		}
		sc.RenewWhileServing(func() (*mtls.ServerCert, error) {
			renewed, err := publishedInternalServerCert(tlsCfg, warn)
			if err != nil {
				_, _ = fmt.Fprintf(warn, "WARNING: the built-in HTTPS certificate ends soon and was not renewed: %v\n", err)
			}
			return renewed, err
		})
		sc.AllowTLS12 = tlsCfg.AllowsTLS12()
		if sc.AllowTLS12 {
			_, _ = fmt.Fprintln(warn, "serving with a TLS 1.2 floor (server.tls.min_version=1.2, AEAD suites only): an explicit opt-in for device-enrollment clients that cap at TLS 1.2")
		}
		announce(sc)
		_, _ = fmt.Fprintf(warn, "serving the control plane over TLS with a persistent self-signed internal certificate (private state %s, public trust %s); distribute only the public trust file for evaluation, or set server.tls.mode=file with an operator certificate for production\n", internalTLSStateFile(tlsCfg), strings.TrimSpace(tlsCfg.InternalTrustFile))
		return sc.ServeHTTPS(srv, ln)
	}
}

func internalTLSStateFile(tlsCfg config.TLS) string {
	if stateFile := strings.TrimSpace(tlsCfg.InternalStateFile); stateFile != "" {
		return stateFile
	}
	return defaultInternalTLSStateFile
}

func internalServerCert(tlsCfg config.TLS) (*mtls.ServerCert, error) {
	return mtls.LoadOrCreateSelfSignedServerCert(internalTLSStateFile(tlsCfg), serverHosts(), internalCertTTL, tlsCfg.InternalNames...)
}

// publishedInternalServerCert loads the built-in certificate, which renews it when that is
// due, and publishes its public half. When the published file changed, whoever keeps a copy
// of it needs the new one, and warn hears why.
func publishedInternalServerCert(tlsCfg config.TLS, warn io.Writer) (*mtls.ServerCert, error) {
	trustFile := strings.TrimSpace(tlsCfg.InternalTrustFile)
	if trustFile == "" {
		return nil, errors.New("server: internal TLS public trust file is required")
	}
	sc, err := internalServerCert(tlsCfg)
	if err != nil {
		return nil, err
	}
	// Another listener may have renewed the certificate a moment ago; then only this file tells.
	published, _ := os.ReadFile(trustFile) // #nosec G304 -- operator-configured path of a public certificate (CWE-22)
	if err := mtls.PublishServerTrust(trustFile, sc.TrustPEM); err != nil {
		return nil, fmt.Errorf("server: publish internal TLS public trust: %w", err)
	}
	if !sc.RenewedFrom.IsZero() || len(published) > 0 && !bytes.Equal(published, sc.TrustPEM) {
		reason := whyRenewed(published, sc.TrustPEM)
		if !sc.RenewedFrom.IsZero() {
			reason = "the previous one ends " + sc.RenewedFrom.UTC().Format(time.RFC3339)
		}
		if len(sc.AddedNames) > 0 {
			reason = "it lacked the names " + strings.Join(sc.AddedNames, ", ")
		}
		_, _ = fmt.Fprintf(warn, "WARNING: the built-in HTTPS certificate was renewed because %s. Its new SHA-256 fingerprint is %s. A client that trusts a copy of the old file refuses the new certificate: give browsers, command lines (--cacert) and agents (--ca-bundle) the new %s; trstctl agent-trust-bundle prints it with the agent CA\n",
			reason, publishedCertificateFingerprint(sc.TrustPEM), trustFile)
	}
	if len(sc.DeferredNames) > 0 {
		_, _ = fmt.Fprintf(warn, "the built-in HTTPS certificate does not name %s yet; it gets them when it is renewed in its last month, so that copies of it stay valid until then\n", strings.Join(sc.DeferredNames, ", "))
	}
	if sc.RenewalError != nil {
		_, _ = fmt.Fprintf(warn, "WARNING: the built-in HTTPS certificate ends soon and was not renewed: %v\n", sc.RenewalError)
	}
	return sc, nil
}

// whyRenewed says why another listener or an earlier start renewed the certificate, as far as
// the two files tell: the published one is still the previous certificate.
func whyRenewed(previousPEM, currentPEM []byte) string {
	previous, err := certinfo.Inspect(previousPEM)
	if err != nil {
		return "the published copy could not be read"
	}
	current, err := certinfo.Inspect(currentPEM)
	if err != nil {
		return "it changed"
	}
	if added := slices.DeleteFunc(current.Names(), func(name string) bool { return slices.Contains(previous.Names(), name) }); len(added) > 0 {
		return "it lacked the names " + strings.Join(added, ", ")
	}
	return "the previous one ends " + previous.NotAfter.UTC().Format(time.RFC3339)
}

// publishedCertificateFingerprint is the SHA-256 fingerprint of the certificate in a public
// trust file, as the console and the command line show it.
func publishedCertificateFingerprint(certPEM []byte) string {
	info, err := certinfo.Inspect(certPEM)
	if err != nil {
		return "(unreadable)"
	}
	return info.SHA256Fingerprint
}

// serverHosts are the SAN hosts for the internal self-signed certificate:
// loopback, the conventional Compose service name, and the machine hostname, so
// the common ways an evaluator reaches the control plane verify. Other names come
// from server.tls.internal_names.
func serverHosts() []string {
	hosts := []string{"localhost", "127.0.0.1", "::1", "trstctl"}
	if h, err := os.Hostname(); err == nil && h != "" {
		hosts = append(hosts, h)
	}
	return hosts
}

// controlPlaneServerCert loads the same server identity serveControlPlane serves,
// for a second listener (the EST mutual-TLS listener) that must present the
// control plane's public certificate. Plaintext mode has no identity to share.
func controlPlaneServerCert(tlsCfg config.TLS) (*mtls.ServerCert, error) {
	switch tlsCfg.Mode {
	case config.TLSDisabled:
		return nil, errors.New("server: tls.mode=disabled has no server identity for a mutual-TLS listener")
	case config.TLSFile:
		sc, err := mtls.ServerCertFromFiles(tlsCfg.CertFile, tlsCfg.KeyFile)
		if err != nil {
			return nil, err
		}
		sc.AllowTLS12 = tlsCfg.AllowsTLS12()
		return sc, nil
	default:
		sc, err := internalServerCert(tlsCfg)
		if err != nil {
			return nil, err
		}
		sc.RenewWhileServing(func() (*mtls.ServerCert, error) { return internalServerCert(tlsCfg) })
		sc.AllowTLS12 = tlsCfg.AllowsTLS12()
		return sc, nil
	}
}
