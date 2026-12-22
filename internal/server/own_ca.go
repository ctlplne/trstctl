// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/store"
)

// The deployment's own CAs.
//
// A deployment signs three kinds of CA certificate for itself, with keys that never leave
// the signer: the built-in issuing CA, the CA of the agent channel, and one SPIFFE CA per
// tenant. Everything they sign ends when their certificate does, and a control plane does
// not start with an expired one. So each start renews a certificate that nears its end,
// for the same key under the same name: no party has to trust a new key, and what the CA
// has signed verifies under the old certificate and the new one alike.
const (
	ownCALifetime = 10 * 365 * 24 * time.Hour
	// ownCARenewBefore is longer than a control plane may run between two starts, because
	// a start is when the certificates are looked at.
	ownCARenewBefore = 2 * 365 * 24 * time.Hour
)

// ownCACertificate returns the certificate that the CA behind a signer handle uses from
// now on: the persisted one, a later one that another replica has recorded for the same
// key, or a renewed one. The caller holds the provisioning lock, has read persisted from
// certFile and has the CA's signer.
func (s *Server) ownCACertificate(ctx context.Context, what, handle, certFile string, signer crypto.DigestSigner, persisted []byte) ([]byte, error) {
	current, err := s.latestOwnCACertificate(ctx, what, handle, certFile, signer, persisted)
	if err == nil {
		err = crypto.VerifyCertificateSigner(current, signer.Public())
	}
	if errors.Is(err, errOwnCAKey) {
		return nil, fmt.Errorf("%s certificate %q does not match signer handle %q; refusing trust rotation: %w", what, certFile, handle, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%s certificate %q cannot be used with signer handle %q: %w", what, certFile, handle, err)
	}
	s.noteOwnCertificate(what, handle, current)
	return current, nil
}

// newOwnCACertificate signs the first certificate of a CA whose key was just made.
func (s *Server) newOwnCACertificate(ctx context.Context, what, handle, name string, signer crypto.DigestSigner) ([]byte, error) {
	der, err := crypto.SelfSignedCACert(signer, name, ownCALifetime)
	if err != nil {
		return nil, err
	}
	if err := s.recordOwnCACertificates(ctx, handle, der); err != nil {
		return nil, err
	}
	s.noteOwnCertificate(what, handle, der)
	return der, nil
}

var errOwnCAKey = errors.New("its public key is not the signer-held key")

func (s *Server) latestOwnCACertificate(ctx context.Context, what, handle, certFile string, signer crypto.DigestSigner, persisted []byte) ([]byte, error) {
	public, err := crypto.PublicKeyDERFromCert(persisted)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(public, signer.Public().DER) {
		return nil, errOwnCAKey
	}
	if crypto.SameSelfSignedCA(persisted, persisted) != nil {
		return persisted, nil // another CA signed it, and that CA renews it
	}
	_, persistedEnd, err := crypto.CertValidity(persisted)
	if err != nil {
		return nil, err
	}
	current, end := persisted, persistedEnd
	if s.store != nil {
		recorded, err := s.store.OwnCACertificates(ctx, handle)
		if err != nil {
			return nil, err
		}
		for _, certificate := range recorded {
			if certificate.NotAfter.After(end) && crypto.SameSelfSignedCA(persisted, certificate.DER) == nil {
				current, end = certificate.DER, certificate.NotAfter
			}
		}
	}
	if time.Until(end) < ownCARenewBefore {
		renewed, err := crypto.RenewSelfSignedCACert(signer, current, ownCALifetime)
		if err != nil {
			return nil, fmt.Errorf("renew the certificate that ends %s: %w", end.UTC().Format(time.RFC3339), err)
		}
		current = renewed
	}
	if err := s.recordOwnCACertificates(ctx, handle, persisted, current); err != nil {
		return nil, err
	}
	if bytes.Equal(current, persisted) {
		return current, nil
	}
	if _, end, err = crypto.CertValidity(current); err != nil {
		return nil, err
	}
	writeErr := error(nil)
	if certFile != "" {
		writeErr = writeCertPEM(certFile, current)
	}
	if writeErr != nil && s.store == nil {
		return nil, fmt.Errorf("persist the renewed certificate: %w", writeErr)
	}
	if s.logger != nil {
		attrs := []any{slog.String("ca", what), slog.String("certificate_file", certFile), slog.String("fingerprint", crypto.SHA256Hex(current)),
			slog.Time("valid_until", end), slog.Time("previous_valid_until", persistedEnd)}
		if writeErr != nil {
			attrs = append(attrs, slog.String("file_not_written", writeErr.Error()))
		}
		s.logger.Warn("a CA of this deployment has a renewed certificate for the same key; systems that hold a copy of the previous one need the new one before that ends", attrs...)
	}
	return current, nil
}

// ownCertificates is when the certificates that the deployment signs for itself end, for
// the metrics: by name, and by the key behind each.
type ownCertificates struct {
	mu    sync.Mutex
	ends  map[string]map[string]time.Time
	gauge *observ.GaugeVec
}

// noteOwnCertificate publishes when the certificate in use for a key ends. Under one name
// the earliest end counts.
func (s *Server) noteOwnCertificate(name, key string, der []byte) {
	_, end, err := crypto.CertValidity(der)
	if err != nil {
		return
	}
	name = strings.ReplaceAll(strings.ToLower(name), " ", "_")
	s.ownCertificates.mu.Lock()
	defer s.ownCertificates.mu.Unlock()
	if s.ownCertificates.ends == nil {
		s.ownCertificates.ends = map[string]map[string]time.Time{}
	}
	if s.ownCertificates.ends[name] == nil {
		s.ownCertificates.ends[name] = map[string]time.Time{}
	}
	s.ownCertificates.ends[name][key] = end
	s.ownCertificates.publish()
}

// publishOwnCertificates registers the metric; some certificates were noted before it.
func (s *Server) publishOwnCertificates(registry *observ.Registry) {
	s.ownCertificates.mu.Lock()
	defer s.ownCertificates.mu.Unlock()
	s.ownCertificates.gauge = registry.GaugeVec("trstctl_own_certificate_expiry_timestamp_seconds",
		"Unix time at which a certificate that the deployment signed for itself ends, by its use.", []string{"certificate"})
	s.ownCertificates.publish()
}

func (c *ownCertificates) publish() {
	if c.gauge == nil {
		return
	}
	for name, ends := range c.ends {
		var earliest time.Time
		for _, end := range ends {
			if earliest.IsZero() || end.Before(earliest) {
				earliest = end
			}
		}
		c.gauge.WithLabelValues(name).Set(float64(earliest.Unix()))
	}
}

// recordOwnCACertificates keeps the certificates for the other replicas, and for leaves
// that name an earlier one as their issuer.
func (s *Server) recordOwnCACertificates(ctx context.Context, handle string, certificates ...[]byte) error {
	if s.store == nil {
		return nil
	}
	for _, der := range certificates {
		_, end, err := crypto.CertValidity(der)
		if err != nil {
			return err
		}
		if err := s.store.RecordOwnCACertificate(ctx, store.OwnCACertificate{SignerHandle: handle, Fingerprint: crypto.SHA256Hex(der), DER: der, NotAfter: end}); err != nil {
			return err
		}
	}
	return nil
}
