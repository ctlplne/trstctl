// SPDX-License-Identifier: BUSL-1.1

package mtls

import (
	"crypto/tls"
	"sync"
	"sync/atomic"
	"time"
)

// servedRenewalRetry is how long a listener waits after it asked for a renewed certificate.
const servedRenewalRetry = time.Hour

// servedRenewal presents the built-in certificate and asks for its successor while the
// server runs. Only a start renewed it, so a server that ran for a year lost every client.
type servedRenewal struct {
	load    func() (*ServerCert, error)
	current atomic.Pointer[tls.Certificate]
	mu      sync.Mutex // one handshake asks; the others go on with the current certificate
	next    time.Time
}

// RenewWhileServing has the listeners of s call load once the certificate is in the last
// twelfth of its life, which is when LoadOrCreateSelfSignedServerCert renews it, and present
// what load returns from then on. After an error they keep the certificate they have.
func (s *ServerCert) RenewWhileServing(load func() (*ServerCert, error)) {
	s.renewal = &servedRenewal{load: load}
	s.renewal.current.Store(&s.cert)
}

func (r *servedRenewal) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	served, now := r.current.Load(), time.Now()
	leaf := served.Leaf
	if leaf.NotAfter.Sub(now) > leaf.NotAfter.Sub(leaf.NotBefore)/12 || !r.mu.TryLock() {
		return served, nil
	}
	defer r.mu.Unlock()
	if now.Before(r.next) {
		return r.current.Load(), nil
	}
	r.next = now.Add(servedRenewalRetry)
	if renewed, err := r.load(); err == nil {
		r.current.Store(&renewed.cert)
	}
	return r.current.Load(), nil
}

// Presented is the public certificate (DER) a listener of s presents now: the pair read from
// an operator's files, the renewed built-in certificate, or the one it started with.
func (s *ServerCert) Presented() []byte {
	current := &s.cert
	switch {
	case s.reload != nil:
		current = s.reload.current.Load()
	case s.renewal != nil:
		current = s.renewal.current.Load()
	}
	if current == nil || len(current.Certificate) == 0 {
		return nil
	}
	return current.Certificate[0]
}

// present configures cfg to serve this certificate: an operator's files are read again when
// they change, and the built-in certificate is renewed when it is due.
func (s *ServerCert) present(cfg *tls.Config) {
	switch {
	case s.reload != nil:
		cfg.GetCertificate = s.reload.GetCertificate
	case s.renewal != nil:
		cfg.GetCertificate = s.renewal.GetCertificate
	default:
		cfg.Certificates = []tls.Certificate{s.cert}
	}
}
