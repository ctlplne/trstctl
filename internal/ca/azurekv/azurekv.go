// SPDX-License-Identifier: BUSL-1.1

// Package azurekv implements two distinct integrations. The configured
// azurekv issuer uses NewKeysCA. It builds a leaf from a requester CSR
// and asks the isolated signer to sign with the managed Azure CA key.
//
// New is a library adapter for compatible certificate gateways. It sends
// the caller's CSR in a gateway extension, polls the operation and fetches
// the chain. Native Key Vault Certificates with an Unknown issuer creates
// its own CSR and expects the signed result to be merged back into the vault.
package azurekv

import (
	"context"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/catemplate"
	"trstctl.com/trstctl/internal/crypto"
)

// CertificateOperation statuses (Key Vault CertificateOperation.status).
const (
	StatusInProgress = "inProgress"
	StatusCompleted  = "completed"
	StatusFailed     = "failed"
)

// CreateCertificateInput carries a named certificate policy and the
// gateway's caller-supplied CSR extension.
type CreateCertificateInput struct {
	VaultBaseURL    string
	CertificateName string
	Subject         string
	DNSNames        []string
	Csr             []byte // PEM
	Lifetime        time.Duration
}

// CertificateOperation mirrors the Key Vault CertificateOperation.
type CertificateOperation struct {
	Status string
	Error  string
}

// Certificate mirrors the issued Key Vault certificate: the leaf (`cer`, DER) and
// its issuing chain (DER).
type Certificate struct {
	Cer   []byte
	Chain [][]byte
}

// API is the certificate gateway contract used by New.
type API interface {
	CreateCertificate(ctx context.Context, in CreateCertificateInput) (CertificateOperation, error)
	GetCertificateOperation(ctx context.Context, vaultBaseURL, certName string) (CertificateOperation, error)
	GetCertificate(ctx context.Context, vaultBaseURL, certName string) (Certificate, error)
}

const (
	defaultValidity = 90 * 24 * time.Hour
	defaultPoll     = 2 * time.Second
	maxPolls        = 60
)

// Config holds the Key Vault target.
type Config struct {
	Name              string
	VaultBaseURL      string // https://{vault}.vault.azure.net
	CertificatePrefix string // name prefix for created certificates (default "trstctl")
}

// backend drives the Key Vault create->poll->get flow over the API seam. It is
// the only CA-specific code; the template supplies the ca.CA behavior.
type backend struct {
	cfg  Config
	api  API
	poll time.Duration
}

// Option configures the plugin.
type Option func(*backend)

// WithPollInterval sets the delay between certificate-operation polls.
func WithPollInterval(d time.Duration) Option {
	return func(b *backend) {
		if d > 0 {
			b.poll = d
		}
	}
}

// New builds the certificate gateway adapter. For the configured Azure
// signing key integration, use NewKeysCA.
func New(cfg Config, api API, opts ...Option) *catemplate.Plugin {
	b := &backend{cfg: cfg, api: api, poll: defaultPoll}
	for _, o := range opts {
		o(b)
	}
	return catemplate.New(b)
}

// CAName identifies the authority.
func (b *backend) CAName() string { return b.cfg.Name }

// Destroy releases credentials retained by a short-lived production API.
func (b *backend) Destroy() {
	if d, ok := b.api.(interface{ Destroy() }); ok {
		d.Destroy()
	}
}

// Issue creates a Key Vault certificate, polls its operation to completion, and
// fetches the issued certificate.
func (b *backend) Issue(ctx context.Context, req ca.IssueRequest) ([]byte, error) {
	if len(req.DNSNames) == 0 {
		return nil, fmt.Errorf("azurekv: at least one DNS name is required")
	}
	lifetime := req.TTL
	if lifetime <= 0 {
		lifetime = defaultValidity
	}
	name, err := b.certificateName(req.ProviderIdempotencyKey)
	if err != nil {
		return nil, err
	}
	op, err := b.api.CreateCertificate(ctx, CreateCertificateInput{
		VaultBaseURL:    b.cfg.VaultBaseURL,
		CertificateName: name,
		Subject:         "CN=" + req.DNSNames[0],
		DNSNames:        req.DNSNames,
		Csr:             pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req.CSR}),
		Lifetime:        lifetime,
	})
	if err != nil {
		return nil, fmt.Errorf("azurekv: create certificate: %w", err)
	}
	if err := b.awaitOperation(ctx, name, op); err != nil {
		return nil, err
	}
	cert, err := b.api.GetCertificate(ctx, b.cfg.VaultBaseURL, name)
	if err != nil {
		return nil, fmt.Errorf("azurekv: get certificate: %w", err)
	}
	return assembleChain(cert)
}

// awaitOperation polls the certificate operation until it completes.
func (b *backend) awaitOperation(ctx context.Context, name string, op CertificateOperation) error {
	for polls := 0; ; polls++ {
		switch op.Status {
		case StatusCompleted:
			return nil
		case StatusFailed:
			return fmt.Errorf("azurekv: certificate operation failed")
		case StatusInProgress:
			if polls >= maxPolls {
				return fmt.Errorf("azurekv: certificate operation exceeded the polling window")
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(b.poll):
			}
			next, err := b.api.GetCertificateOperation(ctx, b.cfg.VaultBaseURL, name)
			if err != nil {
				return fmt.Errorf("azurekv: get certificate operation: %w", err)
			}
			op = next
		default:
			return fmt.Errorf("azurekv: certificate operation returned an unexpected status")
		}
	}
}

// assembleChain PEM-encodes the leaf and chain DER into a leaf-first PEM chain.
func assembleChain(cert Certificate) ([]byte, error) {
	if len(cert.Cer) == 0 {
		return nil, fmt.Errorf("azurekv: certificate has no leaf")
	}
	var out []byte
	for _, der := range append([][]byte{cert.Cer}, cert.Chain...) {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out, nil
}

// certificateName builds a unique Key Vault certificate name. The platform's
// IssuanceService is the authoritative idempotency guard (AN-5).
func (b *backend) certificateName(providerKey string) (string, error) {
	prefix := b.cfg.CertificatePrefix
	if prefix == "" {
		prefix = "trstctl"
	}
	providerKey = strings.ToLower(strings.TrimSpace(providerKey))
	if len(providerKey) >= 24 {
		return prefix + "-" + providerKey[:24], nil
	}
	r, err := crypto.RandomBytes(12)
	if err != nil {
		return "", err
	}
	return prefix + "-" + hex.EncodeToString(r), nil
}
