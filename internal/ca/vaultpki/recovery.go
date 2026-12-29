// SPDX-License-Identifier: BUSL-1.1

package vaultpki

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretjson"
	"trstctl.com/trstctl/internal/secrettext"
)

// Recover runs in the external issuance outbox only. The only POST allowed
// here is Vault's audit comparison function. A missing certificate, changed
// issuer, stale proof or unavailable audit device must never lead to signing.
func (c RecoveryConfig) Recover(ctx context.Context, cfg Config, client *http.Client, req ca.IssueRequest, pin string) (ca.Certificate, error) {
	return c.verifyResult(ctx, cfg, client, req, pin, "signed")
}

// VerifyRefusal checks the original four signing inputs and a narrowly
// recognized pre-signing failure with the original device. It cannot sign.
func (c RecoveryConfig) VerifyRefusal(ctx context.Context, cfg Config, client *http.Client, req ca.IssueRequest, pin string) error {
	_, err := c.verifyResult(ctx, cfg, client, req, pin, "refused")
	return err
}

func (c RecoveryConfig) verifyResult(ctx context.Context, cfg Config, client *http.Client, req ca.IssueRequest, pin, expectedOutcome string) (ca.Certificate, error) {
	var zero ca.Certificate
	cfg = normalizeConfig(cfg)
	ref := SigningAuditReference(req.TenantID, req.ProviderIdempotencyKey)
	evidence, err := c.Inspect(cfg.BaseURL, cfg.Mount, cfg.Role, ref)
	if err != nil || evidence.Outcome != expectedOutcome || evidence.Digest != pin || client == nil || len(cfg.Token) == 0 || len(req.CSR) == 0 || len(req.DNSNames) == 0 {
		return zero, ErrUnverified
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	b := backend{cfg: cfg, client: &noRedirect, customClient: true}
	matches := func(plain []byte, expected string) bool {
		var result struct {
			Data struct {
				Hash string `json:"hash"`
			} `json:"data"`
			Errors []json.RawMessage `json:"errors"`
		}
		err := b.postJSON(ctx, cfg.BaseURL+"/v1/sys/audit-hash/"+c.Device, "", map[string]any{"input": secretjson.StringBytes(plain)}, &result)
		return err == nil && len(result.Errors) == 0 && vaultAuditHash.MatchString(expected) && crypto.ConstantTimeEqual([]byte(result.Data.Hash), []byte(expected))
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req.CSR})
	defer secret.Wipe(csr)
	fields := evidence.request.Data
	if !matches(csr, fields["csr"]) || !matches([]byte(req.DNSNames[0]), fields["common_name"]) ||
		!matches([]byte(strings.Join(req.DNSNames, ",")), fields["alt_names"]) || !matches([]byte(vaultTTL(req.TTL, cfg.DefaultTTL)), fields["ttl"]) {
		return zero, ErrUnverified
	}
	if evidence.Outcome == "refused" {
		if evidence.denied {
			if !matches([]byte(deniedByPolicy), evidence.result.Error) {
				return zero, ErrUnverified
			}
		} else if !matches([]byte("role requires keys of type rsa"), evidence.result.Error) && !matches([]byte("role requires keys of type ec"), evidence.result.Error) {
			return zero, ErrUnverified
		}
		return zero, nil
	}
	if !matches([]byte(evidence.serial), evidence.result.Serial) {
		return zero, ErrUnverified
	}
	leaf, err := b.readPKICertificate(ctx, evidence.serial)
	if err != nil || !matches([]byte(leaf.Certificate), evidence.result.Certificate) {
		return zero, ErrUnverified
	}
	issuer, err := b.readPKICertificate(ctx, "ca_chain")
	if err != nil || !matches([]byte(issuer.Certificate), evidence.result.Issuer) {
		return zero, ErrUnverified
	}
	chain, err := assembleChain(signData{Certificate: leaf.Certificate, IssuingCA: issuer.Chain})
	if err != nil {
		return zero, ErrUnverified
	}
	now := time.Now().UTC()
	ders, err := certinfo.CertificateChainDER(chain)
	if err != nil || len(ders) < 2 || crypto.VerifyCertificateChainLinks(ders, now) != nil {
		return zero, ErrUnverified
	}
	issuerDER, err := certinfo.CertificateChainDER([]byte(issuer.Certificate))
	if err != nil || len(issuerDER) != 1 || !crypto.ConstantTimeEqual(ders[1], issuerDER[0]) {
		return zero, ErrUnverified
	}
	for _, der := range ders[1:] {
		info, inspectErr := certinfo.Inspect(der)
		if inspectErr != nil || !info.IsCA || now.Before(info.NotBefore) || !now.Before(info.NotAfter) {
			return zero, ErrUnverified
		}
	}
	info, err := certinfo.Inspect(ders[0])
	if err != nil || info.IsCA || !now.Before(info.NotAfter) || info.NotAfter.Unix() != evidence.result.Expiration ||
		!certinfo.SameDNSNames(req.DNSNames, info.DNSNames) || !strings.EqualFold(info.CommonName, req.DNSNames[0]) {
		return zero, ErrUnverified
	}
	serial, err := vaultSerial(info.SerialNumber)
	if err != nil || serial != evidence.serial {
		return zero, ErrUnverified
	}
	if ok, e := certinfo.LeafMatchesCSR(req.CSR, ders[0]); e != nil || !ok {
		return zero, ErrUnverified
	}
	return ca.Certificate{Serial: info.SerialNumber, CertificatePEM: chain, Issuer: cfg.Name, NotAfter: info.NotAfter}, nil
}

type readCertificate struct {
	Certificate    string `json:"certificate"`
	Chain          string `json:"ca_chain"`
	RevocationTime *int64 `json:"revocation_time"`
	RevocationDate string `json:"revocation_time_rfc3339"`
}

func (b *backend) readPKICertificate(ctx context.Context, id string) (readCertificate, error) {
	var empty readCertificate
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, b.cfg.BaseURL+"/v1/"+b.cfg.Mount+"/cert/"+id, nil)
	if err != nil {
		return empty, ErrUnverified
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("X-Vault-Token", secrettext.String(b.cfg.Token))
	resp, err := b.client.Do(r)
	if err != nil {
		return empty, ErrUnverified
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return empty, ErrUnverified
	}
	body, err := secret.ReadBounded(resp.Body, maxBody)
	defer secret.Wipe(body)
	var result struct {
		Data   readCertificate   `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err != nil || !auditJSON(body, &result) || len(result.Errors) != 0 || result.Data.Certificate == "" ||
		result.Data.RevocationTime == nil || *result.Data.RevocationTime != 0 || result.Data.RevocationDate != "" {
		return empty, ErrUnverified
	}
	return result.Data, nil
}
