// SPDX-License-Identifier: BUSL-1.1
package globalsign

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secrettext"
)

// Atlas authenticates its client certificate at the transport boundary. Its
// account credentials obtain one bearer token scoped to this outbox delivery.
type atlasBackend struct{ *backend }

const atlasJSON = "application/json;charset=utf-8"

func atlasAuthorization(token secret.JSONBytes) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", secrettext.Prefixed("Bearer ", token)) }
}

func (b *atlasBackend) login(ctx context.Context) (secret.JSONBytes, error) {
	if len(b.cfg.APIKey) == 0 || len(b.cfg.APISecret) == 0 {
		return nil, errors.New("globalsign: Atlas account credentials are required")
	}
	input := struct {
		Key    secret.JSONBytes `json:"api_key"`
		Secret secret.JSONBytes `json:"api_secret"`
	}{b.cfg.APIKey, b.cfg.APISecret}
	status, _, data, err := b.exchange(ctx, http.MethodPost, b.cfg.BaseURL+"/v2/login", input, nil, atlasJSON)
	defer secret.Wipe(data)
	if err != nil {
		return nil, err
	}
	var result struct {
		Token secret.JSONBytes `json:"access_token"`
	}
	if status != http.StatusOK || json.Unmarshal(data, &result) != nil || len(result.Token) == 0 {
		secret.Wipe(result.Token)
		return nil, errors.New("globalsign: Atlas login did not return an access token")
	}
	return result.Token, nil
}

func (b *atlasBackend) Issue(ctx context.Context, req ca.IssueRequest) ([]byte, error) {
	if err := b.validateEndpoint(); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(b.cfg.BaseURL, "https://") || len(req.DNSNames) == 0 || req.TTL < 0 || (req.TTL > 0 && req.TTL < time.Second) {
		return nil, errors.New("globalsign: Atlas requires an HTTPS origin, DNS names and a lifetime of zero (account default) or at least one second")
	}
	token, err := b.login(ctx)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(token)
	auth := atlasAuthorization(token)
	now := time.Now().UTC()
	order := struct {
		PublicKey string           `json:"public_key"`
		Subject   subjectDNRequest `json:"subject_dn"`
		SAN       sanRequest       `json:"san"`
		Validity  struct {
			Start int64 `json:"not_before"`
			End   int64 `json:"not_after"`
		} `json:"validity"`
	}{
		PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req.CSR})),
		Subject:   subjectDNRequest{CommonName: req.DNSNames[0]}, SAN: sanRequest{DNSNames: req.DNSNames},
	}
	order.Validity.Start = now.Unix()
	if req.TTL > 0 {
		order.Validity.End = now.Add(req.TTL).Unix()
	}
	status, headers, data, err := b.exchange(ctx, http.MethodPost, b.certificatesURL(), order, auth, atlasJSON)
	secret.Wipe(data)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, errors.New("globalsign: Atlas did not accept the order")
	}
	serial, err := b.orderSerial(headers.Get("Location"))
	if err != nil {
		return nil, err
	}
	for i := 0; i < maxPolls; i++ {
		leaf, pending, err := b.readCertificate(ctx, auth, serial)
		if err != nil {
			return nil, err
		}
		if !pending {
			if err := leaf.checkOrder(req, order.Validity.End); err != nil {
				return nil, err
			}
			return b.publicChain(ctx, auth, leaf.Certificate, leaf.der)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(b.poll):
		}
	}
	return nil, errors.New("globalsign: accepted Atlas certificate was not available within the polling window")
}

type atlasCertificate struct {
	Certificate string `json:"certificate"`
	Status      string `json:"status"`
	Revocation  struct {
		Reason string `json:"reason"`
	} `json:"revocation_information"`
	der  []byte
	info certinfo.Info
}

func (leaf *atlasCertificate) checkOrder(req ca.IssueRequest, latestExpiry int64) error {
	if leaf.Status != "ISSUED" || leaf.info.IsCA || !time.Now().Before(leaf.info.NotAfter) ||
		(latestExpiry != 0 && leaf.info.NotAfter.Unix() > latestExpiry) {
		return errors.New("globalsign: Atlas did not return a current end-entity certificate within the requested lifetime")
	}
	if !certinfo.SameDNSNames(req.DNSNames, leaf.info.DNSNames) || len(leaf.info.IPAddresses)+len(leaf.info.EmailAddresses)+len(leaf.info.URIs)+len(leaf.info.SmtpUTF8Mailboxes) != 0 {
		return errors.New("globalsign: Atlas certificate identities differ from the requested DNS names")
	}
	matches, err := certinfo.LeafMatchesCSR(req.CSR, leaf.der)
	if err != nil || !matches {
		return errors.New("globalsign: returned certificate does not match the submitted public request")
	}
	return nil
}

// A 202 belongs to an accepted order. Only a 200 carrying the same serial
// can identify the certificate for issuance or revocation.
func (b *atlasBackend) readCertificate(ctx context.Context, auth func(*http.Request), serial string) (atlasCertificate, bool, error) {
	var leaf atlasCertificate
	status, _, body, err := b.exchange(ctx, http.MethodGet, b.certificateURL(serial), nil, auth, "")
	defer secret.Wipe(body)
	if err != nil {
		return leaf, false, err
	}
	if status == http.StatusAccepted {
		return leaf, true, nil
	}
	if status != http.StatusOK || json.Unmarshal(body, &leaf) != nil {
		return leaf, false, errors.New("globalsign: unexpected Atlas certificate response")
	}
	leaf.der, err = certinfo.LeafDER([]byte(leaf.Certificate))
	if err != nil {
		return leaf, false, err
	}
	leaf.info, err = certinfo.InspectDER(leaf.der)
	if err != nil || !strings.EqualFold(strings.TrimLeft(serial, "0"), leaf.info.SerialNumber) {
		return leaf, false, errors.New("globalsign: Atlas returned a certificate with a different serial")
	}
	return leaf, false, nil
}

// Revoke compares the account's public leaf with the retained inventory leaf
// before changing its state. Readback makes an already-completed retry safe.
func (b *atlasBackend) Revoke(ctx context.Context, req ca.RevokeRequest) error {
	reason, ok := map[int]string{0: "unspecified", 1: "keyCompromise", 3: "affiliationChanged", 4: "superseded", 5: "cessationOfOperation"}[req.ReasonCode]
	if !ok {
		return errors.New("globalsign: Atlas does not accept this revocation reason")
	}
	if err := b.validateEndpoint(); err != nil {
		return err
	}
	if !strings.HasPrefix(b.cfg.BaseURL, "https://") {
		return errors.New("globalsign: Atlas revocation requires HTTPS")
	}
	der, err := certinfo.LeafDER(req.CertificatePEM)
	if err != nil {
		return err
	}
	info, err := certinfo.InspectDER(der)
	if err != nil || !strings.EqualFold(strings.TrimLeft(req.Serial, "0"), info.SerialNumber) {
		return errors.New("globalsign: revocation requires the public certificate with the requested serial")
	}
	token, err := b.login(ctx)
	if err != nil {
		return err
	}
	defer secret.Wipe(token)
	auth := atlasAuthorization(token)
	serial := info.SerialNumber
	get := func() (atlasCertificate, error) {
		leaf, pending, err := b.readCertificate(ctx, auth, serial)
		if err != nil {
			return leaf, err
		}
		if pending || !bytes.Equal(der, leaf.der) {
			return leaf, errors.New("globalsign: Atlas has not returned the exact inventory certificate")
		}
		return leaf, nil
	}
	leaf, err := get()
	if err != nil {
		return err
	}
	if leaf.Status == "ISSUED" {
		status, _, data, err := b.exchange(ctx, http.MethodPatch, b.certificateURL(serial), map[string]string{"revocation_reason": reason}, auth, atlasJSON)
		secret.Wipe(data)
		// Another delivery can finish between the read and PATCH. On conflict
		// only the same leaf, status and reason can confirm that outcome.
		if err != nil && status != http.StatusConflict {
			return err
		}
		if status != http.StatusNoContent && status != http.StatusConflict {
			return errors.New("globalsign: Atlas did not accept revocation")
		}
		leaf, err = get()
		if err != nil {
			return err
		}
	}
	if leaf.Status != "REVOKED" || leaf.Revocation.Reason != reason {
		return errors.New("globalsign: Atlas has not confirmed this certificate and revocation reason")
	}
	return nil
}

// Only retain a serial for the configured account resource. A Location
// header never controls where the client sends its bearer token or identity.
func (b *atlasBackend) orderSerial(location string) (string, error) {
	bad := errors.New("globalsign: Atlas order Location must identify a serial on the configured certificate resource")
	base, err := url.Parse(b.certificatesURL())
	if err != nil {
		return "", bad
	}
	ref, err := base.Parse(location)
	if err != nil || ref.User != nil || ref.Scheme != base.Scheme || !strings.EqualFold(base.Host, ref.Host) || ref.RawQuery != "" || ref.ForceQuery || ref.Fragment != "" {
		return "", bad
	}
	serial, ok := strings.CutPrefix(ref.EscapedPath(), base.EscapedPath()+"/")
	if !ok || len(serial) == 0 || len(serial) > 64 || strings.Trim(serial, "0123456789abcdefABCDEF") != "" || strings.Trim(serial, "0") == "" {
		return "", bad
	}
	return serial, nil
}

func (b *atlasBackend) publicChain(ctx context.Context, auth func(*http.Request), leaf string, der []byte) ([]byte, error) {
	status, _, body, err := b.exchange(ctx, http.MethodGet, b.cfg.BaseURL+"/v2/trustchain", nil, auth, "")
	defer secret.Wipe(body)
	if err != nil {
		return nil, err
	}
	var issuers []string
	if status != http.StatusOK || json.Unmarshal(body, &issuers) != nil || len(issuers) == 0 || len(issuers) > 7 {
		return nil, errors.New("globalsign: Atlas returned an invalid issuer chain")
	}
	chain, err := assembleChain(leaf, strings.Join(issuers, "\n"))
	if err != nil {
		return nil, err
	}
	public, err := certinfo.ParsePublicPEMChain(chain, der)
	if err != nil {
		return nil, err
	}
	blocks, err := certinfo.CertificateChainDER(public)
	if err != nil {
		return nil, err
	}
	if err := crypto.VerifyCertificateChainLinks(blocks, time.Now()); err != nil {
		return nil, err
	}
	return public, nil
}
