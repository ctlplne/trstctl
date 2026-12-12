// SPDX-License-Identifier: BUSL-1.1

package entrust

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

type gatewayV1 struct{ *backend }

type gatewayCertificate struct {
	Data       []byte `json:"certificateData"`
	Serial     string `json:"serialNumber"`
	Status     string `json:"status"`
	Revocation struct {
		Reason string `json:"reason"`
	} `json:"revocationInfo"`
}

type gatewayEnrollment struct {
	Status string               `json:"status"`
	Serial string               `json:"serialNumber"`
	Body   []byte               `json:"body"`
	Chain  []gatewayCertificate `json:"chain"`
}

func (g *gatewayV1) authorityURL() (string, error) {
	if err := g.validateEndpoint(); err != nil {
		return "", err
	}
	if !strings.HasPrefix(g.cfg.BaseURL, "https://") || !gatewayPathID(g.cfg.CAID) {
		return "", errors.New("entrust: native gateway requires HTTPS and a CA identifier")
	}
	return g.cfg.BaseURL + "/v1/certificate-authorities/" + url.PathEscape(g.cfg.CAID), nil
}

func gatewayPathID(id string) bool {
	return id != "" && len(id) <= 512 && id != "." && id != ".." && !strings.ContainsAny(id, "/\\?#%\r\n")
}

func (g *gatewayV1) Issue(ctx context.Context, req ca.IssueRequest) ([]byte, error) {
	authority, err := g.authorityURL()
	if err != nil {
		return nil, err
	}
	if g.cfg.ProfileID == "" || len(req.DNSNames) == 0 || req.TTL < 0 || (req.TTL > 0 && req.TTL < time.Second) {
		return nil, errors.New("entrust: native enrollment requires a profile, DNS names and a supported lifetime")
	}
	input := struct {
		Profile   string            `json:"profileId"`
		CSR       []byte            `json:"csr"`
		Format    map[string]string `json:"requiredFormat"`
		IncludeCA bool              `json:"includeCa"`
		Subjects  []san             `json:"subjectVariables"`
		SANs      []san             `json:"subjectAltNames"`
		Details   map[string]string `json:"optionalCertificateRequestDetails,omitempty"`
	}{Profile: g.cfg.ProfileID, CSR: req.CSR, Format: map[string]string{"format": "X509"}, IncludeCA: true, Subjects: []san{{Type: "cn", Value: req.DNSNames[0]}}}
	for _, name := range req.DNSNames {
		input.SANs = append(input.SANs, san{Type: "dNSName", Value: name})
	}
	var end time.Time
	if req.TTL > 0 {
		start := time.Now().UTC().Truncate(time.Second)
		end = start.Add(req.TTL).Truncate(time.Second)
		input.Details = map[string]string{"validityPeriod": start.Format(time.RFC3339) + "/" + end.Format(time.RFC3339)}
	}
	var response struct {
		Enrollment gatewayEnrollment `json:"enrollment"`
	}
	path := authority + "/enrollments"
	if err := g.doJSON(ctx, http.MethodPost, path, input, &response); err != nil {
		return nil, err
	}
	// Gateway v1.8 documents synchronous issuance. Its enrollment lookup is
	// reserved for a future release, so a pending result requires reconciliation.
	if response.Enrollment.Status == "PENDING" {
		return nil, errors.New("entrust: enrollment is pending at the CA; reconcile it there before submitting another request")
	}
	if response.Enrollment.Status != "ACCEPTED" {
		return nil, errors.New("entrust: gateway did not accept the enrollment")
	}
	return response.Enrollment.publicChain(req, end)
}

func (e gatewayEnrollment) publicChain(req ca.IssueRequest, end time.Time) ([]byte, error) {
	info, err := certinfo.InspectDER(e.Body)
	now := time.Now()
	if err != nil || info.IsCA || !strings.EqualFold(strings.TrimLeft(e.Serial, "0"), info.SerialNumber) || !now.Before(info.NotAfter) || (!end.IsZero() && info.NotAfter.After(end)) {
		return nil, errors.New("entrust: response does not identify a current leaf within the requested lifetime")
	}
	matches, err := certinfo.LeafMatchesCSR(req.CSR, e.Body)
	if err != nil || !matches || !certinfo.SameDNSNames(req.DNSNames, info.DNSNames) || len(info.IPAddresses)+len(info.EmailAddresses)+len(info.URIs)+len(info.SmtpUTF8Mailboxes) != 0 {
		return nil, errors.New("entrust: certificate public key or names differ from the enrollment")
	}
	if len(e.Chain) == 0 || len(e.Chain) > 7 {
		return nil, errors.New("entrust: gateway did not return the requested issuer chain")
	}
	blocks := [][]byte{e.Body}
	for _, issuer := range e.Chain {
		blocks = append(blocks, issuer.Data)
	}
	if err := crypto.VerifyCertificateChainLinks(blocks, now); err != nil {
		return nil, err
	}
	var public bytes.Buffer
	for _, der := range blocks {
		if err := pem.Encode(&public, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, err
		}
	}
	return public.Bytes(), nil
}

// Revoke confirms the certificate on the configured authority before submitting
// the action. A retry can finish from the authority's prior confirmed action.
func (g *gatewayV1) Revoke(ctx context.Context, req ca.RevokeRequest) error {
	reason, ok := map[int]string{0: "unspecified", 1: "keyCompromise", 2: "caCompromise", 3: "affiliationChanged", 4: "superseded", 5: "cessationOfOperation", 9: "privilegeWithdrawn", 10: "aaCompromise"}[req.ReasonCode]
	if !ok {
		return errors.New("entrust: reason is unsupported for permanent revocation")
	}
	authority, err := g.authorityURL()
	if err != nil {
		return err
	}
	der, err := certinfo.LeafDER(req.CertificatePEM)
	if err != nil {
		return err
	}
	info, err := certinfo.InspectDER(der)
	if err != nil || !strings.EqualFold(strings.TrimLeft(req.Serial, "0"), info.SerialNumber) {
		return errors.New("entrust: revocation requires the retained certificate and its serial")
	}
	path := authority + "/certificates/" + info.SerialNumber
	read := func() (gatewayCertificate, error) {
		var out struct {
			Certificate gatewayCertificate `json:"certificate"`
		}
		if err := g.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
			return gatewayCertificate{}, err
		}
		c := out.Certificate
		if !bytes.Equal(der, c.Data) || !strings.EqualFold(strings.TrimLeft(c.Serial, "0"), info.SerialNumber) {
			return gatewayCertificate{}, errors.New("entrust: CA record does not match the selected public certificate")
		}
		return c, nil
	}
	current, err := read()
	if err != nil {
		return err
	}
	if current.Status == "normal" || current.Status == "held" {
		action := map[string]any{"action": map[string]any{"type": "RevokeAction", "reason": reason, "succeedIfAlreadyInRequestedState": true}}
		if err := g.doJSON(ctx, http.MethodPost, path+"/actions", action, nil); err != nil {
			return err
		}
		current, err = read()
		if err != nil {
			return err
		}
	}
	if current.Status != "revoked" || current.Revocation.Reason != reason {
		return errors.New("entrust: CA has not confirmed the selected certificate and revocation reason")
	}
	return nil
}
