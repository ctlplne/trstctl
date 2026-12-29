// SPDX-License-Identifier: BUSL-1.1

package f5

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var _ connector.ApplianceKeyGenerator = (*Connector)(nil)

// GenerateApplianceKey asks the BIG-IP to generate an ECDSA P-256 key into
// the crypto object <object>.key together with a CSR named <object>, and
// returns the CSR (A122). A CSR the BIG-IP already holds for this object is
// returned as it is, so a reclaimed job continues with the key its earlier
// attempt made. The key is never read back.
func (c *Connector) GenerateApplianceKey(ctx context.Context, sb connector.Sandbox, req connector.ApplianceKeyRequest) (connector.ApplianceKey, error) {
	object := strings.TrimSpace(req.ObjectName)
	if object == "" {
		return connector.ApplianceKey{}, errors.New("f5: an appliance key needs an object name")
	}
	if strings.TrimSpace(req.CommonName) == "" && len(req.DNSNames) == 0 && len(req.IPAddresses) == 0 {
		return connector.ApplianceKey{}, errors.New("f5: an appliance key request names nothing to certify")
	}
	before, err := c.readProfile(ctx, sb, c.profile)
	if err != nil {
		return connector.ApplianceKey{}, err
	}
	if err := before.checkSiblingObjects("", object+".key"); err != nil {
		return connector.ApplianceKey{}, err
	}
	// The key made here is a software key.
	if err := c.refuseKeyChange(ctx, sb, before, req.SoftwareKeyAllowed); err != nil {
		return connector.ApplianceKey{}, err
	}
	found, err := c.hasCSR(ctx, sb, object)
	if err != nil {
		return connector.ApplianceKey{}, fmt.Errorf("f5: read CSR %q: %w", object, err)
	}
	if found {
		// An earlier attempt's request is signed once, so it is used again.
		if csrPEM, err := c.downloadCSR(ctx, sb, object); err == nil {
			return connector.ApplianceKey{ObjectName: object, CSRPEM: csrPEM}, nil
		}
		// Its file is gone, so the request is made again from the same key.
		if _, err := c.deleteObject(ctx, sb, "/mgmt/tm/sys/crypto/csr/"+url.PathEscape(object)); err != nil {
			return connector.ApplianceKey{}, fmt.Errorf("f5: remove the CSR %q: %w", object, err)
		}
	}
	status, err := c.callStatus(ctx, sb, http.MethodPost, "/mgmt/tm/sys/crypto/key", map[string]any{
		"name": object + ".key", "keyType": "ec-private", "curveName": "prime256v1",
		"commonName": strings.TrimSpace(req.CommonName), "subjectAlternativeName": f5SubjectAltName(req),
	})
	// 409: an earlier attempt's key.
	if err != nil && status != http.StatusConflict {
		return connector.ApplianceKey{}, fmt.Errorf("f5: generate key %q: %w", object, err)
	}
	commonName := strings.TrimSpace(req.CommonName)
	if commonName == "" {
		commonName = firstName(req)
	}
	if err := c.callJSON(ctx, sb, http.MethodPost, "/mgmt/tm/sys/crypto/csr", map[string]any{
		"name": object, "commonName": commonName, "key": object + ".key",
		"subjectAlternativeName": f5SubjectAltName(req),
	}); err != nil {
		return connector.ApplianceKey{}, fmt.Errorf("f5: make the CSR %q: %w", object, err)
	}
	csrPEM, err := c.downloadCSR(ctx, sb, object)
	if err != nil {
		return connector.ApplianceKey{}, fmt.Errorf("f5: download the CSR %q: %w", object, err)
	}
	return connector.ApplianceKey{ObjectName: object, CSRPEM: csrPEM}, nil
}

func firstName(req connector.ApplianceKeyRequest) string {
	for _, name := range append(append([]string(nil), req.DNSNames...), req.IPAddresses...) {
		if name = strings.TrimSpace(name); name != "" {
			return name
		}
	}
	return ""
}

// InstallWithApplianceKey uploads and installs the signed certificate under
// its fingerprint-derived object name, as Deploy does, and binds the Client SSL
// profile to it and to the key the BIG-IP generated. No key is uploaded.
func (c *Connector) InstallWithApplianceKey(ctx context.Context, sb connector.Sandbox, dep connector.Deployment, key connector.ApplianceKey) (err error) {
	object := strings.TrimSpace(key.ObjectName)
	if object == "" {
		return errors.New("f5: an appliance-key install needs the key's object name")
	}
	if len(dep.KeyPEM) != 0 {
		return errors.New("f5: an appliance-key install must not carry a private key")
	}
	if len(dep.CertPEM) == 0 {
		return errors.New("f5: an appliance-key install needs a certificate")
	}
	base := connector.DeployedObjectName(c.name, dep.Fingerprint)
	certName := base + ".crt"
	leaf, issuers := connector.SplitChain(dep.CertPEM)
	chainName := ""
	if issuers != nil {
		chainName = base + chainSuffix
	}
	before, err := c.readProfile(ctx, sb, c.profile)
	if err != nil {
		return err
	}
	if err := before.checkSiblingObjects(certName, object+".key"); err != nil {
		return err
	}
	if err := c.refuseKeyChange(ctx, sb, before, dep.SoftwareKeyAllowed); err != nil {
		return err
	}
	var uploaded []string
	defer func() { err = errors.Join(err, c.removeUploads(ctx, sb, uploaded)) }()
	for _, file := range []struct {
		name string
		data []byte
	}{{certName, leaf}, {chainName, issuers}} {
		if file.name == "" {
			continue
		}
		uploaded = append(uploaded, file.name)
		if err := c.upload(ctx, sb, file.name, file.data); err != nil {
			return fmt.Errorf("f5: upload %q: %w", file.name, err)
		}
		if err := c.install(ctx, sb, "cert", file.name); err != nil {
			return fmt.Errorf("f5: install %q: %w", file.name, err)
		}
	}
	if err := c.bindProfile(ctx, sb, &before, dep.SoftwareKeyAllowed, base, certName, object+".key", chainName); err != nil {
		return fmt.Errorf("f5: bind to profile %q with the appliance key: %w", c.profile, err)
	}
	return nil
}

// hasCSR reports whether the BIG-IP holds a CSR object of that name.
func (c *Connector) hasCSR(ctx context.Context, sb connector.Sandbox, name string) (bool, error) {
	err := c.mustExist(ctx, sb, "/mgmt/tm/sys/crypto/csr/"+url.PathEscape(name))
	if errors.Is(err, connector.ErrNoPredecessorInstalled) {
		return false, nil
	}
	return err == nil, err
}

// The text of a CSR is in no answer of the iControl REST API. F5's own module
// for this (bigip_ssl_csr in F5Networks/f5-ansible) moves the CSR's file into
// the bulk download folder and downloads it, and so does this. The file is
// moved back, so that a later attempt finds the same request.
const (
	csrDir       = "/config/ssl/ssl.csr/"
	bulkDir      = "/var/config/rest/bulk/"
	maxCSR       = 64 << 10
	bulkDownload = "/mgmt/shared/file-transfer/bulk/"
)

func (c *Connector) downloadCSR(ctx context.Context, sb connector.Sandbox, name string) (csr []byte, err error) {
	if !plainFileName.MatchString(name) {
		return nil, fmt.Errorf("f5: invalid CSR name")
	}
	// An attempt that stopped half way left the file in the download folder.
	moved := c.unixRun(ctx, sb, "unix-mv", csrDir+name+" "+bulkDir+name)
	defer func() {
		if moved == nil {
			err = errors.Join(err, c.unixRun(context.WithoutCancel(ctx), sb, "unix-mv", bulkDir+name+" "+csrDir+name))
		}
	}()
	data, err := c.download(ctx, sb, bulkDownload+name)
	if err != nil {
		return nil, errors.Join(err, moved)
	}
	if block, _ := pem.Decode(data); block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("the downloaded file holds no certificate request")
	}
	return data, nil
}

// download reads one small file of the bulk folder.
func (c *Connector) download(ctx context.Context, sb connector.Sandbox, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Range", fmt.Sprintf("0-%d/0", maxCSR-1))
	req.Header.Set("Authorization", c.basicAuth())
	resp, err := sb.Request(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		return nil, fmt.Errorf("status %d (response body redacted)", resp.StatusCode)
	}
	return secret.ReadBounded(resp.Body, maxCSR)
}

// callStatus is callJSON that also reports the HTTP status of a refusal.
func (c *Connector) callStatus(ctx context.Context, sb connector.Sandbox, method, path string, payload any) (int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("encode request: %w", err)
	}
	defer secret.Wipe(body)
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", c.basicAuth())
	resp, err := sb.Request(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_ = secret.DrainBounded(resp.Body, 1<<20)
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("status %d (response body redacted)", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// f5SubjectAltName renders the request's names in tmsh's
// subject-alternative-name form.
func f5SubjectAltName(req connector.ApplianceKeyRequest) string {
	parts := make([]string, 0, max(len(req.DNSNames), len(req.IPAddresses)))
	for _, name := range req.DNSNames {
		if name = strings.TrimSpace(name); name != "" {
			parts = append(parts, "DNS:"+name)
		}
	}
	for _, ip := range req.IPAddresses {
		if ip = strings.TrimSpace(ip); ip != "" {
			parts = append(parts, "IP Address:"+ip)
		}
	}
	return strings.Join(parts, ", ")
}
