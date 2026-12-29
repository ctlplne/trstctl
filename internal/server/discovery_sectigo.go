// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/discovery/cloudcert"
	"trstctl.com/trstctl/internal/secrettext"
)

type sectigoDiscovery struct {
	endpoint, tokenRef string
	client             *http.Client
}

func newSectigoDiscovery(ctx context.Context, p cloudCertificateProviderConfig) (*sectigoDiscovery, error) {
	endpoint := strings.TrimSuffix(strings.TrimSpace(p.Endpoint), "/")
	if endpoint == "" {
		endpoint = "https://admin.enterprise.sectigo.com"
	}
	base, err := url.Parse(endpoint)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil || base.Path != "" || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || strings.TrimSpace(p.TokenRef) == "" {
		return nil, errors.New("configure Sectigo SCM with an HTTPS account origin and a read-only Admin API token reference")
	}
	client, err := discoveryCloudHTTPClient(ctx, endpoint, p.AllowPrivateEndpoint, p.PrivateEgressCIDRs)
	if err != nil {
		return nil, err
	}
	return &sectigoDiscovery{endpoint: endpoint, tokenRef: p.TokenRef, client: client}, nil
}

func (p *sectigoDiscovery) Name() string { return "sectigo-scm" }

type sectigoAccountRow struct {
	ID          int    `json:"sslId"`
	Status      string `json:"status"`
	Fingerprint string `json:"sha256Fingerprint"`
}

// Enumerate accepts only a complete, ordered set of issued SSL identities.
// SCM identifies the record by sslId. Its downloaded fingerprint identifies
// the certificate, including a replacement returned under the same sslId.
func (p *sectigoDiscovery) Enumerate(ctx context.Context) ([]cloudcert.Found, error) {
	token, err := resolveBoundCredentialBytesRef(ctx, p.tokenRef, p.client)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(token)
	client := *p.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	const size, maxRecords, maxDER = 100, 50000, 64 << 20
	var found []cloudcert.Found
	total, lastID, derBytes := -1, 0, 0
	for page := 0; ; page++ {
		query := url.Values{"filter": {"status=Issued"}, "page": {strconv.Itoa(page)}, "size": {strconv.Itoa(size)}, "sort": {"sslId,asc"}}
		body, header, err := p.read(ctx, &client, token, "/api/ssl/v3?"+query.Encode(), "application/json")
		if err != nil {
			return nil, fmt.Errorf("list Sectigo SCM page %d: %w", page, err)
		}
		count, err := strconv.Atoi(header.Get("X-Total-Count"))
		if err != nil || count < 0 || count > maxRecords || (total >= 0 && total != count) {
			return nil, errors.New("missing, excessive or changing Sectigo SCM account total")
		}
		total = count
		var rows []sectigoAccountRow
		if err := json.Unmarshal(body, &rows); err != nil || rows == nil || len(rows) != min(size, total-len(found)) {
			return nil, errors.New("incomplete Sectigo SCM issued-certificate page")
		}
		for _, row := range rows {
			if row.ID <= lastID || row.Status != "Issued" {
				return nil, errors.New("issued-certificate list in Sectigo SCM changed during the read")
			}
			id := strconv.Itoa(row.ID)
			path := "/api/ssl/v3/collect/" + id
			leaf, _, err := p.read(ctx, &client, token, path+"?format=pemco", "application/octet-stream")
			if err != nil {
				return nil, fmt.Errorf("collect Sectigo SCM certificate %d: %w", row.ID, err)
			}
			der, err := certinfo.LeafDER(leaf)
			if err != nil {
				return nil, err
			}
			info, err := certinfo.InspectDER(der)
			if err != nil || !strings.EqualFold(info.SHA256Fingerprint, strings.ReplaceAll(row.Fingerprint, ":", "")) {
				return nil, errors.New("downloaded certificate differs from the Sectigo SCM account fingerprint")
			}
			derBytes += len(der)
			if derBytes > maxDER {
				return nil, errors.New("account exceeds 64 MiB of public Sectigo SCM certificates")
			}
			found = append(found, cloudcert.Found{Provider: p.Name(), ResourceID: p.endpoint + path, Location: p.endpoint, ProviderCertificateID: id, Cert: info, Raw: der})
			lastID = row.ID
		}
		if len(found) == total {
			return found, nil
		}
	}
}

func (p *sectigoDiscovery) read(ctx context.Context, client *http.Client, token []byte, path, accept string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint+path, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", token))
	req.Header.Set("Accept", accept)
	resp, err := client.Do(req) // #nosec G704 -- the source's saved endpoint, through the egress-guarded client (CWE-918)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("account returned HTTP %d", resp.StatusCode)
	}
	body, err := secret.ReadBounded(resp.Body, 2<<20)
	return body, resp.Header, err
}
