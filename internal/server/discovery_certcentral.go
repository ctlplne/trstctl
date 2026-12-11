// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/discovery/cloudcert"
)

type certCentralDiscovery struct {
	endpoint      string
	credentialRef string
	client        *http.Client
}

func newCertCentralDiscovery(ctx context.Context, p cloudCertificateProviderConfig) (*certCentralDiscovery, error) {
	endpoint := strings.TrimSuffix(strings.TrimSpace(p.Endpoint), "/")
	if endpoint == "" {
		endpoint = "https://www.digicert.com"
	}
	if strings.TrimSpace(p.TokenRef) == "" {
		return nil, errors.New("DigiCert CertCentral requires a token_ref for the account's read-only API key")
	}
	client, err := discoveryCloudHTTPClient(ctx, endpoint, p.AllowPrivateEndpoint, p.PrivateEgressCIDRs)
	if err != nil {
		return nil, err
	}
	return &certCentralDiscovery{endpoint: endpoint, credentialRef: p.TokenRef, client: client}, nil
}

func (p *certCentralDiscovery) Name() string { return "digicert-certcentral" }

func (p *certCentralDiscovery) Enumerate(ctx context.Context) ([]cloudcert.Found, error) {
	key, err := resolveBoundCredentialBytesRef(ctx, p.credentialRef, p.client)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(key)
	certificates, err := digicert.ReadIssuedOrders(ctx, p.endpoint, key, p.client)
	if err != nil {
		return nil, err
	}
	out := make([]cloudcert.Found, 0, len(certificates))
	for _, item := range certificates {
		order := p.endpoint + "/services/v2/order/certificate/" + strconv.Itoa(item.OrderID)
		out = append(out, cloudcert.Found{Provider: p.Name(), ResourceID: order, Location: p.endpoint,
			ProviderCertificateID: strconv.Itoa(item.CertificateID), Cert: item.Info, Raw: item.LeafDER})
	}
	return out, nil
}
