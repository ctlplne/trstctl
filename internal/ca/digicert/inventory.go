// SPDX-License-Identifier: BUSL-1.1

package digicert

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// AccountCertificate identifies the current issued certificate of an order.
// The order ID survives reissue. Certificate ID and fingerprint identify the leaf.
type AccountCertificate struct {
	OrderID, CertificateID int
	LeafDER                []byte
	Info                   certinfo.Info
}

// ReadIssuedOrders reads issued orders using an account-bound, egress-checked
// HTTP client. It returns a complete pass or an error. A failed later page
// must never look like certificates disappeared from the account.
func ReadIssuedOrders(ctx context.Context, endpoint string, apiKey []byte, client *http.Client) ([]AccountCertificate, error) {
	base, err := url.Parse(endpoint)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		(base.Path != "" && base.Path != "/") || len(apiKey) == 0 || client == nil {
		return nil, errors.New("digicert: account inventory needs an HTTPS account endpoint, a credential and a bound HTTP client")
	}
	// Never follow a redirect carrying the CertCentral API key.
	guarded := *client
	guarded.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("digicert: redirected account inventory request")
	}
	b := backend{baseURL: strings.TrimSuffix(endpoint, "/"), client: &guarded, apiKey: apiKey}
	const maxOrders, maxPages, pageSize, maxBytes = 50000, 1000, 100, 64 << 20
	result := []AccountCertificate{}
	total, lastID, bytesRead := -1, 0, 0
	for offset, pages := 0, 0; ; pages++ {
		if pages >= maxPages {
			return nil, errors.New("digicert: account inventory exceeds 1000 pages")
		}
		query := url.Values{"filters[status]": {"issued"}, "sort": {"order_id"}, "limit": {strconv.Itoa(pageSize)}, "offset": {strconv.Itoa(offset)}}
		var page struct {
			Orders *[]serialOrder `json:"orders"`
			Page   struct {
				Offset *int `json:"offset"`
				Total  *int `json:"total"`
			} `json:"page"`
		}
		if err := b.do(ctx, http.MethodGet, b.baseURL+apiBase+"/order/certificate?"+query.Encode(), nil, &page); err != nil {
			return nil, fmt.Errorf("digicert: listing issued orders at offset %d: %w", offset, err)
		}
		if page.Orders == nil || page.Page.Offset == nil || *page.Page.Offset != offset || page.Page.Total == nil ||
			*page.Page.Total < 0 || *page.Page.Total > maxOrders || (total >= 0 && *page.Page.Total != total) {
			return nil, errors.New("digicert: incomplete or changing issued-order pages; repeat the account read")
		}
		total = *page.Page.Total
		orders := *page.Orders
		if len(orders) > pageSize || offset+len(orders) > total || (len(orders) == 0 && offset < total) {
			return nil, errors.New("digicert: issued-order page does not match its reported total")
		}
		for _, order := range orders {
			if order.ID <= lastID || order.Status != "issued" || order.Certificate.ID <= 0 {
				return nil, errors.New("digicert: issued-order list changed or an order omitted its certificate ID")
			}
			item, err := b.readOrderCertificate(ctx, order)
			if err != nil {
				return nil, fmt.Errorf("digicert: read certificate on order %d: %w", order.ID, err)
			}
			bytesRead += len(item.LeafDER)
			if bytesRead > maxBytes {
				return nil, errors.New("digicert: account inventory exceeds 64 MiB of public certificates")
			}
			result = append(result, item)
			lastID = order.ID
		}
		offset += len(orders)
		if offset == total {
			return result, nil
		}
	}
}

func (b *backend) readOrderCertificate(ctx context.Context, order serialOrder) (AccountCertificate, error) {
	raw, err := b.downloadChain(ctx, order.Certificate.ID)
	if err != nil {
		return AccountCertificate{}, err
	}
	der, err := crypto.NormalizeCertificateDER(raw)
	if err != nil {
		return AccountCertificate{}, err
	}
	info, err := certinfo.InspectDER(der)
	if err != nil {
		return AccountCertificate{}, err
	}
	if serial := order.Certificate.SerialNumber; serial != "" && normalizeSerial(serial) != normalizeSerial(info.SerialNumber) {
		return AccountCertificate{}, errors.New("certificate serial changed during download; repeat the account read")
	}
	return AccountCertificate{OrderID: order.ID, CertificateID: order.Certificate.ID, LeafDER: der, Info: info}, nil
}
