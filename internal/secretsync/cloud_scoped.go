// SPDX-License-Identifier: BUSL-1.1

package secretsync

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Azure Key Vault and Google Secret Manager read their own state back, as AWS Secrets
// Manager does. Both hold flat names: a scoped sync joins its destination prefix to the
// name without a slash.

const (
	cloudListPageSize = 25
	cloudListMaxPages = 400
)

var (
	gcpSecretIDPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)
	azureSecretNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,127}$`)
)

// ValidKey holds a key to a Secret Manager secret ID.
func (p *GCPSecretManagerPusher) ValidKey(key string) error {
	if !gcpSecretIDPattern.MatchString(key) {
		return errors.New("secretsync: a Secret Manager name is at most 255 characters from A-Z a-z 0-9 _ -")
	}
	return nil
}

// ValidKey holds a key to a Key Vault secret name.
func (p *AzureKeyVaultPusher) ValidKey(key string) error {
	if !azureSecretNamePattern.MatchString(key) {
		return errors.New("secretsync: a Key Vault secret name is at most 127 characters from A-Z a-z 0-9 -")
	}
	return nil
}

func (p *GCPSecretManagerPusher) ScopedKeys() bool         { return true }
func (p *GCPSecretManagerPusher) FlatKeys() bool           { return true }
func (p *GCPSecretManagerPusher) ReadsBack() bool          { return true }
func (p *GCPSecretManagerPusher) WorkedFromReceipts() bool { return true }
func (p *AzureKeyVaultPusher) ScopedKeys() bool            { return true }
func (p *AzureKeyVaultPusher) FlatKeys() bool              { return true }
func (p *AzureKeyVaultPusher) ReadsBack() bool             { return true }
func (p *AzureKeyVaultPusher) WorkedFromReceipts() bool    { return true }

// DigestOf is the digest ReadDigest returns for a secret holding value.
func (p *GCPSecretManagerPusher) DigestOf(value []byte) string { return crypto.SHA256Hex(value) }

// DigestOf is the digest ReadDigest returns for a secret holding value.
func (p *AzureKeyVaultPusher) DigestOf(value []byte) string { return crypto.SHA256Hex(value) }

func (p *GCPSecretManagerPusher) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint+path, nil)
	if err != nil {
		return err
	}
	setBearer(req, secretBufferBytes(p.token))
	return readJSON2xx(p.doer, req, out)
}

// readValue reads the latest version of a secret; the caller wipes it.
func (p *GCPSecretManagerPusher) readValue(ctx context.Context, key string) ([]byte, bool, error) {
	var out struct {
		Payload struct {
			Data secret.JSONBytes `json:"data"`
		} `json:"payload"`
	}
	err := p.get(ctx, "/v1/projects/"+pathEscape(p.project)+"/secrets/"+pathEscape(key)+"/versions/latest:access", &out)
	if statusCode(err) == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer func() { secret.Wipe(out.Payload.Data) }()
	decoded, err := decodeBase64Secret(out.Payload.Data)
	if err != nil {
		return nil, false, fmt.Errorf("secretsync: decode GCP latest secret: %w", err)
	}
	return decoded, true, nil
}

// ReadDigest reports whether the secret has a value and its SHA-256.
func (p *GCPSecretManagerPusher) ReadDigest(ctx context.Context, key string) (bool, string, error) {
	value, found, err := p.readValue(ctx, key)
	if err != nil || !found {
		return false, "", err
	}
	defer secret.Wipe(value)
	return true, crypto.SHA256Hex(value), nil
}

// ListKeys returns the project's secret names that start with prefix, sorted.
func (p *GCPSecretManagerPusher) ListKeys(ctx context.Context, prefix string, limit int) ([]string, error) {
	var keys []string
	token := ""
	for page := 0; ; page++ {
		if page >= cloudListMaxPages {
			return nil, ErrScopedListLimit
		}
		query := url.Values{"pageSize": {strconv.Itoa(cloudListPageSize)}}
		if token != "" {
			query.Set("pageToken", token)
		}
		var out struct {
			Secrets []struct {
				Name string `json:"name"`
			} `json:"secrets"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := p.get(ctx, "/v1/projects/"+pathEscape(p.project)+"/secrets?"+query.Encode(), &out); err != nil {
			return nil, err
		}
		for _, item := range out.Secrets {
			if name := item.Name[strings.LastIndexByte(item.Name, '/')+1:]; strings.HasPrefix(name, prefix) {
				keys = append(keys, name)
			}
		}
		if limit > 0 && len(keys) > limit {
			return nil, ErrScopedListLimit
		}
		if token = out.NextPageToken; token == "" {
			break
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

// Delete removes the secret and its versions; one already gone is not an error.
func (p *GCPSecretManagerPusher) Delete(ctx context.Context, key string) error {
	err := p.send(ctx, http.MethodDelete, "/v1/projects/"+pathEscape(p.project)+"/secrets/"+pathEscape(key), nil)
	if err != nil && statusCode(err) != http.StatusNotFound {
		return err
	}
	return nil
}

func (p *AzureKeyVaultPusher) call(ctx context.Context, method, address string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return err
	}
	setBearer(req, secretBufferBytes(p.token))
	return readJSON2xx(p.doer, req, out)
}

func (p *AzureKeyVaultPusher) secretURL(key string) string {
	return p.endpoint + "/secrets/" + pathEscape(key) + "?api-version=" + url.QueryEscape(p.apiVersion)
}

// readValue reads the current version of a secret; the caller wipes it. A value that
// trstctl wrote is marked as base64 by its content type; any other is what it says.
func (p *AzureKeyVaultPusher) readValue(ctx context.Context, key string) ([]byte, bool, error) {
	var out struct {
		Value       secret.JSONBytes `json:"value"`
		ContentType string           `json:"contentType"`
	}
	err := p.call(ctx, http.MethodGet, p.secretURL(key), &out)
	if statusCode(err) == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer func() { secret.Wipe(out.Value) }()
	if out.ContentType == "" || strings.HasSuffix(out.ContentType, ";base64") {
		if decoded, err := decodeBase64Secret(out.Value); err == nil {
			return decoded, true, nil
		}
	}
	return append([]byte(nil), out.Value...), true, nil
}

// ReadDigest reports whether the secret exists and the SHA-256 of its value.
func (p *AzureKeyVaultPusher) ReadDigest(ctx context.Context, key string) (bool, string, error) {
	value, found, err := p.readValue(ctx, key)
	if err != nil || !found {
		return false, "", err
	}
	defer secret.Wipe(value)
	return true, crypto.SHA256Hex(value), nil
}

// ListKeys returns the vault's secret names that start with prefix, sorted.
func (p *AzureKeyVaultPusher) ListKeys(ctx context.Context, prefix string, limit int) ([]string, error) {
	var keys []string
	next := p.endpoint + "/secrets?api-version=" + url.QueryEscape(p.apiVersion) + "&maxresults=" + strconv.Itoa(cloudListPageSize)
	for page := 0; next != ""; page++ {
		if page >= cloudListMaxPages {
			return nil, ErrScopedListLimit
		}
		var out struct {
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := p.call(ctx, http.MethodGet, next, &out); err != nil {
			return nil, err
		}
		for _, item := range out.Value {
			if name := item.ID[strings.LastIndexByte(item.ID, '/')+1:]; strings.HasPrefix(name, prefix) {
				keys = append(keys, name)
			}
		}
		if limit > 0 && len(keys) > limit {
			return nil, ErrScopedListLimit
		}
		// The token goes only where the operator said the vault is.
		if next = out.NextLink; next != "" && !strings.HasPrefix(next, p.endpoint+"/") {
			return nil, errors.New("secretsync: the vault's next page is at another address")
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

// Delete removes the secret, which Key Vault keeps recoverable; one already gone is not an
// error.
func (p *AzureKeyVaultPusher) Delete(ctx context.Context, key string) error {
	err := p.call(ctx, http.MethodDelete, p.secretURL(key), nil)
	if err != nil && statusCode(err) != http.StatusNotFound {
		return err
	}
	return nil
}
