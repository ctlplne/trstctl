// SPDX-License-Identifier: BUSL-1.1

// Package vaultkv enumerates certificate material stored in HashiCorp Vault KV v2.
// It uses read-only LIST and GET requests, keeps returned secret payloads in
// byte-backed JSON fields, wipes them after inspection, and emits only
// cloudsecret metadata findings.
package vaultkv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/discovery/cloudcert"
	"trstctl.com/trstctl/internal/discovery/cloudsecret"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/secretjson"
)

// Config configures HashiCorp Vault KV v2 discovery.
type Config struct {
	VaultURL   string
	Mount      string
	PathPrefix string
	Token      cloudcert.TokenProvider
	TagKey     string
	TagValue   string
	NamePrefix string
	// InspectContent is the explicit opt-in to the value-returning data path.
	InspectContent bool
	// GenericHighEntropy adds the opt-in generic high-entropy rule to
	// content inspection (A172-L4); it has no effect without
	// InspectContent.
	GenericHighEntropy bool
	HTTPClient         *http.Client
	Retry              cloudcert.RetryPolicy
}

// Enumerator is a read-only Vault KV v2 certificate-secret source.
type Enumerator struct {
	cfg  Config
	host string
}

// New builds a Vault KV v2 enumerator.
func New(cfg Config) (*Enumerator, error) {
	if cfg.VaultURL == "" {
		return nil, fmt.Errorf("vaultkv: vault URL required")
	}
	if cfg.Token == nil {
		return nil, fmt.Errorf("vaultkv: token provider required")
	}
	u, err := url.Parse(cfg.VaultURL)
	if err != nil {
		return nil, fmt.Errorf("vaultkv: bad vault URL: %w", err)
	}
	if cfg.Mount == "" {
		cfg.Mount = "secret"
	}
	cfg.VaultURL = strings.TrimRight(cfg.VaultURL, "/")
	cfg.Mount = cleanVaultPath(cfg.Mount)
	cfg.PathPrefix = cleanVaultPath(cfg.PathPrefix)
	cfg.NamePrefix = cleanVaultPath(cfg.NamePrefix)
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = netsec.SafeClient(30 * time.Second)
	}
	if cfg.Retry.Max == 0 && cfg.Retry.Base == 0 {
		cfg.Retry = cloudcert.DefaultRetry()
	}
	return &Enumerator{cfg: cfg, host: u.Host}, nil
}

// Name identifies the provider.
func (e *Enumerator) Name() string { return "hashicorp-vault" }

// Enumerate recursively inventories KV v2 metadata. It reads the value-bearing
// data path only when InspectContent was explicitly enabled.
func (e *Enumerator) Enumerate(ctx context.Context) ([]cloudsecret.Found, error) {
	budget := &listBudget{}
	paths, err := e.listRecursive(ctx, e.cfg.PathPrefix, 0, budget)
	if err != nil {
		return nil, err
	}
	var out []cloudsecret.Found
	for _, path := range paths {
		if e.cfg.NamePrefix != "" && !strings.HasPrefix(path, e.cfg.NamePrefix) {
			continue
		}
		metadata, err := e.readMetadata(ctx, path)
		if err != nil {
			return nil, err
		}
		if e.cfg.TagKey != "" && metadata.Custom[e.cfg.TagKey] != e.cfg.TagValue {
			continue
		}
		resource := "vault://" + e.host + "/" + joinVaultPath(e.cfg.Mount, path)
		out = append(out, cloudsecret.MetadataFound(e.Name(), resource, path, e.host, resource, map[string]string{
			"secret_name": path, "resource_id": resource, "vault": e.host, "mount": e.cfg.Mount,
			"current_version": strconv.Itoa(metadata.CurrentVersion), "oldest_version": strconv.Itoa(metadata.OldestVersion),
			"updated_at": metadata.UpdatedAt, "custom_metadata_count": strconv.Itoa(len(metadata.Custom)),
			"content_inspected": "false",
		}))
		if !e.cfg.InspectContent {
			continue
		}
		found, err := e.inspectSecret(ctx, path)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}

type secretMetadata struct {
	CurrentVersion int
	OldestVersion  int
	UpdatedAt      string
	Custom         map[string]string
}

func (e *Enumerator) readMetadata(ctx context.Context, path string) (secretMetadata, error) {
	raw, err := e.do(ctx, http.MethodGet, e.endpoint("metadata", path))
	if err != nil {
		return secretMetadata{}, err
	}
	var resp struct {
		Data struct {
			CurrentVersion int               `json:"current_version"`
			OldestVersion  int               `json:"oldest_version"`
			UpdatedTime    string            `json:"updated_time"`
			CustomMetadata map[string]string `json:"custom_metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return secretMetadata{}, fmt.Errorf("vaultkv: parse metadata: %w", err)
	}
	return secretMetadata{
		CurrentVersion: resp.Data.CurrentVersion, OldestVersion: resp.Data.OldestVersion,
		UpdatedAt: resp.Data.UpdatedTime, Custom: resp.Data.CustomMetadata,
	}, nil
}

// listBudget bounds one recursive listing (N0163): the server chooses how deep
// and how wide its key tree is.
type listBudget struct {
	lists, keys int
	visited     map[string]struct{}
}

const (
	maxVaultListDepth = 32
	maxVaultLists     = 5000
	maxVaultKeys      = 50000
)

func (e *Enumerator) listRecursive(ctx context.Context, prefix string, depth int, budget *listBudget) ([]string, error) {
	if depth > maxVaultListDepth {
		return nil, fmt.Errorf("vaultkv: the key tree is deeper than %d levels; narrow the path prefix", maxVaultListDepth)
	}
	if budget.visited == nil {
		budget.visited = map[string]struct{}{}
	}
	if _, seen := budget.visited[prefix]; seen {
		return nil, fmt.Errorf("vaultkv: the key tree lists a path twice; narrow the path prefix")
	}
	budget.visited[prefix] = struct{}{}
	if budget.lists++; budget.lists > maxVaultLists {
		return nil, fmt.Errorf("vaultkv: the key tree needs more than %d list calls; narrow the path prefix", maxVaultLists)
	}
	keys, err := e.listKeys(ctx, prefix)
	if err != nil {
		return nil, err
	}
	if budget.keys += len(keys); budget.keys > maxVaultKeys {
		return nil, fmt.Errorf("vaultkv: the key tree holds more than %d keys; narrow the path prefix", maxVaultKeys)
	}
	var out []string
	for _, key := range keys {
		if strings.HasSuffix(key, "/") {
			childPrefix := joinVaultPath(prefix, strings.TrimSuffix(key, "/"))
			child, err := e.listRecursive(ctx, childPrefix, depth+1, budget)
			if err != nil {
				return nil, err
			}
			out = append(out, child...)
			continue
		}
		out = append(out, joinVaultPath(prefix, key))
	}
	return out, nil
}

func (e *Enumerator) listKeys(ctx context.Context, prefix string) ([]string, error) {
	raw, err := e.do(ctx, "LIST", e.endpoint("metadata", prefix))
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("vaultkv: parse list: %w", err)
	}
	return resp.Data.Keys, nil
}

func (e *Enumerator) inspectSecret(ctx context.Context, path string) ([]cloudsecret.Found, error) {
	value, fields, customMeta, err := e.readSecret(ctx, path)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(value)
	defer func() {
		for _, f := range fields {
			secret.Wipe(f.Value)
		}
	}()
	if e.cfg.TagKey != "" && customMeta[e.cfg.TagKey] != e.cfg.TagValue {
		return nil, nil
	}
	resource := "vault://" + e.host + "/" + joinVaultPath(e.cfg.Mount, path)
	found, err := cloudsecret.InspectSecret(e.Name(), cloudsecret.Secret{
		GenericHighEntropy: e.cfg.GenericHighEntropy,
		Name:               path,
		ResourceID:         resource,
		Location:           e.host,
		Provenance:         resource,
		Value:              value,
		Fields:             fields,
		Metadata: map[string]string{
			"secret_name":       path,
			"resource_id":       resource,
			"vault":             e.host,
			"mount":             e.cfg.Mount,
			"content_inspected": "true",
		},
	})
	return found, err
}

// readSecret returns the secret's fields joined for certificate inspection,
// the same fields by name for credential inspection (A172), and its custom
// metadata. Every returned byte slice is the caller's to wipe.
func (e *Enumerator) readSecret(ctx context.Context, path string) ([]byte, []cloudsecret.SecretField, map[string]string, error) {
	raw, err := e.do(ctx, http.MethodGet, e.endpoint("data", path))
	if err != nil {
		return nil, nil, nil, err
	}
	var resp struct {
		Data struct {
			Data     map[string]secretjson.StringBytes `json:"data"`
			Metadata struct {
				CustomMetadata map[string]string `json:"custom_metadata"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, nil, nil, fmt.Errorf("vaultkv: parse read: %w", err)
	}
	defer wipeSecretMap(resp.Data.Data)
	return concatenateSecretFields(resp.Data.Data), secretFields(resp.Data.Data), resp.Data.Metadata.CustomMetadata, nil
}

func (e *Enumerator) do(ctx context.Context, method, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, err
	}
	tok, err := e.cfg.Token.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("vaultkv: token: %w", err)
	}
	if tok != "" {
		req.Header.Set("X-Vault-Token", tok)
	}
	return cloudcert.Fetch(ctx, e.cfg.HTTPClient, req, nil, e.cfg.Retry)
}

func (e *Enumerator) endpoint(kind, path string) string {
	parts := []string{"v1", e.cfg.Mount, kind}
	if path != "" {
		parts = append(parts, strings.Split(cleanVaultPath(path), "/")...)
	}
	escaped := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			escaped = append(escaped, url.PathEscape(part))
		}
	}
	return e.cfg.VaultURL + "/" + strings.Join(escaped, "/")
}

func concatenateSecretFields(fields map[string]secretjson.StringBytes) []byte {
	keys := make([]string, 0, len(fields))
	size := 0
	for key, value := range fields {
		keys = append(keys, key)
		size += len(value) + 1
	}
	sort.Strings(keys)
	// One exact-size buffer: no growth copies are left behind unwiped.
	out := make([]byte, 0, size)
	for _, key := range keys {
		value := fields[key]
		if len(value) == 0 {
			continue
		}
		if len(out) > 0 {
			out = append(out, '\n')
		}
		out = append(out, value...)
	}
	return out
}

// secretFields copies each non-empty field by name, sorted.
func secretFields(fields map[string]secretjson.StringBytes) []cloudsecret.SecretField {
	out := make([]cloudsecret.SecretField, 0, len(fields))
	for key, value := range fields {
		if len(value) == 0 {
			continue
		}
		out = append(out, cloudsecret.SecretField{Name: key, Value: append([]byte(nil), value...)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func wipeSecretMap(fields map[string]secretjson.StringBytes) {
	for key, value := range fields {
		secret.Wipe(value)
		delete(fields, key)
	}
}

func cleanVaultPath(path string) string {
	return strings.Trim(strings.TrimSpace(path), "/")
}

func joinVaultPath(parts ...string) string {
	cleaned := make([]string, 0, len(parts))
	for _, part := range parts {
		if p := cleanVaultPath(part); p != "" {
			cleaned = append(cleaned, p)
		}
	}
	return strings.Join(cleaned, "/")
}
