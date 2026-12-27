// SPDX-License-Identifier: BUSL-1.1

package secretsync

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretjson"
)

// A Secrets Manager destination reads its own state back. A scoped sync lists, compares and
// deletes its secrets, so a drift check finds a value that somebody changed in the account,
// and a delivery whose outcome was lost is settled by a read instead of a second write. Values
// are compared as SHA-256 digests or in constant time, and wiped: none leaves the pusher.

const (
	secretsManagerPageSize = 100
	secretsManagerMaxPages = 100
	// secretsManagerRecoveryDays is how long a deleted secret can be restored.
	secretsManagerRecoveryDays = 7
)

// secretsManagerValue is what GetSecretValue answers.
type secretsManagerValue struct {
	SecretString secretjson.StringBytes `json:"SecretString"`
	SecretBinary secretjson.Base64Bytes `json:"SecretBinary"`
}

func (v secretsManagerValue) bytes() []byte {
	if len(v.SecretBinary) != 0 {
		return v.SecretBinary
	}
	return v.SecretString
}

func (v secretsManagerValue) wipe() {
	secret.Wipe(v.SecretString)
	secret.Wipe(v.SecretBinary)
}

// ScopedKeys: Secrets Manager lists its secrets by name.
func (p *AWSSecretsManagerPusher) ScopedKeys() bool { return true }

// ReadsBack: GetSecretValue returns the value.
func (p *AWSSecretsManagerPusher) ReadsBack() bool { return true }

// ReconcilesReceiver: a lost delivery result is settled by a read.
func (p *AWSSecretsManagerPusher) ReconcilesReceiver() bool { return true }

// FlatKeys: names may hold paths.
func (p *AWSSecretsManagerPusher) FlatKeys() bool { return false }

// WorkedFromReceipts: up to 0.7.5 a scoped sync only wrote here.
func (p *AWSSecretsManagerPusher) WorkedFromReceipts() bool { return true }

// DigestOf is the digest ReadDigest returns for a secret holding value.
func (p *AWSSecretsManagerPusher) DigestOf(value []byte) string { return crypto.SHA256Hex(value) }

// read sends one read or delete action and decodes a 2xx answer into out.
func (p *AWSSecretsManagerPusher) read(ctx context.Context, action string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "secretsmanager."+action)
	p.signV4(req, body, p.now().UTC())
	return readJSON2xx(p.doer, req, out)
}

// readValue reads a secret's current value; the caller wipes it.
func (p *AWSSecretsManagerPusher) readValue(ctx context.Context, key string) (secretsManagerValue, bool, error) {
	var out secretsManagerValue
	err := p.read(ctx, "GetSecretValue", map[string]string{"SecretId": key}, &out)
	if isAWSMissingSecret(err) {
		return secretsManagerValue{}, false, nil
	}
	if err != nil {
		out.wipe()
		return secretsManagerValue{}, false, err
	}
	return out, true, nil
}

// ListKeys returns the names in the folder prefix, sorted.
func (p *AWSSecretsManagerPusher) ListKeys(ctx context.Context, prefix string, limit int) ([]string, error) {
	folder := strings.Trim(strings.TrimSpace(prefix), "/")
	if folder != "" {
		folder += "/"
	}
	var keys []string
	token := ""
	for page := 0; ; page++ {
		if page >= secretsManagerMaxPages {
			return nil, ErrScopedListLimit
		}
		request := map[string]any{"MaxResults": secretsManagerPageSize}
		if folder != "" {
			request["Filters"] = []map[string]any{{"Key": "name", "Values": []string{folder}}}
		}
		if token != "" {
			request["NextToken"] = token
		}
		var out struct {
			SecretList []struct {
				Name string `json:"Name"`
			} `json:"SecretList"`
			NextToken string `json:"NextToken"`
		}
		if err := p.read(ctx, "ListSecrets", request, &out); err != nil {
			return nil, err
		}
		for _, item := range out.SecretList {
			if strings.HasPrefix(item.Name, folder) {
				keys = append(keys, item.Name)
			}
		}
		if limit > 0 && len(keys) > limit {
			return nil, ErrScopedListLimit
		}
		if out.NextToken == "" {
			break
		}
		token = out.NextToken
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

// ReadDigest reports whether the secret exists and the SHA-256 of its value.
func (p *AWSSecretsManagerPusher) ReadDigest(ctx context.Context, key string) (bool, string, error) {
	value, found, err := p.readValue(ctx, key)
	if err != nil || !found {
		return found, "", err
	}
	defer value.wipe()
	return true, crypto.SHA256Hex(value.bytes()), nil
}

// Delete schedules the secret for deletion, with time to restore it; one already gone is not
// an error.
func (p *AWSSecretsManagerPusher) Delete(ctx context.Context, key string) error {
	err := p.read(ctx, "DeleteSecret", map[string]any{"SecretId": key, "RecoveryWindowInDays": secretsManagerRecoveryDays}, nil)
	if err != nil && !isAWSMissingSecret(err) {
		return err
	}
	return nil
}

// ReconcileOperation compares the secret with this command's value, in constant time; a
// missing secret differs.
func (p *AWSSecretsManagerPusher) ReconcileOperation(ctx context.Context, key string, value []byte) (ReceiverReconciliation, error) {
	got, found, err := p.readValue(ctx, key)
	if err != nil {
		return ReceiverStateUnknown, err
	}
	if !found {
		return ReceiverStateDiffers, nil
	}
	defer got.wipe()
	if crypto.ConstantTimeEqual(got.bytes(), value) {
		return ReceiverStateMatches, nil
	}
	return ReceiverStateDiffers, nil
}
