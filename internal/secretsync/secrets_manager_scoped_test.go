// SPDX-License-Identifier: BUSL-1.1

package secretsync

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// A value changed in the account reads back as different; a text is written as a text, and a
// secret that holds bytes keeps holding bytes.
func TestSecretsManagerReadsBackAndKeepsTheKindOfASecret(t *testing.T) {
	stored := map[string]string{"SecretBinary": "b2xk"} // "old"
	doer := &scriptedHTTPDoer{t: t}
	doer.handler = func(req *http.Request, body []byte) (int, string) {
		switch req.Header.Get("X-Amz-Target") {
		case "secretsmanager.GetSecretValue":
			out, _ := json.Marshal(stored)
			return http.StatusOK, string(out)
		case "secretsmanager.PutSecretValue":
			var in map[string]string
			if err := json.Unmarshal(body, &in); err != nil {
				t.Fatal(err)
			}
			delete(in, "SecretId")
			delete(in, "ClientRequestToken")
			stored = in
			return http.StatusOK, `{}`
		case "secretsmanager.ListSecrets":
			return http.StatusOK, `{"SecretList":[{"Name":"app/db"},{"Name":"application/other"}]}`
		}
		return http.StatusBadRequest, `{"__type":"UnknownOperationException"}`
	}
	pusher, err := NewAWSSecretsManagerPusher(AWSSecretsManagerConfig{Endpoint: "https://secretsmanager.test", HTTPClient: doer,
		Region: "us-east-1", AccessKeyID: "AKID", SecretAccessKey: []byte("secret-key")})
	if err != nil {
		t.Fatal(err)
	}
	defer pusher.Close()
	ctx := context.Background()
	scoped, ok := NewTarget("aws", pusher).Scoped()
	if !ok || !ScopedReadsBack(scoped) {
		t.Fatal("the target can't be read back")
	}
	if keys, err := scoped.ListKeys(ctx, "app", 10); err != nil || len(keys) != 1 || keys[0] != "app/db" {
		t.Fatalf("keys = %v %v", keys, err)
	}
	if err := pusher.Push(ctx, "app/db", []byte("new")); err != nil || stored["SecretBinary"] != "bmV3" || stored["SecretString"] != "" {
		t.Fatalf("a binary secret changed its kind: %v %v", stored, err)
	}
	stored = map[string]string{"SecretString": "old"}
	if err := pusher.Push(ctx, "app/db", []byte("new")); err != nil || stored["SecretString"] != "new" || stored["SecretBinary"] != "" {
		t.Fatalf("a text secret: %v %v", stored, err)
	}
	stored = map[string]string{"SecretString": "changed by hand"}
	exists, digest, err := scoped.ReadDigest(ctx, "app/db")
	if err != nil || !exists || digest == ScopedDigestOf(scoped, []byte("new")) {
		t.Fatalf("the change is not seen: %t %v", exists, err)
	}
}
