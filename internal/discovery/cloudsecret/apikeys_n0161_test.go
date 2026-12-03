// SPDX-License-Identifier: BUSL-1.1

package cloudsecret

import (
	"strings"
	"testing"
)

// TestN0161PrivateKeyMaskIgnoresBodyOnHeaderLine pins that a PEM whose body
// starts on the BEGIN line never leaks key bytes into the masked text.
func TestN0161PrivateKeyMaskIgnoresBodyOnHeaderLine(t *testing.T) {
	body := "MC4CAQAwBQYDK2VwBCIEIN0161fixturefixturefixturefixture12"
	pem := "-----BEGIN " + "PRIVATE KEY-----" + body + "\n-----END " + "PRIVATE KEY-----"
	found, err := InspectSecret("aws-secrets-manager", Secret{Name: "app/prod", ResourceID: "arn:n0161", Location: "us-east-1",
		Provenance: "aws-sm://us-east-1/app/prod", Value: []byte(`{"k":"` + strings.ReplaceAll(pem, "\n", `\n`) + `"}`),
		Metadata: map[string]string{"secret_name": "app/prod"}})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := credentialsByRule(found)["private_key_pem"]
	if !ok {
		t.Fatal("private key not found")
	}
	if strings.Contains(c.Masked, "N0161") || strings.Contains(c.Masked, "MC4C") {
		t.Fatalf("masked text carries key bytes: %q", c.Masked)
	}
	if c.Masked != "-----BEGIN PRIVATE KEY-----" {
		t.Fatalf("masked = %q", c.Masked)
	}
}
