// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// C-07: an in-place aws-acm target re-imports into the certificate its name
// names, so a name that is not an ACM certificate ARN is refused when the
// target is saved, with the two ways forward. A listener target imports new
// certificates and may have any name.
func TestACMTargetWithoutListenerMustBeNamedByItsCertificateARN(t *testing.T) {
	body := func(name string, config map[string]any) json.RawMessage {
		raw, err := json.Marshal(map[string]any{"name": name, "connector": "aws-acm", "config": config})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// #nosec G101 -- a test key id and a secret reference, no credential value (CWE-798)
	inPlace := map[string]any{"region": "us-east-1", "access_key_id": "AKIDTESTONLY", "secret_access_key_ref": "secret://aws/key"}
	_, err := parseDeploymentTargetRequest(body("web-frontend", inPlace))
	if err == nil {
		t.Fatal("an in-place ACM target named web-frontend was accepted")
	}
	if !strings.Contains(err.Error(), "listener_arn") || !strings.Contains(err.Error(), "certificate's ARN") {
		t.Fatalf("the refusal does not say what to do: %v", err)
	}
	for _, name := range []string{
		"arn:aws:acm:us-east-1:123456789012:certificate/0b1c2d3e-4f5a-6b7c-8d9e-0f1a2b3c4d5e",
		"arn:aws-us-gov:acm:us-gov-west-1:123456789012:certificate/abc-123",
	} {
		if _, err := parseDeploymentTargetRequest(body(name, inPlace)); err != nil {
			t.Fatalf("an ACM target named by its ARN %s was refused: %v", name, err)
		}
	}
	// #nosec G101 -- a test key id and a secret reference, no credential value (CWE-798)
	listener := map[string]any{"region": "us-east-1", "access_key_id": "AKIDTESTONLY", "secret_access_key_ref": "secret://aws/key",
		"listener_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/abc/def"}
	if _, err := parseDeploymentTargetRequest(body("web-frontend", listener)); err != nil {
		t.Fatalf("a listener ACM target with a plain name was refused: %v", err)
	}
}

// RC-02: a cloud certificate store target with a key nothing reads was saved
// and then refused at every delivery, after the certificate was issued. The
// save names the key, on both ways of writing a target.
func TestCloudStoreTargetRefusesAFieldNothingReads(t *testing.T) {
	// #nosec G101 -- a test key id and a secret reference, no credential value (CWE-798)
	config := map[string]any{"endpoint": "https://acm.us-east-1.amazonaws.com", "region": "us-east-1", "access_key_id": "AKIDTESTONLY",
		"secret_access_key_ref": "secret://aws/key", "listener_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/abc/def",
		"verify_address": "web.example.test:443", "verify_server_name": "web.example.test"}
	save := func() (first, second error) {
		raw, err := json.Marshal(map[string]any{"name": "web-frontend", "connector": "aws-acm", "config": config})
		if err != nil {
			t.Fatal(err)
		}
		_, first = parseDeploymentTargetRequest(raw)
		var req deploymentTargetRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Fatal(err)
		}
		_, second = validateDeploymentTargetRequest(req)
		return first, second
	}
	if first, second := save(); first != nil || second != nil {
		t.Fatalf("a target with its listener check was refused: %v / %v", first, second)
	}
	config["allow_insecure_loopback"] = true
	first, second := save()
	for _, err := range []error{first, second} {
		if err == nil || !strings.Contains(err.Error(), `"allow_insecure_loopback"`) || !strings.Contains(err.Error(), "listener_arn") {
			t.Fatalf("the refusal must name the field and the ones the connector takes: %v", err)
		}
	}
}
