// SPDX-License-Identifier: LicenseRef-trstctl-EE

package kms

import (
	"strings"
	"testing"
)

// The JSON key services send every request through the shared bounded client, as the other
// cloud providers do (internal/cloudhttp/adoption_guard_test.go): one bound on what is read,
// one way to report a refusal.
func TestJSONKeyServicesUseTheSharedClient(t *testing.T) {
	for _, rel := range []string{"gcpkms/gcpkms.go", "azurekv/azurekv.go"} {
		if !importsSource(t, rel, "trstctl.com/trstctl/internal/cloudhttp") {
			t.Errorf("%s does not import the shared client", rel)
		}
		src := readSource(t, rel)
		assertContains(t, rel, src, "cloudhttp.JSON(")
		assertNotContains(t, rel, src, ".doer.Do(", "io.LimitReader(resp.Body, 4096)", "io.LimitReader(resp.Body, 1<<20)")
	}
}

// AWS KMS is the exception: its custody stays on the official SDK client, with no signing of
// requests of its own.
func TestAWSKMSUsesOfficialSDK(t *testing.T) {
	const rel = "awskms/awskms.go"
	if !importsSource(t, rel, "github.com/aws/aws-sdk-go-v2/service/kms") {
		t.Errorf("%s does not import the official client", rel)
	}
	src := readSource(t, rel)
	assertContains(t, rel, src, "awskmssdk.NewFromConfig", "b.client.CreateKey", "b.client.GetPublicKey", "s.b.client.Sign")
	assertNotContains(t, rel, src, "cloudhttp.JSON(", ".doer.Do(", "http.NewRequestWithContext", "X-Amz-Target")
}

func importsSource(t *testing.T, rel, path string) bool {
	t.Helper()
	for _, imp := range parseSource(t, rel).Imports {
		if strings.Trim(imp.Path.Value, `"`) == path {
			return true
		}
	}
	return false
}
