// SPDX-License-Identifier: BUSL-1.1

package awssm_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/discovery/cloudsecret/awssm"
)

// N0162: one secret holding an unparseable CERTIFICATE block must not abort
// the provider's run or hide the other secrets' findings.
func TestN0162UnparseableCertificateBlockDoesNotAbortEnumerate(t *testing.T) {
	bad := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	secrets := map[string]string{
		"a/bad":  bad,
		"b/good": certPEM(t, "good.example.test", "good.example.test"),
		"c/mix":  bad + certPEM(t, "mix.example.test", "mix.example.test"),
	}
	var seen []string
	srv := awsSMDouble(secrets, nil, &seen)
	defer srv.Close()
	e, err := awssm.New(awssm.Config{
		Region: "us-east-1", Endpoint: srv.URL, AccessKeyID: "AKID",
		SecretAccessKey: []byte("SECRET"), HTTPClient: srv.Client(), InspectContent: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	found, err := e.Enumerate(context.Background())
	if err != nil {
		t.Fatalf("Enumerate aborted on one bad certificate block: %v", err)
	}
	certs, meta := 0, 0
	for _, f := range found {
		if f.Kind == "x509_certificate" {
			certs++
		} else {
			meta++
		}
	}
	if certs != 2 || meta != 3 {
		t.Fatalf("certificates=%d metadata=%d, want 2 and 3: %+v", certs, meta, found)
	}
}
