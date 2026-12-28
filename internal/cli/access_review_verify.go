// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"trstctl.com/trstctl/internal/crypto/jose"
)

func accessReviewVerifyResultUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli access reviews verify-result --result <file> --audit-jwks <file>")
	_, _ = fmt.Fprintln(w, "\nVerifies a saved access review result offline: the signature, with keys from --audit-jwks (an audit JWK")
	_, _ = fmt.Fprintln(w, "set you pinned separately), and that the result beside the signature is exactly the signed bytes.")
	_, _ = fmt.Fprintln(w, "Nothing is sent anywhere.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli access reviews verify-result --result access-certification.json --audit-jwks audit.jwks.json")
}

func runAccessReviewVerifyResult(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("access reviews verify-result", flag.ContinueOnError)
	fs.SetOutput(stderr)
	resultFile := fs.String("result", "", "a file saved from 'access reviews result' or the console")
	jwksFile := fs.String("audit-jwks", "", "the audit evidence public JWK set you pinned separately")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *resultFile == "" || *jwksFile == "" {
		_, _ = fmt.Fprintln(stderr, "error: --result and --audit-jwks are required")
		return 2
	}
	fail := func(what string, err error) int {
		_, _ = fmt.Fprintf(stderr, "error: %s: %v\n", what, err)
		return 1
	}
	document, err := os.ReadFile(*resultFile) // #nosec G304 -- operator-named local file (CWE-22)
	if err != nil {
		return fail("read result", err)
	}
	jwksDoc, err := os.ReadFile(*jwksFile) // #nosec G304 -- operator-named local file (CWE-22)
	if err != nil {
		return fail("read audit JWK set", err)
	}
	keys, err := jose.ParseJWKSet(jwksDoc)
	if err != nil {
		return fail("parse audit JWK set", err)
	}
	var saved struct {
		Artifact  string          `json:"artifact"`
		Result    json.RawMessage `json:"result"`
		Signature string          `json:"signature"`
	}
	if err := decodeSaved(document, &saved, "artifact", "result", "signature"); err != nil {
		return fail("decode result", err)
	}
	if saved.Artifact != "" && saved.Artifact != jose.ArtifactPAMCertificationResult {
		return fail("decode result", changedCopy("artifact"))
	}
	payload, err := keys.VerifyArtifact(saved.Signature, jose.ArtifactPAMCertificationResult)
	if err != nil {
		return fail("signature", err)
	}
	if !bytes.Equal(payload, saved.Result) {
		_, _ = fmt.Fprintln(stderr, "error: the result differs from the signed result")
		return 1
	}
	var result struct {
		CampaignID string `json:"campaign_id"`
		TenantID   string `json:"tenant_id"`
		Certified  int    `json:"certified"`
		Revoked    int    `json:"revoked"`
		Exceptions int    `json:"exceptions"`
	}
	if err := json.Unmarshal(payload, &result); err != nil {
		return fail("decode signed result", err)
	}
	_, _ = fmt.Fprintf(stdout, "verified: access review %s for tenant %s\n  %d certified, %d revoked, %d exceptions\n",
		result.CampaignID, result.TenantID, result.Certified, result.Revoked, result.Exceptions)
	return 0
}
