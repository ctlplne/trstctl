// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/attest/githuboidc"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

const servedGitHubOwnerID = "123"

// The GitHub Action's flow, proven against the served binary (I3): the exact
// request shape clients/github-action/action.yml sends — method github_oidc,
// payload_base64 carrying the workflow's OIDC JWT, public_key_pem, ttl — is
// what this test sends, and the certificate that comes back is bound to the
// VERIFIED token claims, not to anything the workflow asserted about itself.
//
// The action is YAML this suite cannot execute; what it proves is that a
// workflow doing exactly what the action does gets a certificate, and that a
// FORK's token — right issuer, right audience, wrong repository owner — is
// refused. The contract guard in docs/ pins the action file to this route and
// these field names, so the two cannot drift apart silently.

func githubWorkflowToken(t *testing.T, signer *crypto.LockedSigner, kid, owner string) []byte {
	return githubWorkflowAttemptToken(t, signer, kid, owner, "47001", "1")
}

func githubWorkflowAttemptToken(t *testing.T, signer *crypto.LockedSigner, kid, owner, runID, attempt string) []byte {
	t.Helper()
	return githubWorkflowAttemptTokenWithIDs(t, signer, kid, owner, runID, attempt, servedGitHubOwnerID, "456")
}

func githubWorkflowAttemptTokenWithIDs(t *testing.T, signer *crypto.LockedSigner, kid, owner, runID, attempt, ownerID, repositoryID string) []byte {
	t.Helper()
	claims := map[string]any{
		"iss": githuboidc.DefaultIssuer, "aud": "trstctl",
		"exp":        time.Now().Add(10 * time.Minute).Unix(),
		"sub":        "repo:" + owner + "/payments:ref:refs/heads/main",
		"repository": owner + "/payments", "repository_owner": owner,
		"run_id": runID, "run_attempt": attempt,
		"workflow": "issue-deploy-cert", "ref": "refs/heads/main",
		"sha":              "0123456789abcdef0123456789abcdef01234567",
		"job_workflow_ref": owner + "/payments/.github/workflows/issue.yml@refs/heads/main",
	}
	if ownerID != "" {
		claims["repository_owner_id"] = ownerID
	}
	if repositoryID != "" {
		claims["repository_id"] = repositoryID
	}
	token, err := crypto.SignJWT(signer, kid, claims)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(token)
}

func TestServedGitHubActionFlowIssuesAndRefusesForeignOwners(t *testing.T) {
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	jwk, err := crypto.PublicJWK(signer.Public(), "gha-k1")
	if err != nil {
		t.Fatal(err)
	}

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AttestedIssuance = AttestedIssuanceConfig{
			Enabled: true, TrustDomain: "ci.example.org",
			DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour,
			Attestors: []attest.Attestor{
				// The operator scopes the source to an immutable owner and
				// checks its display name as an additional condition.
				&githuboidc.Attestor{
					JWKS: crypto.JWKS{Keys: []crypto.JWK{jwk}}, Audience: "trstctl",
					AllowedOwners: map[string]bool{"acme": true}, AllowedOwnerIDs: map[string]bool{servedGitHubOwnerID: true},
				},
			},
		}
	})
	apiToken := seedScopedToken(t, h.store, h.tenant, "certs:issue")
	publicKeyPEM := servedAttestedPublicKeyPEM(t)

	// The upstream repository's workflow: issued, with the identity from the
	// VERIFIED claims.
	issued := servedAttestedIssue(t, h, apiToken, "gha-run-1", "github_oidc",
		githubWorkflowToken(t, signer, "gha-k1", "acme"), publicKeyPEM, http.StatusCreated)
	if issued.Attestation.Method != "github_oidc" {
		t.Fatalf("attestation method = %q", issued.Attestation.Method)
	}
	if !strings.Contains(issued.Subject, "acme/payments") {
		t.Fatalf("subject %q is not bound to the verified repository claim — the identity must come "+
			"from the token GitHub signed, not from anything the workflow typed", issued.Subject)
	}
	if issued.CertificatePEM == "" {
		t.Fatal("no certificate returned; the action's whole output is this PEM")
	}

	// A FORK's token: valid signature, right audience, wrong owner. Refused —
	// this is the property that makes the action safe to use in public repos:
	// AllowedOwners is the pin that stops any repository on GitHub minting
	// under this tenant's trust domain, and if it did not bite here the
	// README's advice would be a placebo.
	servedAttestedIssue(t, h, apiToken, "gha-run-fork", "github_oidc",
		githubWorkflowToken(t, signer, "gha-k1", "attacker"), publicKeyPEM, http.StatusForbidden)
}

func TestShippedGitHubActionRunsAgainstServedDeploymentAUD47(t *testing.T) {
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	jwk, err := crypto.PublicJWK(signer.Public(), "gha-aud47")
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AttestedIssuance = AttestedIssuanceConfig{
			Enabled: true, TrustDomain: "ci.example.org", DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour,
			Attestors: []attest.Attestor{&githuboidc.Attestor{
				JWKS: crypto.JWKS{Keys: []crypto.JWK{jwk}}, Audience: "trstctl",
				AllowedOwners: map[string]bool{"acme": true}, AllowedOwnerIDs: map[string]bool{servedGitHubOwnerID: true},
			}},
		}
	})
	apiToken := seedScopedToken(t, h.store, h.tenant, "certs:issue")
	jwt := githubWorkflowToken(t, signer, "gha-aud47", "acme")
	rerunJWT := githubWorkflowAttemptToken(t, signer, "gha-aud47", "acme", "47001", "2")
	var oidcReads atomic.Int64
	oidc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oidcReads.Add(1)
		if r.Header.Get("Authorization") != "bearer github-oidc-request-token" || r.URL.Query().Get("audience") != "trstctl" {
			t.Errorf("OIDC request authorization=%q query=%v", r.Header.Get("Authorization"), r.URL.Query())
			http.Error(w, "bad OIDC request", http.StatusBadRequest)
			return
		}
		proof := jwt
		if r.URL.Query().Get("request") == "2" {
			proof = rerunJWT
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": string(proof)})
	}))
	t.Cleanup(oidc.Close)

	script := shippedGitHubActionScriptAUD47(t)
	eventFile := filepath.Join(t.TempDir(), "push.json")
	if err := os.WriteFile(eventFile, []byte(`{"repository":{"full_name":"acme/payments"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	baseEnv := []string{
		"TRSTCTL_URL=" + h.ts.URL, "TRSTCTL_TOKEN=" + apiToken, "TRSTCTL_AUDIENCE=trstctl", "TRSTCTL_TTL_SECONDS=900",
		"ACTIONS_ID_TOKEN_REQUEST_URL=" + oidc.URL + "?request=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=github-oidc-request-token",
		"GITHUB_RUN_ID=47001", "GITHUB_RUN_ATTEMPT=1", "GITHUB_JOB=issue", "GITHUB_ACTION=ctlplne-trstctl", "GITHUB_EVENT_NAME=push",
		"GITHUB_EVENT_PATH=" + eventFile,
	}
	before := servedCertificateCountAUD47(t, h)
	firstDir := t.TempDir()
	firstOutput := filepath.Join(t.TempDir(), "github-output")
	firstEnv := append(append([]string{}, baseEnv...), "TRSTCTL_OUT_DIR="+firstDir, "GITHUB_OUTPUT="+firstOutput)
	if output, err := runShippedGitHubActionAUD47(t, script, firstEnv); err != nil {
		t.Fatalf("shipped Action against served deployment: %v\n%s", err, output)
	}
	if _, err := os.Stat(filepath.Join(firstDir, "certificate.pem")); err != nil {
		t.Fatalf("Action certificate output: %v", err)
	}
	if _, err := os.Stat(filepath.Join(firstDir, "key.pem")); err != nil {
		t.Fatalf("Action private-key output: %v", err)
	}
	if after := servedCertificateCountAUD47(t, h); after != before+1 {
		t.Fatalf("certificate rows after Action = %d, want %d", after, before+1)
	}

	// Owner Q1/A232: a second mint in attempt1 remains refused, including on a
	// fresh runner. Signed attempt2 may mint once with its new public key.
	repeatEnv := append(append([]string{}, baseEnv...), "TRSTCTL_OUT_DIR="+t.TempDir(), "GITHUB_OUTPUT="+filepath.Join(t.TempDir(), "github-output"))
	if output, err := runShippedGitHubActionAUD47(t, script, repeatEnv); err == nil || !strings.Contains(output, "HTTP 409") {
		t.Fatalf("fresh key in the same attempt was not refused: err=%v\n%s", err, output)
	}
	secondDir := t.TempDir()
	secondOutput := filepath.Join(t.TempDir(), "github-output")
	secondEnv := append(append([]string{}, baseEnv...), "TRSTCTL_OUT_DIR="+secondDir, "GITHUB_OUTPUT="+secondOutput, "GITHUB_RUN_ATTEMPT=2", "ACTIONS_ID_TOKEN_REQUEST_URL="+oidc.URL+"?request=2")
	output, rerunErr := runShippedGitHubActionAUD47(t, script, secondEnv)
	if rerunErr != nil {
		t.Fatalf("new signed attempt on a fresh runner was refused: err=%v\n%s", rerunErr, output)
	}
	if after := servedCertificateCountAUD47(t, h); after != before+2 {
		t.Fatalf("two signed attempts: certificate rows=%d want=%d", after, before+2)
	}
	// Unsigned runner metadata cannot allocate another attempt. The issuer
	// still signs attempt2, so the new key remains refused under a new HTTP key.
	unsignedEnv := append(append([]string{}, secondEnv...), "TRSTCTL_OUT_DIR="+t.TempDir(), "GITHUB_OUTPUT="+filepath.Join(t.TempDir(), "github-output"), "GITHUB_RUN_ATTEMPT=3")
	if output, err := runShippedGitHubActionAUD47(t, script, unsignedEnv); err == nil || !strings.Contains(output, "HTTP 409") {
		t.Fatalf("unsigned attempt change bypassed the signed fence: err=%v\n%s", err, output)
	}
	if after := servedCertificateCountAUD47(t, h); after != before+2 {
		t.Fatalf("unsigned attempt metadata minted another certificate: rows=%d", after)
	}

	// The local guard is defense in depth before OIDC acquisition; the server's
	// allowed_owners verifier above remains the signed-token boundary.
	// C0190: every pull request whose head is not this same repository is
	// refused, including a deleted fork (head.repo null) and a head in another
	// repository that is not itself a fork. A same-repository head proceeds.
	for name, event := range map[string]string{
		"fork":                       `{"pull_request":{"head":{"repo":{"id":2,"fork":true}},"base":{"repo":{"id":1}}}}`,
		"deleted fork":               `{"pull_request":{"head":{"repo":null},"base":{"repo":{"id":1}}}}`,
		"other repository, not fork": `{"pull_request":{"head":{"repo":{"id":2,"fork":false}},"base":{"repo":{"id":1}}}}`,
		"no repository ids":          `{"pull_request":{"head":{"repo":{"fork":false}},"base":{"repo":{}}}}`,
	} {
		eventPath := filepath.Join(t.TempDir(), "event.json")
		if err := os.WriteFile(eventPath, []byte(event), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, eventName := range []string{"pull_request", "pull_request_target"} {
			env := append(append([]string{}, baseEnv...),
				"TRSTCTL_OUT_DIR="+t.TempDir(), "GITHUB_OUTPUT="+filepath.Join(t.TempDir(), "github-output"),
				"GITHUB_EVENT_NAME="+eventName, "GITHUB_EVENT_PATH="+eventPath)
			output, err := runShippedGitHubActionAUD47(t, script, env)
			if err == nil || !strings.Contains(output, "head is not this same repository") {
				t.Fatalf("%s (%s) was not refused before OIDC: err=%v\n%s", name, eventName, err, output)
			}
		}
	}
	// C0190: the bearer never goes to a URL that is not https, loopback aside.
	for _, target := range []string{"http://trstctl.example.test", "trstctl.example.test", "ftp://trstctl.example.test",
		"http://127.0.0.1.example.test", "http://localhost.example.test", "https://"} {
		env := append(append([]string{}, baseEnv...), "TRSTCTL_URL="+target,
			"TRSTCTL_OUT_DIR="+t.TempDir(), "GITHUB_OUTPUT="+filepath.Join(t.TempDir(), "github-output"))
		output, err := runShippedGitHubActionAUD47(t, script, env)
		if err == nil || !strings.Contains(output, "must be an https:// URL") {
			t.Fatalf("url %q was not refused before OIDC: err=%v\n%s", target, err, output)
		}
	}
	if oidcReads.Load() != 4 {
		t.Fatalf("OIDC endpoint read %d times, want two attempts plus two refused repeats and no request for a refused pull request or URL", oidcReads.Load())
	}
}

func shippedGitHubActionScriptAUD47(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../clients/github-action/action.yml")
	if err != nil {
		t.Fatal(err)
	}
	const marker = "      run: |\n"
	parts := strings.SplitN(string(raw), marker, 2)
	if len(parts) != 2 {
		t.Fatal("action.yml has no composite run block")
	}
	lines := strings.Split(parts[1], "\n")
	for i, line := range lines {
		if line != "" && !strings.HasPrefix(line, "        ") {
			lines = lines[:i]
			break
		}
		lines[i] = strings.TrimPrefix(line, "        ")
	}
	return strings.Join(lines, "\n")
}

func runShippedGitHubActionAUD47(t *testing.T, script string, env []string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "bash", "-c", script) // #nosec G204 -- the test deliberately executes a generated copy of the fixed shipped action script (CWE-78).
	cmd.Env = append(os.Environ(), env...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func servedCertificateCountAUD47(t *testing.T, h *servedHarness) int {
	t.Helper()
	var count int
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT count(*) FROM certificates WHERE tenant_id = $1`, h.tenant).Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	return count
}
