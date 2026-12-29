// SPDX-License-Identifier: BUSL-1.1
//go:build integration

package intwire

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	agidapi "trstctl.com/trstctl/internal/agentid/api"
	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/agentid/verify"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/events"
	coreorch "trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

const tenantGuide = "7f0a1c52-6a3e-4f0b-9a57-2d8c4b1e9a10"

func guideBlock(t *testing.T, guide, name string) string {
	t.Helper()
	match := regexp.MustCompile("(?s)<!-- delegation-example: " + name + " -->\n```[a-z]*\n(.*?)```").FindStringSubmatch(guide)
	if match == nil {
		t.Fatalf("the guide has no %q block", name)
	}
	return match[1]
}

// The delegation guide's example, run as written: its keys, its description, the
// build command, the real signer, the receiving service's checks, and the
// revocation of the first link.
func TestTheDelegationGuideExampleRuns_RealInfra(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/features/agent-delegation.md")
	if err != nil {
		t.Fatal(err)
	}
	guide := string(raw)
	h := newHarness(t, tenantGuide)
	dir := t.TempDir()
	command := exec.CommandContext(t.Context(), "sh", "-euc", guideBlock(t, guide, "keys")) // #nosec G204 -- the repository's own guide
	command.Dir = dir
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("the guide's key commands: %v\n%s", err, out)
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, "maria.pub.pem"))
	if err != nil {
		t.Fatal(err)
	}
	root, _ := pem.Decode(rootPEM)
	if _, err := h.api.RegisterRootAnchor(h.ctx, h.tenant, agidapi.RootAnchorRequest{
		KeyID: "maria-key", PublicDER: root.Bytes, AuthRef: "operator:maria",
	}); err != nil {
		t.Fatal(err)
	}
	spec := strings.Replace(guideBlock(t, guide, "spec"), "11111111-1111-1111-1111-111111111111", h.tenant, 1)
	if err := os.WriteFile(filepath.Join(dir, "delegation.json"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	args := strings.Fields(strings.TrimPrefix(strings.TrimSpace(guideBlock(t, guide, "build")), "trstctl-cli "))
	for i := range args {
		if strings.HasSuffix(args[i], ".json") {
			args[i] = filepath.Join(dir, args[i])
		}
	}
	build := func(out string) agidapi.IssueChainBoundRequest {
		args[len(args)-1] = filepath.Join(dir, out)
		var stdout, stderr bytes.Buffer
		if code := cli.Run(t.Context(), args, cli.Env{}, strings.NewReader(""), &stdout, &stderr); code != 0 {
			t.Fatalf("build = %d: %s", code, stderr.String())
		}
		body, err := os.ReadFile(filepath.Join(dir, out))
		if err != nil {
			t.Fatal(err)
		}
		var request agidapi.IssueChainBoundRequest
		if err := json.Unmarshal(body, &request); err != nil {
			t.Fatal(err)
		}
		return request
	}
	request := build("issuance.json")
	if _, err := h.api.IssueChainBound(h.ctx, h.tenant, request); err != nil {
		t.Fatal(err)
	}
	h.drain(t, 20)
	credentialID := h.latestCredentialID(t, "agent:reconciler")
	if credentialID == "" {
		t.Fatal("no credential was issued for the guide's chain")
	}
	credential, err := h.api.FetchCredential(h.ctx, h.tenant, credentialID)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := h.api.IssuingCA(h.ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	policy := verify.NewLocalPolicy().ApproveAgentStack(delegation.AgentStackDigestOf(request.AgentStackRepr)).
		PermitClass("agent-worker").GrantOperations("agent-worker", "read").WithToolManifest("search")
	if _, err := verify.Verify(verify.Credential{Form: verify.FormX509, Bytes: credential.CredentialDER},
		verify.TrustRoot{CACertDER: ca.CertificateDER}, policy, verify.Action{Operation: "read", Tool: "search"}, nil); err != nil {
		t.Fatalf("the receiving service refused the credential: %v", err)
	}
	status := func() string {
		out, err := h.api.CredentialStatus(h.ctx, h.tenant, credentialID)
		if err != nil {
			t.Fatal(err)
		}
		return out.Status
	}
	if got := status(); got != agidapi.CredentialStatusActive {
		t.Fatalf("status = %s", got)
	}
	if _, err := h.api.Revoke(h.ctx, h.tenant, agidapi.RevokeRequest{Subject: "user:maria", Reason: "compromise"}); err != nil {
		t.Fatal(err)
	}
	h.drain(t, 40)
	if got := status(); got != agidapi.CredentialStatusRevoked {
		t.Fatalf("status after revoking the first link = %s", got)
	}

	// An ID that the broker holds for a workload has no second way to it.
	data, err := json.Marshal(projections.BrokerAgentBound{AgentID: "agent:reconciler", Method: "k8s_sat",
		Subject: "system:serviceaccount:pay:reconciler", Source: "first_use"})
	if err != nil {
		t.Fatal(err)
	}
	bound, err := h.log.Append(h.ctx, events.Event{Type: projections.EventBrokerAgentBound, TenantID: h.tenant, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if err := projections.New(h.store).Apply(h.ctx, bound); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.IssueChainBound(h.ctx, h.tenant, build("second.json")); !errors.Is(err, coreorch.ErrAgentIDTaken) {
		t.Fatalf("a chain took an ID that a workload holds: %v", err)
	}
}
