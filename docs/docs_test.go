// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	agidapi "trstctl.com/trstctl/internal/agentid/api"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/license"
	succapi "trstctl.com/trstctl/internal/succession/api"
	"trstctl.com/trstctl/internal/testutil/repotree"
)

// requiredPages are the documentation pages S7.6 must deliver, as paths relative
// to the docs directory.
var requiredPages = []string{
	"index.md",
	"getting-started.md",
	"local-evaluation-tls.md",
	"install.md",
	"airgap.md",
	"uninstall.md",
	"configuration.md",
	"compliance.md",
	"observability.md",
	"operations.md",
	"performance.md",
	"performance-capacity.md",
	"usability.md",
	"disaster-recovery.md",
	"migrations.md",
	"limitations.md",
	"editions.md",
	"license-faq.md",
	"runbooks/key-ceremony.md",
	"runbooks/incident-response.md",
	"runbooks/fleet-rollout.md",
	"runbooks/fleet-rollback.md",
	"runbooks/signer-recovery.md",
	"runbooks/upgrade-rollback.md",
	"runbooks/install.md",
	"runbooks/failover.md",
	"runbooks/disaster-recovery-drill.md",
	"security/threat-model.md",
	"security/vulnerability-management.md",
	"security-exceptions.md",
	"troubleshooting.md",
	"cli.md",
	"terraform-provider.md",
	"telemetry.md",
	"guides/plugin-authoring.md",
	"guides/connector-authoring.md",
	"guides/profile-authoring.md",
	"guides/est-enrollment.md",
	"guides/scep-enrollment.md",
}

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// The server selects JSON through the environment. The CLI run examples
// pass actual credentials to the child even during a hands-on evaluation.
func TestOperatorConfigurationAndSecretExamples(t *testing.T) {
	for _, path := range []string{"getting-started.md", "journeys/manage-secrets.md"} {
		guide := read(t, path)
		if strings.Contains(guide, "`--config`") || !strings.Contains(guide, "TRSTCTL_CONFIG_FILE") || !strings.Contains(guide, "trstctl --check-config") {
			t.Errorf("%s must select the same configuration file as the running server", path)
		}
	}
	for _, path := range []string{"cli.md", "features/secrets.md", "journeys/manage-secrets.md"} {
		guide := read(t, path)
		examples := 0
		for _, line := range strings.Split(guide, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "trstctl-cli run ") || !strings.Contains(line, "--secret ") {
				continue
			}
			examples++
			_, child, found := strings.Cut(line, " -- ")
			fields := strings.Fields(child)
			if !found || len(fields) == 0 {
				t.Errorf("%s missing child process for secret injection", path)
				continue
			}
			switch filepath.Base(fields[0]) {
			case "env", "printenv", "set", "export":
				t.Errorf("%s must not send injected secrets to an environment dump", path)
			}
		}
		if examples == 0 {
			t.Errorf("%s missing application injection example", path)
		}
	}
}

// requireOrderedTokens binds a reality guard to executable statements in their
// security-relevant order. Plain presence checks are not enough for sequences
// such as "inspect, correct once, inspect again" because a refactor could leave
// every token in the file while moving the fail-closed check off the live path.
func requireOrderedTokens(t *testing.T, label, body string, wants ...string) {
	t.Helper()
	offset := 0
	for _, want := range wants {
		at := strings.Index(body[offset:], want)
		if at < 0 {
			t.Errorf("%s no longer contains %q after the preceding security step", label, want)
			return
		}
		offset += at + len(want)
	}
}

func TestAirGapDocsStayWired(t *testing.T) {
	page := strings.ToLower(read(t, "airgap.md"))
	for _, want := range []string{
		"trstctl_airgap_enabled=true",
		"make airgap-bundle",
		"values-airgap.yaml",
		"certificate",
		"native secret",
		"zero public egress",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("airgap.md missing %q", want)
		}
	}
	for _, path := range []string{
		"../scripts/airgap-bundle.sh",
		"../deploy/helm/trstctl/values-airgap.yaml",
		"../internal/server/airgap_served_test.go",
	} {
		if _, err := os.Stat(filepath.FromSlash(path)); err != nil {
			t.Fatalf("air-gap artifact %s missing: %v", path, err)
		}
	}
	configDoc := strings.ToLower(read(t, "configuration.md"))
	for _, want := range []string{
		"trstctl_airgap_allow_hosts",
		"trstctl_airgap_allow_cidrs",
		"trstctl_telemetry_enabled=true",
		"trstctl_ai_model_mode=cloud",
	} {
		if !strings.Contains(configDoc, want) {
			t.Errorf("configuration.md missing air-gap contract %q", want)
		}
	}
}

func TestKubernetesFleetRolloutUsesPerNodeBootstrapTokens(t *testing.T) {
	for _, file := range []string{"install.md", "runbooks/fleet-rollout.md"} {
		body := read(t, file)
		for _, want := range []string{
			"bootstrap_token_dir",
			"kubectl get nodes",
			"--from-file=\"$bootstrap_token_dir\"",
			"subPathExpr: $(NODE_NAME)",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing per-node bootstrap-token rollout marker %q", file, want)
			}
		}
		if strings.Contains(body, "--from-literal=token=\"$TOKEN\"") {
			t.Errorf("%s still documents one shared single-use bootstrap token for a multi-node DaemonSet", file)
		}
	}

	rollback := read(t, "runbooks/fleet-rollback.md")
	for _, want := range []string{
		"FAILED_NODES",
		"bootstrap_token_dir",
		"--from-file=\"$bootstrap_token_dir\"",
		"--field-selector spec.nodeName=\"$node\"",
	} {
		if !strings.Contains(rollback, want) {
			t.Errorf("runbooks/fleet-rollback.md missing per-node bootstrap-token recovery marker %q", want)
		}
	}
	if strings.Contains(rollback, "--from-literal=token=\"$TOKEN\"") {
		t.Error("runbooks/fleet-rollback.md still documents one shared single-use bootstrap token for Kubernetes re-enrollment")
	}
}

func TestNHIIdentityLifecycleIsServedOnly(t *testing.T) {
	if _, err := os.Stat(filepath.FromSlash("../internal/nhi")); err == nil {
		t.Fatal("internal/nhi still exists as a parallel identity lifecycle package; F59 must use the served PostgreSQL-backed /api/v1/identities path only")
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat internal/nhi: %v", err)
	}

	paths := openAPIPaths(t)
	for _, path := range []string{"/api/v1/identities", "/api/v1/identities/{id}/transitions"} {
		if !paths[path] {
			t.Fatalf("served identity OpenAPI path %s is missing; F59 lost its canonical API surface", path)
		}
	}

	wi := strings.Join(strings.Fields(strings.ToLower(read(t, "features/workload-identity.md"))), " ")
	for _, want := range []string{
		"served rest routes `post /api/v1/identities`",
		"`post /api/v1/identities/{id}/transitions`",
		"idempotency-key",
		"postgresql-backed identity rows",
	} {
		if !strings.Contains(wi, want) {
			t.Errorf("features/workload-identity.md must document canonical served identity lifecycle detail %q", want)
		}
	}
}

func TestWebAvailabilityCopyIsBackedByOpenAPIAndCLI(t *testing.T) {
	for _, file := range webClaimFiles(t) {
		body := strings.ToLower(read(t, file))
		for _, stale := range []string{
			"available via the api and cli today",
			"available via the api/cli today",
		} {
			if strings.Contains(body, stale) {
				t.Errorf("%s contains unsupported API/CLI availability copy %q; use served/library/not-served wording unless OpenAPI and CLI both back the claim", file, stale)
			}
		}
	}

	paths := openAPIPaths(t)
	commands := cliCommandNames()
	for _, claim := range []struct {
		name string
		path string
		cmd  string
	}{
		{"native secret store", "/api/v1/secrets/store", "secrets store list"},
		{"PKI secret issuance", "/api/v1/secrets/pki", "secrets pki"},
		{"audit export", "/api/v1/audit/export", "audit export"},
		{"graph blast-radius", "/api/v1/graph/blast-radius/{id}", "graph blast-radius"},
	} {
		if !paths[claim.path] {
			t.Errorf("served availability anchor %s missing OpenAPI path %s", claim.name, claim.path)
		}
		if !commands[claim.cmd] {
			t.Errorf("served availability anchor %s missing CLI command %q", claim.name, claim.cmd)
		}
	}
}

func TestTerraformProviderDocsStayWired(t *testing.T) {
	doc := strings.ToLower(read(t, "terraform-provider.md"))
	for _, want := range []string{
		"terraform-provider-trstctl",
		"generated from the served openapi contract",
		"trstctl_profile",
		"trstctl_pki_certificate",
		"trstctl_secret",
		"idempotency-key",
		"trstctl_run_terraform_acc=1",
		"testterraformapplycreatesprofilecertificateandsecret",
		"terraform state",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("terraform-provider.md missing %q", want)
		}
	}
	// The provider is its own MPL-2.0 module under clients/terraform (2026-09-20).
	if _, err := os.Stat(filepath.FromSlash("../clients/terraform/main.go")); err != nil {
		t.Fatalf("terraform provider binary entrypoint missing: %v", err)
	}
	for _, path := range []string{
		"../clients/terraform/go.mod",
		"../clients/terraform/internal/terraformprovider/provider.go",
		"../clients/terraform/internal/terraformprovider/resource_profile.go",
		"../clients/terraform/internal/terraformprovider/resource_pki_certificate.go",
		"../clients/terraform/internal/terraformprovider/resource_secret.go",
		"../clients/terraform/internal/terraformprovider/openapi_routes.gen.go",
	} {
		if _, err := os.Stat(filepath.FromSlash(path)); err != nil {
			t.Fatalf("terraform provider implementation file %s missing: %v", path, err)
		}
	}
	openapiRoutes := read(t, "../clients/terraform/internal/terraformprovider/openapi_routes.gen.go")
	for _, want := range []string{
		"routeCreateProfilePath",
		"routeIssuePKISecretPath",
		"routeCreateSecretPath",
		"routeRotateSecretPath",
		"routeDeleteSecretPath",
	} {
		if !strings.Contains(openapiRoutes, want) {
			t.Errorf("generated Terraform route constants missing %s", want)
		}
	}
}

func TestIACGitOpsPulumiGitLabDocsStayWired(t *testing.T) {
	doc := strings.ToLower(read(t, "terraform-provider.md"))
	for _, want := range []string{
		"gitops, pulumi, and gitlab ci",
		"deploy/iac/gitops/base",
		"deploy/iac/gitops/argocd/application.yaml",
		"deploy/iac/gitops/flux/kustomization.yaml",
		"deploy/iac/pulumi/trstctl-resources",
		"deploy/iac/gitlab/trstctl-iac.gitlab-ci.yml",
		"/api/v1/profiles",
		"/api/v1/secrets/pki",
		"/api/v1/secrets/store",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("terraform-provider.md missing IaC/GitOps marker %q", want)
		}
	}
	for _, path := range []string{
		"../deploy/iac/gitops/base/kustomization.yaml",
		"../deploy/iac/gitops/base/trstctl-terraform-config.yaml",
		"../deploy/iac/gitops/base/trstctl-terraform-apply-job.yaml",
		"../deploy/iac/gitops/argocd/application.yaml",
		"../deploy/iac/gitops/flux/kustomization.yaml",
		"../deploy/iac/pulumi/trstctl-resources/Pulumi.yaml",
		"../deploy/iac/pulumi/trstctl-resources/index.ts",
		"../deploy/iac/pulumi/trstctl-resources/trstctl.resources.json",
		"../deploy/iac/gitlab/trstctl-iac.gitlab-ci.yml",
		"../deploy/iac/iac_test.go",
	} {
		if _, err := os.Stat(filepath.FromSlash(path)); err != nil {
			t.Fatalf("IaC/GitOps artifact %s missing: %v", path, err)
		}
	}
	test := strings.ToLower(read(t, "../deploy/iac/iac_test.go"))
	for _, want := range []string{
		"testgitopsandpulumiexamplesdescribethesameresources",
		"testgitopscontrollersandgitlabtemplatearewired",
		"testtheexamplessetfieldsthatexist",
	} {
		if !strings.Contains(test, want) {
			t.Errorf("deploy/iac/iac_test.go missing %q", want)
		}
	}
}

func TestPythonSDKDocsStayWired(t *testing.T) {
	doc := strings.ToLower(read(t, "features/client-sdks.md"))
	for _, want := range []string{
		"supported client sdks for go, typescript, python, and java",
		"trstctl-sdk",
		"trstctlclient.from_env",
		"problemerror",
		"issue_pki_secret",
		"create_secret",
		"secret create/read/rotate/delete",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("features/client-sdks.md missing Python SDK marker %q", want)
		}
	}
	readme := strings.ToLower(read(t, "../clients/sdk/README.md"))
	for _, want := range []string{
		"python sdk",
		"trstctl-python-sdk/1",
		"python typeddict",
		"auth + pki issue + secret",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("clients/sdk/README.md missing Python SDK marker %q", want)
		}
	}
	for _, path := range []string{
		"../clients/sdk/python/pyproject.toml",
		"../clients/sdk/python/src/trstctl_sdk/client.py",
		"../clients/sdk/python/src/trstctl_sdk/types.py",
		"../clients/sdk/python/src/trstctl_sdk/py.typed",
		"../clients/sdk/python/scripts/gen_types.py",
		"../clients/sdk/python/tests/test_client.py",
		"../internal/server/python_sdk_served_test.go",
	} {
		if _, err := os.Stat(filepath.FromSlash(path)); err != nil {
			t.Fatalf("Python SDK artifact %s missing: %v", path, err)
		}
	}
	client := read(t, "../clients/sdk/python/src/trstctl_sdk/client.py")
	for _, want := range []string{
		"Authorization",
		"Idempotency-Key",
		"Retry-After",
		"ProblemError",
		"issue_pki_secret",
		"rotate_secret",
	} {
		if !strings.Contains(client, want) {
			t.Errorf("Python SDK runtime missing %q", want)
		}
	}
	served := read(t, "../internal/server/python_sdk_served_test.go")
	for _, want := range []string{
		"TestPythonSDKAuthIssueAndSecretsRoundTripAgainstServedHandler",
		"TrstctlClient.from_env",
		"pkisecret.issued",
		"secret.deleted",
	} {
		if !strings.Contains(served, want) {
			t.Errorf("served Python SDK acceptance test missing %q", want)
		}
	}
}

func TestTypeScriptSDKDocsStayWired(t *testing.T) {
	doc := strings.ToLower(read(t, "features/client-sdks.md"))
	for _, want := range []string{
		"supported client sdks for go, typescript, python, and java",
		"@trstctl/sdk",
		"public registry publish metadata",
		"npm run typecheck",
		"npm test",
		"stable mutation `idempotency-key` retry behavior",
		"core owner/identity/certificate",
		"problem+json",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("features/client-sdks.md missing TypeScript SDK marker %q", want)
		}
	}
	readme := strings.ToLower(read(t, "../clients/sdk/README.md"))
	for _, want := range []string{
		"typescript sdk",
		"trstctl-ts-sdk/1",
		"npm run typecheck",
		"npm test",
		"core owner/identity/certificate",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("clients/sdk/README.md missing TypeScript SDK marker %q", want)
		}
	}
	for _, path := range []string{
		"../clients/sdk/typescript/package.json",
		"../clients/sdk/typescript/src/index.ts",
		"../clients/sdk/typescript/src/types.gen.ts",
		"../clients/sdk/typescript/test/sdk.test.mjs",
	} {
		if _, err := os.Stat(filepath.FromSlash(path)); err != nil {
			t.Fatalf("TypeScript SDK artifact %s missing: %v", path, err)
		}
	}
	pkg := read(t, "../clients/sdk/typescript/package.json")
	for _, want := range []string{
		"\"name\": \"@trstctl/sdk\"",
		"\"publishConfig\"",
		"\"test\": \"node --test test/sdk.test.mjs\"",
		"\"typecheck\"",
	} {
		if !strings.Contains(pkg, want) {
			t.Errorf("TypeScript SDK package metadata missing %q", want)
		}
	}
	client := read(t, "../clients/sdk/typescript/src/index.ts")
	for _, want := range []string{
		"Authorization",
		"Idempotency-Key",
		"Retry-After",
		"TrstctlProblem",
		"issueFirstCertificate",
		"listCertificates",
	} {
		if !strings.Contains(client, want) {
			t.Errorf("TypeScript SDK runtime missing %q", want)
		}
	}
	tests := read(t, "../clients/sdk/typescript/test/sdk.test.mjs")
	for _, want := range []string{
		"auth, tenant, idempotency, and core resources use the served paths",
		"retry preserves mutation idempotency and parses problem+json",
		"trstctl-ts-sdk/1",
		"Idempotency-Key",
		"/api/v1/owners",
		"/api/v1/identities",
		"/api/v1/certificates",
	} {
		if !strings.Contains(tests, want) {
			t.Errorf("TypeScript SDK test suite missing %q", want)
		}
	}
}

func TestJavaSDKDocsStayWired(t *testing.T) {
	doc := strings.ToLower(read(t, "features/client-sdks.md"))
	for _, want := range []string{
		"supported client sdks for go, typescript, python, and java",
		"com.trstctl:trstctl-sdk",
		"trstctlclient.fromenv",
		"problemexception",
		"issuepkisecret",
		"secret create/read/rotate/delete",
		"required mode",
		"served-path acceptance test",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("features/client-sdks.md missing Java SDK marker %q", want)
		}
	}
	readme := strings.ToLower(read(t, "../clients/sdk/README.md"))
	for _, want := range []string{
		"java sdk",
		"trstctl-java-sdk/1",
		"openapischemas.java",
		"auth + pki issue + secret",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("clients/sdk/README.md missing Java SDK marker %q", want)
		}
	}
	for _, path := range []string{
		"../clients/sdk/java/pom.xml",
		"../clients/sdk/java/src/main/java/com/trstctl/sdk/TrstctlClient.java",
		"../clients/sdk/java/src/main/java/com/trstctl/sdk/OpenApiSchemas.java",
		"../clients/sdk/java/src/main/java/com/trstctl/sdk/ProblemException.java",
		"../clients/sdk/java/scripts/gen_schemas.py",
		"../clients/sdk/java/scripts/run_tests.sh",
		"../clients/sdk/java/src/test/java/com/trstctl/sdk/TrstctlClientTest.java",
		"../internal/server/java_sdk_served_test.go",
	} {
		if _, err := os.Stat(filepath.FromSlash(path)); err != nil {
			t.Fatalf("Java SDK artifact %s missing: %v", path, err)
		}
	}
	client := read(t, "../clients/sdk/java/src/main/java/com/trstctl/sdk/TrstctlClient.java")
	for _, want := range []string{
		"Authorization",
		"Idempotency-Key",
		"Retry-After",
		"ProblemException",
		"issuePkiSecret",
		"rotateSecret",
	} {
		if !strings.Contains(client, want) {
			t.Errorf("Java SDK runtime missing %q", want)
		}
	}
	served := read(t, "../internal/server/java_sdk_served_test.go")
	for _, want := range []string{
		"TestJavaSDKAuthIssueAndSecretsRoundTripAgainstServedHandler",
		"TrstctlClient.fromEnv",
		"pkisecret.issued",
		"secret.deleted",
	} {
		if !strings.Contains(served, want) {
			t.Errorf("served Java SDK acceptance test missing %q", want)
		}
	}
}

func webClaimFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	roots := []string{"../web/src/pages", "../web/src/__tests__"}
	// The paid screens, when this checkout has them.
	if _, err := os.Stat("../ee/web/src"); err == nil {
		roots = append(roots, "../ee/web/src/pages", "../ee/web/src/__tests__")
	}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if strings.HasSuffix(path, ".tsx") || strings.HasSuffix(path, ".ts") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	return files
}

func openAPIPaths(t *testing.T) map[string]bool {
	t.Helper()
	var doc struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal([]byte(read(t, "../internal/api/testdata/openapi.golden.json")), &doc); err != nil {
		t.Fatalf("parse OpenAPI golden: %v", err)
	}
	out := make(map[string]bool, len(doc.Paths))
	for p := range doc.Paths {
		out[p] = true
	}
	return out
}

type openAPISchema struct {
	Properties map[string]openAPISchema `json:"properties"`
	Required   []string                 `json:"required"`
	Enum       []string                 `json:"enum"`
}

func openAPIComponentSchemas(t *testing.T) map[string]openAPISchema {
	t.Helper()
	var doc struct {
		Components struct {
			Schemas map[string]openAPISchema `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(read(t, "../internal/api/testdata/openapi.golden.json")), &doc); err != nil {
		t.Fatalf("parse OpenAPI golden: %v", err)
	}
	return doc.Components.Schemas
}

func openAPIOperationIDs(t *testing.T) map[string]bool {
	t.Helper()
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if err := json.Unmarshal([]byte(read(t, "../internal/api/testdata/openapi.golden.json")), &doc); err != nil {
		t.Fatalf("parse OpenAPI golden: %v", err)
	}
	out := map[string]bool{}
	for _, methods := range doc.Paths {
		for _, op := range methods {
			if op.OperationID != "" {
				out[op.OperationID] = true
			}
		}
	}
	return out
}

func assertRequiredFields(t *testing.T, schemas map[string]openAPISchema, name string, fields []string) {
	t.Helper()
	schema, ok := schemas[name]
	if !ok {
		t.Fatalf("OpenAPI schema %s missing", name)
	}
	required := map[string]bool{}
	for _, field := range schema.Required {
		required[field] = true
	}
	for _, field := range fields {
		if !required[field] {
			t.Errorf("OpenAPI schema %s should require %s", name, field)
		}
	}
}

func assertOptionalField(t *testing.T, schemas map[string]openAPISchema, name, field string) {
	t.Helper()
	schema, ok := schemas[name]
	if !ok {
		t.Fatalf("OpenAPI schema %s missing", name)
	}
	if _, ok := schema.Properties[field]; !ok {
		t.Errorf("OpenAPI schema %s should define optional field %s", name, field)
	}
	for _, required := range schema.Required {
		if required == field {
			t.Errorf("OpenAPI schema %s should keep %s optional for the internal-CA first-run flow", name, field)
		}
	}
}

func assertEnumContains(t *testing.T, schemas map[string]openAPISchema, name, field, value string) {
	t.Helper()
	schema, ok := schemas[name]
	if !ok {
		t.Fatalf("OpenAPI schema %s missing", name)
	}
	property, ok := schema.Properties[field]
	if !ok {
		t.Fatalf("OpenAPI schema %s missing property %s", name, field)
	}
	for _, got := range property.Enum {
		if got == value {
			return
		}
	}
	t.Errorf("OpenAPI schema %s property %s should include enum value %q", name, field, value)
}

func cliCommandNames() map[string]bool {
	out := map[string]bool{}
	for _, command := range cli.Commands() {
		out[strings.Join(command.Name, " ")] = true
	}
	return out
}

func TestWizardFirstCertificateContractIsBackedByOpenAPIAndStoreValidator(t *testing.T) {
	apiTS := read(t, "../web/src/lib/api.ts")
	wizardTS := read(t, "../web/src/pages/Wizard.tsx")
	wizardStep := read(t, "../web/src/pages/wizard/FirstCertificateStep.tsx")
	wizardAttempt := read(t, "../web/src/lib/wizardFirstCertificate.ts")
	wizardTest := read(t, "../web/src/__tests__/wizard.test.tsx")
	issuerStore := read(t, "../internal/store/issuer.go")

	if !strings.Contains(apiTS, "firstCertificateIdentityRequest") {
		t.Fatal("web API client should expose a firstCertificateIdentityRequest helper so DOCS-003 can pin the wizard payload to the OpenAPI IdentityRequest contract")
	}
	for _, want := range []string{
		`kind: "x509_certificate"`,
		"ownerId: string",
		"owner_id: ownerId",
		"firstCertificateIdentityRequest(input, input.ownerId)",
		`"first issuance via UI"`,
	} {
		if !strings.Contains(apiTS, want) {
			t.Errorf("first-certificate helper/client should contain %q", want)
		}
	}
	if strings.Contains(apiTS, `kind: "x509_ca"`) || strings.Contains(apiTS, `"kind":"x509_ca"`) {
		t.Error("wizard convenience client must not create a name-only x509_ca issuer")
	}
	// The owner/CSR operation moved out of the page. Pin both the rendered
	// component and its actual operation before checking the retained contract.
	requireAllContained(t, "DOCS-003", "Wizard.tsx", wizardTS,
		`import { FirstCertificateStep } from "@/pages/wizard/FirstCertificateStep"`,
		`<FirstCertificateStep onRecorded={onRecorded} onAgentFirst={startWithAgent} />`,
	)
	requireAllContained(t, "DOCS-003", "FirstCertificateStep.tsx", wizardStep,
		`from "@/lib/wizardFirstCertificate"`, "submitWizardCertificateAttempt(",
		"newWizardCertificateAttempt(input, principal)",
	)
	for _, want := range []string{
		"const clean = wizardCertificateForm.parse(input)",
		"input: Object.freeze(clean)",
		`name: z.string().trim().min(1).max(255)`,
		`applicationID: z.string().trim().min(1).max(255)`,
		`environment: z.string().trim().min(1).max(255)`,
		`kind: "workload"`,
		"application_id: current.input.applicationID",
		"environment: current.input.environment",
		`op.mutation<Owner>("/api/v1/owners", input, current.ownerKey)`,
		"op.mutation<Owner>(`/api/v1/owners/${encodeURIComponent(current.owner.id)}/attest`, {}, current.attestKey)",
		"!owner.ownership_complete || !owner.ownership_current",
		"ownerId: current.owner.id",
		"subjectCSRPEM: current.input.subjectCSRPEM",
		`...(current.input.name.startsWith("*.") ? { wildcardBlastRadiusAcknowledged: current.input.wildcardAck } : {})`,
		"submitFirstCertificateAttempt(current.issuance, current.principal,",
		"{ to, reason, subject_csr_pem: csr }, key)",
	} {
		if !strings.Contains(wizardAttempt, want) {
			t.Errorf("wizard operation must retain owner, CSR, idempotency and conditional wildcard acknowledgment; missing %q", want)
		}
	}
	if strings.Contains(wizardTS+wizardStep+wizardAttempt, "api.createIssuer") {
		t.Error("wizard should not post an issuer payload during first-run setup")
	}
	for _, want := range []string{
		"createIssuer).not.toHaveBeenCalled",
		`createOwner).toHaveBeenCalledWith({`,
		`attestOwner).toHaveBeenCalledWith("owner-1")`,
		`transitionIdentity).toHaveBeenCalledWith(expect.objectContaining({ to: "issued", subject_csr_pem: wizardFixtureCSR }))`,
		`findByRole("button", { name: "Download leaf certificate" })`,
	} {
		if !strings.Contains(wizardTest, want) {
			t.Errorf("wizard test should pin the served first-run contract with %q", want)
		}
	}

	schemas := openAPIComponentSchemas(t)
	assertRequiredFields(t, schemas, "OwnerRequest", []string{"kind", "name"})
	assertRequiredFields(t, schemas, "IdentityRequest", []string{"kind", "name", "owner_id"})
	assertOptionalField(t, schemas, "IdentityRequest", "issuer_id")
	assertRequiredFields(t, schemas, "TransitionRequest", []string{"to"})
	assertEnumContains(t, schemas, "IdentityRequest", "kind", "x509_certificate")
	assertEnumContains(t, schemas, "TransitionRequest", "to", "issued")
	if !strings.Contains(issuerStore, "must carry a certificate chain") {
		t.Error("issuer store validator should still reject name-only X.509 issuers; otherwise revisit the wizard docs contract")
	}
}

func TestFeatureLedgerSurfacesAreBackedByOpenAPIAndCLI(t *testing.T) {
	var ledger struct {
		Items []struct {
			ID         string   `json:"id"`
			APISurface []string `json:"api_surface"`
			CLISurface []string `json:"cli_surface"`
			APINA      string   `json:"api_na"`
			CLINA      string   `json:"cli_na"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(read(t, "../internal/featureparity/feature-map-backlog.json")), &ledger); err != nil {
		t.Fatalf("parse feature ledger: %v", err)
	}

	operations := openAPIOperationIDs(t)
	// Core PCAS routes attach to the served API at runtime, so they are absent
	// from the static base golden. Verify the registered route metadata too.
	for _, route := range succapi.Routes(nil) {
		if operations[route.OperationID] {
			t.Fatalf("duplicate attached OpenAPI operationId %q", route.OperationID)
		}
		operations[route.OperationID] = true
	}
	for _, route := range agidapi.Routes(nil) {
		if operations[route.OperationID] {
			t.Fatalf("duplicate attached OpenAPI operationId %q", route.OperationID)
		}
		operations[route.OperationID] = true
	}
	commands := cliCommandNames()
	for _, row := range ledger.Items {
		for _, op := range row.APISurface {
			if op == "" || row.APINA != "" {
				continue
			}
			if !operations[op] {
				t.Errorf("%s claims OpenAPI operationId %q, but neither the base golden nor core attached routes expose it", row.ID, op)
			}
		}
		for _, cmd := range row.CLISurface {
			if cmd == "" || row.CLINA != "" {
				continue
			}
			if !commands[cmd] {
				t.Errorf("%s claims CLI command %q, but internal/cli.Commands does not expose it", row.ID, cmd)
			}
		}
	}
}

// allMarkdown returns every Markdown file under the docs directory.
func allMarkdown(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, ".md") {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRequiredDocsExist: every required page exists and is a real page (has a
// heading and more than a stub of content).
func TestRequiredDocsExist(t *testing.T) {
	for _, p := range requiredPages {
		body := read(t, p)
		if len(strings.TrimSpace(body)) < 200 {
			t.Errorf("%s is too short to be a real documentation page (%d bytes)", p, len(body))
		}
		if !strings.Contains(body, "#") {
			t.Errorf("%s has no Markdown heading", p)
		}
	}
}

var mdLink = regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)

// TestNoBrokenInternalLinks: every relative Markdown link resolves to a file
// that exists. External (http/https/mailto) and pure-anchor links are skipped.
func TestNoBrokenInternalLinks(t *testing.T) {
	for _, f := range allMarkdown(t) {
		body := read(t, f)
		dir := filepath.Dir(f)
		for _, m := range mdLink.FindAllStringSubmatch(body, -1) {
			target := strings.TrimSpace(m[1])
			switch {
			case target == "",
				strings.HasPrefix(target, "http://"),
				strings.HasPrefix(target, "https://"),
				strings.HasPrefix(target, "mailto:"),
				strings.HasPrefix(target, "#"):
				continue
			}
			path := target
			if i := strings.IndexAny(path, "#?"); i >= 0 {
				path = path[:i]
			}
			if path == "" {
				continue
			}
			resolved := filepath.Join(dir, filepath.FromSlash(path))
			if !filepath.IsLocal(resolved) {
				t.Errorf("%s: link %q leaves the MkDocs documentation tree", f, target)
				continue
			}
			if _, err := os.Stat(resolved); err != nil {
				t.Errorf("%s: broken internal link %q (looked for %q)", f, target, resolved)
			}
		}
	}
}

// supportedPlatforms are the platforms trstctl ships for; install and uninstall
// must be documented for each.
var supportedPlatforms = []string{"Linux", "macOS", "Windows", "Docker", "Kubernetes"}

// TestInstallAndUninstallCoverAllPlatforms encodes "install/uninstall are
// documented for all supported platforms".
func TestInstallAndUninstallCoverAllPlatforms(t *testing.T) {
	for _, page := range []string{"install.md", "uninstall.md"} {
		body := read(t, page)
		for _, plat := range supportedPlatforms {
			if !strings.Contains(body, plat) {
				t.Errorf("%s does not document the %s platform", page, plat)
			}
		}
	}
}

// TestGettingStartedMatchesProduct encodes "a new user reaches a first cert in a
// few minutes following the docs, and the page is honest about timing": the
// getting-started page cites the real one-command eval, walks the real first-run
// wizard (S7.3) toward a first certificate, and backs its timing claim with the
// measured issuance figure (R1.4) rather than an unverified marketing number.
func TestGettingStartedMatchesProduct(t *testing.T) {
	body := read(t, "getting-started.md")
	lower := strings.ToLower(body)

	if !strings.Contains(lower, "minute") {
		t.Error("getting-started should set an honest first-cert time expectation in minutes")
	}
	if !strings.Contains(lower, "measured") || !strings.Contains(lower, "millisecond") {
		t.Error("getting-started should cite the measured issuance time (R1.4), not an unverified number")
	}
	if !strings.Contains(body, "docker compose") || !strings.Contains(body, "deploy/docker/docker-compose.yml") {
		t.Error("getting-started should cite the real Compose eval command")
	}
	if _, err := os.Stat(filepath.FromSlash("../deploy/docker/docker-compose.yml")); err != nil {
		t.Fatalf("the Compose file getting-started cites must exist: %v", err)
	}
	for _, step := range []string{"check signing health", "connect an agent (optional)", "first cert"} {
		if !strings.Contains(lower, step) {
			t.Errorf("getting-started should walk the wizard step %q", step)
		}
	}
	if strings.Contains(body, `{"kind":"x509_ca","name":"Primary CA"}`) {
		t.Error("getting-started must not show a name-only x509_ca issuer payload; served X.509 issuers require a certificate chain")
	}
	if !strings.Contains(lower, "external x.509 issuers require a certificate chain") {
		t.Error("getting-started should say external X.509 issuers require a certificate chain")
	}
}

// TestObservabilityDocIsReal cross-checks the observability page against the
// code: it documents the real endpoints and a metric the control plane actually
// emits, and the shipped Prometheus rules / dashboard exist.
func TestObservabilityDocIsReal(t *testing.T) {
	body := read(t, "observability.md")
	for _, want := range []string{"/metrics", "/readyz", "traceparent", "trstctl_http_requests_total"} {
		if !strings.Contains(body, want) {
			t.Errorf("observability.md should document %q", want)
		}
	}
	// The documented metric is the one the middleware emits.
	mw := read(t, "../internal/observ/middleware.go")
	if !strings.Contains(mw, "trstctl_http_requests_total") {
		t.Error("observability.md cites trstctl_http_requests_total but the middleware does not emit it")
	}
	// The control plane mounts the documented endpoints.
	srv := read(t, "../internal/server/server.go")
	if !strings.Contains(srv, "/metrics") || !strings.Contains(srv, "/readyz") {
		t.Error("observability.md documents /metrics and /readyz but the server does not mount them")
	}
	// The baseline operator assets exist.
	for _, f := range []string{"../deploy/observability/alerts.yml", "../deploy/observability/dashboard.json"} {
		if _, err := os.Stat(filepath.FromSlash(f)); err != nil {
			t.Errorf("missing operator asset %s: %v", f, err)
		}
	}
}

// TestObservabilityDocsCoverAsyncSpineAndFleetHealth pins OPS-002: the operator
// docs must name the async-spine and fleet-health metrics the shipped alert pack
// relies on, otherwise runbooks can ask for heartbeat percentages or worker health
// with no metric an operator can actually query.
func TestObservabilityDocsCoverAsyncSpineAndFleetHealth(t *testing.T) {
	body := read(t, "observability.md")
	for _, want := range []string{
		"trstctl_projection_lag_events",
		"trstctl_outbox_reconciliation_lag_events",
		"trstctl_outbox_delivery_timeouts_total",
		"trstctl_read_model_snapshot_last_success_timestamp_seconds",
		"trstctl_crl_last_regenerated_timestamp_seconds",
		"trstctl_audit_retention_failures_total",
		"trstctl_agent_enrollments_total",
		"trstctl_agent_heartbeats_total",
		"trstctl_agent_bulkhead_rejections_total",
		"trstctl_agents_stale_total",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("observability.md should document OPS-002 metric %q", want)
		}
	}

	alerts := read(t, "../deploy/observability/alerts.yml")
	for _, want := range []string{
		"TrstctlProjectionLagHigh",
		"TrstctlOutboxReconciliationLagHigh",
		"TrstctlReadModelSnapshotStale",
		"TrstctlCRLFreshnessStale",
		"TrstctlAuditRetentionFailing",
		"TrstctlAgentEnrollmentFailures",
		"TrstctlAgentHeartbeatFailures",
		"TrstctlAgentFleetStale",
		"runbooks/fleet-rollout.md",
		"runbooks/upgrade-rollback.md",
	} {
		if !strings.Contains(alerts, want) {
			t.Errorf("alerts.yml should include OPS-002 alert/runbook marker %q", want)
		}
	}
}

// TestObservabilityDocsCoverProjectionTailReadiness pins AUD-103's operator
// contract. A green database and event log are not enough when the relational
// read model stopped consuming that log; the public readiness example and the
// troubleshooting page must name the projection dependency and its no-restart
// recovery signal explicitly.
func TestObservabilityDocsCoverProjectionTailReadiness(t *testing.T) {
	observability := read(t, "observability.md")
	for _, want := range []string{
		`"projection":"ok"`,
		"failed sequence",
		"projection checkpoint",
		"without restarting",
	} {
		if !strings.Contains(observability, want) {
			t.Errorf("observability.md should document projection-tail readiness phrase %q", want)
		}
	}

	troubleshooting := read(t, "troubleshooting.md")
	for _, want := range []string{"projection tail", "failed sequence", "projection checkpoint"} {
		if !strings.Contains(strings.ToLower(troubleshooting), want) {
			t.Errorf("troubleshooting.md should document projection-tail recovery phrase %q", want)
		}
	}
}

// TestOperationsDocIsReal cross-checks the resilience page against the code: it
// documents the live-path controls (bulkheads, rate limiting with 429, graceful
// drain, fail-closed signing) and a setting the loader actually reads, and the
// server actually wires the bulkhead.
func TestOperationsDocIsReal(t *testing.T) {
	lower := strings.ToLower(read(t, "operations.md"))
	for _, want := range []string{"bulkhead", "rate limit", "429", "retry-after", "drain", "fail", "trstctl_outbox_delivery_timeouts_total"} {
		if !strings.Contains(lower, want) {
			t.Errorf("operations.md should cover %q", want)
		}
	}
	if !strings.Contains(read(t, "operations.md"), "TRSTCTL_RATE_LIMIT_REQUESTS") {
		t.Error("operations.md should document the rate-limit budget setting")
	}
	if code := read(t, "../internal/config/config.go"); !strings.Contains(code, "TRSTCTL_RATE_LIMIT_REQUESTS") {
		t.Error("TRSTCTL_RATE_LIMIT_REQUESTS is documented but the loader does not read it")
	}
	if srv := read(t, "../internal/server/server.go"); !strings.Contains(srv, "bulkhead") {
		t.Error("operations.md documents bulkheads but the server does not wire one")
	}
	if srv := read(t, "../internal/server/server.go"); !strings.Contains(srv, "trstctl_outbox_delivery_timeouts_total") {
		t.Error("operations.md documents the outbox timeout metric but the server does not emit it")
	}
}

// TestDisasterRecoveryDocIsReal cross-checks the DR page against the code: it
// documents the real backup/restore commands and recovery objectives, and the
// binary actually implements the flags it cites.
func TestDisasterRecoveryDocIsReal(t *testing.T) {
	body := read(t, "disaster-recovery.md")
	for _, want := range []string{"--backup", "--restore", "--full-backup-dir", "--full-restore-dir", "--backup-encryption-key-file", "TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE", "manifest.json", "postgres-state.jsonl", "RPO", "RTO", "event log", "rebuild"} {
		if !strings.Contains(body, want) {
			t.Errorf("disaster-recovery.md should cover %q", want)
		}
	}
	// The documented flags exist in the binary.
	main := read(t, "../cmd/trstctl/main.go")
	for _, flag := range []string{`"backup"`, `"restore"`, `"full-backup-dir"`, `"full-restore-dir"`, `"backup-encryption-key-file"`, `"allow-unencrypted-full-backup"`} {
		if !strings.Contains(main, flag) {
			t.Errorf("disaster-recovery.md documents a flag the binary does not define: %s", flag)
		}
	}
	serverBackup := read(t, "../internal/server/backup.go")
	for _, want := range []string{"RunFullBackup", "RunFullRestore", "WritePostgresState", "RestorePostgresState", "RestoreEncryptedFile", "VerifyLogMatchesWithKey", "Rebuild"} {
		if !strings.Contains(serverBackup, want) {
			t.Errorf("restore should wire %s into the served backup path", want)
		}
	}
	for _, script := range []string{"../scripts/dr/full-backup.sh", "../scripts/dr/full-restore.sh"} {
		if _, err := os.Stat(filepath.FromSlash(script)); err != nil {
			t.Errorf("DR runbook script missing: %s: %v", script, err)
		}
	}
}

// TestOperationsRunbooksAreLinkedAndReal (A246): the install, upgrade, restore
// and failover runbooks are reachable from the operations page, and every
// trstctl flag they tell an operator to run is one the binary defines.
func TestOperationsRunbooksAreLinkedAndReal(t *testing.T) {
	ops := read(t, "operations.md")
	main := read(t, "../cmd/trstctl/main.go")
	// The binary at the start of a command line or of inline code; "helm
	// rollback trstctl --wait" names the release, not the binary.
	flag := regexp.MustCompile("(?m)(?:^\\s*|`)trstctl (--[a-z][a-z-]+)")
	for _, runbook := range []string{"install.md", "upgrade-rollback.md", "compose-upgrade.md", "disaster-recovery-drill.md", "failover.md"} {
		if !strings.Contains(ops, "(runbooks/"+runbook+")") {
			t.Errorf("operations.md does not link runbooks/%s", runbook)
		}
		for _, m := range flag.FindAllStringSubmatch(read(t, "runbooks/"+runbook), -1) {
			if !strings.Contains(main, `"`+strings.TrimPrefix(m[1], "--")+`"`) {
				t.Errorf("runbooks/%s tells the operator to run %s, which cmd/trstctl does not define", runbook, m[1])
			}
		}
	}
}

// TestMigrationsDocIsReal cross-checks the migration runbook against the code: it
// documents the real commands and the advisory-lock / forward-only safeguards,
// and the binary and store actually implement what it cites.
func TestMigrationsDocIsReal(t *testing.T) {
	body := read(t, "migrations.md")
	for _, want := range []string{
		"--migrate-status", "--migrate", "--upgrade-preflight", "TRSTCTL_MIGRATE_AUTO",
		"advisory lock", "forward-only", "pg_advisory_lock", "rollback",
		"backup_required", "checksum_mismatch", "migration_running", "A failed upgrade",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("migrations.md should cover %q", want)
		}
	}
	// The documented flags exist in the binary.
	main := read(t, "../cmd/trstctl/main.go")
	for _, flag := range []string{`"migrate-status"`, `"migrate"`, `"upgrade-preflight"`} {
		if !strings.Contains(main, flag) {
			t.Errorf("migrations.md documents a flag the binary does not define: %s", flag)
		}
	}
	// The migration runner really takes the advisory lock the doc rests on.
	migrate := read(t, "../internal/store/migrate.go")
	if !strings.Contains(migrate, "pg_try_advisory_lock") || !strings.Contains(migrate, "MigrateAdvisoryLockKey") {
		t.Error("Migrate should serialize the run on a PostgreSQL advisory lock")
	}
	// Every blocker the doc names is one the preflight raises.
	preflight := read(t, "../internal/server/upgrade_preflight.go")
	for _, code := range []string{"backup_required", "checksum_mismatch", "migration_running"} {
		if !strings.Contains(preflight, `block("`+code+`"`) {
			t.Errorf("migrations.md names blocker %s, which the preflight does not raise", code)
		}
	}
	// The gate (TRSTCTL_MIGRATE_AUTO) is honored by config.
	if !strings.Contains(read(t, "../internal/config/config.go"), "TRSTCTL_MIGRATE_AUTO") {
		t.Error("the config loader should read TRSTCTL_MIGRATE_AUTO (the pre-migration backup gate)")
	}
}

var mdRef = regexp.MustCompile(`[\w./-]+\.md`)

// TestMkdocsNavResolves: every page the MkDocs nav references exists under the
// docs directory.
func TestMkdocsNavResolves(t *testing.T) {
	cfg := read(t, "../mkdocs.yml")
	refs := mdRef.FindAllString(cfg, -1)
	if len(refs) < len(requiredPages) {
		t.Fatalf("mkdocs.yml lists %d pages, fewer than the %d required", len(refs), len(requiredPages))
	}
	seen := map[string]bool{}
	for _, r := range refs {
		if seen[r] {
			continue
		}
		seen[r] = true
		if _, err := os.Stat(filepath.FromSlash(r)); err != nil {
			t.Errorf("mkdocs.yml nav references %q, which does not exist under docs/", r)
		}
	}
}

// navAllowlist names the Markdown pages that live under the MkDocs docs_dir —
// and are therefore rendered and published — while deliberately having no nav
// entry. Every entry states why. Keep this list short: an un-navigated page is
// still a live public URL that no menu reaches, so nothing routes a reviewer to
// it before it ships.
var navAllowlist = map[string]string{}

// TestMkdocsNavCoversEveryPage is the reverse direction of
// TestMkdocsNavResolves. MkDocs renders every Markdown file under docs_dir, not
// only the files the nav names, so a page with no nav entry still ships as a
// public URL that no menu leads to and no review path covers. Every page must be
// reachable from the nav, be moved out of docs_dir, or be on the
// explicitly-justified allowlist above.
func TestMkdocsNavCoversEveryPage(t *testing.T) {
	cfg := read(t, "../mkdocs.yml")
	navigated := map[string]bool{}
	for _, r := range mdRef.FindAllString(cfg, -1) {
		navigated[filepath.ToSlash(r)] = true
	}
	for _, page := range allMarkdown(t) {
		rel := filepath.ToSlash(page)
		if navigated[rel] {
			continue
		}
		if reason, ok := navAllowlist[rel]; ok {
			if strings.TrimSpace(reason) == "" {
				t.Errorf("navAllowlist[%q] must state why the page is published without a nav entry", rel)
			}
			continue
		}
		t.Errorf("docs/%s is rendered and published by MkDocs but no nav entry reaches it; add it to the nav in mkdocs.yml, move it out of docs_dir, or add it to navAllowlist with a stated reason", rel)
	}
	for rel := range navAllowlist {
		if _, err := os.Stat(filepath.FromSlash(rel)); err != nil {
			t.Errorf("navAllowlist names %q, which no longer exists under docs/; drop the stale entry", rel)
		} else if navigated[rel] {
			t.Errorf("navAllowlist names %q, which the nav now reaches; drop the stale entry", rel)
		}
	}
}

// TestConnectorGuideTracksSDK: the connector authoring guide names the real SDK
// surface, and those symbols still exist in the SDK.
func TestConnectorGuideTracksSDK(t *testing.T) {
	body := read(t, "guides/connector-authoring.md")
	for _, sym := range []string{"Connector", "Deploy", "Capabilities", "Sandbox"} {
		if !strings.Contains(body, sym) {
			t.Errorf("connector guide should reference the SDK symbol %q", sym)
		}
	}
	sdk := read(t, "../internal/connector/connector.go")
	for _, sym := range []string{"Connector", "Sandbox"} {
		if !strings.Contains(sdk, sym) {
			t.Errorf("internal/connector no longer defines %q; the guide is stale", sym)
		}
	}
}

// TestPluginGuideTracksHost: the plugin authoring guide covers the capability
// model of the real WASM plugin host.
func TestPluginGuideTracksHost(t *testing.T) {
	lower := strings.ToLower(read(t, "guides/plugin-authoring.md"))
	for _, term := range []string{"capabilit", "grant", "wazero", "conformance"} {
		if !strings.Contains(lower, term) {
			t.Errorf("plugin guide should cover %q", term)
		}
	}
}

// TestConfigurationDocCitesRealEnvVars: the configuration reference documents
// environment variables that the config loader actually reads.
func TestConfigurationDocCitesRealEnvVars(t *testing.T) {
	body := read(t, "configuration.md")
	code := read(t, "../internal/config/config.go")
	for _, env := range []string{"TRSTCTL_POSTGRES_MODE", "TRSTCTL_NATS_URL", "TRSTCTL_TELEMETRY_ENABLED", "TRSTCTL_SERVER_ADDR", "TRSTCTL_AUDIT_SIGNING_KEY_FILE", "TRSTCTL_AUDIT_RETENTION", "TRSTCTL_RATE_LIMIT_REQUESTS", "TRSTCTL_SECRETS_KEK_FILE", "TRSTCTL_SIGNER_MODE", "TRSTCTL_SIGNER_AUTH_SECRET_FILE", "TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND", "TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER", "TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX", "TRSTCTL_CA_CERT_FILE", "TRSTCTL_CA_PUBLIC_CERT_FILE"} {
		if !strings.Contains(body, env) {
			t.Errorf("configuration.md should document %s", env)
		}
		if !strings.Contains(code, env) {
			t.Errorf("%s is documented but internal/config does not read it; the doc is stale", env)
		}
	}
}

type embeddedPGDocsManifest struct {
	Archives []struct {
		Arch string `json:"arch"`
	} `json:"archives"`
	RuntimeEnforced       bool `json:"runtimeEnforced"`
	ShippedInReleaseImage bool `json:"shippedInReleaseImage"`
}

// TestBundledEvalDocsMatchRuntimePins is the DOCS-003 regression guard. The
// single-binary eval docs must be as precise as the runtime: bundled PostgreSQL is
// allowed only for host archives with committed pins, fetches its runtime on first
// use, and fails closed instead of silently running an unverified binary.
func TestBundledEvalDocsMatchRuntimePins(t *testing.T) {
	var manifest embeddedPGDocsManifest
	if err := json.Unmarshal([]byte(read(t, "../deploy/supply-chain/embedded-postgres.json")), &manifest); err != nil {
		t.Fatalf("parse embedded-postgres manifest: %v", err)
	}
	if !manifest.RuntimeEnforced {
		t.Fatal("embedded-postgres manifest no longer says runtimeEnforced=true; revisit bundled eval docs")
	}
	if manifest.ShippedInReleaseImage {
		t.Fatal("embedded-postgres manifest says the binary ships in release images; revisit bundled eval docs")
	}
	if len(manifest.Archives) == 0 {
		t.Fatal("embedded-postgres manifest has no pinned host archives")
	}

	config := read(t, "configuration.md")
	gettingStarted := read(t, "getting-started.md")
	readme := read(t, "../README.md")
	supplyChainReadme := read(t, "../deploy/supply-chain/README.md")

	for _, page := range []struct {
		name string
		body string
	}{
		{"configuration.md", config},
		{"getting-started.md", gettingStarted},
		{"README.md", readme},
		{"deploy/supply-chain/README.md", supplyChainReadme},
	} {
		low := strings.ToLower(page.body)
		if strings.Contains(low, "no external dependencies") {
			t.Errorf("%s makes an overbroad bundled-eval dependency claim (DOCS-003)", page.name)
		}
		if strings.Contains(low, "complete single-node evaluation stack out of the box") ||
			strings.Contains(low, "serves out of the box") {
			t.Errorf("%s uses the stale bundled-eval out-of-the-box claim (DOCS-003)", page.name)
		}
	}

	for _, page := range []struct {
		name string
		body string
	}{
		{"configuration.md", config},
		{"getting-started.md", gettingStarted},
	} {
		normalized := strings.Join(strings.Fields(page.body), " ")
		for _, want := range []string{
			"deploy/supply-chain/embedded-postgres.json",
			"fails closed",
			"downloads",
			"first use",
			"TRSTCTL_POSTGRES_MODE=external",
		} {
			if !strings.Contains(normalized, want) {
				t.Errorf("%s should document bundled eval runtime constraint %q (DOCS-003)", page.name, want)
			}
		}
		for _, archive := range manifest.Archives {
			if !strings.Contains(page.body, archive.Arch) {
				t.Errorf("%s should name pinned embedded-postgres host archive %q (DOCS-003)", page.name, archive.Arch)
			}
		}
	}
}

// TestComplianceDocIsHonest encodes the R2.1 acceptance "state explicitly which
// framework controls this enables vs. what the operator must still do (no
// overclaiming)": the compliance page must frame controls as enabled (not
// certified), assign the operator their responsibilities, document the
// tamper-evidence model, and cite the real audit signing-key setting.
func TestComplianceDocIsHonest(t *testing.T) {
	body := read(t, "compliance.md")
	lower := strings.ToLower(body)

	for _, marker := range []string{"operator", "enables", "tamper", "retention"} {
		if !strings.Contains(lower, marker) {
			t.Errorf("compliance.md should address %q", marker)
		}
	}
	// No-overclaiming: an explicit disclaimer that deploying trstctl is not itself
	// compliance/certification.
	if !strings.Contains(lower, "not a claim") && !strings.Contains(lower, "certification is yours") {
		t.Error("compliance.md must explicitly disclaim that trstctl alone makes you compliant/certified")
	}
	// Reality cross-check: it points at a setting the config loader actually reads.
	if !strings.Contains(body, "TRSTCTL_AUDIT_SIGNING_KEY_FILE") {
		t.Error("compliance.md should reference the persistent audit signing-key setting")
	}
	code := read(t, "../internal/config/config.go")
	if !strings.Contains(code, "TRSTCTL_AUDIT_SIGNING_KEY_FILE") {
		t.Error("TRSTCTL_AUDIT_SIGNING_KEY_FILE is referenced in docs but the config loader does not read it")
	}
}

// TestCLIDocCitesRealCommands: the CLI reference documents command groups that
// the CLI actually serves.
func TestCLIDocCitesRealCommands(t *testing.T) {
	body := read(t, "cli.md")
	cmd := read(t, "../internal/cli/command.go")
	for _, group := range []string{"owners", "issuers", "identities", "certificates", "risk", "agents"} {
		if !strings.Contains(body, group) {
			t.Errorf("cli.md should document the %q command group", group)
		}
		if !strings.Contains(cmd, group) {
			t.Errorf("%q is documented but is not a real CLI command group", group)
		}
	}
}

func TestSPIREUpstreamAuthorityDocsStayWired(t *testing.T) {
	for _, path := range []string{
		"features/workload-identity.md",
		"journeys/kubernetes-workload-identity.md",
		"configuration.md",
		"limitations.md",
		"glossary.md",
	} {
		body := strings.ToLower(read(t, path))
		for _, marker := range []string{"spire", "upstream authority", "trstctl-spire-upstream-authority"} {
			if !strings.Contains(body, marker) {
				t.Errorf("%s should document the SPIRE upstream authority plugin with marker %q", path, marker)
			}
		}
	}
	apiRoutes := servedAPIRouteRegistry(t)
	for _, marker := range []string{"issueIntermediateCAFromCSR", "/api/v1/ca/authorities/{id}/intermediates/csr"} {
		if !strings.Contains(apiRoutes, marker) {
			t.Errorf("served API route registry should contain %q", marker)
		}
	}
	plugin := read(t, "../internal/spireupstream/plugin.go")
	for _, marker := range []string{"MintX509CAAndSubscribe", "PublishJWTKeyAndSubscribe", "Idempotency-Key"} {
		if !strings.Contains(plugin, marker) {
			t.Errorf("SPIRE upstream plugin should contain %q", marker)
		}
	}
	e2e := read(t, "../test/e2e/spire/spire_e2e_test.go")
	for _, marker := range []string{"ghcr.io/spiffe/spire-server", "x509", "mint", "VerifyLeafSignedByCA"} {
		if !strings.Contains(e2e, marker) {
			t.Errorf("SPIRE e2e should prove real container minting with marker %q", marker)
		}
	}
}

// --- R2.6: documentation honesty -------------------------------------------

// TestNoFullyFunctionalClaim: the docs must not claim the product is "fully
// functional" (the overclaim the audit flagged). "No feature gating" is the real,
// intended point and is allowed; "fully functional" is not.
func TestNoFullyFunctionalClaim(t *testing.T) {
	for _, f := range []string{"index.md", "../README.md"} {
		lower := strings.ToLower(read(t, f))
		if strings.Contains(lower, "fully functional") || strings.Contains(lower, "fully-functional") {
			t.Errorf("%s still claims the product is \"fully functional\" — replace with an honest statement", f)
		}
	}
}

// TestLimitationsStatementIsHonest: a current-limitations page exists and is
// honest about what the running binary serves today vs. what is library-level,
// naming the not-yet-served surfaces the audit called out.
func TestLimitationsStatementIsHonest(t *testing.T) {
	lower := strings.ToLower(read(t, "limitations.md"))
	// It distinguishes served-from-the-binary from built-as-a-library.
	if !strings.Contains(lower, "served") && !strings.Contains(lower, "runtime") {
		t.Error("limitations.md should distinguish what the running binary serves from what is library-level")
	}
	// It names the concrete not-yet-served surfaces (honesty, not vibes).
	for _, surface := range []string{"est", "scep", "spiffe", "wasm", "http-01"} {
		if !strings.Contains(lower, surface) {
			t.Errorf("limitations.md should be specific about %q (a known not-yet-served surface)", surface)
		}
	}
	// index.md links to it so a reader actually finds it.
	if !strings.Contains(read(t, "index.md"), "limitations.md") {
		t.Error("index.md should link to the limitations page")
	}
}

// servedClaim describes a capability whose served-vs-library status the docs must
// state HONESTLY, with the disclosure bound to the code so it cannot drift.
//
// codeServed(t) reports whether the running binary ACTUALLY serves the capability
// today (by inspecting the served composition / wiring). The reality-bind:
//   - while the code does NOT serve it, the disclosure markers MUST be present
//     and a "served" claim MUST be absent (catches an over-claim);
//   - if a future change DOES serve it (codeServed flips true), the test demands
//     the not-yet-served disclosure be removed (catches a stale under-claim that
//     would now itself be a lie).
//
// This is what makes a future over-claim of OIDC login / the React console / the
// AI surface as "served" fail `go test ./docs/...` (SEC-001, WIRE-001,
// SURFACE-001/002/003 — the served-vs-library honesty cluster).
type servedClaim struct {
	name string
	// disclosureMarkers are lowercase phrases limitations.md must contain while the
	// capability is not served (the honest "built/tested, not yet served" wording).
	disclosureMarkers []string
	// epic is the wire-in epic id limitations.md must link so the closure path is
	// traceable (EXC-WIRE-01 for auth, EXC-WIRE-04 for the console + AI surface).
	epic string
	// servedClaims are phrasings that would over-claim the capability as served;
	// none may appear in limitations.md while codeServed is false.
	overClaims []string
	// codeServed inspects the repo and reports whether the served binary wires the
	// capability today.
	codeServed func(t *testing.T) bool
}

// serverComposesAuth reports whether the served composition (internal/server)
// wires interactive OIDC browser login via api.WithAuth. The docs bind served
// OIDC claims to this seam so a future removal or replacement has to update both.
func serverComposesAuth(t *testing.T) bool {
	t.Helper()
	for _, f := range nonTestGoFiles(t, "../internal/server") {
		if strings.Contains(read(t, f), "WithAuth(") {
			return true
		}
	}
	return false
}

// apiServesAISurface reports whether the served API/server wires the AI surface
// (the model adapter, RCA pipeline, or MCP server) into a served endpoint.
func apiServesAISurface(t *testing.T) bool {
	t.Helper()
	for _, dir := range []string{"../internal/api", "../internal/server"} {
		for _, f := range nonTestGoFiles(t, dir) {
			src := read(t, f)
			for _, imp := range []string{
				`trstctl.com/trstctl/internal/aimodel"`,
				`trstctl.com/trstctl/internal/rca"`,
				`trstctl.com/trstctl/internal/mcpserver"`,
			} {
				if strings.Contains(src, imp) {
					return true
				}
			}
		}
	}
	return false
}

// binaryServesIssuanceProtocols reports whether the served binary mounts ANY of the
// non-ACME-DNS issuance protocol servers (EST, SCEP, CMP, SPIFFE, SSH) or the ACME
// server itself — i.e. whether the running control plane imports an
// internal/protocols/* package on its served path. The limitations and feature docs
// bind protocol served/library claims to this import reality.
//
// It deliberately ignores the DNS-01 *solver* import path: the acme DNS solver
// packages legitimately reference internal/protocols/acme without the ACME server
// being served, so a substring match on "internal/protocols" alone would
// false-positive. We match the specific server packages.
func binaryServesIssuanceProtocols(t *testing.T) bool {
	t.Helper()
	protocolImports := []string{
		`trstctl.com/trstctl/internal/protocols/acme"`,
		`trstctl.com/trstctl/internal/protocols/est"`,
		`trstctl.com/trstctl/internal/protocols/scep"`,
		`trstctl.com/trstctl/internal/protocols/cmp"`,
		`trstctl.com/trstctl/internal/protocols/spiffe"`,
		`trstctl.com/trstctl/internal/protocols/ssh"`,
	}
	for _, dir := range []string{"../internal/api", "../internal/server", "../cmd/trstctl"} {
		for _, f := range nonTestGoFiles(t, dir) {
			src := read(t, f)
			for _, imp := range protocolImports {
				if strings.Contains(src, imp) {
					return true
				}
			}
		}
	}
	return false
}

// serverComposesPolicyGate reports whether the served composition (internal/api or
// internal/server) wires the OPA/Rego policy engine onto a served route by
// importing internal/policy. Today it does not — the engine is library-only
// (SEC-005). When EXC-WIRE-03 gates the served mutation path on it, the import
// appears and this flips true, forcing the not-yet-served disclosure to be retired.
func serverComposesPolicyGate(t *testing.T) bool {
	t.Helper()
	for _, dir := range []string{"../internal/api", "../internal/server"} {
		for _, f := range nonTestGoFiles(t, dir) {
			if strings.Contains(read(t, f), `trstctl.com/trstctl/internal/policy"`) {
				return true
			}
		}
	}
	return false
}

// serverEnforcesRASeparation reports whether a served route enforces the RA
// request/approve/issue separation — either by importing the approval workflow
// package into the served composition or by GATING a served route on the
// certs:request / certs:issue permissions (the route registry binds a route to a
// permission via `perm: authz.X`, and a handler may also call guard(authz.X, …)).
// Today none holds (SEC-002): the served issuance path is an identities:write
// transition and the approval package has no served importer. It deliberately
// does NOT match a bare mention of the constant — e.g. `string(authz.CertsRequest)`
// in the token-create command lists it as an available token SCOPE, which does not
// gate a served route — so only a real route binding flips this true (EXC-WIRE-03).
func serverEnforcesRASeparation(t *testing.T) bool {
	t.Helper()
	for _, dir := range []string{"../internal/api", "../internal/server"} {
		for _, f := range nonTestGoFiles(t, dir) {
			src := read(t, f)
			if strings.Contains(src, `trstctl.com/trstctl/internal/approval"`) {
				return true
			}
			// A served route GATED on an RA permission: the route-registry binding
			// (`perm: authz.CertsIssue`) or a direct guard(authz.CertsIssue, …) call.
			for _, perm := range []string{"CertsIssue", "CertsRequest"} {
				if strings.Contains(src, "perm: authz."+perm) || strings.Contains(src, "guard(authz."+perm) {
					return true
				}
			}
		}
	}
	return false
}

// binaryMapsPerUserTenant reports whether the served browser-login path maps a
// user to a real per-user tenant rather than the single configured DefaultTenant.
// Today it does not (TENANT-004): authCallback issues the session with
// a.auth.DefaultTenant. When EXC-WIRE-01 derives the tenant from the OIDC
// subject/claims at session issue, that DefaultTenant-at-issue pattern is gone and
// this flips true, forcing the disclosure to be retired.
func binaryMapsPerUserTenant(t *testing.T) bool {
	t.Helper()
	auth := read(t, "../internal/api/auth.go")
	// The unwired state: the session is issued with the configured DefaultTenant. If
	// that exact pattern is no longer present, per-user mapping has landed.
	return !strings.Contains(auth, "Sessions.Issue(claims.Subject, a.auth.DefaultTenant")
}

// binaryServesReactConsole reports whether the embedded web UI is a real built
// bundle (a hashed Vite asset) rather than the committed placeholder shell.
func binaryServesReactConsole(t *testing.T) bool {
	t.Helper()
	idx := read(t, "../internal/webui/dist/index.html")
	// The placeholder explicitly says the UI has not been built. A real Vite build
	// has no such text and injects a hashed module script.
	placeholder := strings.Contains(strings.ToLower(idx), "has not been built")
	hashedBundle := strings.Contains(idx, "assets/index-") || strings.Contains(idx, "<script")
	return hashedBundle && !placeholder
}

// nonTestGoFiles returns the non-test .go files directly under dir.
func nonTestGoFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.FromSlash(dir))
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		out = append(out, dir+"/"+e.Name())
	}
	return out
}

// TestServedVsLibraryStatusIsHonestAndCodeBound is the anti-vacuous-green guard for
// the served-vs-library honesty cluster (SEC-001, WIRE-001, SURFACE-001/002/003):
// the served-vs-library status in limitations.md is asserted to MATCH THE CODE, in
// both directions. A future PR that claims a capability as "served" while the
// binary does not wire it — or leaves a stale not-yet-served disclosure after code
// wires it — fails here.
func TestServedVsLibraryStatusIsHonestAndCodeBound(t *testing.T) {
	lim := read(t, "limitations.md")
	// Collapse whitespace so a marker/over-claim is matched even when the Markdown
	// source wraps it across lines (the disclosures are prose, not single tokens).
	low := strings.Join(strings.Fields(strings.ToLower(stripFeatureServedStateMatrix(lim))), " ")

	claims := []servedClaim{
		{
			name:              "OIDC browser login & sessions (F13)",
			disclosureMarkers: []string{"oidc browser login", "/auth/login", "not yet served by the binary"},
			epic:              "EXC-WIRE-01",
			// Must not assert the browser login routes are served.
			overClaims: []string{
				"oidc sso login is served",
				"/auth/login is served",
				"browser login is served",
			},
			codeServed: serverComposesAuth,
		},
		{
			// SURFACE-001: EXC-WIRE-04 now SERVES the console (the committed
			// internal/webui/dist embed is a real Vite build, so binaryServesReactConsole
			// returns true and the served branch retires the disclosure below). The
			// not-served marker is the CONSOLE-SPECIFIC "embedded build is a placeholder"
			// (not the generic "not yet served by the binary", which other still-unserved
			// claims like the AI surface legitimately use — pairing on the generic phrase
			// would false-positive once the console is served while AI is not). If the
			// console ever regresses to the placeholder, binaryServesReactConsole flips to
			// false and this requires the honest "placeholder" disclosure to reappear.
			name:              "React web console (F12)",
			disclosureMarkers: []string{"react web console", "embedded build is a placeholder"},
			epic:              "EXC-WIRE-04",
			overClaims: []string{
				"web ui is served",
			},
			codeServed: binaryServesReactConsole,
		},
		{
			name:              "AI / RCA / MCP surface (F76/F77/F78)",
			disclosureMarkers: []string{"mcp server", "rca", "not yet served by the binary"},
			epic:              "EXC-WIRE-04",
			overClaims: []string{
				"the mcp server is served",
				"the rca pipeline is served",
				"the ai surface is served",
			},
			codeServed: apiServesAISurface,
		},
		{
			// INTEROP-001/004: the issuance protocol servers (ACME, EST, SCEP, CMP,
			// SPIFFE Workload API, SSH CA) are library-complete and tested but not
			// served end-to-end by the binary. A future PR that mounts a protocol on
			// the served listener (EXC-WIRE-02) must retire this disclosure; a PR that
			// claims a protocol is served while the binary still does not import it
			// fails here.
			name:              "Issuance protocols served end-to-end (ACME/EST/SCEP/CMP/SPIFFE/SSH)",
			disclosureMarkers: []string{"not served end-to-end by the running binary", "spiffe workload api"},
			epic:              "EXC-WIRE-02",
			overClaims: []string{
				"the est server is served",
				"the scep server is served",
				"the cmp server is served",
				"the spiffe workload api is served",
				"the ssh ca is served end-to-end",
				"these protocols are served end-to-end by the running binary",
			},
			codeServed: binaryServesIssuanceProtocols,
		},
		{
			// SEC-005: the OPA/Rego policy gate (default-deny on issue/deploy/revoke)
			// is real, tested library code but the served binary never invokes it. A
			// future PR that wires internal/policy into the served mutation path
			// (EXC-WIRE-03) must retire this disclosure; a PR that claims it is served
			// while the binary still does not import internal/policy fails here.
			name:              "OPA/Rego policy gate on the served mutation path (SEC-005)",
			disclosureMarkers: []string{"opa/rego policy gate", "the served binary never invokes it"},
			epic:              "EXC-WIRE-03",
			overClaims: []string{
				"the opa policy gate is served",
				"the rego policy gate is served",
				"the policy engine gates the served",
			},
			codeServed: serverComposesPolicyGate,
		},
		{
			// SEC-002: RA separation & dual-control approval are modeled and tested in
			// the RBAC/approval libraries but enforced on no served route. A future PR
			// that gates a served request/approve/issue flow on certs:request/certs:issue
			// (EXC-WIRE-03) must retire this disclosure; a PR that claims RA separation is
			// served while no served route uses it fails here.
			name:              "RA separation & dual-control on a served route (SEC-002)",
			disclosureMarkers: []string{"registration-authority (ra) separation", "not yet enforced on any served route"},
			epic:              "EXC-WIRE-03",
			overClaims: []string{
				"ra separation is served",
				"dual control is served",
				"the approval workflow is served",
			},
			codeServed: serverEnforcesRASeparation,
		},
		{
			// TENANT-004: browser/OIDC logins all map to a single DefaultTenant; per-user
			// tenant mapping is not yet wired. A future PR that maps the OIDC subject/claims
			// to the real tenant at session issue (EXC-WIRE-01) must retire this disclosure;
			// a PR that claims per-user tenant mapping is served while auth.go still issues
			// sessions with the configured DefaultTenant fails here.
			name:              "Per-user tenant mapping for browser logins (TENANT-004)",
			disclosureMarkers: []string{"per-user tenant mapping is not yet wired", "defaulttenant"},
			epic:              "EXC-WIRE-01",
			overClaims: []string{
				"per-user tenant mapping is served",
				"per-user tenant mapping is wired",
			},
			codeServed: binaryMapsPerUserTenant,
		},
	}

	for _, c := range claims {
		served := c.codeServed(t)
		if served {
			// The capability is now genuinely served: the not-yet-served disclosure
			// would itself be an (under-)claim, so it must have been retired. If all of
			// this claim's specific not-served markers are still present, the
			// disclosure was not updated.
			if containsAll(low, c.disclosureMarkers) {
				t.Errorf("%s appears to be SERVED in code now, but limitations.md still discloses it as not-yet-served — update the disclosure (the wire-in epic %s closed)", c.name, c.epic)
			}
			continue
		}
		// Not served: the honest disclosure must be present, link the epic, and
		// carry no over-claim.
		for _, m := range c.disclosureMarkers {
			if !strings.Contains(low, m) {
				t.Errorf("limitations.md must disclose %s as built/tested-but-not-served (missing marker %q)", c.name, m)
			}
		}
		if !strings.Contains(lim, c.epic) {
			t.Errorf("limitations.md must link the wire-in epic %s for %s so the closure path is traceable", c.epic, c.name)
		}
		for _, oc := range c.overClaims {
			if strings.Contains(low, oc) {
				t.Errorf("limitations.md over-claims %s as served (%q) while the binary does not wire it", c.name, oc)
			}
		}
	}

	// Reality anchor: api.WithAuth is the seam the OIDC disclosure rests on. It must
	// keep existing even while the server does not call it, so the
	// not-yet-served-but-built claim is grounded in real code (fail loudly, rather
	// than silently-stale green, if the seam is ever removed).
	if !serverComposesAuth(t) && !apiHasWithAuthOption(t) {
		t.Error("internal/api no longer exposes WithAuth; the OIDC served-vs-library disclosure has no code anchor — revisit this reality test")
	}

	// Reality anchors for the SEC-005 / SEC-002 / TENANT-004 disclosures: the library
	// code each rests on must keep existing while it is not served, so a "built but
	// not served" claim is grounded (fail loudly if a seam is removed, rather than a
	// silently-stale green disclosure).
	if !strings.Contains(read(t, "../internal/policy/policy.go"), "func (e *Engine) Evaluate(") {
		t.Error("internal/policy no longer exposes Engine.Evaluate; the SEC-005 policy-gate disclosure has no code anchor — revisit this reality test")
	}
	if !strings.Contains(read(t, "../internal/authz/authz.go"), "CertsIssue") ||
		!strings.Contains(read(t, "../internal/authz/authz.go"), "CertsRequest") {
		t.Error("internal/authz no longer defines the certs:request/certs:issue RA-separation permissions; the SEC-002 disclosure has no code anchor — revisit this reality test")
	}
	if !strings.Contains(read(t, "../internal/api/auth.go"), "DefaultTenant") {
		t.Error("internal/api/auth.go no longer references DefaultTenant; the TENANT-004 single-tenant disclosure has no code anchor — revisit this reality test")
	}
}

// claimLedgerDocs returns the high-traffic docs surfaces where served/library
// product claims most often appear. DOCS-004 exists because prior reality tests
// were too concentrated on limitations.md; this ledger makes feature pages,
// onboarding docs, runbooks, and Helm operator comments part of the docs gate.
func claimLedgerDocs(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	add := func(path string) {
		out[path] = strings.Join(strings.Fields(strings.ToLower(read(t, path))), " ")
	}
	featureFiles, err := filepath.Glob(filepath.FromSlash("features/*.md"))
	if err != nil {
		t.Fatalf("list feature docs: %v", err)
	}
	if len(featureFiles) < 10 {
		t.Fatalf("feature-doc claim ledger saw only %d pages; expected the full docs/features surface", len(featureFiles))
	}
	for _, f := range featureFiles {
		add(filepath.ToSlash(f))
	}
	for _, f := range []string{
		"getting-started.md",
		"install.md",
		"runbooks/incident-response.md",
		"../deploy/helm/trstctl/values.yaml",
	} {
		add(f)
	}
	return out
}

func assertClaimReality(t *testing.T, page, body, claim string, served bool, servedMarkers, unservedMarkers, forbidden []string) {
	t.Helper()
	if served {
		for _, m := range servedMarkers {
			if !strings.Contains(body, m) {
				t.Errorf("%s should describe %s as served using marker %q", page, claim, m)
			}
		}
		for _, m := range append(unservedMarkers, forbidden...) {
			if strings.Contains(body, m) {
				t.Errorf("%s still carries stale not-served/forbidden wording for served %s: %q", page, claim, m)
			}
		}
		return
	}
	for _, m := range unservedMarkers {
		if !strings.Contains(body, m) {
			t.Errorf("%s should disclose %s as not served using marker %q", page, claim, m)
		}
	}
	for _, m := range append(servedMarkers, forbidden...) {
		if strings.Contains(body, m) {
			t.Errorf("%s over-claims unserved %s with marker %q", page, claim, m)
		}
	}
}

func apiServesCAHierarchyRootIntermediate(t *testing.T) bool {
	t.Helper()
	const hierarchyImport = `trstctl.com/trstctl/internal/ca/hierarchy"`
	for _, dir := range []string{"../internal/api", "../internal/server", "../cmd/trstctl"} {
		for _, f := range nonTestGoFiles(t, dir) {
			if strings.Contains(read(t, f), hierarchyImport) {
				return true
			}
		}
	}
	return false
}

func apiServesCAHierarchyRotation(t *testing.T) bool {
	t.Helper()
	apiRoutes := servedAPIRouteRegistry(t)
	return strings.Contains(apiRoutes, `"/api/v1/ca/authorities/{id}/rotate"`) ||
		strings.Contains(apiRoutes, "rotateCA")
}

// servedAPIRouteRegistry is the served route table: api.go plus the
// routes_*.go files that hold each surface's route rows.
func servedAPIRouteRegistry(t *testing.T) string {
	t.Helper()
	var registry strings.Builder
	for _, path := range nonTestGoFiles(t, "../internal/api") {
		if name := filepath.Base(path); name == "api.go" || strings.HasPrefix(name, "routes_") {
			registry.WriteString(read(t, path))
		}
	}
	return registry.String()
}

// TestHighTrafficClaimLedgerMatchesCodeReality extends the served/library guard
// beyond limitations.md. It binds the specific stale surfaces cited by DOCS-004 to
// code reality and rejects broad bundled-eval claims on feature pages.
func TestHighTrafficClaimLedgerMatchesCodeReality(t *testing.T) {
	ledger := claimLedgerDocs(t)

	for _, required := range []string{
		"features/platform-and-api.md",
		"features/graph-query-ai.md",
		"getting-started.md",
		"install.md",
		"runbooks/incident-response.md",
		"../deploy/helm/trstctl/values.yaml",
	} {
		if _, ok := ledger[required]; !ok {
			t.Fatalf("claim ledger does not include %s", required)
		}
	}

	platform := ledger["features/platform-and-api.md"]
	graphAI := ledger["features/graph-query-ai.md"]
	incident := ledger["runbooks/incident-response.md"]
	incidentRaw := strings.ToLower(read(t, "runbooks/incident-response.md"))
	install := ledger["install.md"]
	helmValues := ledger["../deploy/helm/trstctl/values.yaml"]

	for _, stale := range []string{"zero external dependencies", "no external dependencies", "complete single-node evaluation stack out of the box", "serves out of the box"} {
		if strings.Contains(platform, stale) {
			t.Errorf("features/platform-and-api.md still makes an overbroad bundled-eval claim: %q", stale)
		}
	}
	for _, want := range []string{"embedded-postgres.json", "linux-amd64", "linux-arm64v8", "darwin-amd64", "darwin-arm64v8", "fails closed"} {
		if !strings.Contains(platform, want) {
			t.Errorf("features/platform-and-api.md should bind bundled eval to runtime pin/fail-closed detail %q", want)
		}
	}

	assertClaimReality(t, "features/platform-and-api.md", platform, "OIDC browser login", serverComposesAuth(t),
		[]string{"/auth/login", "/auth/callback", "auth.oidc.enabled", "served"},
		[]string{"not yet served", "library-only"},
		[]string{"not composed", "not wired"})

	assertClaimReality(t, "features/platform-and-api.md", platform, "React web UI", binaryServesReactConsole(t),
		// Rebound off the internal "internal/webui/dist" path to the customer-facing
		// property the page now states: the React SPA is served by the binary from an
		// embedded filesystem and references the real Vite bundle (not the placeholder).
		// If the doc stopped claiming the UI is embedded/served, these phrases vanish and
		// the test fails — same drift protection, no internal token.
		[]string{"served by the binary", "embedded filesystem", "vite bundle"},
		[]string{"has not been built"},
		[]string{"not yet served", "library-only"})

	assertClaimReality(t, "features/graph-query-ai.md", graphAI, "AI/RCA/MCP surface", apiServesAISurface(t),
		[]string{"ai.enable_api", "/api/v1/ai/query", "/api/v1/ai/rca", "/api/v1/mcp/tools"},
		[]string{"not yet served", "library-only"},
		[]string{"not wired", "library island"})

	if apiServesCAHierarchyRootIntermediate(t) && !strings.Contains(incident, "root/intermediate ca creation") {
		t.Error("runbooks/incident-response.md should mention served root/intermediate CA creation once that CA hierarchy slice is wired")
	}
	if apiServesCAHierarchyRotation(t) {
		if !strings.Contains(incident, "rotate the ca") || !strings.Contains(incident, "yes") {
			t.Error("runbooks/incident-response.md should mark CA rotation as served once API/server wires a rotation route")
		}
		if strings.Contains(incident, "library (go api)") {
			t.Error("runbooks/incident-response.md still marks CA rotation library-only after API/server wires a rotation route")
		}
	} else {
		if !strings.Contains(incidentRaw, "| rotate the ca | m-of-n [key ceremony](key-ceremony.md) | library (go api) |") {
			t.Error("runbooks/incident-response.md should mark CA rotation as library (Go API) until API/server wires the hierarchy manager")
		}
	}

	if !strings.Contains(install, "signer.mode=isolated") || !strings.Contains(install, "separate signer pod") || !strings.Contains(install, "mutually pinned mtls") {
		t.Error("install.md should keep the isolated-signer topology claim in the claim ledger")
	}
	if !strings.Contains(helmValues, "served agent steady-state") || !strings.Contains(helmValues, "off by default") {
		t.Error("Helm values comments should keep the agent steady-state served/off-by-default claim in the ledger")
	}
}

// apiHasWithAuthOption reports whether internal/api still exposes the WithAuth
// option (the OIDC/session seam the disclosure rests on).
func apiHasWithAuthOption(t *testing.T) bool {
	t.Helper()
	return strings.Contains(read(t, "../internal/api/api.go"), "func WithAuth(")
}

// containsAll reports whether s contains every substring in subs.
func containsAll(s string, subs []string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

func stripFeatureServedStateMatrix(s string) string {
	const (
		startMarker = "<!-- feature-served-state-matrix:start -->"
		endMarker   = "<!-- feature-served-state-matrix:end -->"
	)
	start := strings.Index(s, startMarker)
	if start == -1 {
		return s
	}
	end := strings.Index(s[start:], endMarker)
	if end == -1 {
		return s
	}
	end += start + len(endMarker)
	return s[:start] + s[end:]
}

// binaryServesSecretsFrameworks reports whether the served binary (internal/api,
// internal/server, cmd/trstctl) imports ANY of the five secrets/identity
// frameworks — the workload auth-method framework, secret-sync, the secrets SDK,
// PKI-as-a-secret, and secret sharing. Today none is imported on the served path:
// they are library-only (GAP-006). When a future change mounts one of these on the
// served listener (EXC-WIRE-03), the corresponding import appears and this flips
// true, forcing the not-yet-served disclosure to be retired.
func binaryServesSecretsFrameworks(t *testing.T) bool {
	t.Helper()
	imports := []string{
		`trstctl.com/trstctl/internal/authmethod"`,
		`trstctl.com/trstctl/internal/secretsync"`,
		`trstctl.com/trstctl/internal/secretsdk"`,
		`trstctl.com/trstctl/internal/pkisecret"`,
		`trstctl.com/trstctl/internal/secretshare"`,
	}
	for _, dir := range []string{"../internal/api", "../internal/server", "../cmd/trstctl"} {
		for _, f := range nonTestGoFiles(t, dir) {
			src := read(t, f)
			for _, imp := range imports {
				if strings.Contains(src, imp) {
					return true
				}
			}
		}
	}
	return false
}

// TestSecretsFrameworksDisclosedAsLibraryOnly is the reality-bound disclosure for
// GAP-006: the five secrets/identity frameworks (authmethod F58, secretsync F60,
// secretsdk F64, pkisecret F67, secretshare F68) are library-complete but not
// served end-to-end by the binary. While the binary does not import them on the
// served path, limitations.md must name each and link the wire-in epic; if a
// future change serves one (the import appears) the stale not-served disclosure
// must be retired. The package directories must also still exist, anchoring the
// disclosure in real code.
func TestSecretsFrameworksDisclosedAsLibraryOnly(t *testing.T) {
	for _, pkg := range []string{"authmethod", "secretsync", "secretsdk", "pkisecret", "secretshare"} {
		if _, err := os.Stat(filepath.FromSlash("../internal/" + pkg)); err != nil {
			t.Fatalf("internal/%s no longer exists; revisit this reality test (GAP-006)", pkg)
		}
	}

	lim := read(t, "limitations.md")
	low := strings.Join(strings.Fields(strings.ToLower(lim)), " ")

	if binaryServesSecretsFrameworks(t) {
		// Now genuinely served: the not-yet-served disclosure would be a stale
		// under-claim and must have been retired.
		if strings.Contains(low, "not yet served by the binary") && strings.Contains(low, "five frameworks") {
			t.Error("a secrets framework appears to be SERVED now, but limitations.md still discloses the five as not-yet-served — update the disclosure (EXC-WIRE-03 closed)")
		}
		return
	}

	// Not served: every package and its feature id is disclosed, and the epic is linked.
	for _, pkg := range []string{"authmethod", "secretsync", "secretsdk", "pkisecret", "secretshare"} {
		if !strings.Contains(low, pkg) {
			t.Errorf("limitations.md must disclose the library-only %s framework", pkg)
		}
	}
	for _, fid := range []string{"F58", "F60", "F64", "F67", "F68"} {
		if !strings.Contains(lim, fid) {
			t.Errorf("limitations.md should cite the feature id %s in the secrets-frameworks disclosure", fid)
		}
	}
	if !strings.Contains(lim, "EXC-WIRE-03") {
		t.Error("limitations.md must link the wire-in epic EXC-WIRE-03 for the secrets/identity frameworks")
	}
}

// binaryServesTransitOrKMIP reports whether the running binary wires the transit
// or KMIP libraries into cmd/trstctl, internal/api, or internal/server. Served
// docs must then name the runtime surface honestly; otherwise they must disclose
// library-only status even though the parser and operation model are real code.
func binaryServesTransitOrKMIP(t *testing.T) bool {
	t.Helper()
	imports := []string{
		`trstctl.com/trstctl/internal/transit"`,
		`trstctl.com/trstctl/internal/kmip"`,
	}
	for _, dir := range []string{"../internal/api", "../internal/server", "../cmd/trstctl"} {
		for _, f := range nonTestGoFiles(t, dir) {
			src := read(t, f)
			for _, imp := range imports {
				if strings.Contains(src, imp) {
					return true
				}
			}
		}
	}
	return false
}

func TestTransitAndKMIPServedStatusIsHonest(t *testing.T) {
	if _, err := os.Stat(filepath.FromSlash("../internal/transit")); err != nil {
		t.Fatalf("internal/transit no longer exists; revisit this F66 reality test: %v", err)
	}
	// The KMIP runtime moved from ee/kmip into the core on 2026-09-20; the
	// served-status question below is unchanged (it is decided by what the
	// binaries import, not by where the package lives).
	if _, err := os.Stat(filepath.FromSlash("../internal/kmip")); err != nil {
		t.Fatalf("internal/kmip no longer exists; revisit this F66 reality test: %v", err)
	}

	feature := strings.Join(strings.Fields(strings.ToLower(read(t, "features/secrets.md"))), " ")
	glossary := strings.Join(strings.Fields(strings.ToLower(read(t, "glossary.md"))), " ")
	limitations := strings.Join(strings.Fields(strings.ToLower(read(t, "limitations.md"))), " ")

	if binaryServesTransitOrKMIP(t) {
		for _, stale := range []string{"no served transit or kmip api/cli surface exists yet", "transit/kmip (f66) — still library-only"} {
			if strings.Contains(feature, stale) || strings.Contains(limitations, stale) {
				t.Errorf("F66 appears to be served now, but docs still contain stale library-only disclosure %q", stale)
			}
		}
		for _, want := range []string{
			"served as an opt-in",
			"mtls listener",
			"aes-256 symmetrickey create/get/locate/revoke/destroy",
		} {
			if !strings.Contains(feature, want) {
				t.Errorf("features/secrets.md must describe served KMIP status (missing %q)", want)
			}
		}
		for _, want := range []string{
			"serves kmip as an opt-in tls 1.3 mutual-tls listener",
			"aes-256 `symmetrickey` create/get",
			"locate/revoke/destroy lifecycle operations",
		} {
			if !strings.Contains(glossary, want) {
				t.Errorf("glossary.md must describe served KMIP status (missing %q)", want)
			}
		}
		for _, want := range []string{
			"transit/kmip (f66) — served, with a bounded oasis kmip 1.4 profile",
			"aes-gcm wrapped get/register",
			"frame-size, field-count, and nesting-depth caps",
			"locate/revoke/destroy over the wire",
		} {
			if !strings.Contains(limitations, want) {
				t.Errorf("limitations.md must describe served-but-bounded KMIP status (missing %q)", want)
			}
		}
		return
	}

	for _, want := range []string{
		"bounded ttlv requestmessage parser",
		"no served transit or kmip api/cli surface exists yet",
		"operation-level interop fixture",
	} {
		if !strings.Contains(feature, want) {
			t.Errorf("features/secrets.md must honestly describe F66 library/parser status (missing %q)", want)
		}
	}
	for _, want := range []string{
		"does not yet mount a served kmip listener",
		"bounded kmip ttlv parser",
	} {
		if !strings.Contains(glossary, want) {
			t.Errorf("glossary.md must disclose KMIP served status (missing %q)", want)
		}
	}
	// Fallback for a tree where F66 is not served: rebound off internal package names
	// and parser symbols to customer-facing properties. The bounded KMIP TTLV parser
	// must still disclose frame-size/field-count/nesting-depth caps and fuzz coverage.
	for _, want := range []string{
		"transit/kmip (f66) — still library-only",
		"fuzz test on that parser",
		"frame-size, field-count, and nesting-depth caps",
	} {
		if !strings.Contains(limitations, want) {
			t.Errorf("limitations.md must disclose F66 library-only status and the bounded-parser fuzz guardrails (missing %q)", want)
		}
	}
}

// agentImportsSSHTrust reports whether the agent binary or its (non-sshtrust)
// agent packages import the privileged SSH-trust rewrite package. Today nothing
// links it (SIGNER-004): it is library-only. When a future change wires it behind
// an operator opt-in (EXC-WIRE-05), the import appears and this flips true, forcing
// the not-yet-served disclosure to be retired.
func agentImportsSSHTrust(t *testing.T) bool {
	t.Helper()
	const imp = `trstctl.com/trstctl/internal/agent/sshtrust"`
	dirs := []string{"../cmd/trstctl-agent", "../internal/agent"}
	for _, dir := range dirs {
		entries, err := os.ReadDir(filepath.FromSlash(dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			if strings.Contains(read(t, dir+"/"+e.Name()), imp) {
				return true
			}
		}
	}
	return false
}

// TestSSHTrustRewriteDisclosedAsLibraryOnly is the reality-bound disclosure for
// SIGNER-004: the privileged SSH-trust rewrite applier (internal/agent/sshtrust)
// is built and tested but linked into no binary. While the agent does not import
// it, limitations.md must disclose the discover-not-mutate split and link
// EXC-WIRE-05; if a future change wires it, the stale disclosure must be retired.
func TestSSHTrustRewriteDisclosedAsLibraryOnly(t *testing.T) {
	if _, err := os.Stat(filepath.FromSlash("../internal/agent/sshtrust/sshtrust.go")); err != nil {
		t.Fatalf("internal/agent/sshtrust no longer exists; revisit this reality test (SIGNER-004)")
	}
	lim := read(t, "limitations.md")
	low := strings.Join(strings.Fields(strings.ToLower(lim)), " ")

	if agentImportsSSHTrust(t) {
		if strings.Contains(low, "not linked into any binary") {
			t.Error("sshtrust appears to be WIRED now, but limitations.md still discloses it as not-linked — update the disclosure (EXC-WIRE-05 closed)")
		}
		return
	}
	for _, m := range []string{"sshtrust", "not linked into any binary", "signer-004"} {
		if !strings.Contains(low, m) {
			t.Errorf("limitations.md must disclose the library-only SSH-trust rewrite (missing marker %q)", m)
		}
	}
	if !strings.Contains(lim, "EXC-WIRE-05") {
		t.Error("limitations.md must link the wire-in epic EXC-WIRE-05 for the SSH-trust rewrite")
	}
	// Over-claim guard: do not claim the rewrite is served/active.
	for _, oc := range []string{"ssh trust rewrite is served", "the agent rewrites a host's trust"} {
		if strings.Contains(low, oc) {
			t.Errorf("limitations.md over-claims the SSH-trust rewrite as active (%q) while it is unlinked", oc)
		}
	}
}

// pluginHostVerifiesSignatures reports whether internal/pluginhost's Load path
// performs any signature / provenance / trusted-key check before instantiating a
// .wasm module. Today it does not (SUPPLY-004): Load goes straight to
// InstantiateWithConfig. When a future change adds a cosign/Ed25519/hash gate, one
// of these markers appears in the host source and this flips true, forcing the
// not-yet-verified disclosure to be retired.
func pluginHostVerifiesSignatures(t *testing.T) bool {
	t.Helper()
	files, err := filepath.Glob(filepath.FromSlash("../internal/pluginhost/*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		low := strings.ToLower(read(t, f))
		// A real provenance gate would reference one of these in the load path.
		for _, marker := range []string{"cosign", "ed25519.verify", "verifysignature", "trustedkey", "trusted_key", "loadverified"} {
			if strings.Contains(low, marker) {
				return true
			}
		}
	}
	return false
}

// TestPluginHostProvenanceDisclosedAsAbsent is the reality-bound disclosure for
// SUPPLY-004: the WASM plugin host loads .wasm bytes with NO signature/provenance
// verification. While the host source contains no signature/trusted-key check,
// limitations.md must disclose the absent gate and link EXC-WIRE-05; if a future
// change adds verification, the stale "no verification" disclosure must be retired.
// The private loader compiles raw bytes only after verified admission; retain the
// disclosure is grounded in real code.
func TestPluginHostProvenanceDisclosedAsAbsent(t *testing.T) {
	host := read(t, "../internal/pluginhost/host.go")
	// Reality anchor: the private loader compiles the supplied raw bytes
	// directly (J2/V8 moved instantiation to per-call from the compiled
	// module; nothing verifies a signature over the bytes on the way in).
	if !strings.Contains(host, "rt.CompileModule(ctx, wasm)") {
		t.Fatal("internal/pluginhost/host.go no longer compiles raw wasm bytes in the private loader; revisit this reality test (SUPPLY-004)")
	}

	lim := read(t, "limitations.md")
	low := strings.Join(strings.Fields(strings.ToLower(lim)), " ")

	if pluginHostVerifiesSignatures(t) {
		// Verification has landed: the not-yet-verified disclosure would be a stale
		// under-claim and must have been retired.
		if strings.Contains(low, "without any signature") || strings.Contains(low, "no plugin signature/provenance verification") {
			t.Error("the plugin host appears to verify signatures now, but limitations.md still discloses provenance verification as absent — update the disclosure (EXC-WIRE-05 closed)")
		}
		return
	}

	// Not verified: limitations.md must disclose the absent gate, cite SUPPLY-004,
	// and link the wire-in epic.
	for _, m := range []string{"supply-004", "signature", "provenance"} {
		if !strings.Contains(low, m) {
			t.Errorf("limitations.md must disclose the absent plugin signature/provenance gate (missing marker %q) (SUPPLY-004)", m)
		}
	}
	if !strings.Contains(lim, "EXC-WIRE-05") {
		t.Error("limitations.md must link the wire-in epic EXC-WIRE-05 for plugin provenance verification (SUPPLY-004)")
	}
	// Over-claim guard: do not claim the host verifies plugin signatures today.
	for _, oc := range []string{"plugins are signature-verified", "the host verifies plugin signatures", "signed plugins are verified"} {
		if strings.Contains(low, oc) {
			t.Errorf("limitations.md over-claims plugin signature verification (%q) while the host performs none (SUPPLY-004)", oc)
		}
	}
}

// serverMountsAgentGRPCListener reports whether the served composition mounts an
// agent-facing gRPC listener (the steady-state agent<->control-plane channel).
// Today it does not (OPS-005/WIRE-004): the only served grpc.Server is the signer's
// UDS, and internal/server registers no agent RPC service. When a future change
// mounts an agent gRPC gateway, one of these markers appears and this flips true.
func serverMountsAgentGRPCListener(t *testing.T) bool {
	t.Helper()
	for _, f := range nonTestGoFiles(t, "../internal/server") {
		src := read(t, f)
		// An agent gRPC gateway would register an agent service and/or import the
		// agent transport's server side into the served composition.
		for _, marker := range []string{"RegisterAgentServer", "RegisterEnrollServer", "agent/transport", "AgentServiceServer"} {
			if strings.Contains(src, marker) {
				return true
			}
		}
	}
	return false
}

// TestAgentSteadyStateChannelDisclosedAsUnexposed is the reality-bound disclosure
// for OPS-005: the advertised steady-state agent<->control-plane mTLS gRPC channel
// (the manifests point agents at :9443) has no served control-plane listener/Service.
// While the served binary mounts no agent gRPC listener, limitations.md must disclose
// the gap, cite OPS-005, and link EXC-WIRE-02; if a future change serves it, the stale
// disclosure must be retired. The manifest fact (daemonset :9443) and the control-plane
// Service exposing only the API port anchor the disclosure in real artifacts.
func TestAgentSteadyStateChannelDisclosedAsUnexposed(t *testing.T) {
	// Reality anchor (manifest): the daemonset advertises the :9443 agent server, but
	// the control-plane Service template exposes only the API port.
	ds := read(t, "../deploy/kubernetes/daemonset.yaml")
	if !strings.Contains(ds, "9443") {
		t.Fatal("daemonset.yaml no longer advertises the :9443 agent server; revisit this reality test (OPS-005)")
	}
	svc := read(t, "../deploy/helm/trstctl/templates/service.yaml")
	if strings.Contains(svc, "9443") {
		// A control-plane Service now exposes the agent port — the gap may be closing.
		t.Log("control-plane service.yaml now references 9443; verify the agent gateway is actually served (OPS-005)")
	}

	lim := read(t, "limitations.md")
	low := strings.Join(strings.Fields(strings.ToLower(lim)), " ")

	if serverMountsAgentGRPCListener(t) {
		if strings.Contains(low, "no agent grpc listener is mounted") {
			t.Error("an agent gRPC listener appears to be served now, but limitations.md still discloses it as unmounted — update the disclosure (EXC-WIRE-02 closed)")
		}
		return
	}

	for _, m := range []string{"ops-005", "no agent grpc listener is mounted", "9443"} {
		if !strings.Contains(low, m) {
			t.Errorf("limitations.md must disclose the unexposed agent steady-state channel (missing marker %q) (OPS-005)", m)
		}
	}
	if !strings.Contains(lim, "EXC-WIRE-02") {
		t.Error("limitations.md must link the wire-in epic EXC-WIRE-02 for the agent steady-state channel (OPS-005)")
	}
}

// binaryServesPluginHost reports whether the served binary (internal/api,
// internal/server, cmd/trstctl) imports the WASM plugin host on its served path.
// Today nothing does (ARCH-007): the host and the CA/connector plugins are
// library-only, so the running control plane cannot load a third-party plugin.
// When a future change wires the host into the served binary (EXC-WIRE-05), the
// import appears and this flips true, forcing the not-yet-served disclosure to be
// retired.
func binaryServesPluginHost(t *testing.T) bool {
	t.Helper()
	const imp = `trstctl.com/trstctl/internal/pluginhost"`
	for _, dir := range []string{"../internal/api", "../internal/server", "../cmd/trstctl"} {
		for _, f := range nonTestGoFiles(t, dir) {
			if strings.Contains(read(t, f), imp) {
				return true
			}
		}
	}
	return false
}

// TestPluginHostDisclosedAsLibraryOnly is the reality-bound disclosure for
// ARCH-007: the WASM plugin host and the CA/connector plugins are built and tested
// but not wired into the served binary, so advertised plugin extensibility
// (CA-via-plugin, connector-via-plugin) is not production capability. While the
// served binary does not import internal/pluginhost, limitations.md must disclose
// this and link EXC-WIRE-05; if a future change serves it, the stale disclosure
// must be retired. The host package must still exist, anchoring the disclosure in
// real code.
func TestPluginHostDisclosedAsLibraryOnly(t *testing.T) {
	if _, err := os.Stat(filepath.FromSlash("../internal/pluginhost/host.go")); err != nil {
		t.Fatalf("internal/pluginhost no longer exists; revisit this reality test (ARCH-007)")
	}
	lim := read(t, "limitations.md")
	low := strings.Join(strings.Fields(strings.ToLower(lim)), " ")

	if binaryServesPluginHost(t) {
		// Now genuinely served: the not-yet-served disclosure would be a stale
		// under-claim and must have been retired.
		if strings.Contains(low, "plugin extensibility is library-only") {
			t.Error("the plugin host appears to be SERVED now, but limitations.md still discloses plugin extensibility as library-only — update the disclosure (EXC-WIRE-05 closed)")
		}
		return
	}

	// Not served: the honest disclosure must be present, cite the finding, and link the epic.
	for _, m := range []string{"plugin extensibility is library-only", "cannot load a third-party plugin", "arch-007"} {
		if !strings.Contains(low, m) {
			t.Errorf("limitations.md must disclose the library-only plugin host (missing marker %q)", m)
		}
	}
	if !strings.Contains(lim, "EXC-WIRE-05") {
		t.Error("limitations.md must link the wire-in epic EXC-WIRE-05 for the plugin host (ARCH-007)")
	}
	// Over-claim guard: do not claim plugin extensibility is served/production.
	for _, oc := range []string{"plugin extensibility is served", "ca-via-plugin is served", "connector-via-plugin is served"} {
		if strings.Contains(low, oc) {
			t.Errorf("limitations.md over-claims plugin extensibility as served (%q) while the binary does not import the host", oc)
		}
	}
}

// repoHasFIPSBuildTarget reports whether the repository defines the served
// FIPS-capable validated-module build path: GOFIPS140, a fips-build target, a
// check-config assertion that the module is active, and the AN-3 FIPS posture
// boundary. ELI5: it is not enough to mention FIPS in docs; the build must make a
// binary and prove the binary is actually running through the Go FIPS module.
func repoHasFIPSBuildTarget(t *testing.T) bool {
	t.Helper()
	makefile := read(t, "../Makefile")
	fips := read(t, "../internal/crypto/fips.go")
	for _, want := range []string{"GOFIPS140 ?= v1.0.0", "fips-build:", "crypto.fips.module_active: true"} {
		if !strings.Contains(makefile, want) {
			return false
		}
	}
	for _, want := range []string{"crypto/fips140", "func PowerOnSelfTest(", "ErrFIPSRequiredButInactive"} {
		if !strings.Contains(fips, want) {
			return false
		}
	}
	return true
}

// TestFIPSBuildDisclosedAsServed is the reality-bound disclosure for CAP-KEY-03:
// trstctl serves a FIPS-capable validated-module path, but it must never imply that
// the trstctl product itself already has a NIST CMVP certificate. ELI5: the code
// can prove "this binary uses a validated module"; a lab still has to certify the
// product package/configuration.
func TestFIPSBuildDisclosedAsServed(t *testing.T) {
	comp := read(t, "compliance.md")
	low := strings.ToLower(comp)

	if !repoHasFIPSBuildTarget(t) {
		t.Fatal("repository no longer has the FIPS-capable validated-module build target; compliance.md must not claim CAP-KEY-03 is served")
	}
	if strings.Contains(low, "no fips-validated build path today") {
		t.Error("compliance.md still says there is no FIPS-validated build path even though make fips-build is served")
	}
	for _, m := range []string{"fips-capable build path", "make fips-build", "go cryptographic module", "--fips", "fails closed"} {
		if !strings.Contains(low, m) {
			t.Errorf("compliance.md must disclose the served FIPS path (missing marker %q)", m)
		}
	}
	for _, m := range []string{"NIST CMVP certificate is a separate, external process", "Explicitly not claimed:"} {
		if !strings.Contains(comp, m) {
			t.Errorf("compliance.md must keep product certification separate from the served module path (missing marker %q)", m)
		}
	}
	lim := read(t, "limitations.md")
	if !strings.Contains(strings.ToLower(lim), "product nist cmvp certificate") {
		t.Error("limitations.md must keep the product NIST CMVP certificate listed as the external residual")
	}
}

// TestProtocolDocsNoLongerClaimPlaceholders is the reality-bound guard for
// INTEROP-008: the EST/SCEP/CMP/SPIFFE/SSH protocol packages are complete, tested
// implementations, so their doc.go comments must NOT call themselves placeholders
// ("reserves the package" / "implementation begins"). A regression that re-adds a
// placeholder line fails here, keeping the package docs honest to the code.
func TestProtocolDocsNoLongerClaimPlaceholders(t *testing.T) {
	stale := []string{"reserves the package", "implementation begins"}
	for _, f := range []string{
		"../internal/protocols/doc.go",
		"../internal/protocols/est/doc.go",
		"../internal/protocols/scep/doc.go",
	} {
		src := strings.ToLower(read(t, f))
		for _, phrase := range stale {
			if strings.Contains(src, phrase) {
				t.Errorf("%s still calls a complete, tested protocol a placeholder (%q) — INTEROP-008", f, phrase)
			}
		}
	}
	// The protocols grouping doc must now name CMP (the finding noted it was absent).
	if !strings.Contains(strings.ToLower(read(t, "../internal/protocols/doc.go")), "cmp") {
		t.Error("internal/protocols/doc.go does not mention CMP; INTEROP-008 wants it listed with the other protocols")
	}
}

// TestContinuousFuzzingIsRealNotOverclaimed is the reality-bound guard for
// FUZZ-003: the "wired for OSS-Fuzz / continuous fuzzing" claim must match what
// exists. The signer design doc must NOT assert the hosted OSS-Fuzz project runs
// continuous fuzzing today (the over-claim), and the concrete continuous-fuzzing
// mechanism it points at must EXIST in the repo: a CI fuzz step, a ClusterFuzzLite
// config, and a committed seed corpus. If the hosted project is later onboarded
// (EXC-FUZZ-01), the doc can be updated; until then a re-introduced over-claim or
// a removed mechanism fails here.
func TestContinuousFuzzingIsRealNotOverclaimed(t *testing.T) {
	design := strings.ToLower(read(t, "design/signing-service.md"))

	// The specific over-claim the audit flagged: that OSS-Fuzz (the hosted project)
	// runs continuous fuzzing now. The honest wording references ClusterFuzzLite /
	// the CI fuzz job and tracks hosted onboarding as an epic.
	if strings.Contains(design, "oss-fuzz runs continuous fuzzing") {
		t.Error("signing-service.md still claims the hosted OSS-Fuzz project runs continuous fuzzing (FUZZ-003 over-claim); describe the ClusterFuzzLite/CI mechanism and track hosted onboarding as EXC-FUZZ-01")
	}
	if strings.Contains(design, "wired for oss-fuzz") {
		t.Error("signing-service.md still says 'wired for OSS-Fuzz' (FUZZ-003 over-claim); state what actually runs")
	}

	// The mechanisms the honest claim rests on must exist (code-bound). The
	// verifiable, running layer is the Go-native fuzz-smoke CI job; the
	// .clusterfuzzlite/ config is the OSS-Fuzz-family onboarding artifact
	// (EXC-FUZZ-01 wires the hosted runner once a maintainer can pin its action).
	for _, f := range []string{
		"../.clusterfuzzlite/project.yaml",
		"../.clusterfuzzlite/Dockerfile",
		"../.clusterfuzzlite/build.sh",
	} {
		if _, err := os.Stat(filepath.FromSlash(f)); err != nil {
			t.Errorf("the OSS-Fuzz-readiness ClusterFuzzLite config the docs rest on is missing: %s (FUZZ-003)", f)
		}
	}

	// The per-PR/nightly Go-native smoke job and its make target must exist — this
	// is the continuous-fuzzing layer that actually RUNS in CI today.
	if !strings.Contains(read(t, "../Makefile"), "fuzz-smoke:") {
		t.Error("Makefile no longer defines the fuzz-smoke target (FUZZ-003)")
	}
	ci := strings.ToLower(read(t, "../.github/workflows/ci.yml"))
	if !strings.Contains(ci, "fuzz-smoke") {
		t.Error(".github/workflows/ci.yml no longer runs the fuzz-smoke step (FUZZ-003)")
	}

	// A committed seed corpus must exist (the regression net the finding required:
	// "no committed corpus"). At minimum the CMS-family crashers are committed.
	matches, _ := filepath.Glob(filepath.FromSlash("../internal/*/testdata/fuzz/*/*"))
	deep, _ := filepath.Glob(filepath.FromSlash("../internal/*/*/testdata/fuzz/*/*"))
	if len(matches)+len(deep) == 0 {
		t.Error("no committed fuzz seed corpus found under internal/**/testdata/fuzz (FUZZ-003)")
	}
}

func TestFuzzSmokeInventoryIsAutoDiscoveredAndCIWired(t *testing.T) {
	fuzzTargets := committedFuzzTargets(t)
	if len(fuzzTargets) < 31 {
		t.Fatalf("FUZZ-010: found only %d committed FuzzXxx targets, want at least 31 including OCSP", len(fuzzTargets))
	}
	for _, want := range []string{"FuzzParseOCSPRequestSerial", "FuzzParseTTLV"} {
		if !containsString(fuzzTargets, want) {
			t.Fatalf("FUZZ-010: required parser fuzzer %s is missing from the committed fuzz denominator", want)
		}
	}

	makefile := read(t, "../Makefile")
	for _, want := range []string{
		"FUZZ_SMOKE_TIME ?= 10s",
		"FUZZ_SMOKE_PARALLEL ?= 1",
		"fuzz-smoke:",
		"grep -rEl '^func Fuzz[A-Za-z0-9_]+\\(' --include='*_test.go' internal ee",
		"$(GO) test \"$$pkg\" -run='^$$' -fuzz=\"^$$fn$$\" -fuzztime=$(FUZZ_SMOKE_TIME)",
		"-parallel=$(FUZZ_SMOKE_PARALLEL)",
		">> fuzz-smoke: all targets clean",
	} {
		if !strings.Contains(makefile, want) {
			t.Errorf("FUZZ-010: Makefile no longer contains %q; fuzz-smoke may not auto-discover and run every target", want)
		}
	}

	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{
		"go test ./internal/crypto/ -run TestEveryMandatoryParserFamilyHasPropertyInvariants -count=1",
		"go test ./internal/crypto/ -run TestEveryUntrustedParserIsFuzzed -count=1",
		"make fuzz-smoke FUZZ_SMOKE_TIME=${{ github.event_name == 'schedule' && '120s' || '15s' }}",
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("FUZZ-010: CI workflow no longer contains %q; fuzz smoke is not locked as a required check", want)
		}
	}

	clusterFuzzBuild := read(t, "../.clusterfuzzlite/build.sh")
	for _, want := range []string{
		"grep -rE '^func Fuzz[A-Za-z0-9_]+\\(' --include='*_test.go' ./internal ./ee",
		"compile_native_go_fuzzer_v2 \"${pkg}\" \"${fn}\" \"${target}\"",
		"built ${target_count} unique ClusterFuzz executables",
	} {
		if !strings.Contains(clusterFuzzBuild, want) {
			t.Errorf("FUZZ-010: ClusterFuzzLite build script no longer contains %q; hosted fuzz builds may miss targets", want)
		}
	}

	parserGuard := read(t, "../internal/crypto/parserfuzz_audit_test.go")
	for _, want := range []string{"TestEveryUntrustedParserIsFuzzed", "FuzzParseOCSPRequestSerial", "FuzzParseTTLV", "../../internal/kmip"} {
		if !strings.Contains(parserGuard, want) {
			t.Errorf("FUZZ-010: parser denominator guard no longer contains %q", want)
		}
	}
}

func committedFuzzTargets(t *testing.T) []string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^func (Fuzz[A-Za-z0-9_]+)\(`)
	found := map[string]bool{}
	for _, root := range repotree.Trees(t, "../internal", "../ee") {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
				return nil
			}
			body, err := os.ReadFile(filepath.FromSlash(path)) // #nosec G122 -- test walks the repo's own checkout; no hostile symlink exposure (CWE-367)
			if err != nil {
				return err
			}
			for _, match := range re.FindAllStringSubmatch(string(body), -1) {
				found[match[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan committed fuzz targets under %s: %v", root, err)
		}
	}
	out := make([]string, 0, len(found))
	for name := range found {
		out = append(out, name)
	}
	return out
}

func containsString(values []string, want string) bool {
	for _, got := range values {
		if got == want {
			return true
		}
	}
	return false
}

func TestHistoricalParserCrashGuardrailsStayConcrete(t *testing.T) {
	pkcs7Safe := read(t, "../internal/crypto/pkcs7safe.go")
	for _, want := range []string{
		"func safeParsePKCS7(der []byte) (p7 *pkcs7.PKCS7, err error)",
		"defer func()",
		"recover()",
		"errPKCS7Panic",
		"debug.Stack()",
		"return pkcs7.Parse(der)",
	} {
		if !strings.Contains(pkcs7Safe, want) {
			t.Errorf("FUZZ-011: PKCS#7 panic boundary no longer contains %q", want)
		}
	}
	for _, file := range []string{"../internal/crypto/scep.go", "../internal/crypto/verify.go"} {
		if !strings.Contains(read(t, file), "safeParsePKCS7(") {
			t.Errorf("FUZZ-011: %s no longer routes untrusted CMS through safeParsePKCS7", file)
		}
	}
	pkcs7Tests := read(t, "../internal/crypto/pkcs7safe_fuzz_test.go")
	for _, want := range []string{
		"TestPKCS7BoundaryRecoversFUZZ001Crasher",
		"scepCrasherFUZZ001 = []byte{0x30, 0x84}",
		"FuzzParseSCEPResponse",
		"FuzzVerifyCMSSignature",
	} {
		if !strings.Contains(pkcs7Tests, want) {
			t.Errorf("FUZZ-011: PKCS#7 regression/fuzz tests no longer contain %q", want)
		}
	}

	envelope := read(t, "../internal/crypto/envelope.go")
	for _, want := range []string{
		"func gcmOpen(key, ct, nonce, aad []byte) ([]byte, error)",
		"AEAD.Open panics on a wrong-length nonce",
		"if len(nonce) != g.NonceSize()",
		"return nil, fmt.Errorf(\"crypto: invalid GCM nonce length",
		"return g.Open(nil, nonce, ct, aad)",
	} {
		if !strings.Contains(envelope, want) {
			t.Errorf("FUZZ-011: envelope nonce guard no longer contains %q", want)
		}
	}
	envelopeFuzz := read(t, "../internal/crypto/envelope_fuzz_test.go")
	for _, want := range []string{"FuzzOpenEnvelope", "OpenEnvelope accepted a forged envelope"} {
		if !strings.Contains(envelopeFuzz, want) {
			t.Errorf("FUZZ-011: envelope fuzz guard no longer contains %q", want)
		}
	}

	estClient := read(t, "../clients/embedded/csrc/est_client.c")
	for _, want := range []string{
		"#define RESPONSE_CAP (64 * 1024 - 1)",
		"static char csr[4096], request[12 * 1024], resp[RESPONSE_CAP + 1]",
		"if (total >= RESPONSE_CAP && SSL_read(ssl, &extra, 1) > 0)",
		"refusing to decode a truncated certificate chain",
	} {
		if !strings.Contains(estClient, want) {
			t.Errorf("FUZZ-011: embedded EST client response cap no longer contains %q", want)
		}
	}
	estTests := read(t, "../clients/embedded/est_client_test.go")
	for _, want := range []string{
		"TestEmbeddedESTClientRejectsOversizedResponse",
		"TestEmbeddedESTClientRunsNoOtherProgram",
		"TestEmbeddedESTClientBuildsWithSanitizersWhenAvailable",
		"-fsanitize=address,undefined",
	} {
		if !strings.Contains(estTests, want) {
			t.Errorf("FUZZ-011: embedded EST client tests no longer contain %q", want)
		}
	}
}

// TestCloneAndImageURLsConsistent: every GitHub/GHCR reference uses the one
// canonical namespace (ctlplne). The audit flagged a bare organization
// namespace vs ctlplne/trstctl drift; this fails if it ever returns.
func TestCloneAndImageURLsConsistent(t *testing.T) {
	files := []string{
		"../README.md",
		"install.md", "uninstall.md", "observability.md",
		"../deploy/docker/README.md", "../deploy/docker/docker-compose.yml",
		"../deploy/kubernetes/daemonset.yaml",
	}
	for _, f := range files {
		body, err := os.ReadFile(filepath.FromSlash(f))
		if err != nil {
			continue // not all referenced files must exist
		}
		s := string(body)
		if strings.Contains(s, "github.com/trstctl/trstctl") {
			t.Errorf("%s uses github.com/trstctl/trstctl; standardize on github.com/ctlplne/trstctl", f)
		}
		if strings.Contains(s, "ghcr.io/trstctl/trstctl") {
			t.Errorf("%s uses ghcr.io/trstctl/trstctl; standardize on ghcr.io/ctlplne/trstctl", f)
		}
	}
}

// TestFirstCertDocBackedByRealIssuance: the documented first-cert flow is backed
// by code that mints and records a real certificate, not a stub. This is the
// static companion to the behavioral projections test, and would also have caught
// DRIFT-1 (a hard-coded success screen records no certificate).
func TestFirstCertDocBackedByRealIssuance(t *testing.T) {
	if !strings.Contains(strings.ToLower(read(t, "getting-started.md")), "first cert") {
		t.Error("getting-started.md should document reaching a first certificate")
	}
	code := read(t, "../internal/server/issuance.go")
	if !strings.Contains(code, "ca.issue") || !strings.Contains(code, "RecordCertificate") {
		t.Error("the issuance handler should mint on ca.issue and RecordCertificate (the documented flow must be real)")
	}
}

// TestGettingStartedUsesComposeCustodyAndPersistentTrust keeps the copyable
// first-use commands on the datastore and TLS identity the live stack actually
// uses. A control-plane container restart is not a trust rotation when its data
// volume survives.
func TestGettingStartedUsesComposeCustodyAndPersistentTrust(t *testing.T) {
	body := read(t, "getting-started.md")
	normalized := strings.Join(strings.Fields(body), " ")
	for _, want := range []string{
		"docker compose -f deploy/docker/docker-compose.yml exec -T trstctl",
		"/usr/local/bin/trstctl token create",
		`export TRSTCTL_CA_FILE="$PWD/trstctl-eval-ca.pem"`,
		`--ca-file "$PWD/trstctl-eval-ca.pem"`,
		"with the same `trstctldata` volume keeps both CA pins valid",
		"Do not run an unconfigured local binary",
	} {
		if !strings.Contains(normalized, want) {
			t.Errorf("getting-started.md must preserve the live Compose custody/trust contract %q", want)
		}
	}
	for _, stale := range []string{
		"self-signed at boot",
		"Re-capture it if the control-plane process restarts",
		`curl -fksS -X POST "$TRSTCTL_SERVER/api/v1/setup/protocols/activate"`,
	} {
		if strings.Contains(body, stale) {
			t.Errorf("getting-started.md still contains unsafe or false first-use guidance %q", stale)
		}
	}
}

// TestRenderedDocsDoNotLoadThirdPartyFonts protects the customer-facing docs
// build, not just the product binary. MkDocs Material phones home to Google
// Fonts unless its font loader is disabled explicitly.
func TestRenderedDocsDoNotLoadThirdPartyFonts(t *testing.T) {
	config := read(t, "../mkdocs.yml")
	if !strings.Contains(config, "font: false") {
		t.Error("mkdocs.yml must disable Material's third-party Google Fonts loader")
	}
	for _, host := range []string{"fonts.googleapis.com", "fonts.gstatic.com"} {
		if strings.Contains(config, "https://"+host) {
			t.Errorf("mkdocs.yml must not load customer-facing assets from %s", host)
		}
	}
}

func TestDocsUseTheQuietConfidenceProductLanguage(t *testing.T) {
	config := read(t, "../mkdocs.yml")
	for _, marker := range []string{
		"logo: assets/trstctl-mark.svg",
		"favicon: assets/trstctl-mark.svg",
		"stylesheets/quiet-confidence.css",
	} {
		if !strings.Contains(config, marker) {
			t.Errorf("mkdocs.yml is missing quiet-confidence marker %q", marker)
		}
	}
	css := read(t, "stylesheets/quiet-confidence.css")
	for _, marker := range []string{"#174f45", "#fbfaf6", "box-shadow: none", "system-ui"} {
		if !strings.Contains(css, marker) {
			t.Errorf("docs stylesheet is missing quiet-confidence token %q", marker)
		}
	}
	// The shared mark is the Level mark adopted on 2026-09-20 (a92cbb9c9): a forest
	// disc carrying a ring, a level line and a plumb line, drawn identically in the
	// docs asset and the console favicon.
	for _, asset := range []string{"assets/trstctl-mark.svg", "../web/public/favicon.svg"} {
		mark := read(t, asset)
		for _, want := range []string{`<circle cx="16" cy="16" r="16" fill="#174f42"`, `M6.60 12.6H25.40M16 12.6V22.8`} {
			if !strings.Contains(mark, want) {
				t.Errorf("%s does not carry the shared Level mark (%q)", asset, want)
			}
		}
	}
}

// TestDocsNeverTeachCurlToSkipTLS prevents any customer example from turning
// certificate validation off. The evaluation stacks publish a certificate-only
// trust file before first use, so even the initial localhost health probe can and
// must verify the server.
func TestDocsNeverTeachCurlToSkipTLS(t *testing.T) {
	insecureFlag := regexp.MustCompile(`(?:^|\s)(?:-[A-Za-z]*k[A-Za-z]*|--insecure)(?:\s|$)`)
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || (filepath.Ext(path) != ".md" && filepath.Ext(path) != ".html") {
			return nil
		}
		for lineNumber, line := range strings.Split(read(t, path), "\n") {
			if !strings.Contains(line, "curl") || !insecureFlag.MatchString(line) {
				continue
			}
			t.Errorf("%s:%d teaches curl to disable TLS verification: %s", path, lineNumber+1, strings.TrimSpace(line))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestDesign001FirstCertificateDocsMatchServedRAGate keeps the first-certificate
// copy aligned across docs, wizard, bootstrap tokens, and the served mutation gate.
func TestDesign001FirstCertificateDocsMatchServedRAGate(t *testing.T) {
	gettingStarted := read(t, "getting-started.md")
	wizard := read(t, "../web/src/pages/Wizard.tsx")
	bootstrap := read(t, "../internal/server/bootstrap.go")
	gate := read(t, "../internal/api/gate.go")

	if strings.Contains(gettingStarted, "The wizard has three steps") {
		t.Fatal("DESIGN-001: getting-started.md still says the served four-screen wizard has three steps")
	}
	assertInOrder(t, "getting-started.md wizard order", gettingStarted, []string{
		"### Check signing health",
		"### Issue your first cert",
		"### Connect an agent (optional)",
	})
	assertInOrder(t, "Wizard.tsx served order", wizard, []string{
		`id: "issuer"`,
		`id: "certificate"`,
		`id: "agent"`,
		`id: "complete"`,
	})

	// journeys/first-certificate.md merged into getting-started.md (docs overhaul,
	// 2026-07-14); the credential-boundary copy is asserted on the surviving page.
	for _, doc := range []struct {
		name string
		body string
	}{
		{"getting-started.md", gettingStarted},
	} {
		normalized := strings.Join(strings.Fields(doc.body), " ")
		for _, want := range []string{
			"TRSTCTL_BOOTSTRAP_TOKEN",
			"TRSTCTL_ISSUER_TOKEN",
			"delegation cannot grant a permission the caller does not hold",
			"certs:issue",
			`export TRSTCTL_TOKEN="$TRSTCTL_ISSUER_TOKEN"`,
			`"$TRSTCTL_CLI" --idempotency-key "$request_key" identities transition "$ident"`,
			`-f "$certdir/issue-request.json"`,
			`{to:"issued",subject_csr_pem:$csr}`,
		} {
			if !strings.Contains(normalized, want) {
				t.Errorf("DESIGN-001: %s should name the bootstrap-vs-issuer credential boundary with %q", doc.name, want)
			}
		}
		assertInOrder(t, doc.name+" issuer credential before CSR issuance", normalized, []string{
			`export TRSTCTL_TOKEN="$TRSTCTL_ISSUER_TOKEN"`,
			`"$TRSTCTL_CLI" --idempotency-key "$request_key" identities transition "$ident"`,
			`-f "$certdir/issue-request.json"`,
		})
	}
	if !strings.Contains(bootstrap, "certs:issue is INTENTIONALLY withheld") {
		t.Error("DESIGN-001: bootstrap token code should still document that certs:issue is withheld")
	}
	// Issuing needs certs:issue; revoking needs certs:revoke, which certs:issue
	// includes (N0083).
	if !strings.Contains(gate, "privileged && !p.Can(required, target)") ||
		!strings.Contains(gate, "return authz.CertsRevoke\n\t}\n\treturn authz.CertsIssue") {
		t.Error("DESIGN-001: served issue/revoke gate should still require certs:issue to issue and certs:revoke to revoke")
	}
}

func assertInOrder(t *testing.T, label, body string, markers []string) {
	t.Helper()
	offset := 0
	for _, marker := range markers {
		idx := strings.Index(body[offset:], marker)
		if idx < 0 {
			t.Fatalf("%s missing marker %q after byte offset %d", label, marker, offset)
		}
		offset += idx + len(marker)
	}
}

// --- R2.6: enterprise runbooks & security whitepaper -----------------------

// TestKeyCeremonyRunbookIsReal: the CA key-ceremony runbook documents the real
// m-of-n ceremony the hierarchy manager implements.
func TestKeyCeremonyRunbookIsReal(t *testing.T) {
	lower := strings.ToLower(read(t, "runbooks/key-ceremony.md"))
	for _, term := range []string{"m-of-n", "threshold", "quorum", "custodian", "purpose", "reused"} {
		if !strings.Contains(lower, term) {
			t.Errorf("key-ceremony runbook should cover %q", term)
		}
	}
	code := read(t, "../internal/ca/hierarchy/hierarchy.go")
	for _, sym := range []string{"StartCeremony", "Approve", "ErrQuorumNotMet", "PurposeCrossSign", "ConsumeKeyCeremonyTx"} {
		if !strings.Contains(code, sym) {
			t.Errorf("the key-ceremony runbook describes %q but the hierarchy manager no longer implements it", sym)
		}
	}
}

// TestIncidentResponseRunbookCoversEssentials: the incident-response runbook
// covers the essentials for a private CA — key compromise, revocation, rotation,
// and using the audit chain for forensics.
func TestIncidentResponseRunbookCoversEssentials(t *testing.T) {
	lower := strings.ToLower(read(t, "runbooks/incident-response.md"))
	for _, term := range []string{"compromise", "revoc", "rotat", "audit"} {
		if !strings.Contains(lower, term) {
			t.Errorf("incident-response runbook should cover %q", term)
		}
	}
	// The forensic claim is backed by the real tamper-evidence verifier (R2.1).
	if strings.Contains(lower, "verifychain") || strings.Contains(lower, "verify the chain") || strings.Contains(lower, "chain") {
		if !strings.Contains(read(t, "../internal/audit/audit.go"), "VerifyChain") {
			t.Error("the runbook cites audit-chain verification but internal/audit no longer exposes VerifyChain")
		}
	}
}

// TestOpsFleetRunbooksAreActionable pins OPS-005: day-2 fleet procedures must
// be concrete enough for an operator to execute, and they must be tied to the real
// shipped files and health signals rather than free-floating prose.
func TestOpsFleetRunbooksAreActionable(t *testing.T) {
	runbooks := []string{
		"runbooks/fleet-rollout.md",
		"runbooks/fleet-rollback.md",
		"runbooks/signer-recovery.md",
		"runbooks/upgrade-rollback.md",
	}
	all := ""
	for _, rb := range runbooks {
		body := read(t, rb)
		all += "\n" + body
		lower := strings.ToLower(body)
		for _, want := range []string{
			"## prerequisites",
			"## commands",
			"## expected metrics and logs",
			"## abort criteria",
			"## rollback commands",
			"## post-checks",
			"/readyz",
			"trstctl_signer_up",
			"heartbeat",
			"inventory count",
		} {
			if !strings.Contains(lower, want) {
				t.Errorf("%s should include actionable OPS-005 marker %q", rb, want)
			}
		}
	}

	for _, cited := range []string{
		"deploy/kubernetes/daemonset.yaml",
		"scripts/release/render-kubernetes-agent-daemonset.sh",
		"deploy/windows/trstctl-agent.wxs",
		"deploy/helm/trstctl/values.yaml",
		"deploy/helm/trstctl/templates/signer-deployment.yaml",
		"deploy/helm/trstctl/templates/service.yaml",
	} {
		if !strings.Contains(all, cited) {
			t.Errorf("OPS runbooks should cite %s", cited)
		}
		if _, err := os.Stat(filepath.FromSlash("../" + cited)); err != nil {
			t.Errorf("OPS runbooks cite %s but it is missing: %v", cited, err)
		}
	}

	cli := read(t, "../internal/cli/command.go")
	if !strings.Contains(cli, "enroll-token") || !strings.Contains(cli, "agents") {
		t.Error("OPS runbooks cite trstctl-cli agents enroll-token/list, but the CLI command registry no longer exposes the agents group")
	}
	if !strings.Contains(read(t, "../cmd/trstctl/main.go"), "check-config") {
		t.Error("OPS runbooks cite trstctl --check-config, but the binary no longer exposes that flag")
	}
	if !strings.Contains(read(t, "../internal/observ/signer.go"), "trstctl_signer_up") {
		t.Error("OPS runbooks cite trstctl_signer_up, but signer observability no longer emits it")
	}
	if !strings.Contains(read(t, "../internal/server/agentchannel.go"), "agent.heartbeat") {
		t.Error("OPS runbooks cite event-sourced agent heartbeat, but the served agent channel no longer records agent.heartbeat")
	}
	if !strings.Contains(read(t, "../internal/server/agent_metrics.go"), "trstctl_agent_heartbeats_total") {
		t.Error("OPS runbooks cite heartbeat thresholds, but the served agent channel no longer emits trstctl_agent_heartbeats_total")
	}
	if !strings.Contains(read(t, "../internal/server/server.go"), "trstctl_agents_stale_total") {
		t.Error("OPS runbooks cite missed-heartbeat thresholds, but the control plane no longer emits trstctl_agents_stale_total")
	}
	if !strings.Contains(read(t, "../internal/api/api.go"), "/api/v1/agents") {
		t.Error("OPS runbooks cite agent inventory checks, but the API no longer serves /api/v1/agents")
	}
}

// TestThreatModelExtendsSigner: the product threat model covers the architectural
// trust boundaries and points at the deeper signer design/threat-model doc.
func TestThreatModelExtendsSigner(t *testing.T) {
	body := read(t, "security/threat-model.md")
	// Rebound off the internal AN-1/AN-3/AN-4 codenames to the customer-facing
	// trust-boundary properties the threat model now states in plain language. Each
	// phrase is specific to one boundary, so if the model stopped covering it the test
	// fails — same coverage protection, no internal codename:
	//   AN-4 -> the isolated signer process (separate-process custody of the CA key);
	//   AN-3 -> the single isolated cryptography path (one auditable crypto module);
	//   AN-1 -> tenant isolation enforced by PostgreSQL row-level security.
	for _, boundary := range []string{
		"Signer process boundary",
		"the signer is the bulkhead",
		"Cryptography boundary",
		"single isolated path",
		"Tenant boundary",
		"by PostgreSQL row-level security",
	} {
		if !strings.Contains(body, boundary) {
			t.Errorf("threat-model.md should address the trust boundary property %q", boundary)
		}
	}
	if !strings.Contains(body, "design/signing-service.md") {
		t.Error("threat-model.md should link to the signing-service design/threat-model doc it extends")
	}
	if _, err := os.Stat(filepath.FromSlash("design/signing-service.md")); err != nil {
		t.Fatalf("the signer design doc the threat model extends must exist: %v", err)
	}
}

// TestESTEnrollmentGuide (S8.2): the EST enrollment documentation covers the
// RFC 7030 endpoints, profile control, and the fail-closed behavior. The
// standalone guide merged into features/enrollment-protocols.md (docs
// overhaul, 2026-07-14); the guide path remains as a pointer stub.
func TestESTEnrollmentGuide(t *testing.T) {
	low := strings.ToLower(read(t, "features/enrollment-protocols.md"))
	for _, want := range []string{"rfc 7030", "/cacerts", "/simpleenroll", "/simplereenroll", "/csrattrs", "pkcs#7", "profile", "bulkhead"} {
		if !strings.Contains(low, want) {
			t.Errorf("EST guide should cover %q", want)
		}
	}
}

// TestProfileAuthoringGuide (S8.1): the operator guide documents how to author
// versioned, tenant-scoped certificate profiles and the registration-authority
// separation (a requester cannot self-issue).
func TestProfileAuthoringGuide(t *testing.T) {
	low := strings.ToLower(read(t, "guides/profile-authoring.md"))
	for _, want := range []string{"profile", "version", "ra-officer", "certs:issue", "allowed_key_algorithms", "max_validity", "trstctl-cli profiles"} {
		if !strings.Contains(low, strings.ToLower(want)) {
			t.Errorf("profile-authoring guide should cover %q", want)
		}
	}
	if !strings.Contains(low, "cannot self-issue") && !strings.Contains(low, "cannot issue") {
		t.Error("guide must explain the RA separation (a requester cannot self-issue)")
	}
}

// TestVulnerabilityManagementProcess (SF.2): the security process an enterprise
// vendor-risk review expects exists in-repo and is linked. The vulnerability-
// management doc must carry a coordinated-disclosure pointer, a CVE triage flow,
// a patch SLA with per-severity timelines, a security-release/advisory process,
// and a worked end-to-end dry-run against a sample advisory; README and
// SECURITY.md must link to it.
func TestVulnerabilityManagementProcess(t *testing.T) {
	body := read(t, "security/vulnerability-management.md")
	low := strings.ToLower(body)

	// Coordinated disclosure is anchored on SECURITY.md.
	if !strings.Contains(body, "SECURITY.md") || !strings.Contains(low, "coordinated disclosure") {
		t.Error("vulnerability-management.md should reference SECURITY.md and coordinated disclosure")
	}
	// CVE triage and a security-release/advisory process.
	for _, want := range []string{"triage", "advisory", "security release"} {
		if !strings.Contains(low, want) {
			t.Errorf("vulnerability-management.md should document the %q process", want)
		}
	}
	// A patch SLA with every severity and timeline language.
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if !strings.Contains(low, sev) {
			t.Errorf("the patch SLA must cover %q severity", sev)
		}
	}
	if !strings.Contains(low, "sla") || !strings.Contains(low, "day") && !strings.Contains(low, "hour") {
		t.Error("the patch SLA must state timelines (hours/days) by severity")
	}
	// Worked dry-run against a sample advisory, end to end.
	if !strings.Contains(low, "dry-run") && !strings.Contains(low, "dry run") {
		t.Error("vulnerability-management.md must include a triage dry-run against a sample advisory")
	}

	// Linked from README and SECURITY.md so it is discoverable.
	if !strings.Contains(read(t, "../README.md"), "security/vulnerability-management.md") {
		t.Error("README.md should link to the vulnerability-management process")
	}
	if !strings.Contains(read(t, "../SECURITY.md"), "vulnerability-management.md") {
		t.Error("SECURITY.md should link to the vulnerability-management process")
	}
}

// TestSecretsAtRestDocIsReal cross-checks the credentials-at-rest documentation
// against the code: the docs describe envelope encryption with a KEK, and the
// crypto boundary actually implements Seal/Open.
func TestSecretsAtRestDocIsReal(t *testing.T) {
	cfgDoc := strings.ToLower(read(t, "configuration.md"))
	for _, want := range []string{"envelope", "encrypted at rest", "kek"} {
		if !strings.Contains(cfgDoc, want) {
			t.Errorf("configuration.md should describe credentials at rest (%q)", want)
		}
	}
	if !strings.Contains(read(t, "configuration.md"), "TRSTCTL_SECRETS_KEK_FILE") {
		t.Error("configuration.md should document the KEK file setting")
	}
	if tm := strings.ToLower(read(t, "security/threat-model.md")); !strings.Contains(tm, "envelope") || !strings.Contains(tm, "at rest") {
		t.Error("threat-model.md should cover secrets at rest (envelope encryption)")
	}
	// The boundary really implements the seal/open the docs rest on.
	code := read(t, "../internal/crypto/seal/seal.go")
	if !strings.Contains(code, "func Seal(") || !strings.Contains(code, "func Open(") {
		t.Error("internal/crypto/seal should implement Seal/Open (the envelope-encryption primitive the docs cite)")
	}
}

// TestSignerCustodyAndTopologyIsReal cross-checks the R3.2 docs against the code
// and deployment: the CA key is documented as persisted/sealed, the signer runs
// as its own Compose service, and the code actually implements persistence.
func TestSignerCustodyAndTopologyIsReal(t *testing.T) {
	cfgDoc := read(t, "configuration.md")
	for _, want := range []string{"TRSTCTL_SIGNER_MODE", "TRSTCTL_SIGNER_AUTH_SECRET_FILE", "TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND", "TRSTCTL_CA_CERT_FILE", "external", "sealed", "externalKMS", "--kms-provider"} {
		if !strings.Contains(cfgDoc, want) {
			t.Errorf("configuration.md should document the signer topology / CA custody (%q)", want)
		}
	}
	// DR runbook covers recovering the CA key and its configured custody input.
	dr := strings.ToLower(read(t, "disaster-recovery.md"))
	for _, want := range []string{"key store", "kek", "externalkms", "ca key", "signer authorization secret"} {
		if !strings.Contains(dr, want) {
			t.Errorf("disaster-recovery.md should cover CA-key backup/restore (%q)", want)
		}
	}
	// The signer really persists keys (sealed) and reloads them on restart.
	ks := read(t, "../internal/signing/keystore.go")
	if !strings.Contains(ks, "Save") || !strings.Contains(read(t, "../internal/signing/server.go"), "NewPersistentServer") {
		t.Error("the signer should persist keys via a sealed KeyStore + NewPersistentServer")
	}
	// Compose runs the signer as its own service, in external mode.
	compose := read(t, "../deploy/docker/docker-compose.yml")
	for _, want := range []string{"signer:", "trstctl-signer", "TRSTCTL_SIGNER_MODE: external"} {
		if !strings.Contains(compose, want) {
			t.Errorf("docker-compose.yml should run the signer as its own service (%q)", want)
		}
	}
}

// TestACMEChallengeValidationIsReal cross-checks the R3.3 docs against the code:
// the limitations page must no longer claim "only HTTP-01" is validated, and the
// acme package must implement real DNS-01 and TLS-ALPN-01 validators behind a
// fail-closed multiplexer — with NO accept-everything validator anywhere in the
// production (non-test) build. This is the static companion to the behavioral
// validator tests and closes B9/N3.
func TestACMEChallengeValidationIsReal(t *testing.T) {
	lim := read(t, "limitations.md")
	if strings.Contains(lim, "only HTTP-01") || strings.Contains(lim, "only **HTTP-01**") {
		t.Error("limitations.md still says only HTTP-01 is validated; DNS-01 and TLS-ALPN-01 are real now")
	}
	lower := strings.ToLower(lim)
	for _, want := range []string{"dns-01", "tls-alpn-01"} {
		if !strings.Contains(lower, want) {
			t.Errorf("limitations.md should state that %q is validated for real", want)
		}
	}

	// The acme package really implements all three validators and the fail-closed
	// multiplexer the docs rest on.
	for file, syms := range map[string][]string{
		"../internal/protocols/acme/dns01.go":    {"DNS01Validator", "LookupTXT"},
		"../internal/protocols/acme/tlsalpn.go":  {"TLSALPN01Validator", "acme-tls/1", "CheckACMETLSALPN01"},
		"../internal/protocols/acme/dvmethod.go": {"Validators", "fail closed", "SelectMethod"},
	} {
		code := read(t, file)
		for _, sym := range syms {
			if !strings.Contains(code, sym) {
				t.Errorf("%s should reference %q (the validator the docs describe)", file, sym)
			}
		}
	}

	// No accept-everything validator in any production (non-test) source file: the
	// removal of AcceptAll from a production-reachable path is the heart of B9.
	files, err := filepath.Glob(filepath.FromSlash("../internal/protocols/acme/*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		if strings.Contains(read(t, f), "AcceptAll") {
			t.Errorf("%s references AcceptAll in the production build; it must be test-only", f)
		}
	}
}

func TestACMEAndARICoreInteropEvidenceStaysRequired(t *testing.T) {
	urlIntegrity := read(t, "../internal/protocols/acme/url_integrity_test.go")
	for _, want := range []string{
		"TestACMEOuterJWSURLIntegrityRejectsJWKBeforeNonceConsumption",
		"TestACMEOuterJWSURLIntegrityRejectsKidPOSTAsGETBeforeNonceConsumption",
		"TestACMEOuterJWSURLIntegrityRejectsSchemeDifference",
		"replayCapturedACMEJWS",
	} {
		if !strings.Contains(urlIntegrity, want) {
			t.Errorf("INTEROP-101/AUD-122: ACME URL-integrity suite no longer contains %q", want)
		}
	}
	server := read(t, "../internal/protocols/acme/acme.go")
	for _, want := range []string{
		"msg.Protected.URL != requestURL(r)",
		"JWS protected url does not match request URL",
		"delete(s.nonces, msg.Protected.Nonce)",
	} {
		if !strings.Contains(server, want) {
			t.Errorf("INTEROP-101/AUD-122: ACME common JWS wrapper no longer contains %q", want)
		}
	}
	relay := read(t, "../internal/server/enrollment_relay_served_test.go")
	for _, want := range []string{"TestStockACMEClientCompletesThroughPrimaryAndSecondaryRelayProcesses", "protected-url equality check"} {
		if !strings.Contains(relay, want) {
			t.Errorf("INTEROP-101/AUD-122: assembled two-relay stock-client URL-preservation journey no longer contains %q", want)
		}
	}
	featureDoc := read(t, "features/acme-and-dns.md")
	for _, want := range []string{"protected `url`", "byte-for-byte", "Before consuming", "RFC 8555 §6.4"} {
		if !strings.Contains(featureDoc, want) {
			t.Errorf("INTEROP-101/AUD-122: ACME feature documentation no longer contains %q", want)
		}
	}

	conformance := read(t, "../internal/protocols/acme/conformance_test.go")
	for _, want := range []string{
		"golang.org/x/crypto/acme",
		"TestACMEConformanceRealHTTP01FullIssuance",
		"HTTP01ChallengeResponse",
		"WaitAuthorization",
		"CreateOrderCert",
		"TestACMEProtocolConformsToReference",
		"TestACMEDirectoryAdvertisesRevokeAndKeyChange",
		"TestACMEAcceptsECDSADefaultClientRegisters",
		"TestACMEProtocolDifferentialVsPebble",
		"PEBBLE_DIRECTORY_URL",
	} {
		if !strings.Contains(conformance, want) {
			t.Errorf("INTEROP-101: ACME conformance tests no longer contain %q", want)
		}
	}

	ari := read(t, "../internal/protocols/acme/ari_test.go")
	for _, want := range []string{
		"TestRenewalInfoServerAndEarlyRenewal",
		"TestARIClientConsumesWindow",
		"renewalInfo",
		"SuggestedWindow",
		"Retry-After",
	} {
		if !strings.Contains(ari, want) {
			t.Errorf("INTEROP-101: ARI tests no longer contain %q", want)
		}
	}

	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{
		"acme-conformance:",
		"acme conformance (Pebble differential)",
		"ghcr.io/letsencrypt/pebble:2.10.1@sha256:",
		"PEBBLE_DIRECTORY_URL: https://localhost:14000/dir",
		"SSL_CERT_FILE: ${{ runner.temp }}/pebble-ca.pem",
		"go test ./internal/protocols/acme/ -run TestACMEProtocolDifferentialVsPebble -count=1 -v",
		"acme-stock-client-conformance:",
		"certbot issue renew revoke against served ACME endpoint",
		"go test ./internal/server -run 'TestServedACMECertbotManualDNSIssueRenewRevoke'",
		"TestServedACMECertbotManualDNSIssueRenewRevoke",
		"acme-certbot-transcripts",
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("INTEROP-101: CI no longer contains %q", want)
		}
	}
	if !anyTestDeclaresUnder(t, "../internal/server", "TestServedACMECertbotManualDNSIssueRenewRevoke") {
		t.Error("INTEROP-101: internal/server must keep the served certbot issue/renew/revoke proof")
	}

	const adcsClient = "TestServedACMEStockCertbotGetsAnADCSCertificateThroughTrstctl"
	if !anyTestDeclaresUnder(t, "../internal/server", adcsClient) {
		t.Error("the stock Certbot test must still check the certificate from the selected AD CS stand-in")
	}
	stockJob := readCIWorkflow(t).Jobs["acme-stock-client-conformance"]
	adcsRequired := false
	for _, step := range stockJob.Steps {
		if step.Env["TRSTCTL_REQUIRE_CERTBOT"] != "1" || step.If != "" {
			continue
		}
		for _, line := range strings.Split(step.Run, "\n") {
			if strings.TrimSpace(line) == "go test ./internal/server -run '^"+adcsClient+"$' -count=1 -v" {
				adcsRequired = true
			}
		}
	}
	if !adcsRequired {
		t.Error("run the AD CS stand-in test in the job that installs and requires Certbot")
	}

	branchProtection := read(t, "branch-protection.md")
	for _, want := range []string{
		"acme conformance (Pebble differential)",
		"acme stock-client conformance (certbot transcript)",
	} {
		if !strings.Contains(branchProtection, want) {
			t.Errorf("INTEROP-101: branch-protection docs no longer list required ACME evidence job %q", want)
		}
	}
}

func TestSCEPStockClientCAAndRAEvidenceStaysRequiredAUD74(t *testing.T) {
	installer := read(t, "../scripts/ci/install-sscep.sh")
	for _, want := range []string{
		`version="0.10.0"`,
		`archive_sha256="489cc8e093986776eb3f15082bf766778f707176f3cd604bf0ef1008da06b8e5"`,
	} {
		if !strings.Contains(installer, want) {
			t.Errorf("AUD-74: sscep installer no longer pins %q", want)
		}
	}

	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{
		"scep-client-conformance:",
		"scep client conformance (sscep transcript)",
		`bash scripts/ci/install-sscep.sh "${RUNNER_TEMP}/sscep"`,
		`TRSTCTL_REQUIRE_SSCEP: "1"`,
		"go test ./internal/server -run 'TestServedSCEPSSCEPClientEnrollment'",
		"scep-sscep-enroll-transcripts",
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("AUD-74: CI no longer requires pinned served sscep evidence %q", want)
		}
	}

	served := read(t, "../internal/server/protocols_served_stock_clients_test.go")
	for _, want := range []string{
		"servedDiscoverSSCEPGetCACertFiles",
		`"-c", caFiles.RAPath`,
		"caFiles.AllPaths",
		"crypto.VerifyLeafSignedByCA(issuedDER, servedIssuerDER)",
	} {
		if !strings.Contains(served, want) {
			t.Errorf("AUD-74: served sscep journey no longer preserves %q", want)
		}
	}

	classifier := read(t, "../internal/server/protocols_sscep_aud74_test.go")
	for _, want := range []string{
		"one certificate is both issuer and RA",
		"RA then issuer",
		"issuer then RA",
		"duplicate issuer",
		"SHA256Fingerprint",
		"KeyUsageDigitalSig",
	} {
		if !strings.Contains(classifier, want) {
			t.Errorf("AUD-74: CA/RA role classifier no longer proves %q", want)
		}
	}

	doc := read(t, "features/enrollment-protocols.md")
	for _, want := range []string{"application/x-x509-ca-ra-cert", "numbered output files", "archives the public certificates"} {
		if !strings.Contains(doc, want) {
			t.Errorf("AUD-74: enrollment docs no longer explain %q", want)
		}
	}
}

// TestPluginSandboxClaimIsHonest cross-checks the R3.4 rescope (B8/N2): the docs
// no longer claim the shipped connectors are sandboxed, the in-process trust model
// and its blast radius are documented, and the plugin host genuinely holds no
// privileged handle (it imports neither the store nor the signer) — so the
// sandbox trstctl DOES still advertise, for third-party WASM plugins, is real and
// is proven by a containment test.
func TestPluginSandboxClaimIsHonest(t *testing.T) {
	// (1) No "sandboxed connector(s)" overclaim in the README: the shipped
	// connectors run in-process, not in the WASM sandbox. Whitespace is collapsed
	// first so the phrase is caught even when it wraps across a line.
	readme := strings.Join(strings.Fields(strings.ToLower(read(t, "../README.md"))), " ")
	if strings.Contains(readme, "sandboxed connector") {
		t.Error("README still calls the shipped connectors \"sandboxed\"; they run trusted in-process")
	}

	// (2) The in-process trust model and its blast radius are documented.
	lim := strings.ToLower(read(t, "limitations.md"))
	for _, want := range []string{"in-process", "trusted", "blast radius"} {
		if !strings.Contains(lim, want) {
			t.Errorf("limitations.md should document the in-process plugin trust model (%q)", want)
		}
	}
	tm := strings.ToLower(read(t, "security/threat-model.md"))
	for _, want := range []string{"blast radius", "in-process"} {
		if !strings.Contains(tm, want) {
			t.Errorf("threat-model.md should document the plugin blast radius (%q)", want)
		}
	}

	// (3) The plugin host holds no privileged handle: it imports neither the store
	// (the DB pool) nor the signer, so a plugin on it cannot reach them by
	// construction — the containment the docs claim is structurally real.
	files, err := filepath.Glob(filepath.FromSlash("../internal/pluginhost/*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src := read(t, f)
		for _, forbidden := range []string{"internal/store", "internal/signing"} {
			if strings.Contains(src, forbidden) {
				t.Errorf("%s imports %s; the plugin host must hold no DB pool or signer handle", f, forbidden)
			}
		}
	}

	// (4) The containment guarantee is actually tested with a hostile plugin.
	if !strings.Contains(read(t, "../internal/pluginhost/containment_test.go"), "TestMisbehavingPluginIsContained") {
		t.Error("the plugin host should have a misbehaving-plugin containment test")
	}
}

// TestKubernetesControlPlaneDeploymentIsReal cross-checks the R3.6 deployment
// story: the install docs point at a real control-plane Helm chart (closing the
// "Helm/Operator advertised, only agent manifests" gap), the chart exists with
// the signer isolated, and the Kubernetes Operator is described honestly — and
// code-bound so the description tracks reality in BOTH directions (OPS-004).
func TestKubernetesControlPlaneDeploymentIsReal(t *testing.T) {
	install := read(t, "install.md")
	// The docs install the control plane via the Helm chart.
	for _, want := range []string{"deploy/helm/trstctl", "helm install"} {
		if !strings.Contains(install, want) {
			t.Errorf("install.md should document the control-plane Helm chart (%q)", want)
		}
	}
	// The chart actually exists, with the signer isolated.
	if _, err := os.Stat(filepath.FromSlash("../deploy/helm/trstctl/Chart.yaml")); err != nil {
		t.Fatalf("the Helm chart the docs cite must exist: %v", err)
	}
	dep := read(t, "../deploy/helm/trstctl/templates/deployment.yaml")
	for _, want := range []string{"trstctl-signer", "/run/trstctl", "readOnlyRootFilesystem"} {
		if !strings.Contains(dep, want) {
			t.Errorf("the chart's deployment should isolate the signer (%q)", want)
		}
	}

	// The Operator description must be code-bound to the controller binary
	// (OPS-004): the docs must describe the Kubernetes Operator as a focused,
	// CRD-driven operator and — because the controller now exists — must NOT call it
	// planned/not-shipped, while still steering full production installs at the
	// richer Helm chart so the operator is not over-sold.
	lim := strings.ToLower(read(t, "limitations.md"))
	if !strings.Contains(lim, "kubernetes operator") || !strings.Contains(lim, "focused") || !strings.Contains(lim, "crd-driven operator") {
		t.Error("limitations.md should describe the Kubernetes Operator as a focused, CRD-driven operator (OPS-004)")
	}
	_, statErr := os.Stat(filepath.FromSlash("../cmd/trstctl-operator"))
	controllerExists := statErr == nil
	// Locate the operator bullet so the planned/shipped check looks at the operator
	// paragraph, not an unrelated use of the word "planned" elsewhere on the page.
	opIdx := strings.Index(lim, "kubernetes operator")
	if opIdx >= 0 {
		end := opIdx + 1200
		if end > len(lim) {
			end = len(lim)
		}
		opPara := lim[opIdx:end]
		if controllerExists {
			if strings.Contains(opPara, "planned (s15.1); today the") || strings.Contains(opPara, "not yet shipped") || strings.Contains(opPara, "is planned (s15.1);") {
				t.Error("cmd/trstctl-operator now exists, but limitations.md still frames the operator as planned/not-shipped — update the disclosure (OPS-004)")
			}
			for _, want := range []string{"postgresql dsn secret", "nats url", "sidecar-signer", "leader-elect", "coordination.k8s.io"} {
				if !strings.Contains(opPara, want) {
					t.Errorf("limitations.md operator scope should mention %q", want)
				}
			}
			if !strings.Contains(opPara, "helm") {
				t.Error("limitations.md should still steer production control-plane installs at the richer Helm chart (OPS-004)")
			}
		}
	}
}

// TestSSOIncludesOIDCSAMLLDAPAndIsDisclosed pins IAM-02/IAM-03: trstctl serves
// OIDC, SAML, and LDAP browser sign-on. Docs must name the served routes and
// current limits, while code must keep SAML XML signature verification behind
// internal/crypto and LDAP wired through the served browser auth config.
func TestSSOIncludesOIDCSAMLLDAPAndIsDisclosed(t *testing.T) {
	lim := strings.ToLower(read(t, "limitations.md"))
	for _, want := range []string{"oidc", "saml 2.0", "ldap / active directory", "/auth/saml/login", "/auth/saml/acs", "/auth/saml/metadata", "/auth/ldap/login", "signed http-post", "kerberos/gssapi"} {
		if !strings.Contains(lim, want) {
			t.Errorf("limitations.md should disclose served SSO support/detail %q", want)
		}
	}

	platform := strings.ToLower(read(t, "features/platform-and-api.md"))
	for _, want := range []string{"oidc, saml, and ldap", "auth.saml.enabled", "auth.ldap.enabled", "/auth/saml/acs", "/auth/ldap/login"} {
		if !strings.Contains(platform, want) {
			t.Errorf("platform-and-api.md should document SSO marker %q", want)
		}
	}

	cfg := strings.ToLower(read(t, "configuration.md"))
	for _, want := range []string{"trstctl_auth_saml_enabled", "trstctl_auth_saml_idp_metadata_file", "trstctl_auth_ldap_enabled", "trstctl_auth_ldap_group_filter", "tenant_mappings"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("configuration.md should document SSO config marker %q", want)
		}
	}

	oidc := strings.ToLower(read(t, "../internal/auth/oidc.go"))
	if !strings.Contains(oidc, "saml xml signature verification via internal/crypto/samlsp") {
		t.Error("internal/auth/oidc.go should state that SAML verification stays behind internal/crypto/samlsp")
	}
	if !repotree.HasPaidCode(t) {
		return // the sign-in ways themselves are under ee/
	}
	for _, build := range []string{"buildSAMLSignIn(", "buildLDAPSignIn("} {
		if !strings.Contains(read(t, "../ee/enterpriseauth/builders.go"), build) {
			t.Errorf("ee/enterpriseauth/builders.go should build the sign-in way with %s", build)
		}
	}
	for file, route := range map[string]string{"signin_saml.go": `"POST /auth/saml/acs"`, "signin_ldap.go": `"POST /auth/ldap/login"`} {
		if !strings.Contains(read(t, "../ee/enterpriseauth/"+file), route) {
			t.Errorf("ee/enterpriseauth/%s should name the route %s", file, route)
		}
	}
}

// TestSCIMProvisioningIsServedAndDisclosed pins IAM-04: trstctl serves a SCIM
// 2.0 provisioning surface, and that surface must be documented as real RBAC
// membership plumbing rather than a library-only parser.
func TestSCIMProvisioningIsServedAndDisclosed(t *testing.T) {
	lim := strings.ToLower(read(t, "limitations.md"))
	for _, want := range []string{"scim 2.0 provisioning", "auth.scim.enabled", "/scim/v2/users", "/scim/v2/groups", "scim bulk", "configured rbac role"} {
		if !strings.Contains(lim, want) {
			t.Errorf("limitations.md should disclose served SCIM support/detail %q", want)
		}
	}

	platform := strings.ToLower(read(t, "features/platform-and-api.md"))
	for _, want := range []string{"scim 2.0 provisioning", "/scim/v2/users", "/scim/v2/groups", "tenant-member", "rbac"} {
		if !strings.Contains(platform, want) {
			t.Errorf("platform-and-api.md should document SCIM marker %q", want)
		}
	}

	cfg := strings.ToLower(read(t, "configuration.md"))
	for _, want := range []string{"trstctl_auth_scim_enabled", "trstctl_auth_scim_token_file", "auth.scim.tokens", "tenant_id", "scim 2.0"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("configuration.md should document SCIM config marker %q", want)
		}
	}

	server := read(t, "../internal/server/server.go")
	if !strings.Contains(server, `mux.Handle("/scim/", publicHandler)`) ||
		!strings.Contains(server, `publicHandler := publicLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemPublicHTTP, a))`) {
		t.Error("internal/server/server.go should forward /scim/ to the served API through its bounded public HTTP pool")
	}
	apiAuthorization := read(t, "../internal/api/api.go")
	if !strings.Contains(apiAuthorization, "MemberSessionAuthority") ||
		!strings.Contains(apiAuthorization, "mergeRoleNames(roleNames, roles)") {
		t.Error("session RBAC should read projected tenant-member roles together with the pending role fence so SCIM group removal narrows served authorization")
	}
	if !repotree.HasPaidCode(t) {
		return // the SCIM handler itself is under ee/
	}
	apiRoutes := read(t, "../ee/enterpriseauth/scim_handler.go")
	for _, want := range []string{
		`mux.HandleFunc("GET /scim/v2/ServiceProviderConfig"`,
		`mux.HandleFunc("POST /scim/v2/Users"`,
		`mux.HandleFunc("PATCH /scim/v2/Users/{id}"`,
		`mux.HandleFunc("POST /scim/v2/Groups"`,
		`mux.HandleFunc("PATCH /scim/v2/Groups/{id}"`,
	} {
		if !strings.Contains(apiRoutes, want) {
			t.Errorf("ee/enterpriseauth/scim_handler.go should mount served SCIM route %q", want)
		}
	}
	apiSCIM := read(t, "../ee/enterpriseauth/scim_handler.go")
	for _, want := range []string{"scimMutate", "UpsertSCIMTenantMember", "OffboardSCIMTenantMember", "ListTenantMembersByRole"} {
		if !strings.Contains(apiSCIM, want) {
			t.Errorf("ee/enterpriseauth/scim_handler.go should keep SCIM wired into RBAC membership via %q", want)
		}
	}
	if !strings.Contains(read(t, "../ee/enterpriseauth/scim_config.go"), "buildSCIMConfig") {
		t.Error("ee/enterpriseauth/scim_config.go should load tenant-bound SCIM token files")
	}
}

// The move must preserve core hooks and enforcement while attaching the actual
// tenant implementation only through the licensed composition root.
func TestTenantEnterpriseAuthCompositionBoundary(t *testing.T) {
	for _, path := range []string{"configuration.md", "limitations.md", "features/platform-and-api.md", "editions.md"} {
		if !strings.Contains(read(t, path), "Enterprise SSO") {
			t.Errorf("%s must disclose the tenant authentication edition requirement", path)
		}
	}
	checks := map[string][]string{
		"../cmd/trstctl/ee_attach.go":          {"lic.Has(license.FeatureEnterpriseSSO)", "deps.TenantAuthFactory = eeenterpriseauth.Build"},
		"../internal/server/auth.go":           {"buildOIDCAuthConfig", "d.TenantAuthFactory(", "withSignInWays(oidcCfg, extra.Ways)", "newBrowserSessionIssuer(secret, ttl, d.Store)"},
		"../internal/api/scim.go":              {"func WithSCIM(", "a.allowSpecialRouteRequest(", "a.scim.NewHandler("},
		"../internal/api/api.go":               {`mux.Handle("/scim/v2/", handler)`},
		"../internal/api/signin_way.go":        {"func (a *API) mountSignInWays(", "issueLoginSessionWithBindings("},
		"../ee/enterpriseauth/builders.go":     {"out.Ways = append(out.Ways, saml.way())", "out.Ways = append(out.Ways, ldap.way())"},
		"../ee/enterpriseauth/scim_handler.go": {"a.idem.DoBound(", "a.idem.LookupBound(", "a.allowRequest(w, r, tenantID, tokenKey)"},
	}
	for path, needles := range repotree.DropPaid(t, checks) {
		content := read(t, path)
		for _, needle := range needles {
			if !strings.Contains(content, needle) {
				t.Errorf("%s must preserve %q", path, needle)
			}
		}
	}
}

// TestABACOverlayIsServedAndDisclosed pins IAM-05: ABAC is a deny-only overlay after
// RBAC, served through the API guard and the richer issue/deploy/revoke lifecycle
// gate. Docs must disclose config, input attributes, fail-closed behavior, and audit
// events.
func TestABACOverlayIsServedAndDisclosed(t *testing.T) {
	policyDoc := strings.ToLower(read(t, "features/policy-and-governance.md"))
	for _, want := range []string{
		"abac deny overlay",
		"package trstctl.abac",
		"policy.abac.decision",
		"input.resource.env",
		"input.env.change_window",
		"deny-only",
	} {
		if !strings.Contains(policyDoc, want) {
			t.Errorf("policy-and-governance.md should document ABAC marker %q", want)
		}
	}
	configDoc := read(t, "configuration.md")
	for _, want := range []string{
		"auth.abac.enabled",
		"TRSTCTL_AUTH_ABAC_ENABLED",
		"TRSTCTL_AUTH_ABAC_MODULE",
		"TRSTCTL_AUTH_ABAC_ENVIRONMENT",
		"package trstctl.abac",
	} {
		if !strings.Contains(configDoc, want) {
			t.Errorf("configuration.md should document ABAC config marker %q", want)
		}
	}
	for _, file := range []string{
		"features/platform-and-api.md",
		"journeys/onboard-a-team.md",
		"limitations.md",
		"glossary.md",
		"../README.md",
	} {
		body := strings.ToLower(read(t, file))
		if !strings.Contains(body, "abac") {
			t.Errorf("%s should disclose ABAC", file)
		}
	}
	policyCode := read(t, "../internal/policy/abac.go")
	for _, want := range []string{"type ABACInput struct", "func NewABAC", "EvaluateDeny", "policy.abac.decision"} {
		if !strings.Contains(policyCode, want) {
			t.Errorf("internal/policy/abac.go should keep ABAC code anchor %q", want)
		}
	}
	apiCode := read(t, "../internal/api/api.go")
	for _, want := range []string{"WithABACDenyOverlay"} {
		if !strings.Contains(apiCode, want) {
			t.Errorf("internal/api/api.go should keep ABAC configuration anchor %q", want)
		}
	}
	abacGuard := read(t, "../internal/api/abac_guard.go")
	for _, want := range []string{"func (a *API) checkABAC", `"request.path"`} {
		if !strings.Contains(abacGuard, want) {
			t.Errorf("internal/api/abac_guard.go should keep API ABAC guard anchor %q", want)
		}
	}
	handlers := read(t, "../internal/api/handlers.go")
	for _, want := range []string{"identityABACResourceAttrs", "executeIdentityTransition", "flattenABACResource"} {
		if !strings.Contains(handlers, want) {
			t.Errorf("internal/api/handlers.go should keep lifecycle ABAC resource anchor %q", want)
		}
	}
	transition := read(t, "../internal/api/identity_transition_execution.go")
	for _, want := range []string{"identityABACResourceAttrs", `"transition.to"`, "gate.checkWithApproval"} {
		if !strings.Contains(transition, want) {
			t.Errorf("identity_transition_execution.go should keep shared lifecycle ABAC guard %q", want)
		}
	}
	server := read(t, "../internal/server/server.go")
	if !strings.Contains(server, "api.WithABACDenyOverlay") {
		t.Error("internal/server/server.go should wire ABAC into the served API guard")
	}
	if !strings.Contains(read(t, "../internal/server/approval_gate.go"), "policy.NewABAC") {
		t.Error("internal/server/approval_gate.go should compile ABAC for the served mutation gate")
	}
	configCode := read(t, "../internal/config/config.go")
	for _, want := range []string{"TRSTCTL_AUTH_ABAC_ENABLED", "TRSTCTL_AUTH_ABAC_MODULE", "TRSTCTL_AUTH_ABAC_ENVIRONMENT", "auth.abac.module"} {
		if !strings.Contains(configCode, want) {
			t.Errorf("internal/config/config.go should keep ABAC config anchor %q", want)
		}
	}
}

// TestSecurityPolicyExists: a SECURITY.md exists at the repo root (GitHub's
// disclosure-policy convention) with a private reporting path and supported
// versions.
func TestSecurityPolicyExists(t *testing.T) {
	body, err := os.ReadFile(filepath.FromSlash("../SECURITY.md"))
	if err != nil {
		t.Fatalf("SECURITY.md should exist at the repo root: %v", err)
	}
	lower := strings.ToLower(string(body))
	for _, term := range []string{"report", "security", "version"} {
		if !strings.Contains(lower, term) {
			t.Errorf("SECURITY.md should cover %q", term)
		}
	}
}

// TestSignerChannelDocumentedHonestly (R4.6 #1a, updated for SIGNER-005): the
// DEFAULT control-plane↔signer channel is a peer-authenticated Unix domain socket
// (SO_PEERCRED, 0600); cross-node **mTLS** is now IMPLEMENTED as the external
// option (TLS 1.3, AEAD-only, both-ways cert pinning). The docs must match the
// code: the UDS is still described as the default channel, and mTLS is described
// as the implemented (no longer deferred) cross-node option — never as the
// always-on live channel for every deployment.
func TestSignerChannelDocumentedHonestly(t *testing.T) {
	// Code reality: the signer still listens on a Unix socket, creates it as 0600
	// under a temporary 0177 umask before it can be observed, verifies the exact
	// socket type/mode, and authenticates the peer uid via SO_PEERCRED for the
	// default/sidecar path.
	serve := read(t, "../internal/signing/serve.go")
	requireSignerDescriptorSources(t, "signer documented channel", serve)
	requireOrderedTokens(t, "signer UDS unsupported-platform fail-closed gate", serve,
		"func listenUDS(socketPath string, opts ServeOptions) (net.Listener, error) {",
		"if !peerCredentialsSupported() && !opts.AllowInsecureDevNonLinux {",
		"ErrUnsupportedHardening",
		"root, err := openSocketDir(filepath.Dir(socketPath), true, 0o700)",
		"ln, err := listenPrivateUnixSocket(socketPath)",
	)
	requireOrderedTokens(t, "signer UDS setup", serve,
		"ln, err := listenPrivateUnixSocket(socketPath)",
		"if err := enforceExactSocketMode(root, name, 0o600, root.Chmod); err != nil {",
		"_ = ln.Close()",
		"return nil, err",
		"return newPeerAuthListener(ln, os.Geteuid(), opts.AllowInsecureDevNonLinux), nil",
	)
	for _, want := range []string{
		"listenPrivateUnixSocket(socketPath)",
		"enforceExactSocketMode(root, name, 0o600, root.Chmod)",
		"newPeerAuthListener(ln, os.Geteuid(), opts.AllowInsecureDevNonLinux)",
	} {
		if !strings.Contains(serve, want) {
			t.Fatalf("signer UDS setup no longer contains %q; revisit this reality test", want)
		}
	}
	socketMode := read(t, "../internal/signing/socket_mode_unix.go")
	requireOrderedTokens(t, "signer atomic private-socket creation", socketMode,
		"socketUmaskMu.Lock()",
		"oldMask := unix.Umask(0o177)",
		"defer func() {",
		"unix.Umask(oldMask)",
		"socketUmaskMu.Unlock()",
		`return net.Listen("unix", socketPath)`,
	)
	requireOrderedTokens(t, "signer exact socket-mode enforcement", serve,
		"func enforceExactSocketMode(",
		"info, err := root.Lstat(name)",
		"if info.Mode()&os.ModeSocket == 0 {",
		"if info.Mode().Perm() == want.Perm() {",
		"if err := chmod(name, want.Perm()); err != nil {",
		"info, err = root.Lstat(name)",
		"if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != want.Perm() {",
		"return nil",
	)
	if !strings.Contains(read(t, "../internal/signing/peercred_linux.go"), "SO_PEERCRED") {
		t.Fatal("signer no longer uses SO_PEERCRED; revisit this reality test")
	}
	// Code reality: the cross-node mTLS transport now EXISTS (SIGNER-005) — the
	// signer serves an mTLS listener and the control-plane client dials over mTLS.
	if !strings.Contains(serve, "ServeServerMTLS") {
		t.Fatal("signer no longer exposes the mTLS listener (ServeServerMTLS); revisit this reality test (SIGNER-005)")
	}
	if !strings.Contains(read(t, "../internal/signing/client.go"), "DialMTLS") {
		t.Fatal("the signer client no longer exposes the mTLS dialer (DialMTLS); revisit this reality test (SIGNER-005)")
	}
	// configuration.md must describe the real UDS default and must not call the
	// channel "mutual-TLS [always enabled]" — UDS is the default, mTLS is opt-in.
	cfg := read(t, "configuration.md")
	if !strings.Contains(cfg, "SO_PEERCRED") {
		t.Error("configuration.md should describe the default signer channel as a peer-authenticated UDS (SO_PEERCRED)")
	}
	if !strings.Contains(cfg, "peer-authenticated") {
		t.Error("configuration.md should call the default signer channel a peer-authenticated UDS")
	}
	// mTLS must be documented as the implemented cross-node option, NOT as deferred
	// (that would be stale now), and NOT framed as the always-on live channel.
	low := strings.ToLower(cfg)
	if !strings.Contains(cfg, "mTLS") {
		t.Error("configuration.md should document the cross-node mTLS signer option (SIGNER-005)")
	}
	if strings.Contains(low, "mtls") && (strings.Contains(low, "not yet implemented") || strings.Contains(low, "deferred")) {
		t.Error("configuration.md still calls signer mTLS deferred/not-yet-implemented; it is implemented (SIGNER-005)")
	}
	if strings.Contains(low, "always enabled") {
		t.Error("configuration.md frames the signer mTLS channel as always enabled (false; the default is UDS, mTLS is opt-in cross-node)")
	}
}

// signerDescriptorSourceFailures checks the reviewed rooted implementation, not
// the former pathname spellings. Parse without comments and inspect each named
// function separately: a comment or a guard in an unrelated helper cannot satisfy
// a live-path anchor. This is a structural source guard, not a control-flow proof;
// the independent native filesystem, peer and child-process tests remain required.
// Rooted inspection/removal/correction do not make net.Listen descriptor-relative:
// the Unix bind still uses socketPath. No all-ancestor-rename/TOCTOU proof is claimed.
func signerDescriptorSourceFailures(source string) []string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "serve.go", source, 0)
	if err != nil {
		return []string{"serve.go: cannot parse signer source"}
	}
	functions := make(map[string]string)
	calls := make(map[string]map[string]bool)
	conditions := make(map[string]map[string]bool)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil {
			continue
		}
		if _, duplicate := functions[fn.Name.Name]; duplicate {
			return []string{"serve.go: duplicate signer function"}
		}
		// Canonicalize literal spelling before rendering. A raw string that
		// contains source text is data, not a set of filesystem operations.
		badLiteral := false
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(literal.Value)
			if err != nil {
				badLiteral = true
				return false
			}
			literal.Value = strconv.Quote(value)
			return true
		})
		if badLiteral {
			return []string{"serve.go: invalid signer source literal"}
		}
		actualCalls, actualConditions := make(map[string]bool), make(map[string]bool)
		badNode := false
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			var expression ast.Node
			var target map[string]bool
			switch typed := node.(type) {
			case *ast.CallExpr:
				expression, target = typed, actualCalls
			case *ast.IfStmt:
				expression, target = typed.Cond, actualConditions
			default:
				return true
			}
			var rendered bytes.Buffer
			if err := format.Node(&rendered, fset, expression); err != nil {
				badNode = true
				return false
			}
			target[rendered.String()] = true
			return true
		})
		if badNode {
			return []string{"serve.go: cannot format signer expression"}
		}
		calls[fn.Name.Name], conditions[fn.Name.Name] = actualCalls, actualConditions
		var body bytes.Buffer
		if err := format.Node(&body, fset, fn.Body); err != nil {
			return []string{"serve.go: cannot format signer function"}
		}
		functions[fn.Name.Name] = body.String()
	}
	var failures []string
	requireNodes := func(name string, wantedCalls, wantedConditions []string) {
		for _, want := range wantedCalls {
			if !calls[name][want] {
				failures = append(failures, name+": missing actual AST call "+want)
			}
		}
		for _, want := range wantedConditions {
			if !conditions[name][want] {
				failures = append(failures, name+": missing actual AST condition "+want)
			}
		}
	}
	requireNodes("listenUDS", []string{
		`unixsock.CheckPath("the signer's --socket", socketPath)`,
		"openSocketDir(filepath.Dir(socketPath), true, 0o700)",
		"root.Close()", "filepath.Base(socketPath)", "root.Remove(name)",
		"listenPrivateUnixSocket(socketPath)",
		"enforceExactSocketMode(root, name, 0o600, root.Chmod)", "ln.Close()",
		"newPeerAuthListener(ln, os.Geteuid(), opts.AllowInsecureDevNonLinux)",
	}, []string{"!peerCredentialsSupported() && !opts.AllowInsecureDevNonLinux"})
	requireNodes("openSocketDir", []string{
		"filepath.Abs(dir)", "os.OpenRoot(ancestor)", "parent.Close()",
		"parent.Lstat(name)", "parent.MkdirAll(name, 0o700)", "parent.OpenRoot(name)",
		`root.Stat(".")`, "os.SameFile(info, opened)", "root.Close()",
		"enforceSocketDirMode(root, dir, want)",
	}, []string{
		"ancestor == dir && filepath.IsAbs(dir)",
		"!create || !os.IsNotExist(err) || filepath.Dir(ancestor) == ancestor",
		"os.IsNotExist(err) && create", "info.Mode()&os.ModeSymlink != 0",
		"!info.IsDir()", "err != nil || !os.SameFile(info, opened)",
	})
	requireNodes("enforceExactSocketDirMode", []string{
		"openSocketDir(dir, false, want)", "root.Close()",
	}, nil)
	requireNodes("enforceSocketDirMode", []string{
		`root.Stat(".")`, "fileOwnerUID(info)", `root.Chmod(".", want.Perm())`,
	}, []string{
		"info.Mode().Perm() == want.Perm()", "ok && int(uid) != os.Geteuid()",
		"info.Mode()&os.ModeSticky != 0", "info.Mode().Perm()&0o002 != 0",
		"!info.IsDir() || info.Mode().Perm() != want.Perm()",
	})
	requireNodes("enforceExactSocketMode", []string{
		"root.Lstat(name)", "chmod(name, want.Perm())",
	}, []string{
		"info.Mode()&os.ModeSocket == 0", "info.Mode().Perm() == want.Perm()",
		"info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != want.Perm()",
	})
	ordered := func(name string, wants ...string) {
		body, ok := functions[name]
		if !ok {
			failures = append(failures, name+": missing function")
			return
		}
		offset := 0
		for _, want := range wants {
			at := strings.Index(body[offset:], want)
			if at < 0 {
				failures = append(failures, fmt.Sprintf("%s: missing ordered guard %q", name, want))
				return
			}
			offset += at + len(want)
		}
	}
	ordered("listenUDS",
		`if err := unixsock.CheckPath("the signer's --socket", socketPath); err != nil {`,
		"return nil, err",
		"if !peerCredentialsSupported() && !opts.AllowInsecureDevNonLinux {",
		"return nil, fmt.Errorf(\"%w: UDS peer credentials are unavailable; pass the explicit development override only for local non-Linux testing\", ErrUnsupportedHardening)",
		"root, err := openSocketDir(filepath.Dir(socketPath), true, 0o700)",
		"if err != nil {\n\t\treturn nil, err\n\t}",
		"defer func() { _ = root.Close() }()",
		"name := filepath.Base(socketPath)",
		"if err := root.Remove(name); err != nil && !os.IsNotExist(err) {",
		`return nil, fmt.Errorf("remove stale socket: %w", err)`,
		"ln, err := listenPrivateUnixSocket(socketPath)",
		"if err != nil {",
		`return nil, fmt.Errorf("listen unix: %w", err)`,
		"if err := enforceExactSocketMode(root, name, 0o600, root.Chmod); err != nil {\n\t\t_ = ln.Close()\n\t\treturn nil, err\n\t}",
		"return newPeerAuthListener(ln, os.Geteuid(), opts.AllowInsecureDevNonLinux), nil",
	)
	ordered("openSocketDir",
		"absDir, err := filepath.Abs(dir)",
		"dir = absDir",
		"ancestor := filepath.Dir(dir)",
		"name := filepath.Base(dir)",
		"if ancestor == dir && filepath.IsAbs(dir) {",
		`return nil, fmt.Errorf("socket dir must be a private directory, not the filesystem root")`,
		"parent, err = os.OpenRoot(ancestor)",
		"if !create || !os.IsNotExist(err) || filepath.Dir(ancestor) == ancestor {",
		`return nil, fmt.Errorf("open socket dir parent: %w", err)`,
		"defer func() { _ = parent.Close() }()",
		"info, err := parent.Lstat(name)",
		"if os.IsNotExist(err) && create {",
		"if err := parent.MkdirAll(name, 0o700); err != nil {",
		`return nil, fmt.Errorf("create socket dir: %w", err)`,
		"info, err = parent.Lstat(name)",
		"if err != nil {",
		`return nil, fmt.Errorf("inspect socket dir: %w", err)`,
		"if info.Mode()&os.ModeSymlink != 0 {",
		`return nil, fmt.Errorf("inspect socket dir: %s is a symlink; refusing to place the signer socket "+`,
		"if !info.IsDir() {",
		`return nil, fmt.Errorf("inspect socket dir: %s is not a directory", dir)`,
		"root, err := parent.OpenRoot(name)",
		"if err != nil {",
		`return nil, fmt.Errorf("open socket dir: %w", err)`,
		`opened, err := root.Stat(".")`,
		"if err != nil || !os.SameFile(info, opened) {\n\t\t_ = root.Close()",
		`return nil, fmt.Errorf("socket dir changed while opening its directory handle")`,
		"if err := enforceSocketDirMode(root, dir, want); err != nil {\n\t\t_ = root.Close()\n\t\treturn nil, err\n\t}",
		"return root, nil",
	)
	ordered("enforceExactSocketDirMode",
		"root, err := openSocketDir(dir, false, want)",
		"if err != nil {\n\t\treturn err\n\t}",
		"return root.Close()",
	)
	ordered("enforceSocketDirMode",
		`info, err := root.Stat(".")`,
		"if err != nil {",
		`return fmt.Errorf("inspect socket dir: %w", err)`,
		"if info.Mode().Perm() == want.Perm() {\n\t\treturn nil\n\t}",
		"if uid, ok := fileOwnerUID(info); ok && int(uid) != os.Geteuid() {",
		`return fmt.Errorf("socket dir %s is owned by uid %d, not the signer's uid %d; refusing to change its mode", dir, uid, os.Geteuid())`,
		"if info.Mode()&os.ModeSticky != 0 {",
		`return fmt.Errorf("socket dir %s is shared (sticky, like /tmp); refusing to change its mode, choose a private directory", dir)`,
		"if info.Mode().Perm()&0o002 != 0 {",
		`return fmt.Errorf("socket dir %s is world-writable (%04o); refusing to change its mode, "+`,
		`if err := root.Chmod(".", want.Perm()); err != nil {`,
		`return fmt.Errorf("chmod socket dir: %w", err)`,
		`info, err = root.Stat(".")`,
		"if err != nil {",
		`return fmt.Errorf("reinspect socket dir: %w", err)`,
		"if !info.IsDir() || info.Mode().Perm() != want.Perm() {",
		`return fmt.Errorf("socket dir mode = %s, want exact %04o directory", info.Mode(), want.Perm())`,
		"return nil",
	)
	ordered("enforceExactSocketMode",
		"info, err := root.Lstat(name)",
		"if err != nil {",
		`return fmt.Errorf("inspect socket mode: %w", err)`,
		"if info.Mode()&os.ModeSocket == 0 {",
		`return fmt.Errorf("inspect socket mode: %s is not a Unix socket", name)`,
		"if info.Mode().Perm() == want.Perm() {\n\t\treturn nil\n\t}",
		"if err := chmod(name, want.Perm()); err != nil {",
		`return fmt.Errorf("chmod socket: %w", err)`,
		"info, err = root.Lstat(name)",
		"if err != nil {",
		`return fmt.Errorf("reinspect socket mode: %w", err)`,
		"if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != want.Perm() {",
		`return fmt.Errorf("socket mode = %s, want exact %04o Unix socket", info.Mode(), want.Perm())`,
		"return nil",
	)
	for _, name := range []string{"listenUDS", "openSocketDir", "enforceExactSocketDirMode", "enforceSocketDirMode", "enforceExactSocketMode"} {
		for _, forbidden := range []string{"os.MkdirAll(", "os.Chmod(", "os.Lstat(", "os.Remove("} {
			if strings.Contains(functions[name], forbidden) {
				failures = append(failures, name+": unrooted filesystem operation "+forbidden)
			}
		}
	}
	return failures
}

func requireSignerDescriptorSources(t *testing.T, label, source string) {
	t.Helper()
	for _, failure := range signerDescriptorSourceFailures(source) {
		t.Errorf("%s: %s", label, failure)
	}
}

func TestSignerDescriptorSourcesAcceptReviewedImplementation(t *testing.T) {
	source := read(t, "../internal/signing/serve.go")
	requireSignerDescriptorSources(t, "rooted signer source", source)
}

func TestSignerDescriptorSourcesRejectRegressions(t *testing.T) {
	source := read(t, "../internal/signing/serve.go")
	unsupported := "\tif !peerCredentialsSupported() && !opts.AllowInsecureDevNonLinux {\n\t\treturn nil, fmt.Errorf(\"%w: UDS peer credentials are unavailable; pass the explicit development override only for local non-Linux testing\", ErrUnsupportedHardening)\n\t}\n"
	open := "\troot, err := openSocketDir(filepath.Dir(socketPath), true, 0o700)\n"
	cases := []struct{ name, old, replacement, function string }{
		{"unsupported-after-filesystem", unsupported + open, open + unsupported, "listenUDS"},
		{"unsupported-error-swallowed", "return nil, fmt.Errorf(\"%w: UDS peer credentials are unavailable; pass the explicit development override only for local non-Linux testing\", ErrUnsupportedHardening)", "return nil, nil", "listenUDS"},
		{"directory-mode-widened", "openSocketDir(filepath.Dir(socketPath), true, 0o700)", "openSocketDir(filepath.Dir(socketPath), true, 0o755)", "listenUDS"},
		{"directory-root-not-closed", "defer func() { _ = root.Close() }()", "defer func() {}()", "listenUDS"},
		{"stale-removal-unrooted", "root.Remove(name)", "os.Remove(socketPath)", "listenUDS"},
		{"socket-mode-widened", "enforceExactSocketMode(root, name, 0o600, root.Chmod)", "enforceExactSocketMode(root, name, 0o666, root.Chmod)", "listenUDS"},
		{"listener-not-closed-on-verification-failure", "\t\t_ = ln.Close()\n\t\treturn nil, err", "\t\treturn nil, err", "listenUDS"},
		{"verification-error-swallowed", "\t\t_ = ln.Close()\n\t\treturn nil, err", "\t\t_ = ln.Close()\n\t\treturn nil, nil", "listenUDS"},
		{"peer-filter-removed", "return newPeerAuthListener(ln, os.Geteuid(), opts.AllowInsecureDevNonLinux), nil", "return ln, nil", "listenUDS"},
		{"creation-mode-widened", "parent.MkdirAll(name, 0o700)", "parent.MkdirAll(name, 0o755)", "openSocketDir"},
		{"directory-follows-symlink", "info, err := parent.Lstat(name)", "info, err := parent.Stat(name)", "openSocketDir"},
		{"symlink-refusal-inverted", "if info.Mode()&os.ModeSymlink != 0 {", "if info.Mode()&os.ModeSymlink == 0 {", "openSocketDir"},
		{"non-directory-refusal-inverted", "if !info.IsDir() {", "if info.IsDir() {", "openSocketDir"},
		{"identity-check-only-in-comment", "if err != nil || !os.SameFile(info, opened) {", "// if err != nil || !os.SameFile(info, opened) {\n\tif err != nil {", "openSocketDir"},
		{"identity-check-in-unrelated-function", "if err != nil || !os.SameFile(info, opened) {", "if err != nil {", "openSocketDir"},
		{"owner-refusal-inverted", "ok && int(uid) != os.Geteuid()", "ok && int(uid) == os.Geteuid()", "enforceSocketDirMode"},
		{"shared-directory-refusal-inverted", "if info.Mode()&os.ModeSticky != 0 {", "if info.Mode()&os.ModeSticky == 0 {", "enforceSocketDirMode"},
		{"world-write-refusal-inverted", "if info.Mode().Perm()&0o002 != 0 {", "if info.Mode().Perm()&0o002 == 0 {", "enforceSocketDirMode"},
		{"directory-correction-unrooted", "root.Chmod(\".\", want.Perm())", "os.Chmod(dir, want.Perm())", "enforceSocketDirMode"},
		{"directory-correction-unverified", "if !info.IsDir() || info.Mode().Perm() != want.Perm() {", "if !info.IsDir() {", "enforceSocketDirMode"},
		{"socket-inspection-follows-symlink", "info, err := root.Lstat(name)", "info, err := root.Stat(name)", "enforceExactSocketMode"},
		{"socket-type-refusal-inverted", "if info.Mode()&os.ModeSocket == 0 {", "if info.Mode()&os.ModeSocket != 0 {", "enforceExactSocketMode"},
		{"socket-correction-error-swallowed", "return fmt.Errorf(\"chmod socket: %w\", err)", "return nil", "enforceExactSocketMode"},
		{"socket-correction-not-reinspected", "info, err = root.Lstat(name)", "info, err = root.Stat(name)", "enforceExactSocketMode"},
		{"socket-correction-mode-unverified", "if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != want.Perm() {", "if info.Mode()&os.ModeSocket == 0 {", "enforceExactSocketMode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(source, tc.old) != 1 {
				t.Fatalf("fixture requires exactly one mutation site for %q", tc.old)
			}
			mutated := strings.Replace(source, tc.old, tc.replacement, 1)
			if tc.name == "identity-check-in-unrelated-function" {
				mutated += "\nfunc unrelatedIdentityGuard(info, opened os.FileInfo, err error) { if err != nil || !os.SameFile(info, opened) {} }\n"
			}
			// Invalid Go is a fixture bug, not evidence that the guard can detect
			// a validly parsed but weakened implementation.
			if _, err := parser.ParseFile(token.NewFileSet(), "mutated.go", mutated, 0); err != nil {
				t.Fatalf("mutation does not parse: %v", err)
			}
			failures := signerDescriptorSourceFailures(mutated)
			if len(failures) == 0 || !strings.Contains(strings.Join(failures, "\n"), tc.function+":") {
				t.Fatalf("checker accepted weakened %s guard: %v", tc.function, failures)
			}
		})
	}

	// A syntactically valid literal can contain every old ordered token while
	// executing none of the reviewed operations. It must fail on actual nodes.
	t.Run("literal-only-live-body", func(t *testing.T) {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "serve.go", source, 0)
		if err != nil {
			t.Fatal(err)
		}
		start, end := -1, -1
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.Name == "listenUDS" && fn.Body != nil {
				start = fset.Position(fn.Body.Pos()).Offset
				end = fset.Position(fn.Body.End()).Offset
			}
		}
		if start < 0 || end <= start || strings.Contains(source[start:end], "`") {
			t.Fatal("literal-shadow fixture no longer selects one usable live body")
		}
		mutated := source[:start] + "{\n_ = `" + source[start:end] + "`\nreturn nil, nil\n}" + source[end:]
		if _, err := parser.ParseFile(token.NewFileSet(), "literal-shadow.go", mutated, 0); err != nil {
			t.Fatalf("literal-shadow control is not valid Go: %v", err)
		}
		failures := signerDescriptorSourceFailures(mutated)
		if !strings.Contains(strings.Join(failures, "\n"), "listenUDS: missing actual AST call ") {
			t.Fatalf("literal data satisfied the live filesystem guard: %v", failures)
		}
	})
}

func TestSignerDescriptorNativeProofsStayRequired(t *testing.T) {
	for _, name := range []string{
		"TestSignerSocketRootCreatesNestedConfiguredDirectory",
		"TestSignerSocketRootAcceptsRelativeConfiguredDirectory",
		"TestSignerSocketRootValidationStaysInRenamedDirectory",
		"TestSignerSocketRootCreateRefusesFinalSymlink",
		"TestSignerSocketRootRejectsEscapingSocketNameBeforeChmod",
		"TestSignerSocketRootAcceptsParentConfiguredDirectory",
	} {
		if !anyTestDeclaresUnder(t, "../internal/signing", name) {
			t.Errorf("rooted signer filesystem proof no longer declares %s", name)
		}
	}
}

// TestSignerCAKeyDocumentedAsPersisted (R4.6 #1b): post-R3.2 the signer seals and
// persists the CA key and preserves it across restart. The runbook and threat model
// must not say it regenerates on restart, nor that it is RAM-only/not persisted.
func TestSignerCAKeyDocumentedAsPersisted(t *testing.T) {
	// Code reality: the signer keystore seals keys at rest.
	if !strings.Contains(read(t, "../internal/signing/keystore.go"), "seal") {
		t.Fatal("signer keystore no longer seals keys; revisit this reality test")
	}
	ir := strings.ToLower(read(t, "runbooks/incident-response.md"))
	if strings.Contains(ir, "regenerates its ca") {
		t.Error("incident-response.md still says the signer regenerates its CA key on restart (false post-R3.2)")
	}
	if !strings.Contains(ir, "rotat") {
		t.Error("incident-response.md should give a deliberate CA rotation procedure")
	}
	if strings.Contains(read(t, "security/threat-model.md"), "RAM-generated and not") {
		t.Error("threat-model.md still says the CA key is RAM-generated and not persisted (false post-R3.2)")
	}
}

// TestLicenseStatusIsConsistent (R4.6 #1c; PACKAGING-007): README, docs/index,
// package metadata, and the license artifacts state the same license posture:
// a BUSL-1.1 core that converts to MPL-2.0 four years after each release,
// MPL-2.0 client libraries under clients/, and proprietary ee/ material gated
// by the offline Ed25519-signed license model.
func TestLicenseStatusIsConsistent(t *testing.T) {
	for _, path := range repotree.Trees(t, "../LICENSE", "../NOTICE", "../ee/LICENSE") {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s must exist for production packaging: %v", path, err)
		}
	}
	// The root LICENSE must state the SCOPE, not merely be the MPL text.
	//
	// A reader who opens LICENSE and finds the bare Mozilla Public License can
	// reasonably conclude the whole repository is MPL-2.0 — including ee/,
	// which is proprietary. ee/LICENSE says otherwise, but only to someone who
	// already knows to look for it. The first file anyone reads has to carry
	// the split, and a scope notice is easy to lose in a future edit that
	// "restores the license to its official text", so CI holds it.
	// Compare on whitespace-collapsed text so re-wrapping a license file cannot
	// split a phrase across a line break and fake a missing notice.
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	scope := flat(strings.ToLower(read(t, "../LICENSE")))
	for _, want := range []string{
		"scope of this license",
		"outside the top-level `ee/`, `clients/` and `third_party/` directories",
		"business source license 1.1",
		"inside the top-level `clients/` directory",
		"inside the top-level `ee/` directory",
		"not licensed under the bsl or the mpl",
		"licenseref-trstctl-ee",
		"grants no right to use",
		"change license: mozilla public license 2.0",
		"four years from the date the licensed work is published",
	} {
		if !strings.Contains(scope, want) {
			t.Errorf("LICENSE scope notice missing %q; the root license must state which tree "+
				"each license covers, or a reader concludes the proprietary tree is MPL-2.0", want)
		}
	}
	// And the MPL text itself must still be present and complete beneath it —
	// the scope notice explains the split, it does not replace the license.
	license := scope
	for _, want := range []string{"business source license 1.1", "mozilla public license version 2.0", "mpl", "exhibit a - source code form license notice"} {
		if !strings.Contains(license, want) {
			t.Errorf("LICENSE missing %q", want)
		}
	}
	if repotree.HasPaidCode(t) {
		eeLicense := flat(strings.ToLower(read(t, "../ee/LICENSE")))
		for _, want := range []string{"licenseref-trstctl-ee", "proprietary", "offline ed25519", "not licensed under the mozilla public license 2.0", "post-quantum"} {
			if !strings.Contains(eeLicense, want) {
				t.Errorf("ee/LICENSE missing %q", want)
			}
		}
	}
	notice := flat(strings.ToLower(read(t, "../NOTICE")))
	for _, want := range []string{"business source license 1.1", "mpl-2.0", "ee/", "offline ed25519", "single author"} {
		if !strings.Contains(notice, want) {
			t.Errorf("NOTICE missing %q", want)
		}
	}

	// AH-b6d9fb29: NOTICE told readers "CLA and DCO workflows are out of scope"
	// while CONTRIBUTING.md, README.md and .github/pull_request_template.md all
	// operate both -- so a reader who took NOTICE at its word would open a pull
	// request with unsigned commits and be bounced by the merge checklist. Pin
	// NOTICE to CONTRIBUTING.md in BOTH directions: whichever workflow
	// CONTRIBUTING.md operates, NOTICE must state; whichever it retires, NOTICE
	// must stop advertising. A sole-maintainer project is exactly the one where a
	// stale process sentence sits unread for a year, so CI reads it instead.
	// Compare on whitespace-collapsed text so re-wrapping either file cannot
	// split a phrase across a line break and fake a disagreement.
	noticeFlat := notice
	contributingFlat := flat(strings.ToLower(read(t, "../CONTRIBUTING.md")))
	for _, w := range []struct{ workflow, phrase string }{
		{"DCO", "developer certificate of origin"},
		{"CLA", "contributor license agreement"},
	} {
		switch {
		case strings.Contains(contributingFlat, w.phrase) && !strings.Contains(noticeFlat, w.phrase):
			t.Errorf("CONTRIBUTING.md operates the %s workflow (%q) but NOTICE does not state it; "+
				"NOTICE is what a packager or commercial counterparty reads first and it must not "+
				"contradict the contribution contract", w.workflow, w.phrase)
		case !strings.Contains(contributingFlat, w.phrase) && strings.Contains(noticeFlat, w.phrase):
			t.Errorf("NOTICE states the %s workflow (%q) but CONTRIBUTING.md no longer operates it; "+
				"retire it in both files or in neither", w.workflow, w.phrase)
		}
	}
	// NOTICE may record that the project has a single author; it may not tell
	// readers the contribution workflows do not apply while CONTRIBUTING.md and
	// .github/pull_request_template.md require DCO sign-off on every core commit
	// and a signed CLA for every ee/ change.
	for _, dismissal := range []string{"out of scope", "do not apply", "are not used", "no signed-off-by"} {
		if strings.Contains(noticeFlat, dismissal) {
			t.Errorf("NOTICE waves off the contribution workflows with %q; CONTRIBUTING.md and "+
				".github/pull_request_template.md require DCO sign-off for core and a CLA for ee/",
				dismissal)
		}
	}

	// AH-fa72c599: the copyright line is a legal fact, not prose, and until this
	// guard existed nothing in CI read it. ee/ ships source-visible under a
	// proprietary license, so the holder named in ee/LICENSE is the party a
	// commercial counterparty must contract with — and it named nobody
	// ("Copyright (c) trstctl author.", no year) while NOTICE named a different,
	// plural holder with a year. Pin the holder and a four-digit year on both
	// files, and pin that the two agree, so the source-available and proprietary halves
	// of one repository cannot state two different owners. Changing the holder is
	// a deliberate legal act; it must be a deliberate edit here too.
	const copyrightHolder = "certctl LLC"
	copyrightLine := regexp.MustCompile(`(?m)^Copyright \(c\) (\d{4}) ([^.]+)\.`)
	holderLines := make(map[string]string, 2)
	for _, path := range repotree.Trees(t, "../NOTICE", "../ee/LICENSE") {
		match := copyrightLine.FindStringSubmatch(read(t, path))
		if match == nil {
			t.Errorf("%s carries no dated copyright line; it must read %q",
				path, "Copyright (c) <year> "+copyrightHolder+".")
			continue
		}
		if match[2] != copyrightHolder {
			t.Errorf("%s names copyright holder %q, want %q", path, match[2], copyrightHolder)
		}
		holderLines[path] = match[1] + " " + match[2]
	}
	if len(holderLines) == 2 && holderLines["../NOTICE"] != holderLines["../ee/LICENSE"] {
		t.Errorf("NOTICE and ee/LICENSE disagree on the copyright line (%q vs %q); "+
			"one repository must name one holder and one year",
			holderLines["../NOTICE"], holderLines["../ee/LICENSE"])
	}

	staleLicensePhrases := []string{
		"license is undecided",
		"no license file is published",
		"nothing is feature-gated today",
		strings.Join([]string{"open", "edition"}, " "),
		"commercial run the same code",
		strings.Join([]string{"not", "open-source", "(yet)"}, " "),
		strings.Join([]string{"not", "oss", "yet"}, " "),
		strings.Join([]string{"not%20", "oss%20", "yet"}, ""),
		strings.Join([]string{"set the real", "license"}, " "),
		strings.Join([]string{"once", "finalized"}, " "),
		strings.Join([]string{"license", "badge"}, " "),
	}
	for name, body := range map[string]string{
		"README.md":           strings.ToLower(read(t, "../README.md")),
		"docs/index.md":       strings.ToLower(read(t, "index.md")),
		"docs/limitations.md": strings.ToLower(read(t, "limitations.md")),
	} {
		for _, want := range []string{"busl-1.1", "source-available", "ee/", "proprietary", "offline"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s should state the current license status (missing %q)", name, want)
			}
		}
		for _, stale := range staleLicensePhrases {
			if strings.Contains(body, stale) {
				t.Errorf("%s still contains stale license posture %q", name, stale)
			}
		}
		if strings.Contains(body, strings.Join([]string{"open-source", "edition"}, " ")) {
			t.Errorf("%s must say \"source-available\" instead of edition ambiguity", name)
		}
	}
	sdkPackage := read(t, "../clients/sdk/typescript/package.json")
	if !strings.Contains(sdkPackage, `"license": "MPL-2.0"`) {
		t.Error("TypeScript SDK package metadata must publish MPL-2.0")
	}
}

func TestEditionsMatrixMatchesLicenseFeatureTable(t *testing.T) {
	body := read(t, "editions.md")
	for _, tc := range []struct {
		tier     license.Tier
		tierName string
	}{
		{license.TierEnterprise, "Enterprise"},
		{license.TierProvider, "Provider"},
	} {
		for _, feature := range license.TierFeatures(tc.tier) {
			want := fmt.Sprintf("| `%s` | %s |", feature, tc.tierName)
			if !strings.Contains(body, want) {
				t.Errorf("editions.md missing license feature row %q", want)
			}
		}
	}
	for _, protocol := range []string{
		"ACME",
		"EST",
		"SCEP",
		"CMP",
		"SPIFFE Workload API",
		"SSH CA",
		"TSA",
	} {
		// The no-license edition is named as the edition ledger names it.
		free := license.TierDisplay(license.TierCommunity)
		want := fmt.Sprintf("| %s | %s |", protocol, free)
		if !strings.Contains(body, want) {
			t.Errorf("editions.md must explicitly keep core protocol %q in %s", protocol, free)
		}
	}
	if strings.Contains(body, "Enterprise protocol") || strings.Contains(body, "Enterprise-only protocol") {
		t.Error("editions.md must not imply core issuance/enrollment protocols are Enterprise-only")
	}
}

// TestOpenAPISpecIsAdvertised (R4.6 #2): the served OpenAPI 3.1 spec
// (/api/v1/openapi.json) is advertised to users, and the route exists in the API.
func TestOpenAPISpecIsAdvertised(t *testing.T) {
	if !strings.Contains(read(t, "../internal/api/api.go"), "/api/v1/openapi.json") {
		t.Fatal("the API no longer serves /api/v1/openapi.json; revisit this reality test")
	}
	if !strings.Contains(read(t, "../README.md"), "openapi.json") && !strings.Contains(read(t, "cli.md"), "openapi.json") {
		t.Error("the served OpenAPI spec /api/v1/openapi.json is not advertised in README or the CLI/API docs")
	}
}

// TestPQCAlgorithmsDisclosed (R4.7, PACKAGING-007): the docs disclose trstctl's
// real post-quantum posture and it matches code placement: internal/pqc (part
// of the core since 2026-09-20) provides ML-DSA, ML-KEM, hybrid signing, and
// SLH-DSA / SPHINCS+ signing (FIPS 205, via CIRCL).
func TestPQCAlgorithmsDisclosed(t *testing.T) {
	// Code reality: ML-DSA / ML-KEM / hybrid schemes exist under internal/pqc.
	pqc := read(t, "../internal/pqc/pqc.go")
	for _, want := range []string{"MLDSA", "MLKEM", "HybridEd25519Dilithium3"} {
		if !strings.Contains(pqc, want) {
			t.Fatalf("internal/pqc no longer provides %q; revisit this reality test", want)
		}
	}
	// Code reality (Path B): SLH-DSA signing IS implemented under ee/.
	slh := read(t, "../internal/pqc/slhdsa.go")
	for _, want := range []string{"GenerateSLHDSAKey", "SLHDSASigner", "circl/sign/slhdsa"} {
		if !strings.Contains(slh, want) {
			t.Fatalf("internal/pqc/slhdsa.go no longer provides %q; if SLH-DSA signing was removed this is Path A again — restore the deferred disclosure and revert this test", want)
		}
	}
	// Docs reality: limitations.md names the supported set, including SLH-DSA (FIPS 205).
	lim := read(t, "limitations.md")
	for _, want := range []string{"ML-DSA", "ML-KEM", "SLH-DSA", "FIPS 205"} {
		if !strings.Contains(lim, want) {
			t.Errorf("limitations.md should name %q in the post-quantum disclosure", want)
		}
	}
	// Docs honesty: now that SLH-DSA signing is implemented, the disclosure must
	// not still carry the stale Path-A claim that it is deferred / not offered.
	low := strings.ToLower(lim)
	for _, stale := range []string{"slh-dsa is deferred", "not offered as an issuance algorithm", "cannot itself issue under it"} {
		if strings.Contains(low, stale) {
			t.Errorf("limitations.md still carries the stale Path-A claim %q; SLH-DSA signing is implemented now", stale)
		}
	}
}
