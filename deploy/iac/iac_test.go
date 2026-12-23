// SPDX-License-Identifier: BUSL-1.1

package iac

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"gopkg.in/yaml.v3"
)

type resourcePlan struct {
	ProfileName           string `json:"profileName"`
	CertificateCommonName string `json:"certificateCommonName"`
	SecretName            string `json:"secretName"`
}

func TestGitOpsAndPulumiExamplesDescribeTheSameResources(t *testing.T) {
	root := repoRoot(t)
	gitopsPlan := parseGitOpsTerraformPlan(t, filepath.Join(root, "deploy/iac/gitops/base/trstctl-terraform-config.yaml"))
	pulumiPlan := parsePulumiPlan(t, filepath.Join(root, "deploy/iac/pulumi/trstctl-resources/trstctl.resources.json"))
	if gitopsPlan != pulumiPlan {
		t.Fatalf("GitOps and Pulumi examples should provision the same resources:\nGitOps: %+v\nPulumi: %+v", gitopsPlan, pulumiPlan)
	}
}

// Both examples sent the secret's value under a name that neither the Terraform provider nor
// the API has. Every field they set is one that its receiver takes.
func TestTheExamplesSetFieldsThatExist(t *testing.T) {
	root := repoRoot(t)
	providerSource := map[string]string{
		"trstctl_profile": "resource_profile.go", "trstctl_pki_certificate": "resource_pki_certificate.go", "trstctl_secret": "resource_secret.go",
	}
	schemaName := regexp.MustCompile(`"([a-z_]+)": rschema\.`)
	blocks := gitOpsResources(t, filepath.Join(root, "deploy/iac/gitops/base/trstctl-terraform-config.yaml"))
	if len(blocks) != len(providerSource) {
		t.Fatalf("main.tf has %d resources, want %d", len(blocks), len(providerSource))
	}
	for _, block := range blocks {
		source := read(t, filepath.Join(root, "clients/terraform/internal/terraformprovider", providerSource[block.Labels[0]]))
		known := map[string]bool{}
		for _, match := range schemaName.FindAllStringSubmatch(source, -1) {
			known[match[1]] = true
		}
		attrs, diags := block.Body.JustAttributes()
		if diags.HasErrors() {
			t.Fatal(diags.Error())
		}
		for name := range attrs {
			if !known[name] {
				t.Errorf("main.tf sets %s.%s, which the provider does not have", block.Labels[0], name)
			}
		}
	}

	var spec struct {
		Paths map[string]map[string]struct {
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Ref string `json:"$ref"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]json.RawMessage `json:"properties"`
				Required   []string                   `json:"required"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(root, "internal/api/testdata/openapi.golden.json"))), &spec); err != nil {
		t.Fatal(err)
	}
	example := read(t, filepath.Join(root, "deploy/iac/pulumi/trstctl-resources/index.ts"))
	requests := regexp.MustCompile(`(?s)new TrstctlProvider\("([^"]+)", \(bearer\) => \(\{\n(.*?)\n    \}\)\)`).FindAllStringSubmatch(example, -1)
	if len(requests) != 3 {
		t.Fatalf("found %d requests in the Pulumi example, want 3", len(requests))
	}
	field := regexp.MustCompile(`(?m)^      ([a-z_]+)[:,]`)
	for _, request := range requests {
		path := request[1]
		ref := spec.Paths[path]["post"].RequestBody.Content["application/json"].Schema.Ref
		schema := spec.Components.Schemas[strings.TrimPrefix(ref, "#/components/schemas/")]
		sent := map[string]bool{}
		for _, match := range field.FindAllStringSubmatch(request[2], -1) {
			if sent[match[1]] = true; match[1] != "bearer" && schema.Properties[match[1]] == nil {
				t.Errorf("the Pulumi example sends %q to %s, which takes no such field", match[1], path)
			}
		}
		for _, name := range schema.Required {
			if !sent[name] {
				t.Errorf("the Pulumi example does not send %q to %s, which needs it", name, path)
			}
		}
	}
}

func TestGitOpsControllersAndGitLabTemplateAreWired(t *testing.T) {
	root := repoRoot(t)
	assertYAMLContains(t, filepath.Join(root, "deploy/iac/gitops/argocd/application.yaml"), "kind", "Application")
	assertYAMLContains(t, filepath.Join(root, "deploy/iac/gitops/argocd/application.yaml"), "path", "deploy/iac/gitops/base")
	assertYAMLContains(t, filepath.Join(root, "deploy/iac/gitops/flux/kustomization.yaml"), "kind", "Kustomization")
	assertYAMLContains(t, filepath.Join(root, "deploy/iac/gitops/flux/kustomization.yaml"), "path", "./deploy/iac/gitops/base")

	gitlab := read(t, filepath.Join(root, "deploy/iac/gitlab/trstctl-iac.gitlab-ci.yml"))
	for _, want := range []string{
		"trstctl:terraform:plan",
		"trstctl:terraform:apply",
		"deploy/iac/gitops/base",
		"TRSTCTL_ENDPOINT",
		"TRSTCTL_TOKEN",
	} {
		if !strings.Contains(gitlab, want) {
			t.Fatalf("GitLab CI template missing %q", want)
		}
	}

	pulumiIndex := read(t, filepath.Join(root, "deploy/iac/pulumi/trstctl-resources/index.ts"))
	for _, want := range []string{"ProfileResource", "PkiCertificateResource", "SecretResource", "trstctl.resources.json"} {
		if !strings.Contains(pulumiIndex, want) {
			t.Fatalf("Pulumi example missing %q", want)
		}
	}
}

func gitOpsResources(t *testing.T, configMapPath string) hcl.Blocks {
	t.Helper()
	var cm struct {
		Kind string            `yaml:"kind"`
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal([]byte(read(t, configMapPath)), &cm); err != nil {
		t.Fatalf("parse %s: %v", configMapPath, err)
	}
	if cm.Kind != "ConfigMap" {
		t.Fatalf("%s kind = %q, want ConfigMap", configMapPath, cm.Kind)
	}
	mainTF := cm.Data["main.tf"]
	if strings.TrimSpace(mainTF) == "" {
		t.Fatalf("%s does not carry data.main.tf", configMapPath)
	}
	parser := hclparse.NewParser()
	file, diags := parser.ParseHCL([]byte(mainTF), "main.tf")
	if diags.HasErrors() {
		t.Fatalf("parse main.tf: %s", diags.Error())
	}
	content, _, diags := file.Body.PartialContent(&hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{{Type: "resource", LabelNames: []string{"type", "name"}}},
	})
	if diags.HasErrors() {
		t.Fatalf("read main.tf resources: %s", diags.Error())
	}
	return content.Blocks
}

func parseGitOpsTerraformPlan(t *testing.T, configMapPath string) resourcePlan {
	t.Helper()
	var plan resourcePlan
	for _, block := range gitOpsResources(t, configMapPath) {
		attrs, diags := block.Body.JustAttributes()
		if diags.HasErrors() {
			t.Fatalf("read %s.%s attributes: %s", block.Labels[0], block.Labels[1], diags.Error())
		}
		switch block.Labels[0] {
		case "trstctl_profile":
			plan.ProfileName = hclString(t, attrs, "name")
		case "trstctl_pki_certificate":
			plan.CertificateCommonName = hclString(t, attrs, "common_name")
		case "trstctl_secret":
			plan.SecretName = hclString(t, attrs, "name")
		}
	}
	if plan.ProfileName == "" || plan.CertificateCommonName == "" || plan.SecretName == "" {
		t.Fatalf("main.tf does not define profile, PKI certificate, and secret resources: %+v", plan)
	}
	return plan
}

func parsePulumiPlan(t *testing.T, path string) resourcePlan {
	t.Helper()
	var plan resourcePlan
	if err := json.Unmarshal([]byte(read(t, path)), &plan); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if plan.ProfileName == "" || plan.CertificateCommonName == "" || plan.SecretName == "" {
		t.Fatalf("Pulumi resource plan incomplete: %+v", plan)
	}
	return plan
}

func hclString(t *testing.T, attrs hcl.Attributes, name string) string {
	t.Helper()
	attr, ok := attrs[name]
	if !ok {
		return ""
	}
	value, diags := attr.Expr.Value(nil)
	if diags.HasErrors() {
		t.Fatalf("evaluate %s: %s", name, diags.Error())
	}
	return value.AsString()
}

func assertYAMLContains(t *testing.T, path, key, value string) {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(read(t, path)))
	for {
		var doc any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		if yamlTreeContains(doc, key, value) {
			return
		}
	}
	t.Fatalf("%s does not contain %s=%q", path, key, value)
}

func yamlTreeContains(v any, key, value string) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if k == key {
				if s, ok := child.(string); ok && s == value {
					return true
				}
			}
			if yamlTreeContains(child, key, value) {
				return true
			}
		}
	case []any:
		for _, child := range x {
			if yamlTreeContains(child, key, value) {
				return true
			}
		}
	}
	return false
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "../.."))
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// TestN0088GitOpsExamplesDoNotTrackUpstreamMain: the copyable GitOps manifests use a
// placeholder fork and pinned revision, an exact provider version, and a hardened Job.
func TestN0088GitOpsExamplesDoNotTrackUpstreamMain(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p) // #nosec G304 -- test reads its own shipped example (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	argo := read("gitops/argocd/application.yaml")
	flux := read("gitops/flux/kustomization.yaml")
	for name, doc := range map[string]string{"argocd": argo, "flux": flux} {
		if strings.Contains(doc, "github.com/ctlplne/") || strings.Contains(doc, "branch: main") || strings.Contains(doc, "targetRevision: main") {
			t.Errorf("%s example tracks the upstream repository or a mutable branch", name)
		}
	}
	if strings.Contains(read("gitops/base/trstctl-terraform-config.yaml"), "          version = \">=") {
		t.Error("terraform provider version is a floating range")
	}
	job := read("gitops/base/trstctl-terraform-apply-job.yaml")
	for _, want := range []string{"automountServiceAccountToken: false", "allowPrivilegeEscalation: false", "resources:", `drop: ["ALL"]`,
		"runAsNonRoot: true", "readOnlyRootFilesystem: true"} {
		if !strings.Contains(job, want) {
			t.Errorf("apply Job lacks %s", want)
		}
	}
	// The Application belongs to its own AppProject, which names one source and one namespace.
	if strings.Contains(argo, "project: default") || !strings.Contains(argo, "project: trstctl-iac") {
		t.Error("argocd Application uses the default AppProject")
	}
	proj := read("gitops/argocd/appproject.yaml")
	for _, want := range []string{"kind: AppProject", "name: trstctl-iac", "sourceRepos:", "namespace: trstctl-system"} {
		if !strings.Contains(proj, want) {
			t.Errorf("AppProject lacks %s", want)
		}
	}
}

// TestN0089PulumiExampleKeepsKeyMaterialOutOfState: the Pulumi example strips private
// key fields from the persisted outs and marks the result secret.
func TestN0089PulumiExampleKeepsKeyMaterialOutOfState(t *testing.T) {
	b, err := os.ReadFile("pulumi/trstctl-resources/index.ts")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	if strings.Contains(doc, "result: out ") || !strings.Contains(doc, "result: stateSafe(out)") || !strings.Contains(doc, `additionalSecretOutputs: ["result"]`) {
		t.Fatal("Pulumi example persists the raw server response (including any private key) in state")
	}
}

// The copyable examples never let terraform init choose provider hashes: both
// stop without a committed lock file and run init with -lockfile=readonly.
func TestN0088TerraformInitRequiresACommittedLockFile(t *testing.T) {
	for _, path := range []string{
		"gitops/base/trstctl-terraform-apply-job.yaml",
		"gitlab/trstctl-iac.gitlab-ci.yml",
	} {
		raw, err := os.ReadFile(path) // #nosec G304 -- test reads its own shipped example (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		inits := strings.Count(text, "terraform init")
		if inits == 0 || inits != strings.Count(text, "terraform init -input=false -lockfile=readonly") {
			t.Errorf("%s: every terraform init must run with -lockfile=readonly", path)
		}
		check := strings.Index(text, "terraform.lock.hcl")
		if check < 0 || check > strings.Index(text, "terraform init") {
			t.Errorf("%s: the lock file must be required before terraform init", path)
		}
	}
}
