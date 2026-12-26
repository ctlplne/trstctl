// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

const webSitesExample = "../../examples/web-sites/main.tf"

// The page shows the example file as it is, so a reader copies what a test checked.
func TestDocumentedExampleIsTheExampleFile(t *testing.T) {
	t.Parallel()
	example, err := os.ReadFile(filepath.FromSlash(webSitesExample))
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(filepath.FromSlash("../../../../docs/terraform-provider.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "```hcl\n"+string(example)+"```\n") {
		t.Fatal("docs/terraform-provider.md does not hold clients/terraform/examples/web-sites/main.tf as it is")
	}
}

var (
	blockStart = regexp.MustCompile(`^(resource|data|provider)\s+"([a-z_]+)"`)
	attrLine   = regexp.MustCompile(`^  ([a-z_]+)\s*=`)
	// metaArguments are Terraform's own, on every resource and data source.
	metaArguments = map[string]bool{"for_each": true, "count": true, "depends_on": true, "provider": true}
)

// Every setting that the example gives to a resource, data source or the provider is one that exists.
func TestExampleSetsOnlyAttributesThatExist(t *testing.T) {
	t.Parallel()
	known := map[string]map[string]bool{}
	ctx := t.Context()
	p := New("test")()
	var ps provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &ps)
	known["provider.trstctl"] = attributeNames(ps.Schema.Attributes)
	for _, f := range p.Resources(ctx) {
		r := f()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "trstctl"}, &meta)
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		known["resource."+meta.TypeName] = attributeNames(sch.Schema.Attributes)
	}
	for _, f := range p.DataSources(ctx) {
		d := f()
		var meta datasource.MetadataResponse
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "trstctl"}, &meta)
		var sch datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &sch)
		known["data."+meta.TypeName] = attributeNames(sch.Schema.Attributes)
	}
	example, err := os.ReadFile(filepath.FromSlash(webSitesExample))
	if err != nil {
		t.Fatal(err)
	}
	var block string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(example), "\n") {
		if m := blockStart.FindStringSubmatch(line); m != nil {
			block = m[1] + "." + m[2]
			if m[1] == "provider" {
				block = "provider.trstctl"
			}
			if _, ok := known[block]; !ok {
				if strings.HasSuffix(block, "."+m[2]) && strings.HasPrefix(m[2], "trstctl_") {
					t.Errorf("the example uses %s, which the provider does not have", block)
				}
				block = ""
			}
			seen[block] = true
			continue
		}
		if line == "}" {
			block = ""
			continue
		}
		if m := attrLine.FindStringSubmatch(line); m != nil && block != "" && !metaArguments[m[1]] && !known[block][m[1]] {
			t.Errorf("the example sets %s.%s, which the provider does not have", block, m[1])
		}
	}
	for _, want := range []string{"resource.trstctl_deployment_target", "resource.trstctl_endpoint", "resource.trstctl_discovery_source",
		"resource.trstctl_discovery_segment",
		"resource.trstctl_notification_routing_policy", "data.trstctl_certificate_authority", "data.trstctl_agent", "data.trstctl_endpoint_certificate"} {
		if !seen[want] {
			t.Errorf("the example does not use %s", want)
		}
	}
}

func attributeNames[T any](attrs map[string]T) map[string]bool {
	out := make(map[string]bool, len(attrs))
	for name := range attrs {
		out[name] = true
	}
	return out
}
