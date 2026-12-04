// SPDX-License-Identifier: BUSL-1.1

package operator

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestCRDIsValid(t *testing.T) {
	type crdDoc struct {
		APIVersion string `yaml:"apiVersion"`
		Kind       string `yaml:"kind"`
		Spec       struct {
			Group string `yaml:"group"`
			Names struct {
				Kind   string `yaml:"kind"`
				Plural string `yaml:"plural"`
			} `yaml:"names"`
			Versions []struct {
				Name    string `yaml:"name"`
				Served  bool   `yaml:"served"`
				Storage bool   `yaml:"storage"`
			} `yaml:"versions"`
		} `yaml:"spec"`
	}
	b, err := os.ReadFile("crd.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	crds := map[string]crdDoc{}
	for {
		var crd crdDoc
		if err := dec.Decode(&crd); err != nil {
			break
		}
		if crd.Kind == "" {
			continue
		}
		if crd.Kind != "CustomResourceDefinition" {
			t.Errorf("kind = %q", crd.Kind)
			continue
		}
		crds[crd.Spec.Names.Kind] = crd
	}
	for _, want := range []struct {
		kind   string
		plural string
	}{
		{kind: "TrstctlControlPlane", plural: "trstctlcontrolplanes"},
		{kind: "TrstctlSecretSync", plural: "trstctlsecretsyncs"},
		{kind: "TrstctlSecretInjection", plural: "trstctlsecretinjections"},
	} {
		crd, ok := crds[want.kind]
		if !ok {
			t.Fatalf("crd.yaml missing %s", want.kind)
		}
		if crd.Spec.Group != "trstctl.com" || crd.Spec.Names.Plural != want.plural {
			t.Errorf("%s group/plural = %q/%q", want.kind, crd.Spec.Group, crd.Spec.Names.Plural)
		}
		if len(crd.Spec.Versions) == 0 || !crd.Spec.Versions[0].Served || !crd.Spec.Versions[0].Storage {
			t.Errorf("%s CRD has no served+stored version", want.kind)
		}
	}
}

// TestOperatorDocIsHonestAndCodeBound pins OPS-004: the package doc.go must not
// over-claim a built, kind-tested operator controller while no such controller or
// image exists. It is code-bound in BOTH directions:
//   - while there is no cmd/trstctl-operator (the controller binary), doc.go must
//     disclose the operator as PLANNED/not-yet-shipped and must NOT claim the
//     controller image is built or integration-tested on CI/kind (the original
//     over-claim);
//   - if a future change adds the controller binary, the stale "planned/not shipped"
//     wording must be retired (caught here so the doc cannot lie the other way).
//
// This is the package-doc counterpart to docs/docs_test.go
// TestKubernetesControlPlaneDeploymentIsReal, which guards the product docs.
func TestOperatorDocIsHonestAndCodeBound(t *testing.T) {
	doc, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatalf("read doc.go: %v", err)
	}
	src := string(doc)
	low := strings.ToLower(src)

	// Reality anchor: the controller binary the operator would build into an image.
	_, statErr := os.Stat("../../cmd/trstctl-operator")
	controllerExists := statErr == nil

	if controllerExists {
		// The operator is now real: the not-yet-shipped disclosure would be a stale
		// under-claim and must be gone.
		if strings.Contains(low, "planned, not yet shipped") || strings.Contains(low, "not yet shipped") {
			t.Error("cmd/trstctl-operator now exists, but doc.go still calls the operator not-yet-shipped — update the disclosure (OPS-004)")
		}
		return
	}

	// Not shipped: doc.go must say so, cite S15.1, and carry NO over-claim that the
	// controller image is built / integration-tested on CI (kind).
	if !strings.Contains(low, "planned") || !strings.Contains(src, "S15.1") {
		t.Error("doc.go must disclose the operator as PLANNED (S15.1) while no controller binary exists (OPS-004)")
	}
	overClaims := []string{
		"controller image is built and integration-tested",
		"built and integration-tested on ci",
		"built+kind-tested",
		"kind-tested",
		"the operator is built and tested",
	}
	for _, oc := range overClaims {
		if strings.Contains(low, oc) {
			t.Errorf("doc.go over-claims a built/tested operator (%q) while there is no cmd/trstctl-operator and no image build (OPS-004/OPS-002)", oc)
		}
	}
	// It must point at the manifests-only reality (not advertise a deployable
	// controller).
	if !strings.Contains(low, "manifest") {
		t.Error("doc.go should state the package ships only manifests (CRD + RBAC + Deployment) + structural validation, not a deployable controller (OPS-004)")
	}
}

// TestOperatorManifestHasRBACAndIsolatedDeployment (OPS-008 behavioral): instead
// of grepping operator.yaml for "kind: ServiceAccount", "runAsNonRoot: true", etc.
// (which pass even if those tokens sit in comments or the wrong object), this parses
// every document into a Kubernetes object and asserts the BUNDLE composition by KIND,
// that the ClusterRole/Binding wire to the same ServiceAccount, that the API group is
// trstctl.com, and that the Deployment's container is actually hardened (parsed
// securityContext, not substring).
func TestOperatorManifestHasRBACAndIsolatedDeployment(t *testing.T) {
	b, err := os.ReadFile("operator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	byKind := map[string][]map[string]any{}
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			break
		}
		if len(doc) == 0 {
			continue
		}
		kind, _ := doc["kind"].(string)
		if kind == "" {
			t.Errorf("operator.yaml has a document with no kind: %v", doc)
			continue
		}
		byKind[kind] = append(byKind[kind], doc)
	}

	// The bundle must carry the four RBAC+workload objects, parsed by kind.
	for _, want := range []string{"ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Deployment"} {
		if len(byKind[want]) == 0 {
			t.Errorf("operator.yaml has no %s (need SA + ClusterRole + Binding + Deployment)", want)
		}
	}
	if len(byKind) == 0 {
		t.Fatal("operator.yaml decoded into no Kubernetes objects")
	}

	// The ClusterRoleBinding must bind the ClusterRole to the ServiceAccount the bundle
	// declares — a real wiring check, not a token search. (A binding that references a
	// different SA name would leave the controller without permissions.)
	if len(byKind["ServiceAccount"]) > 0 && len(byKind["ClusterRoleBinding"]) > 0 {
		saName, _ := nestedString(byKind["ServiceAccount"][0], "metadata", "name")
		crb := byKind["ClusterRoleBinding"][0]
		subjects := asAnyMaps(crb["subjects"])
		boundSA := false
		for _, s := range subjects {
			if k, _ := s["kind"].(string); k == "ServiceAccount" {
				if n, _ := s["name"].(string); n == saName && saName != "" {
					boundSA = true
				}
			}
		}
		if !boundSA {
			t.Errorf("operator.yaml ClusterRoleBinding does not bind to the bundle's ServiceAccount %q", saName)
		}
		// The ClusterRole must manage the trstctl.com API group (the operator's CRD).
		if len(byKind["ClusterRole"]) > 0 {
			if !clusterRoleCoversGroup(byKind["ClusterRole"][0], "trstctl.com") {
				t.Error("operator.yaml ClusterRole does not grant rules on the trstctl.com API group (its CRD)")
			}
		}
		// Leases, Secrets and workload resources are NAMESPACED, not cluster-wide,
		// and this asserts that positively rather than merely tolerating it.
		//
		// The operator reconciles exactly one namespace: cmd/trstctl-operator
		// resolves --namespace or its own pod namespace into Options.Namespace, and
		// every path internal/operator builds is
		// "/api[s]/.../namespaces/<that one>/...". There is no cluster-wide list
		// anywhere in the package. Granting cluster-wide Secret access to a
		// controller that only ever addresses one namespace hands an attacker who
		// compromises it every Secret in the cluster for nothing in return.
		if len(byKind["Role"]) == 0 || len(byKind["RoleBinding"]) == 0 {
			t.Error("operator.yaml has no namespaced Role/RoleBinding; Leases, Secrets and workload " +
				"restarts must not be granted cluster-wide to a single-namespace controller")
		}
		for _, group := range []string{"coordination.k8s.io", "", "apps"} {
			granted := false
			for _, role := range byKind["Role"] {
				if clusterRoleCoversGroup(role, group) {
					granted = true
				}
			}
			if !granted {
				t.Errorf("operator.yaml namespaced Role does not grant rules on API group %q; "+
					"the operator needs it for leader election, Secret projection and workload restarts", group)
			}
			for _, cr := range byKind["ClusterRole"] {
				if clusterRoleCoversGroup(cr, group) {
					t.Errorf("operator.yaml ClusterRole grants API group %q cluster-wide; "+
						"the operator only ever addresses Options.Namespace, so this belongs in the Role", group)
				}
			}
		}
	}

	// The Deployment's container must be hardened — parsed securityContext fields, not
	// a substring of "runAsNonRoot: true" anywhere in the file.
	if len(byKind["Deployment"]) > 0 {
		dep := byKind["Deployment"][0]
		spec, _ := dep["spec"].(map[string]any)
		if replicas := intField(spec, "replicas"); replicas < 2 {
			t.Errorf("operator.yaml Deployment replicas = %d, want at least 2 with leader election", replicas)
		}
		tmpl, _ := spec["template"].(map[string]any)
		pod, _ := tmpl["spec"].(map[string]any)
		cs := asAnyMaps(pod["containers"])
		if len(cs) == 0 {
			t.Fatal("operator.yaml Deployment has no containers")
		}
		sc, _ := cs[0]["securityContext"].(map[string]any)
		if sc == nil {
			t.Error("operator.yaml Deployment container has no securityContext")
		} else {
			if ro, _ := sc["readOnlyRootFilesystem"].(bool); !ro {
				t.Error("operator.yaml Deployment container is not readOnlyRootFilesystem: true")
			}
			// runAsNonRoot may be set at pod or container scope.
			podSC, _ := pod["securityContext"].(map[string]any)
			nonRoot := boolField(sc, "runAsNonRoot") || boolField(podSC, "runAsNonRoot")
			if !nonRoot {
				t.Error("operator.yaml Deployment does not set runAsNonRoot: true (pod or container scope)")
			}
		}
		if !containsString(asStrings(cs[0]["args"]), "--leader-elect") {
			t.Error("operator.yaml Deployment must pass --leader-elect")
		}
		if !envHasFieldRef(asAnyMaps(cs[0]["env"]), "POD_NAME", "metadata.name") {
			t.Error("operator.yaml Deployment must set POD_NAME from metadata.name for leader identity")
		}
	}
}

func nestedString(m map[string]any, keys ...string) (string, bool) {
	cur := m
	for i, k := range keys {
		if i == len(keys)-1 {
			s, ok := cur[k].(string)
			return s, ok
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			return "", false
		}
		cur = next
	}
	return "", false
}

func asAnyMaps(v any) []map[string]any {
	raw, _ := v.([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, e := range raw {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func boolField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func intField(m map[string]any, key string) int {
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

func asStrings(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, e := range raw {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func envHasFieldRef(env []map[string]any, name, fieldPath string) bool {
	for _, e := range env {
		if got, _ := e["name"].(string); got != name {
			continue
		}
		valueFrom, _ := e["valueFrom"].(map[string]any)
		fieldRef, _ := valueFrom["fieldRef"].(map[string]any)
		got, _ := fieldRef["fieldPath"].(string)
		return got == fieldPath
	}
	return false
}

// clusterRoleCoversGroup reports whether any rule in a ClusterRole grants the given
// API group.
func clusterRoleCoversGroup(cr map[string]any, group string) bool {
	rules, _ := cr["rules"].([]any)
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		groups, _ := rule["apiGroups"].([]any)
		for _, g := range groups {
			if s, _ := g.(string); s == group {
				return true
			}
		}
	}
	return false
}

// C0435: every property that names a Kubernetes object in a CRD spec carries a
// DNS-1123 subdomain pattern and a length bound, so a malformed name is
// refused at admission instead of reaching an API-server path.
func TestCRDNameFieldsAreDNS1123BoundedC0435(t *testing.T) {
	b, err := os.ReadFile("crd.yaml")
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{
		"authSecret": true, "kekSecret": true, "keyStorePVC": true, "adapterConfigSecret": true,
		"signerSecret": true, "controlPlaneSecret": true, "tlsSecret": true, "className": true,
		"sourceSecretName": true,
	}
	seen := map[string]int{}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			break
		}
		var walk func(node any, key string)
		walk = func(node any, key string) {
			switch v := node.(type) {
			case map[string]any:
				if props, ok := v["properties"].(map[string]any); ok {
					for name, raw := range props {
						prop, _ := raw.(map[string]any)
						if named[name] || (name == "name" && prop["type"] == "string") {
							pat, _ := prop["pattern"].(string)
							if name == "name" && pat == "" {
								// remoteRef.name is a store path, not an object name.
								if _, ok := prop["maxLength"]; !ok {
									t.Errorf("property %q has no maxLength", name)
								}
								continue
							}
							if !strings.Contains(pat, "a-z0-9") || prop["maxLength"] == nil {
								t.Errorf("property %q lacks a DNS-1123 pattern and maxLength: %v", name, prop)
							}
							seen[name]++
						}
					}
				}
				for k, c := range v {
					walk(c, k)
				}
			case []any:
				for _, c := range v {
					walk(c, key)
				}
			}
		}
		walk(doc, "")
	}
	for name := range named {
		if seen[name] == 0 {
			t.Errorf("CRD has no validated %q property", name)
		}
	}
}

// N0091: the operator ships an egress NetworkPolicy that selects its pods and
// excludes the link-local metadata range.
func TestN0091OperatorShipsEgressNetworkPolicy(t *testing.T) {
	b, err := os.ReadFile("operator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			break
		}
		if doc["kind"] != "NetworkPolicy" {
			continue
		}
		raw, _ := yaml.Marshal(doc)
		for _, want := range []string{"app: trstctl-operator", "- Egress", "169.254.0.0/16", "port: 53"} {
			if !strings.Contains(string(raw), want) {
				t.Errorf("operator NetworkPolicy lacks %q", want)
			}
		}
		return
	}
	t.Fatal("operator.yaml has no NetworkPolicy")
}
