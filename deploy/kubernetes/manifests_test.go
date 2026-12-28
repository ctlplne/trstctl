// SPDX-License-Identifier: BUSL-1.1

package kubernetes_test

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	kubernetes "trstctl.com/trstctl/deploy/kubernetes"
)

// docs parses every embedded manifest into individual YAML documents.
func docs(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	entries, err := fs.Glob(kubernetes.Manifests, "*.yaml")
	if err != nil || len(entries) == 0 {
		t.Fatalf("no embedded manifests (err=%v)", err)
	}
	for _, name := range entries {
		raw, err := kubernetes.Manifests.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		for {
			var d map[string]any
			err := dec.Decode(&d)
			if err != nil {
				break
			}
			if len(d) == 0 {
				continue
			}
			out = append(out, d)
		}
	}
	return out
}

// TestManifestsAreWellFormedKubernetesObjects: every document parses and has an
// apiVersion and kind.
func TestManifestsAreWellFormedKubernetesObjects(t *testing.T) {
	for i, d := range docs(t) {
		if d["apiVersion"] == nil || d["kind"] == nil {
			t.Errorf("document %d missing apiVersion/kind: %v", i, d)
		}
	}
}

// TestManifestsDeclareTheDaemonSetAndItsRBAC checks the packaged node and
// issuer manifests, including their separate service accounts.
func TestManifestsDeclareTheDaemonSetAndItsRBAC(t *testing.T) {
	kinds := map[string]bool{}
	for _, d := range docs(t) {
		kinds[d["kind"].(string)] = true
	}
	for _, want := range []string{"Namespace", "ServiceAccount", "DaemonSet"} {
		if !kinds[want] {
			t.Errorf("manifests missing a %s", want)
		}
	}
	if !kinds["ClusterRole"] && !kinds["Role"] {
		t.Error("manifests declare no (Cluster)Role for the agent")
	}
	if !kinds["ClusterRoleBinding"] && !kinds["RoleBinding"] {
		t.Error("manifests declare no (Cluster)RoleBinding for the agent")
	}
}

func TestManifestsDeclareTrstctlIssuerAndCertificateCRDs(t *testing.T) {
	crds := map[string]map[string]any{}
	for _, d := range docs(t) {
		if d["kind"] != "CustomResourceDefinition" {
			continue
		}
		name, _ := nestedString(d, "metadata", "name")
		crds[name] = d
	}
	for _, tc := range []struct {
		name  string
		scope string
		kind  string
	}{
		{name: "issuers.trstctl.com", scope: "Namespaced", kind: "Issuer"},
		{name: "clusterissuers.trstctl.com", scope: "Cluster", kind: "ClusterIssuer"},
		{name: "certificates.trstctl.com", scope: "Namespaced", kind: "Certificate"},
		{name: "trustbundles.trstctl.com", scope: "Cluster", kind: "TrustBundle"},
	} {
		crd := crds[tc.name]
		if crd == nil {
			t.Fatalf("manifests missing %s CRD", tc.name)
		}
		if got, _ := nestedString(crd, "spec", "group"); got != "trstctl.com" {
			t.Errorf("%s group = %q, want trstctl.com", tc.name, got)
		}
		if got, _ := nestedString(crd, "spec", "scope"); got != tc.scope {
			t.Errorf("%s scope = %q, want %s", tc.name, got, tc.scope)
		}
		if got, _ := nestedString(crd, "spec", "names", "kind"); got != tc.kind {
			t.Errorf("%s kind = %q, want %s", tc.name, got, tc.kind)
		}
		versions := asMaps(crd["spec"].(map[string]any)["versions"])
		if len(versions) == 0 {
			t.Fatalf("%s has no served versions", tc.name)
		}
		subresources, _ := versions[0]["subresources"].(map[string]any)
		if _, ok := subresources["status"]; !ok {
			t.Errorf("%s does not enable the status subresource", tc.name)
		}
		if tc.kind == "Issuer" || tc.kind == "ClusterIssuer" {
			schema := versions[0]["schema"].(map[string]any)
			openapi := schema["openAPIV3Schema"].(map[string]any)
			properties := openapi["properties"].(map[string]any)
			spec := properties["spec"].(map[string]any)
			if !contains(asStringSlice(spec["required"]), "signerURL") {
				t.Errorf("%s does not require an explicit signerURL", tc.name)
			}
			fields := spec["properties"].(map[string]any)
			rule, exists := fields["profileName"].(map[string]any)
			if !exists || rule["type"] != "string" {
				t.Errorf("%s does not take profileName, the certificate rule of the issuer", tc.name)
			}
		}
		if tc.kind == "Certificate" {
			schema := versions[0]["schema"].(map[string]any)
			openapi := schema["openAPIV3Schema"].(map[string]any)
			properties := openapi["properties"].(map[string]any)
			spec := properties["spec"].(map[string]any)
			required := asStringSlice(spec["required"])
			for _, want := range []string{"secretName", "issuerRef"} {
				if !contains(required, want) {
					t.Errorf("%s spec.required missing %q: %v", tc.name, want, required)
				}
			}
		}
		if tc.kind == "TrustBundle" {
			schema := versions[0]["schema"].(map[string]any)
			openapi := schema["openAPIV3Schema"].(map[string]any)
			properties := openapi["properties"].(map[string]any)
			spec := properties["spec"].(map[string]any)
			required := asStringSlice(spec["required"])
			for _, want := range []string{"caBundlePEM", "target"} {
				if !contains(required, want) {
					t.Errorf("%s spec.required missing %q: %v", tc.name, want, required)
				}
			}
		}
	}
}

func TestAgentRBACAllowsNativeKubernetesCSRStatusUpdates(t *testing.T) {
	role := clusterRole(t)
	for _, tc := range []struct {
		group    string
		resource string
		verbs    []string
	}{
		{group: "certificates.k8s.io", resource: "certificatesigningrequests", verbs: []string{"get", "list", "watch"}},
		{group: "certificates.k8s.io", resource: "certificatesigningrequests/status", verbs: []string{"update", "patch"}},
		{group: "certificates.k8s.io", resource: "signers", verbs: []string{"sign"}},
	} {
		if !hasClusterRoleRule(role, tc.group, tc.resource, tc.verbs...) {
			t.Fatalf("ClusterRole missing %s %s verbs %v for CAP-K8S-04 native Kubernetes CSR support", tc.group, tc.resource, tc.verbs)
		}
	}
	if !hasNamedClusterRoleRule(role, "certificates.k8s.io", "signers", "trstctl.com/trstctl", "sign") {
		t.Fatal("ClusterRole signer grant is not bound to the exact shipped trstctl.com/trstctl signerName")
	}
}

func TestAgentRBACAllowsTrustBundleDistribution(t *testing.T) {
	role := clusterRole(t)
	optIn := namedDoc(t, "Role", "trstctl-agent-trust-configmaps")
	if !hasClusterRoleRule(optIn, "", "configmaps", "get", "create", "update", "patch") {
		t.Fatal("opt-in target namespace Role lacks ConfigMap distribution verbs")
	}
	for _, verb := range []string{"create", "update", "patch"} {
		if hasClusterRoleRule(role, "", "configmaps", verb) {
			t.Fatalf("default ClusterRole grants cluster-wide ConfigMap %s", verb)
		}
	}
	for _, tc := range []struct {
		group    string
		resource string
		verbs    []string
	}{
		{group: "trstctl.com", resource: "trustbundles", verbs: []string{"get", "list", "watch"}},
		{group: "trstctl.com", resource: "trustbundles/status", verbs: []string{"update", "patch"}},
	} {
		if !hasClusterRoleRule(role, tc.group, tc.resource, tc.verbs...) {
			t.Fatalf("ClusterRole missing %s %s verbs %v for CAP-K8S-07 trust-bundle distribution", tc.group, tc.resource, tc.verbs)
		}
	}
}

func TestAgentLeaderLeaseGrantIsNamespaced(t *testing.T) {
	for _, object := range docs(t) {
		if object["kind"] != "ClusterRole" {
			continue
		}
		for _, verb := range []string{"create", "update", "patch", "delete"} {
			if hasClusterRoleRule(object, "coordination.k8s.io", "leases", verb) {
				t.Errorf("ClusterRole grants cluster-wide Lease %s", verb)
			}
		}
	}
	role := namedDoc(t, "Role", "trstctl-agent")
	if namespace, _ := nestedString(role, "metadata", "namespace"); namespace != "trstctl-agents" {
		t.Fatalf("agent leader Role namespace = %q", namespace)
	}
	var named, create int
	for _, rule := range asMaps(role["rules"]) {
		if !contains(asStringSlice(rule["apiGroups"]), "coordination.k8s.io") ||
			!contains(asStringSlice(rule["resources"]), "leases") {
			continue
		}
		verbs := asStringSlice(rule["verbs"])
		names := asStringSlice(rule["resourceNames"])
		switch {
		case len(verbs) == 2 && contains(verbs, "get") && contains(verbs, "update") &&
			len(names) == 1 && names[0] == "trstctl-agent-issuer-controller":
			named++
		case len(verbs) == 1 && verbs[0] == "create" && len(names) == 0:
			create++
		default:
			t.Errorf("agent leader Lease rule has unexpected scope: %v", rule)
		}
	}
	if named != 1 || create != 1 {
		t.Errorf("agent leader Lease rules: named=%d create=%d, want one each", named, create)
	}
}

// The node agent's service-account token is exposed on every worker node. It
// must not have Secret permissions in the control-plane/signer namespace.
func TestAgentSecretRoleIsOutsideControlPlaneNamespace(t *testing.T) {
	const controlPlaneNamespace = "trstctl"
	ds := daemonSet(t)
	agentNamespace, _ := nestedString(ds, "metadata", "namespace")
	if agentNamespace == "" || agentNamespace == controlPlaneNamespace {
		t.Fatalf("agent DaemonSet namespace %q can share control-plane Secrets", agentNamespace)
	}
	for _, kind := range []string{"Namespace", "ServiceAccount", "Role", "RoleBinding"} {
		name := "trstctl-agent"
		if kind == "Namespace" {
			name = agentNamespace
		}
		object := namedDoc(t, kind, name)
		if kind != "Namespace" {
			got, _ := nestedString(object, "metadata", "namespace")
			if got != agentNamespace {
				t.Fatalf("%s %s is in %q, want isolated agent namespace %q", kind, name, got, agentNamespace)
			}
		}
	}
	role := namedDoc(t, "Role", "trstctl-agent")
	for _, verb := range []string{"list", "watch"} {
		if hasClusterRoleRule(role, "", "secrets", verb) {
			t.Fatalf("default agent Role grants Secret %s over the whole agent namespace", verb)
		}
	}
	for _, verb := range []string{"get", "list", "watch", "create", "update", "patch", "delete"} {
		if hasClusterRoleRule(clusterRole(t), "", "secrets", verb) {
			t.Fatalf("default agent ClusterRole grants Secret %s across control-plane namespaces", verb)
		}
	}
	containers := asMaps(ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"])
	if len(containers) != 1 {
		t.Fatalf("agent DaemonSet containers = %d", len(containers))
	}
	env := envValues(containers[0]["env"])
	for name, want := range map[string]string{
		"TRSTCTL_ENROLL_URL":  "https://trstctl.trstctl.svc:8443",
		"TRSTCTL_SERVER":      "trstctl.trstctl.svc:9443",
		"TRSTCTL_SERVER_NAME": "trstctl.trstctl.svc",
	} {
		if env[name] != want {
			t.Errorf("%s = %q, want cross-namespace control-plane Service %q", name, env[name], want)
		}
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{
		"kubectl -n trstctl delete daemonset trstctl-agent",
		"kubectl -n trstctl delete rolebinding trstctl-agent",
		"kubectl -n trstctl delete serviceaccount trstctl-agent",
	} {
		if !strings.Contains(string(readme), marker) {
			t.Errorf("existing co-located installations have no migration step %q", marker)
		}
	}
}

// TestDaemonSetRunsAgentAsServiceAccount checks the node agent's service account.
func TestDaemonSetRunsAgentAsServiceAccount(t *testing.T) {
	ds := daemonSet(t)
	podSpec := ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if podSpec["serviceAccountName"] == nil || podSpec["serviceAccountName"] == "" {
		t.Error("DaemonSet pod does not run under a serviceAccountName")
	}
	containers, ok := podSpec["containers"].([]any)
	if !ok || len(containers) == 0 {
		t.Fatal("DaemonSet has no containers")
	}
	c := containers[0].(map[string]any)
	// The agent ships inside the single multi-binary trstctl image and is run by
	// overriding the entrypoint to trstctl-agent (OPS-002: there is no separate,
	// un-built -agent image). So assert on the COMMAND that runs (the behavior),
	// not on the image name string.
	command := strings.Join(asStringSlice(c["command"]), " ")
	if !strings.Contains(command, "trstctl-agent") {
		t.Errorf("DaemonSet container command = %q, want it to run trstctl-agent", command)
	}
	img, _ := c["image"].(string)
	if !strings.Contains(img, "/trstctl") {
		t.Errorf("container image = %q, want the built multi-binary trstctl image", img)
	}

	// OPS-008 behavioral: every flag the DaemonSet passes to trstctl-agent must be a
	// flag the agent BINARY actually defines (parsed from its --help, not hard-coded),
	// and the node agent must use its normal service mode. The old test only substring-matched
	// "--k8s" — it could not catch a typo'd or removed flag (the OPS-001 crash-loop
	// class). This binds the manifest to the real binary flag set.
	agentFlags := agentBinaryFlags(t)
	passed := manifestFlagNames(asStringSlice(c["args"]))
	if len(passed) == 0 {
		t.Fatal("DaemonSet passes no flags to trstctl-agent")
	}
	for _, fl := range passed {
		if !agentFlags[fl] {
			t.Errorf("DaemonSet passes --%s to trstctl-agent, which it does not define (real flags: %v) — the OPS-001 crash-loop class", fl, sortedFlagNames(agentFlags))
		}
	}
	if contains(passed, "k8s") {
		t.Errorf("DaemonSet must use node service mode (flags=%v)", passed)
	}

	// Mutation proof: an injected undefined flag is rejected; the real --k8s is accepted.
	t.Run("rejects_undefined_agent_flag", func(t *testing.T) {
		bad := manifestFlagNames([]string{"--k8s", "--not-a-real-agent-flag=x"})
		flagged := false
		for _, fl := range bad {
			if !agentFlags[fl] {
				flagged = true
			}
		}
		if !flagged {
			t.Fatal("the flag-vs-binary check failed to flag --not-a-real-agent-flag — it is vacuous")
		}
		if !agentFlags["k8s"] {
			t.Error("the flag-vs-binary check wrongly rejected the real --k8s flag")
		}
	})
}

func TestAgentBootstrapManifestWiresTokenAndAgentChannel(t *testing.T) {
	ds := daemonSet(t)
	podSpec := ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers, _ := podSpec["containers"].([]any)
	if len(containers) == 0 {
		t.Fatal("DaemonSet has no containers")
	}
	c := containers[0].(map[string]any)
	args := asStringSlice(c["args"])
	for _, want := range []string{
		"--enroll-url=$(TRSTCTL_ENROLL_URL)",
		"--bootstrap-token-file=/var/run/trstctl/bootstrap-token",
		"--ca-bundle=/etc/trstctl/ca-bundle.pem",
		"--server=$(TRSTCTL_SERVER)",
		"--server-name=$(TRSTCTL_SERVER_NAME)",
	} {
		if !contains(args, want) {
			t.Errorf("DaemonSet args missing %q; got %v", want, args)
		}
	}
	env := envValues(c["env"])
	if got := env["TRSTCTL_ENROLL_URL"]; got != "https://trstctl.trstctl.svc:8443" {
		t.Errorf("TRSTCTL_ENROLL_URL = %q, want control-plane base URL without duplicated /enroll", got)
	}
	if got := env["TRSTCTL_SERVER"]; got != "trstctl.trstctl.svc:9443" {
		t.Errorf("TRSTCTL_SERVER = %q, want agent-channel service endpoint", got)
	}
	if got := env["TRSTCTL_SERVER_NAME"]; got != "trstctl.trstctl.svc" {
		t.Errorf("TRSTCTL_SERVER_NAME = %q, want DNS SAN configured on Helm agentChannel.serverName", got)
	}

	if !hasVolumeMountSubPath(c, "bootstrap-token", "/var/run/trstctl/bootstrap-token", "$(NODE_NAME)") {
		t.Fatal("DaemonSet must mount only the NODE_NAME key from Secret trstctl-agent-bootstrap as /var/run/trstctl/bootstrap-token")
	}
	if !hasSecretVolumeAllKeys(podSpec, "bootstrap-token", "trstctl-agent-bootstrap") {
		t.Fatal("DaemonSet must mount every key from Secret trstctl-agent-bootstrap so each node reads its own node-named token file")
	}
	if !hasConfigMapVolume(podSpec, "ca-bundle", "trstctl-ca-bundle", false) {
		t.Fatal("DaemonSet must require ConfigMap trstctl-ca-bundle so bootstrap HTTPS is CA-pinned before the token is posted")
	}
}

func TestAgentBootstrapManifestUsesNodeSpecificTokenFile(t *testing.T) {
	ds := daemonSet(t)
	podSpec := ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers, _ := podSpec["containers"].([]any)
	if len(containers) == 0 {
		t.Fatal("DaemonSet has no containers")
	}
	c := containers[0].(map[string]any)
	args := asStringSlice(c["args"])
	if contains(args, "--bootstrap-token-file=/var/run/trstctl/bootstrap/token") {
		t.Fatalf("DaemonSet still points every pod at one shared single-use token file: %v", args)
	}
	if !contains(args, "--bootstrap-token-file=/var/run/trstctl/bootstrap-token") {
		t.Fatalf("DaemonSet must read the bootstrap token from the node-specific Secret subPath mount; got %v", args)
	}
	if !hasEnvFieldRef(c, "NODE_NAME", "spec.nodeName") {
		t.Fatal("DaemonSet must populate NODE_NAME from spec.nodeName before expanding the token-file path")
	}
	if !hasVolumeMountSubPath(c, "bootstrap-token", "/var/run/trstctl/bootstrap-token", "$(NODE_NAME)") {
		t.Fatal("DaemonSet bootstrap-token mount must use subPathExpr=$(NODE_NAME) so each pod sees only its node's token file")
	}
	if !hasSecretVolumeAllKeys(podSpec, "bootstrap-token", "trstctl-agent-bootstrap") {
		t.Fatal("DaemonSet bootstrap-token volume must expose all Secret keys, not remap one shared key named token")
	}
}

func TestDaemonSetIdentityPersistsAcrossPodReschedule(t *testing.T) {
	ds := daemonSet(t)
	podSpec := ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers, _ := podSpec["containers"].([]any)
	if len(containers) == 0 {
		t.Fatal("DaemonSet has no containers")
	}
	c := containers[0].(map[string]any)
	args := asStringSlice(c["args"])
	const (
		identityVolume = "identity"
		identityDir    = "/var/lib/trstctl-agent"
		keyPath        = identityDir + "/agent.key"
		certPath       = identityDir + "/agent.crt"
	)
	for _, want := range []string{
		"--key=" + keyPath,
		"--cert=" + certPath,
	} {
		if !contains(args, want) {
			t.Fatalf("DaemonSet args missing persistent identity path %q; got %v", want, args)
		}
	}
	for _, bad := range []string{"--key=agent.key", "--cert=agent.crt"} {
		if contains(args, bad) {
			t.Fatalf("DaemonSet still uses relative identity path %q on a read-only root filesystem", bad)
		}
	}

	if !hasWritableVolumeMount(c, identityVolume, identityDir) {
		t.Fatalf("DaemonSet must mount a writable identity volume named %q at %s", identityVolume, identityDir)
	}
	if !hasHostPathVolume(podSpec, identityVolume, identityDir, "DirectoryOrCreate") {
		t.Fatalf("DaemonSet identity volume %q must be a hostPath %s DirectoryOrCreate so pod replacement does not force re-enrollment", identityVolume, identityDir)
	}
	if !hasIdentityPrepInitContainer(podSpec, identityVolume, identityDir, 65532, 65532) {
		t.Fatalf("DaemonSet must prepare the hostPath identity directory for uid/gid 65532 before the non-root agent starts")
	}
	if got, ok := nestedBool(c, "securityContext", "readOnlyRootFilesystem"); !ok || !got {
		t.Fatalf("agent container must keep readOnlyRootFilesystem=true; identity persistence belongs on the writable volume")
	}
	for _, tc := range []struct {
		key  string
		want int
	}{
		{key: "runAsUser", want: 65532},
		{key: "runAsGroup", want: 65532},
		{key: "fsGroup", want: 65532},
	} {
		got, ok := nestedInt(podSpec, "securityContext", tc.key)
		if !ok || got != tc.want {
			t.Fatalf("DaemonSet pod securityContext.%s = %d (present=%v), want %d so the non-root agent can write identity files", tc.key, got, ok, tc.want)
		}
	}
}

func TestAgentDaemonSetRequiresRenderedReleaseDigest(t *testing.T) {
	ds := daemonSet(t)
	podSpec := ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers, _ := podSpec["containers"].([]any)
	if len(containers) == 0 {
		t.Fatal("DaemonSet has no containers")
	}
	c := containers[0].(map[string]any)
	image, _ := c["image"].(string)
	if image == "" {
		t.Fatal("DaemonSet agent container has no image")
	}
	zeroDigest := "sha256:" + strings.Repeat("0", 64)
	if strings.Contains(image, zeroDigest) {
		t.Fatalf("DaemonSet still carries the all-zero image digest placeholder; render it with a release digest before apply")
	}
	validReleaseImage := regexp.MustCompile(`^[a-z0-9./:_-]+/trstctl@sha256:[0-9a-f]{64}$`)
	if validReleaseImage.MatchString(image) {
		return
	}
	if image != "ghcr.io/ctlplne/trstctl@sha256:RELEASE_DIGEST_REQUIRED" {
		t.Fatalf("DaemonSet image = %q, want a real release digest or the required-digest template marker", image)
	}
}

func TestRenderAgentDaemonSetRequiresImmutableDigest(t *testing.T) {
	root := filepath.Join("..", "..")
	script := filepath.Join("scripts", "release", "render-kubernetes-agent-daemonset.sh")
	goodImage := "ghcr.io/ctlplne/trstctl@sha256:" + strings.Repeat("1", 64)
	cmd := exec.Command("bash", script, goodImage) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("render agent daemonset with digest: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "image: "+goodImage) {
		t.Fatalf("rendered DaemonSet did not contain the requested digest image %q:\n%s", goodImage, out)
	}
	if strings.Contains(string(out), "RELEASE_DIGEST_REQUIRED") {
		t.Fatalf("rendered DaemonSet still contains the digest marker:\n%s", out)
	}

	for _, bad := range []string{
		"ghcr.io/ctlplne/trstctl:latest",
		"ghcr.io/ctlplne/trstctl@sha256:" + strings.Repeat("0", 64),
		"ghcr.io/ctlplne/trstctl@sha256:abc",
	} {
		cmd := exec.Command("bash", script, bad) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("render accepted invalid image %q; output:\n%s", bad, out)
		}
	}
}

func TestRenderIssuerControllerRequiresImmutableDigest(t *testing.T) {
	root := filepath.Join("..", "..")
	script := filepath.Join("scripts", "release", "render-kubernetes-agent-daemonset.sh")
	image := "ghcr.io/ctlplne/trstctl@sha256:" + strings.Repeat("2", 64)
	cmd := exec.Command("bash", script, image) // #nosec G204 -- test runs the repository's fixed renderer with a test image
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "TRSTCTL_AGENT_DAEMONSET_TEMPLATE=deploy/kubernetes/issuer-controller.yaml")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("render issuer controller: %v\n%s", err, out)
	}
	if strings.Count(string(out), "image: "+image) != 2 {
		t.Fatalf("issuer controller images must use the same immutable digest:\n%s", out)
	}
	if strings.Contains(string(out), "RELEASE_DIGEST_REQUIRED") {
		t.Fatal("issuer controller still has a digest template marker")
	}
}

// A test cluster gets the image it was given by tag. It takes a word that says so.
func TestRenderTakesALocalImageOnlyWhenAsked(t *testing.T) {
	render := func(args ...string) (string, error) {
		cmd := exec.Command("bash", append([]string{filepath.Join("scripts", "release", "render-kubernetes-agent-daemonset.sh")}, args...)...) // #nosec G204 -- test runs the repository's fixed renderer
		cmd.Dir = filepath.Join("..", "..")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := render("--local", "trstctl:dev"); err != nil || !strings.Contains(out, "image: trstctl:dev") || strings.Contains(out, "RELEASE_DIGEST_REQUIRED") {
		t.Fatalf("render a local image: %v\n%s", err, out)
	}
	for _, refused := range [][]string{{"trstctl:dev"}, {"--local"}, {"--local", "trstctl"}, {"--local", "trstctl:latest"}, {"--local", "trstctl:dev; true"}} {
		if out, err := render(refused...); err == nil {
			t.Errorf("render %q was accepted:\n%s", refused, out)
		}
	}
}

func TestAgentBootstrapDocsMintSecretAndEnableChannel(t *testing.T) {
	body, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(body)
	flatDoc := strings.Join(strings.Fields(doc), " ")
	for _, want := range []string{
		"trstctl-cli agents enroll-token",
		"create secret generic trstctl-agent-bootstrap",
		"--from-file=\"$bootstrap_token_dir\"",
		"subPathExpr: $(NODE_NAME)",
		"agentChannel.enabled=true",
		"agentChannel.serverName=trstctl.trstctl.svc",
		"TRSTCTL_AGENT_IMAGE",
		"scripts/release/render-kubernetes-agent-daemonset.sh",
		"kubectl apply -f \"$rendered_agent_daemonset\"",
		"kubectl apply -f \"$rendered_issuer_controller\"",
		"trstctl-issuer-controller-bootstrap",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("deploy/kubernetes/README.md missing runnable bootstrap marker %q", want)
		}
	}
	if !strings.Contains(flatDoc, "one key per node") {
		t.Error("deploy/kubernetes/README.md must say the bootstrap Secret has one key per node")
	}
	if strings.Contains(doc, "kubectl apply -f deploy/kubernetes/daemonset.yaml") {
		t.Error("deploy/kubernetes/README.md still applies the raw digest-template DaemonSet instead of the rendered release manifest")
	}
	if strings.Contains(doc, "--from-literal=token=\"$TOKEN\"") {
		t.Error("deploy/kubernetes/README.md still creates one shared single-use bootstrap token for the whole DaemonSet")
	}
}

// dedicatedIssuerToken is the step that makes the controller's own token, which can only issue.
const dedicatedIssuerToken = "issuer_token=\"$(in_trstctl token create --claimed --subject cluster-issuer --scopes certs:issue \\\n    --ca \"$authority\" --profile cluster-leaf)\"" // #nosec G101 -- a documented command line, no credential (CWE-798)

// The installation guide on the documentation site and this directory's README give the same
// commands. They had drifted: one of them mounted the operator's own token.
func TestAgentStepsAreTheSameInTheInstallationGuide(t *testing.T) {
	steps := func(path string) string {
		t.Helper()
		body, err := os.ReadFile(path) // #nosec G304 -- two fixed files of this repository (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		_, after, found := strings.Cut(string(body), "<!-- agent-steps:start -->\n")
		text, _, ended := strings.Cut(after, "<!-- agent-steps:end -->")
		if !found || !ended {
			t.Fatalf("%s has no marked steps", path)
		}
		return strings.ReplaceAll(text, "../../docs/", "")
	}
	here, guide := steps("README.md"), steps(filepath.Join("..", "..", "docs", "install.md"))
	if here != guide {
		t.Fatal("the steps in README.md and in docs/install.md differ; change both")
	}
	if !strings.Contains(here, dedicatedIssuerToken) || !strings.Contains(here, `--from-literal=token="$issuer_token"`) || strings.Contains(here, `token="$TRSTCTL_TOKEN"`) {
		t.Fatal("the controller must get a token of its own")
	}
}

func TestAgentDaemonSetRenderPathIsWiredIntoCIAndRelease(t *testing.T) {
	root := filepath.Join("..", "..")
	ci, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml")) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Validate packaged agent and issuer controller apply paths",
		"scripts/release/render-kubernetes-agent-daemonset.sh",
		"kubectl apply --dry-run=server -f \"$rendered_agent_daemonset\"",
		"trstctl-agent-bootstrap",
		"trstctl-cert-manager-issuer",
		"trstctl-ca-bundle",
		"kubectl apply --dry-run=server -f \"$rendered_issuer_controller\"",
	} {
		if !strings.Contains(string(ci), want) {
			t.Errorf("ci.yml missing Kubernetes agent apply-path guard marker %q", want)
		}
	}

	release, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml")) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Render Kubernetes agent and issuer controller manifests",
		"${GHCR_IMAGE}@${{ steps.build.outputs.digest }}",
		"name: trstctl-agent-kubernetes",
		"dist/kubernetes/trstctl-agent-daemonset.yaml",
		"dist/kubernetes/trstctl-issuer-controller.yaml",
	} {
		if !strings.Contains(string(release), want) {
			t.Errorf("release.yml missing Kubernetes agent release-manifest marker %q", want)
		}
	}
}

// agentBinaryFlags parses the trstctl-agent binary's real flag set from its --help
// output (run from the repo root, two levels up from deploy/kubernetes).
func agentBinaryFlags(t *testing.T) map[string]bool {
	t.Helper()
	cmd := exec.Command("go", "run", "./cmd/trstctl-agent", "--help")
	cmd.Dir = filepath.Join("..", "..")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	// The caller's flags stay: a copy without ee/ builds only with its tag.
	cmd.Env = append(os.Environ(), "GOFLAGS="+strings.TrimSpace(os.Getenv("GOFLAGS")+" -mod=readonly"))
	_ = cmd.Run()
	re := regexp.MustCompile(`(?m)^\s+-([A-Za-z][\w-]*)`)
	flags := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(out.String(), -1) {
		flags[m[1]] = true
	}
	if len(flags) == 0 {
		t.Fatalf("could not parse any flags from `go run ./cmd/trstctl-agent --help`:\n%s", out.String())
	}
	return flags
}

// daemonSet is the agent's DaemonSet; the opt-in CSI trust driver ships one
// of its own beside it.
func daemonSet(t *testing.T) map[string]any {
	t.Helper()
	for _, d := range docs(t) {
		if meta, _ := d["metadata"].(map[string]any); d["kind"] == "DaemonSet" && meta != nil && meta["name"] == "trstctl-agent" {
			return d
		}
	}
	t.Fatal("no trstctl-agent DaemonSet found")
	return nil
}

func clusterRole(t *testing.T) map[string]any {
	t.Helper()
	return namedClusterRole(t, "trstctl-agent")
}

// namedClusterRole finds one ClusterRole by name: rbac.yaml's agent role and
// the opt-in cross-namespace inventory grant both ship as ClusterRoles.
func namedClusterRole(t *testing.T, name string) map[string]any {
	t.Helper()
	for _, d := range docs(t) {
		if d["kind"] != "ClusterRole" {
			continue
		}
		if meta, _ := d["metadata"].(map[string]any); meta != nil && meta["name"] == name {
			return d
		}
	}
	t.Fatalf("no ClusterRole %q found", name)
	return nil
}

// TestInventoryRBACIsReadOnlyAndSeparate: the cross-namespace inventory grant
// (--inventory-k8s-namespaces) is its own opt-in manifest with list-only verbs
// on namespaces and Secrets, and rbac.yaml's agent role never gains
// cluster-wide Secret access.
func TestInventoryRBACIsReadOnlyAndSeparate(t *testing.T) {
	raw, err := kubernetes.Manifests.ReadFile("rbac-inventory-namespaces.yaml")
	if err != nil || !bytes.Contains(raw, []byte("--inventory-k8s-namespaces")) {
		t.Fatalf("rbac-inventory-namespaces.yaml must ship and name the flag it serves (err=%v)", err)
	}
	inventory := namedClusterRole(t, "trstctl-agent-inventory")
	if !hasClusterRoleRule(inventory, "", "namespaces", "list") || !hasClusterRoleRule(inventory, "", "secrets", "list") {
		t.Fatal("inventory ClusterRole must list namespaces and Secrets")
	}
	for _, rule := range asMaps(inventory["rules"]) {
		for _, verb := range asStringSlice(rule["verbs"]) {
			if verb != "list" {
				t.Fatalf("inventory ClusterRole must stay list-only, found verb %q", verb)
			}
		}
	}
	if hasClusterRoleRule(clusterRole(t), "", "secrets", "list") {
		t.Fatal("the agent ClusterRole must not regain cluster-wide Secret access; the inventory grant is opt-in")
	}
}

func hasClusterRoleRule(role map[string]any, group, resource string, verbs ...string) bool {
	for _, rule := range asMaps(role["rules"]) {
		if !contains(asStringSlice(rule["apiGroups"]), group) || !contains(asStringSlice(rule["resources"]), resource) {
			continue
		}
		gotVerbs := asStringSlice(rule["verbs"])
		all := true
		for _, verb := range verbs {
			if !contains(gotVerbs, verb) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

func hasNamedClusterRoleRule(role map[string]any, group, resource, resourceName string, verbs ...string) bool {
	for _, rule := range asMaps(role["rules"]) {
		if !contains(asStringSlice(rule["apiGroups"]), group) || !contains(asStringSlice(rule["resources"]), resource) ||
			!contains(asStringSlice(rule["resourceNames"]), resourceName) {
			continue
		}
		gotVerbs := asStringSlice(rule["verbs"])
		all := true
		for _, verb := range verbs {
			if !contains(gotVerbs, verb) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// manifestFlagNames extracts long-flag names (without leading dashes, without
// =value) from a list of arg tokens.
func manifestFlagNames(args []string) []string {
	var out []string
	for _, a := range args {
		a = strings.TrimSpace(a)
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name := strings.TrimLeft(a, "-")
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

func envValues(v any) map[string]string {
	out := map[string]string{}
	for _, raw := range asMaps(v) {
		name, _ := raw["name"].(string)
		value, _ := raw["value"].(string)
		if name != "" {
			out[name] = value
		}
	}
	return out
}

func hasVolumeMount(container map[string]any, name, path string) bool {
	for _, m := range asMaps(container["volumeMounts"]) {
		gotName, _ := m["name"].(string)
		gotPath, _ := m["mountPath"].(string)
		if gotName == name && gotPath == path {
			return true
		}
	}
	return false
}

func hasVolumeMountSubPath(container map[string]any, name, path, subPathExpr string) bool {
	for _, m := range asMaps(container["volumeMounts"]) {
		gotName, _ := m["name"].(string)
		gotPath, _ := m["mountPath"].(string)
		gotSubPathExpr, _ := m["subPathExpr"].(string)
		if gotName == name && gotPath == path && gotSubPathExpr == subPathExpr {
			return true
		}
	}
	return false
}

func hasWritableVolumeMount(container map[string]any, name, path string) bool {
	for _, m := range asMaps(container["volumeMounts"]) {
		gotName, _ := m["name"].(string)
		gotPath, _ := m["mountPath"].(string)
		if gotName != name || gotPath != path {
			continue
		}
		readOnly, hasReadOnly := m["readOnly"].(bool)
		return !hasReadOnly || !readOnly
	}
	return false
}

func hasSecretVolume(podSpec map[string]any, name, secretName, key string) bool {
	for _, v := range asMaps(podSpec["volumes"]) {
		if gotName, _ := v["name"].(string); gotName != name {
			continue
		}
		secret, _ := v["secret"].(map[string]any)
		if gotSecret, _ := secret["secretName"].(string); gotSecret != secretName {
			return false
		}
		for _, item := range asMaps(secret["items"]) {
			if gotKey, _ := item["key"].(string); gotKey == key {
				return true
			}
		}
	}
	return false
}

func hasSecretVolumeAllKeys(podSpec map[string]any, name, secretName string) bool {
	for _, v := range asMaps(podSpec["volumes"]) {
		if gotName, _ := v["name"].(string); gotName != name {
			continue
		}
		secret, _ := v["secret"].(map[string]any)
		if gotSecret, _ := secret["secretName"].(string); gotSecret != secretName {
			return false
		}
		_, hasItems := secret["items"]
		return !hasItems
	}
	return false
}

func hasHostPathVolume(podSpec map[string]any, name, path, typ string) bool {
	for _, v := range asMaps(podSpec["volumes"]) {
		if gotName, _ := v["name"].(string); gotName != name {
			continue
		}
		hostPath, _ := v["hostPath"].(map[string]any)
		gotPath, _ := hostPath["path"].(string)
		gotType, _ := hostPath["type"].(string)
		return gotPath == path && gotType == typ
	}
	return false
}

func hasIdentityPrepInitContainer(podSpec map[string]any, volumeName, dir string, uid, gid int) bool {
	for _, c := range asMaps(podSpec["initContainers"]) {
		if gotName, _ := c["name"].(string); gotName != "prepare-identity" {
			continue
		}
		command := asStringSlice(c["command"])
		args := asStringSlice(c["args"])
		if !contains(command, "/usr/local/bin/trstctl-agent") {
			return false
		}
		for _, want := range []string{
			"--prepare-identity-dir=" + dir,
			"--prepare-identity-uid=" + strconv.Itoa(uid),
			"--prepare-identity-gid=" + strconv.Itoa(gid),
		} {
			if !contains(args, want) {
				return false
			}
		}
		if !hasWritableVolumeMount(c, volumeName, dir) {
			return false
		}
		if got, ok := nestedInt(c, "securityContext", "runAsUser"); !ok || got != 0 {
			return false
		}
		if got, ok := nestedBool(c, "securityContext", "allowPrivilegeEscalation"); !ok || got {
			return false
		}
		sc, _ := c["securityContext"].(map[string]any)
		caps, _ := sc["capabilities"].(map[string]any)
		if !contains(asStringSlice(caps["drop"]), "ALL") || !contains(asStringSlice(caps["add"]), "CHOWN") || !contains(asStringSlice(caps["add"]), "FOWNER") {
			return false
		}
		return true
	}
	return false
}

func hasConfigMapVolume(podSpec map[string]any, name, configMapName string, optional bool) bool {
	for _, v := range asMaps(podSpec["volumes"]) {
		if gotName, _ := v["name"].(string); gotName != name {
			continue
		}
		configMap, _ := v["configMap"].(map[string]any)
		if gotName, _ := configMap["name"].(string); gotName != configMapName {
			return false
		}
		gotOptional, hasOptional := configMap["optional"].(bool)
		if !optional && !hasOptional {
			return true
		}
		return gotOptional == optional
	}
	return false
}

func hasEnvFromSecret(container map[string]any, envName, secretName, key string) bool {
	for _, env := range asMaps(container["env"]) {
		if got, _ := env["name"].(string); got != envName {
			continue
		}
		valueFrom, _ := env["valueFrom"].(map[string]any)
		secretKeyRef, _ := valueFrom["secretKeyRef"].(map[string]any)
		return secretKeyRef["name"] == secretName && secretKeyRef["key"] == key
	}
	return false
}

func hasEnvFieldRef(container map[string]any, envName, fieldPath string) bool {
	for _, env := range asMaps(container["env"]) {
		if got, _ := env["name"].(string); got != envName {
			continue
		}
		valueFrom, _ := env["valueFrom"].(map[string]any)
		fieldRef, _ := valueFrom["fieldRef"].(map[string]any)
		return fieldRef["fieldPath"] == fieldPath
	}
	return false
}

func nestedBool(m map[string]any, keys ...string) (bool, bool) {
	cur := m
	for i, k := range keys {
		if i == len(keys)-1 {
			b, ok := cur[k].(bool)
			return b, ok
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			return false, false
		}
		cur = next
	}
	return false, false
}

func nestedInt(m map[string]any, keys ...string) (int, bool) {
	cur := m
	for i, k := range keys {
		if i == len(keys)-1 {
			switch v := cur[k].(type) {
			case int:
				return v, true
			case int64:
				return int(v), true
			case float64:
				return int(v), true
			}
			return 0, false
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			return 0, false
		}
		cur = next
	}
	return 0, false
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

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func sortedFlagNames(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func asMaps(v any) []map[string]any {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, e := range raw {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func asStringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, e := range raw {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func namedDoc(t *testing.T, kind, name string) map[string]any {
	t.Helper()
	for _, d := range docs(t) {
		if meta, _ := d["metadata"].(map[string]any); d["kind"] == kind && meta != nil && meta["name"] == name {
			return d
		}
	}
	t.Fatalf("no %s %q found", kind, name)
	return nil
}

// A139: the opt-in CSI trust driver serves only inline ephemeral volumes that
// the kubelet republishes, reads TrustBundles and nothing else, runs without
// privilege or capabilities, pins the registrar by digest, and renders its own
// image from the release digest like the agent.
func TestCSITrustDriverManifestIsEphemeralReadOnlyAndUnprivileged(t *testing.T) {
	driver := namedDoc(t, "CSIDriver", "trust.csi.trstctl.com")
	spec := driver["spec"].(map[string]any)
	// podInfoOnMount is how the kubelet tells the driver a volume is inline
	// ephemeral; the driver refuses any other volume.
	if spec["attachRequired"] != false || spec["requiresRepublish"] != true || spec["podInfoOnMount"] != true ||
		strings.Join(asStringSlice(spec["volumeLifecycleModes"]), ",") != "Ephemeral" {
		t.Fatalf("CSIDriver spec = %v", spec)
	}
	role := namedClusterRole(t, "trstctl-trust-csi")
	rules := asMaps(role["rules"])
	if len(rules) != 1 || !hasClusterRoleRule(role, "trstctl.com", "trustbundles", "get") || len(asStringSlice(rules[0]["verbs"])) != 1 {
		t.Fatalf("CSI driver ClusterRole must only get TrustBundles: %v", rules)
	}
	ds := namedDoc(t, "DaemonSet", "trstctl-trust-csi")
	podSpec := ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if podSpec["serviceAccountName"] != "trstctl-trust-csi" || podSpec["hostNetwork"] == true {
		t.Fatalf("CSI driver pod spec = %v", podSpec)
	}
	containers := asMaps(podSpec["containers"])
	if len(containers) != 2 {
		t.Fatalf("CSI driver containers = %d, want the driver and its registrar", len(containers))
	}
	for _, c := range containers {
		security, _ := c["securityContext"].(map[string]any)
		caps, _ := security["capabilities"].(map[string]any)
		if security["privileged"] == true || security["allowPrivilegeEscalation"] != false ||
			strings.Join(asStringSlice(caps["drop"]), ",") != "ALL" || security["readOnlyRootFilesystem"] != true {
			t.Fatalf("container %v security = %v", c["name"], security)
		}
	}
	if image, _ := containers[0]["image"].(string); image != "ghcr.io/ctlplne/trstctl@sha256:RELEASE_DIGEST_REQUIRED" ||
		!contains(asStringSlice(containers[0]["args"]), "--csi-trust-socket=/csi/csi.sock") {
		t.Fatalf("CSI driver container = %v", containers[0])
	}
	if image, _ := containers[1]["image"].(string); !regexp.MustCompile(`^registry\.k8s\.io/sig-storage/csi-node-driver-registrar@sha256:[0-9a-f]{64}$`).MatchString(image) {
		t.Fatalf("registrar image %q is not pinned by digest", image)
	}
	raw, err := kubernetes.Manifests.ReadFile("csi-trust.yaml")
	if err != nil || !bytes.Contains(raw, []byte("TRSTCTL_AGENT_DAEMONSET_TEMPLATE=deploy/kubernetes/csi-trust.yaml")) {
		t.Fatalf("csi-trust.yaml must say how to render its image digest (err=%v)", err)
	}
}

// A238: the opt-in CSI secrets driver serves only inline ephemeral volumes that
// the kubelet republishes, gets each pod's own token in the request's secrets,
// holds no Kubernetes API access of its own, is privileged only for its mounts
// (whose propagation reaches the kubelet), keeps the registrar unprivileged
// and pinned, and renders its image from the release digest like the agent.
func TestCSISecretsDriverManifestUsesThePodsIdentityAndAMemoryFilesystem(t *testing.T) {
	driver := namedDoc(t, "CSIDriver", "secrets.csi.trstctl.com")
	spec := driver["spec"].(map[string]any)
	requests := asMaps(spec["tokenRequests"])
	if spec["attachRequired"] != false || spec["requiresRepublish"] != true || spec["podInfoOnMount"] != true ||
		spec["fsGroupPolicy"] != "File" || spec["serviceAccountTokenInSecrets"] != true ||
		strings.Join(asStringSlice(spec["volumeLifecycleModes"]), ",") != "Ephemeral" ||
		len(requests) != 1 || requests[0]["audience"] != "trstctl" {
		t.Fatalf("CSIDriver spec = %v", spec)
	}
	if account := namedDoc(t, "ServiceAccount", "trstctl-secrets-csi"); account["automountServiceAccountToken"] != false {
		t.Fatal("the CSI secrets driver's service account must not mount a token")
	}
	for _, d := range docs(t) {
		for _, subject := range asMaps(d["subjects"]) {
			if subject["name"] == "trstctl-secrets-csi" {
				t.Fatalf("the CSI secrets driver must hold no Kubernetes RBAC: %v", d["metadata"])
			}
		}
	}
	ds := namedDoc(t, "DaemonSet", "trstctl-secrets-csi")
	podSpec := ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if podSpec["serviceAccountName"] != "trstctl-secrets-csi" || podSpec["automountServiceAccountToken"] != false || podSpec["hostNetwork"] == true {
		t.Fatalf("CSI secrets driver pod spec = %v", podSpec)
	}
	containers := asMaps(podSpec["containers"])
	if len(containers) != 2 {
		t.Fatalf("CSI secrets driver containers = %d, want the driver and its registrar", len(containers))
	}
	plugin, _ := containers[0]["securityContext"].(map[string]any)
	if plugin["privileged"] != true || plugin["readOnlyRootFilesystem"] != true {
		t.Fatalf("driver security = %v", plugin)
	}
	propagated := false
	for _, mount := range asMaps(containers[0]["volumeMounts"]) {
		propagated = propagated || (mount["mountPath"] == "/var/lib/kubelet/pods" && mount["mountPropagation"] == "Bidirectional")
	}
	if !propagated {
		t.Fatal("the driver's pod-directory mount must propagate its memory filesystems back to the kubelet")
	}
	registrar, _ := containers[1]["securityContext"].(map[string]any)
	caps, _ := registrar["capabilities"].(map[string]any)
	if registrar["privileged"] == true || registrar["allowPrivilegeEscalation"] != false ||
		strings.Join(asStringSlice(caps["drop"]), ",") != "ALL" || registrar["readOnlyRootFilesystem"] != true {
		t.Fatalf("registrar security = %v", registrar)
	}
	if image, _ := containers[0]["image"].(string); image != "ghcr.io/ctlplne/trstctl@sha256:RELEASE_DIGEST_REQUIRED" ||
		!contains(asStringSlice(containers[0]["args"]), "--csi-secrets-socket=/csi/csi.sock") ||
		!contains(asStringSlice(containers[0]["args"]), "--csi-secrets-config=/etc/trstctl-secrets-csi/config.yaml") {
		t.Fatalf("CSI secrets driver container = %v", containers[0])
	}
	if image, _ := containers[1]["image"].(string); !regexp.MustCompile(`^registry\.k8s\.io/sig-storage/csi-node-driver-registrar@sha256:[0-9a-f]{64}$`).MatchString(image) {
		t.Fatalf("registrar image %q is not pinned by digest", image)
	}
	raw, err := kubernetes.Manifests.ReadFile("csi-secrets.yaml")
	if err != nil || !bytes.Contains(raw, []byte("TRSTCTL_AGENT_DAEMONSET_TEMPLATE=deploy/kubernetes/csi-secrets.yaml")) {
		t.Fatalf("csi-secrets.yaml must say how to render its image digest (err=%v)", err)
	}
	flags := agentBinaryFlags(t)
	for _, flag := range []string{"csi-secrets-socket", "csi-secrets-config"} {
		if !flags[flag] {
			t.Fatalf("the agent binary has no --%s flag", flag)
		}
	}
}

// A139: Secret targets need cluster-wide Secret writes, which the agent's own
// ClusterRole never carries; the grant ships separately and opt-in.
func TestTrustSecretRBACIsOptInAndWriteOnlyWhereNeeded(t *testing.T) {
	grant := namedClusterRole(t, "trstctl-agent-trust-secrets")
	if !hasClusterRoleRule(grant, "", "secrets", "get", "create", "update", "patch") {
		t.Fatalf("trust Secret grant = %v", grant["rules"])
	}
	for _, rule := range asMaps(grant["rules"]) {
		for _, verb := range asStringSlice(rule["verbs"]) {
			if verb == "list" || verb == "watch" || verb == "delete" {
				t.Fatalf("trust Secret grant must not %s Secrets", verb)
			}
		}
	}
	agent := clusterRole(t)
	if hasClusterRoleRule(agent, "", "secrets", "create") || hasClusterRoleRule(agent, "", "secrets", "update") {
		t.Fatal("the agent ClusterRole must not carry cluster-wide Secret writes; the trust Secret grant is opt-in")
	}
	if !hasClusterRoleRule(agent, "certificates.k8s.io", "clustertrustbundles", "get", "list", "watch") {
		t.Fatal("the default controller ClusterRole must read ClusterTrustBundle targets")
	}
}

// A195: approving native CSRs is its own opt-in grant: update on the approval
// subresource and approve on named trstctl signers only, and the agent's own
// ClusterRole never carries either.
func TestCSRApproverRBACIsOptInAndScopedToTrstctlSigners(t *testing.T) {
	raw, err := kubernetes.Manifests.ReadFile("rbac-csr-approver.yaml")
	if err != nil || !bytes.Contains(raw, []byte("--k8s-csr-approver")) {
		t.Fatalf("rbac-csr-approver.yaml must ship and name the flag it serves (err=%v)", err)
	}
	grant := namedClusterRole(t, "trstctl-agent-csr-approver")
	if !hasClusterRoleRule(grant, "certificates.k8s.io", "certificatesigningrequests/approval", "update") ||
		!hasNamedClusterRoleRule(grant, "certificates.k8s.io", "signers", "trstctl.com/trstctl", "approve") {
		t.Fatalf("CSR approver grant = %v", grant["rules"])
	}
	for _, rule := range asMaps(grant["rules"]) {
		if !contains(asStringSlice(rule["resources"]), "signers") {
			continue
		}
		names := asStringSlice(rule["resourceNames"])
		if len(names) == 0 {
			t.Fatal("the approver grant must name the signers it approves for")
		}
		for _, name := range names {
			if !strings.HasPrefix(name, "trstctl.com/") || strings.Contains(name, "*") {
				t.Fatalf("the approver grant names signer %q; only exact trstctl signer names", name)
			}
		}
	}
	agent := clusterRole(t)
	if hasClusterRoleRule(agent, "certificates.k8s.io", "certificatesigningrequests/approval", "update") ||
		hasClusterRoleRule(agent, "certificates.k8s.io", "signers", "approve") {
		t.Fatal("the agent ClusterRole must not carry CSR approval; the approver grant is opt-in")
	}
}

// TestC0205IssuerSecretNeverCarriesOperatorToken: the cert-manager issuer Secret is
// written from the dedicated issuer token, never the operator's CLI token.
func TestC0205IssuerSecretNeverCarriesOperatorToken(t *testing.T) {
	body, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(body)
	if strings.Contains(doc, `--from-literal=token="$TRSTCTL_TOKEN"`) {
		t.Fatal("README writes the operator token into the issuer Secret")
	}
	if !strings.Contains(doc, dedicatedIssuerToken) || !strings.Contains(doc, `--from-literal=token="$issuer_token"`) || !strings.Contains(doc, "Never reuse the operator") {
		t.Fatal("README must use the dedicated issuer token and say never to reuse the operator token")
	}
}

// Control-plane nodes carry the cluster's own certificates, so the node agent has to run on
// them, and the page that says every node reads online has to say how to leave them out.
func TestDaemonSetRunsOnControlPlaneNodesAndTheReadmeSaysHowToLeaveThemOut(t *testing.T) {
	podSpec := daemonSet(t)["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	tolerated := false
	for _, raw := range podSpec["tolerations"].([]any) {
		toleration := raw.(map[string]any)
		if toleration["key"] == "node-role.kubernetes.io/control-plane" && toleration["effect"] == "NoSchedule" && toleration["operator"] == "Exists" {
			tolerated = true
		}
	}
	if !tolerated {
		t.Fatal("the DaemonSet does not tolerate the control-plane NoSchedule taint, so those nodes have no agent")
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "leave the control-plane nodes out") {
		t.Fatal("README does not say how to leave the control-plane nodes out")
	}
}

// The controller names the Secret that holds its token in what it tells the operator. The
// name it is given has to be the one that the manifest mounts, and it may create events.
func TestControllerNamesTheSecretThatItMountsForItsToken(t *testing.T) {
	body, err := os.ReadFile("issuer-controller.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `--bridge-signer-token-secret=trstctl-agents/trstctl-cert-manager-issuer/token`) ||
		!strings.Contains(string(body), "secretName: trstctl-cert-manager-issuer") {
		t.Fatal("the controller is not told which Secret holds its token")
	}
	if !hasClusterRoleRule(clusterRole(t), "", "events", "create") {
		t.Fatal("the controller may not create the events that say why a Certificate is not ready")
	}
}
