// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// readArtifact reads a distribution file relative to this package directory and
// fails the test if it is missing.
func readArtifact(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func mustContainAll(t *testing.T, name, body string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(body, w) {
			t.Errorf("%s: expected to contain %q", name, w)
		}
	}
}

func mustContainAny(t *testing.T, name, body string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if strings.Contains(body, w) {
			return
		}
	}
	t.Errorf("%s: expected to contain one of %v", name, wants)
}

// TestDockerfileIsMinimalAndReproducible encodes the image half of the acceptance:
// a small (distroless/scratch) image built reproducibly (no CGO, trimmed paths,
// pinned build id), running unprivileged, and carrying the control plane, the
// isolated signer (AN-4), the agent, and the operator.
//
// Behavioral (OPS-008): instead of only substring-matching "./cmd/trstctl-agent",
// this extracts every `./cmd/<bin>` the Dockerfile builds and asserts each names a
// REAL cmd package directory on disk — so the image cannot claim to build a binary
// that does not exist (the OPS-002 unbuilt-image class), and conversely every
// flag-bearing binary a deploy manifest runs must be one the image builds. The
// reproducibility of the resulting binary is proven by a real double-build in
// reproducible_test.go.
func TestDockerfileIsMinimalAndReproducible(t *testing.T) {
	df := readArtifact(t, "Dockerfile")

	mustContainAny(t, "Dockerfile base image", df, "distroless", "scratch")
	mustContainAll(t, "Dockerfile reproducible build flags", df,
		"CGO_ENABLED=0", "-trimpath", "-buildid=", "-buildvcs=false")

	// Extract the ./cmd/<bin> targets the Dockerfile actually builds and assert each
	// resolves to a real package directory (cmd/<bin> with at least one .go file).
	built := dockerfileCmdTargets(df)
	if len(built) == 0 {
		t.Fatal("Dockerfile builds no ./cmd/<binary> targets")
	}
	for _, bin := range built {
		dir := filepath.Join("..", "..", "cmd", bin)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Errorf("Dockerfile builds ./cmd/%s, but cmd/%s does not exist (OPS-002: building a phantom binary): %v", bin, bin, err)
			continue
		}
		hasGo := false
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".go") {
				hasGo = true
				break
			}
		}
		if !hasGo {
			t.Errorf("Dockerfile builds ./cmd/%s, but cmd/%s has no .go source", bin, bin)
		}
	}
	// The four flag-bearing/runtime binaries the deploy manifests run MUST be built by
	// the image (so there is no separate, un-built -agent/-operator/-signer image —
	// OPS-002/OPS-004). This binds the Dockerfile to the manifests' entrypoints.
	for _, must := range []string{"trstctl", "trstctl-signer", "trstctl-agent", "trstctl-operator"} {
		if !containsStr(built, must) {
			t.Errorf("Dockerfile does not build ./cmd/%s, but a deploy manifest runs it (OPS-002): the image must carry every binary the manifests reference", must)
		}
	}

	// Unprivileged runtime + an entrypoint.
	mustContainAny(t, "Dockerfile non-root user", df, "nonroot", "USER 65532")
	runtimeStart := strings.Index(df, "FROM ${BASE_IMAGE} AS runtime")
	runtimeBlock := ""
	if runtimeStart >= 0 {
		remainder := df[runtimeStart:]
		if runtimeEnd := strings.Index(remainder[1:], "\nFROM "); runtimeEnd >= 0 {
			runtimeBlock = remainder[:runtimeEnd+1]
		}
	}
	if !strings.Contains(runtimeBlock, "\nWORKDIR /\n") {
		t.Error("Dockerfile runtime must set WORKDIR / so relative data/* defaults resolve inside the persistent /data mount")
	}
	mustContainAll(t, "Dockerfile prepares nonroot UDS volume roots", df,
		"RUN install -d -m 0700 -o 65532 -g 65532",
		"/mnt-skel/run/trstctl",
		"/mnt-skel/run/trstctl-spiffe",
		"COPY --from=build --chown=65532:65532 /mnt-skel/run /run")
	mustContainAll(t, "Dockerfile prepares a nonroot public-only trust volume root", df,
		"install -d -m 0750 -o 65532 -g 65532 /mnt-skel/public-trust",
		"COPY --from=build --chown=65532:65532 /mnt-skel/public-trust /public-trust")
	mustContainAll(t, "Dockerfile entrypoint", df, "ENTRYPOINT")
	mustContainAll(t, "Dockerfile builds the web console before Go embeds it", df,
		"FROM --platform=$BUILDPLATFORM ${WEB_BUILD_IMAGE} AS web-build",
		"npm --prefix web ci",
		"npm --prefix web run build",
		"COPY --from=web-build /src/internal/webui/dist ./internal/webui/dist")

	// Mutation proof: a Dockerfile line building a non-existent ./cmd/<bin> is detected
	// by the same extractor (the cmd dir would not exist); a real one resolves.
	t.Run("detects_phantom_cmd_target", func(t *testing.T) {
		targets := dockerfileCmdTargets("RUN go build -o /out/x ./cmd/trstctl-does-not-exist")
		if len(targets) != 1 || targets[0] != "trstctl-does-not-exist" {
			t.Fatalf("extractor did not parse the phantom ./cmd target: %v", targets)
		}
		if _, err := os.ReadDir(filepath.Join("..", "..", "cmd", targets[0])); err == nil {
			t.Fatal("cmd/trstctl-does-not-exist unexpectedly exists — adjust the negative probe")
		}
		// And the real target resolves.
		if _, err := os.ReadDir(filepath.Join("..", "..", "cmd", "trstctl")); err != nil {
			t.Errorf("the cmd-target check wrongly failed to resolve the real cmd/trstctl: %v", err)
		}
	})
}

// TestDockerWebBuildStagesGeneratedContractInputs keeps exact image builds on
// the same fail-closed frontend contract as local and CI builds. The web build
// must see both server-owned generators' inputs before npm runs; copying only
// the web directory makes a host build green while Docker fails with ENOENT.
func TestDockerWebBuildStagesGeneratedContractInputs(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "release", path: "Dockerfile"},
		{name: "seeded_demo", path: filepath.Join("..", "demo", "Dockerfile.seed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dockerfile := readArtifact(t, tc.path)
			stageStart := strings.Index(dockerfile, " AS web-build")
			if stageStart < 0 {
				t.Fatal("web-build stage is missing")
			}
			stage := dockerfile[stageStart:]
			if next := strings.Index(stage[1:], "\nFROM "); next >= 0 {
				stage = stage[:next+1]
			}
			installAt := strings.Index(stage, "RUN npm --prefix web ci")
			contextAt := strings.Index(stage, "COPY . .")
			buildAt := strings.Index(stage, "RUN npm --prefix web run build")
			if installAt < 0 || contextAt < 0 || buildAt < 0 || installAt >= contextAt || contextAt >= buildAt {
				t.Fatalf("%s web-build must install locked dependencies, copy the Docker-filtered repository evidence context, then run the fail-closed frontend build", tc.name)
			}
		})
	}
}

// TestDockerfileStagesLocalModuleReplacementsBeforeDownload closes the gap
// between a host build and the release image. A local `replace` in go.mod is a
// second little module tree; Docker must copy its go.mod before `go mod download`
// or the image fails even though every host-side Go test is green.
func TestDockerfileStagesLocalModuleReplacementsBeforeDownload(t *testing.T) {
	dockerfile := readArtifact(t, "Dockerfile")
	goMod := readArtifact(t, filepath.Join("..", "..", "go.mod"))
	downloadAt := strings.Index(dockerfile, "RUN go mod download")
	fullSourceAfterDownload := -1
	if downloadAt >= 0 {
		if relative := strings.Index(dockerfile[downloadAt:], "COPY . ."); relative >= 0 {
			fullSourceAfterDownload = downloadAt + relative
		}
	}
	if downloadAt < 0 || fullSourceAfterDownload < downloadAt {
		t.Fatal("Dockerfile must download modules before copying the complete source tree")
	}

	localReplace := regexp.MustCompile(`(?m)^replace\s+\S+\s+=>\s+\./([^\s]+)\s*$`)
	matches := localReplace.FindAllStringSubmatch(goMod, -1)
	if len(matches) == 0 {
		return
	}
	for _, match := range matches {
		moduleDir := filepath.ToSlash(match[1])
		if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(moduleDir), "go.mod")); err != nil {
			t.Fatalf("local replacement %s has no go.mod: %v", moduleDir, err)
		}
		if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(moduleDir), "go.sum")); err != nil {
			t.Fatalf("local replacement %s has no go.sum: %v", moduleDir, err)
		}
		want := "COPY " + moduleDir + "/go.mod " + moduleDir + "/go.sum ./" + moduleDir + "/"
		copyAt := strings.Index(dockerfile, want)
		if copyAt < 0 || copyAt > downloadAt {
			t.Errorf("Dockerfile must stage local replacement before module download: %s", want)
		}
	}
}

// TestPostgresRuntimeImageIsHardenedAndNonRoot keeps the evaluation, demo, and
// restore-rehearsal database on the same reviewable construction. ELI5: the
// upstream image includes gosu even though trstctl never needs it. A published
// vulnerability in that unused helper must not remain inside bytes we ship or
// execute, and PostgreSQL must not begin life as root merely to change users.
func TestPostgresRuntimeImageIsHardenedAndNonRoot(t *testing.T) {
	const (
		base       = "postgres:16.16-alpine3.24@sha256:42914b05f8e415ea80eb523e0e969468b03c9275dbe9de3fe7d465d2b0f3b7c9"
		localImage = "trstctl-postgres-hardened:local"
	)

	df := readArtifact(t, "Dockerfile.postgres")
	mustContainAll(t, "hardened PostgreSQL Dockerfile", df,
		"FROM "+base,
		"UID/GID 70",
		"RUN rm -f /usr/local/bin/gosu",
		"test ! -e /usr/local/bin/gosu",
		"USER postgres",
	)
	assertPostgresPatchConstruction(t, df)
	for _, forbidden := range []string{"apt-get", "curl ", "wget "} {
		if strings.Contains(df, forbidden) {
			t.Errorf("hardened PostgreSQL Dockerfile downloads or installs mutable runtime content via %q", forbidden)
		}
	}

	for _, path := range []string{"docker-compose.yml", "../demo/docker-compose.yml"} {
		compose := readArtifact(t, path)
		mustContainAll(t, path+" hardened PostgreSQL wiring", compose,
			"dockerfile: deploy/docker/Dockerfile.postgres",
			"image: "+localImage,
			`user: "postgres"`,
		)
	}

	rehearsal := repoFile(t, "scripts", "ci", "restore-rehearsal.sh")
	mustContainAll(t, "restore rehearsal hardened PostgreSQL wiring", rehearsal,
		`POSTGRES_IMAGE="`+localImage+`"`,
		`docker build -f "$REPO_ROOT/deploy/docker/Dockerfile.postgres" -t "$POSTGRES_IMAGE" "$REPO_ROOT"`,
		`--user postgres`,
	)
}

// TestDockerfileBuildsForBuildKitTargetPlatform prevents a multi-architecture
// image from carrying a binary for a different CPU. BuildKit supplies TARGETOS
// and TARGETARCH for each requested platform. Redeclaring either argument with
// a default such as amd64 masks that automatic value during an ordinary native
// build: the image manifest can then say arm64 while the Go binary is amd64.
func TestDockerfileBuildsForBuildKitTargetPlatform(t *testing.T) {
	df := readArtifact(t, "Dockerfile")

	for _, name := range []string{"TARGETOS", "TARGETARCH"} {
		re := regexp.MustCompile(`(?m)^\s*ARG\s+` + name + `(?:\s*=\s*\S+)?\s*$`)
		matches := re.FindAllString(df, -1)
		if len(matches) != 1 {
			t.Fatalf("Dockerfile %s declarations = %v, want exactly one build-stage redeclaration", name, matches)
		}
		if strings.Contains(matches[0], "=") {
			t.Errorf("Dockerfile %s declaration %q has a default; it must inherit BuildKit's automatic target-platform value", name, strings.TrimSpace(matches[0]))
		}
	}

	mustContainAll(t, "Dockerfile target-platform Go environment", df,
		"GOOS=${TARGETOS}",
		"GOARCH=${TARGETARCH}")
}

// TestProductionImageEntrypointsSelectCleanReleaseTarget prevents the demo-only
// Provider entitlement and trust anchor from becoming the implicit production
// image merely because Docker builds the last stage by default. The Dockerfile
// must end in a clean release alias, and every shipped production build path must
// select that alias explicitly. Only deploy/demo may opt into the demo target.
func TestProductionImageEntrypointsSelectCleanReleaseTarget(t *testing.T) {
	dockerfile := strings.TrimSpace(readArtifact(t, "Dockerfile"))
	if !strings.HasSuffix(dockerfile, "FROM runtime AS release") {
		t.Fatal("Dockerfile must end with clean `FROM runtime AS release`; default builds must never resolve to the demo stage")
	}

	compose := readArtifact(t, "docker-compose.yml")
	if got := strings.Count(compose, "target: release"); got != 5 {
		t.Fatalf("evaluation Compose production target selections = %d, want 5 (NATS key provisioner, signer, verdict-key-init, signer-init, and trstctl)", got)
	}

	makefile := repoFile(t, "Makefile")
	if got := strings.Count(makefile, "--target release"); got < 2 {
		t.Fatalf("Makefile production target selections = %d, want at least 2 (image and reproducibility builds)", got)
	}

	releaseWorkflow := repoFile(t, ".github", "workflows", "release.yml")
	if got := strings.Count(releaseWorkflow, "target: release"); got < 2 {
		t.Fatalf("release workflow production target selections = %d, want at least 2 (size-check and published image builds)", got)
	}

	securityWorkflow := repoFile(t, ".github", "workflows", "security.yml")
	mustContainAll(t, "security image scan production target", securityWorkflow, "--target release")
}

// The evaluation broker must not mount the NKey seed volume. A network peer
// denied by NATS authentication must not recover that credential from the
// broker's own filesystem.
func TestC0012BrokerMountContainsOnlyPublicNKeyConfig(t *testing.T) {
	var compose struct {
		Services map[string]struct {
			Volumes []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(readArtifact(t, "docker-compose.yml")), &compose); err != nil {
		t.Fatal(err)
	}
	for name, wantPrivate := range map[string]bool{"nats": false, "nats-key": true, "trstctl": true} {
		service, ok := compose.Services[name]
		if !ok {
			t.Fatalf("missing %s service", name)
		}
		private, public := false, false
		for _, mount := range service.Volumes {
			if strings.HasPrefix(mount, "natsauth:") {
				private = true
			}
			if strings.HasPrefix(mount, "natsconf:") {
				public = true
			}
		}
		if private != wantPrivate {
			t.Errorf("%s private NKey mount = %t, want %t", name, private, wantPrivate)
		}
		if name == "nats" && !public {
			t.Error("broker needs the public-only NKey config mount")
		}
	}
}

func TestEvaluationComposeEnablesTheAgentJobsItsConsoleOffers(t *testing.T) {
	compose := readArtifact(t, "docker-compose.yml")
	mustContainAll(t, "evaluation agent execution contract", compose,
		`TRSTCTL_AGENT_CHANNEL_ENABLED: "true"`,
		`TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS: "discovery.run,endpoint.verify,connector.test"`)
}

// dockerfileCmdTargets extracts the distinct `<bin>` names from every `./cmd/<bin>`
// reference in a Dockerfile (the build targets).
func dockerfileCmdTargets(df string) []string {
	re := regexp.MustCompile(`\./cmd/([A-Za-z0-9._-]+)`)
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllStringSubmatch(df, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

func containsStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// composeFile is the slice of the compose schema this suite drills.
type composeFile struct {
	Services map[string]struct {
		Build       map[string]any `yaml:"build"`
		Image       string         `yaml:"image"`
		PullPolicy  string         `yaml:"pull_policy"`
		Profiles    []string       `yaml:"profiles"`
		Entrypoint  []string       `yaml:"entrypoint"`
		Command     yaml.Node      `yaml:"command"`
		Environment map[string]any `yaml:"environment"`
		Volumes     []string       `yaml:"volumes"`
		Ports       []any          `yaml:"ports"`
		NetworkMode string         `yaml:"network_mode"`
		DependsOn   map[string]struct {
			Condition string `yaml:"condition"`
			Restart   bool   `yaml:"restart"`
		} `yaml:"depends_on"`
		Healthcheck struct {
			Test yaml.Node `yaml:"test"`
		} `yaml:"healthcheck"`
	} `yaml:"services"`
	Volumes map[string]any `yaml:"volumes"`
}

// Compose may finish concurrent builds in any order. Every service that
// writes the control-plane tag must therefore produce the same image.
func TestComposeSharedImageBuildInputs(t *testing.T) {
	var cf composeFile
	if err := yaml.Unmarshal([]byte(readArtifact(t, "docker-compose.yml")), &cf); err != nil {
		t.Fatal(err)
	}
	control := cf.Services["trstctl"]
	if control.Image == "" || control.Build == nil {
		t.Fatal("control plane needs a tagged local build")
	}
	wantArgs := map[string]string{
		"COMMIT":    "${TRSTCTL_BUILD_COMMIT:-none}",
		"DATE":      "${TRSTCTL_BUILD_DATE:-1970-01-01T00:00:00Z}",
		"GOFIPS140": "${TRSTCTL_IMAGE_GOFIPS140:-off}",
	}
	args, _ := control.Build["args"].(map[string]any)
	for key, want := range wantArgs {
		if got := args[key]; got != want {
			t.Errorf("control-plane build arg %s = %v, want %s", key, got, want)
		}
	}
	for name, service := range cf.Services {
		if service.Image == control.Image && service.Build != nil && !reflect.DeepEqual(service.Build, control.Build) {
			t.Errorf("service %s can overwrite %s with different build inputs: %v", name, control.Image, service.Build)
		}
	}
}

func TestComposeFullBackupUsesDedicatedSignerCustodyMount(t *testing.T) {
	raw := readArtifact(t, "docker-compose.backup.yml")
	var cf composeFile
	if err := yaml.Unmarshal([]byte(raw), &cf); err != nil {
		t.Fatalf("parse backup overlay: %v", err)
	}
	worker, ok := cf.Services["dr-backup"]
	if !ok {
		t.Fatal("backup overlay has no dedicated dr-backup service")
	}
	if worker.PullPolicy != "never" || !containsStr(worker.Profiles, "dr") || len(worker.Ports) != 0 {
		t.Fatalf("backup worker must be offline, opt-in and portless: policy=%q profiles=%v ports=%v", worker.PullPolicy, worker.Profiles, worker.Ports)
	}
	for _, want := range []string{
		"signerkeys:/data/signer:ro",
		"trstctldata:/data:ro",
		"secrets:/data/secrets:ro",
		"signersock:/run/trstctl:ro",
		"${TRSTCTL_DR_BACKUP_KEY_FILE:?set a private backup key file}:/backup/key.bin:ro",
		"${TRSTCTL_DR_OUTPUT_DIR:?set a private backup output directory}:/backups",
	} {
		if !containsStr(worker.Volumes, want) {
			t.Errorf("dedicated backup worker lacks exact mount %q: %v", want, worker.Volumes)
		}
	}
	for key, want := range map[string]string{
		"TRSTCTL_SIGNER_MODE":                "external",
		"TRSTCTL_SIGNER_SOCKET":              "/run/trstctl/signer.sock",
		"TRSTCTL_SIGNER_KEY_STORE_DIR":       "/data/signer/keys",
		"TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE": "/backup/key.bin",
	} {
		if got := asEnvString(worker.Environment[key]); got != want {
			t.Errorf("backup worker %s=%q, want %q", key, got, want)
		}
	}
}

// TestComposeBlankEvaluationHasASafeFirstOperatorLogin closes the cold-install
// failure where the stack was healthy but every browser identity provider was
// disabled. The evaluation-only IdP is deliberately loopback-bound, produces an
// opaque single-use OIDC code through the shared local-IdP implementation, and
// gives the control plane only public JWKS/trust material. Production keeps its
// normal fail-closed authentication defaults because this wiring exists only in
// the explicitly non-production Compose file.
func TestComposeBlankEvaluationHasASafeFirstOperatorLogin(t *testing.T) {
	raw := readArtifact(t, "docker-compose.yml")
	var cf composeFile
	if err := yaml.Unmarshal([]byte(raw), &cf); err != nil {
		t.Fatalf("docker-compose.yml is not valid YAML: %v", err)
	}

	for _, want := range []string{"oidc-keys", "eval-oidc", "oidc-loopback"} {
		if _, ok := cf.Services[want]; !ok {
			t.Errorf("blank evaluation compose has no %q service", want)
		}
	}

	cp := cf.Services["trstctl"]
	for key, want := range map[string]string{ // #nosec G101 -- names are non-secret evaluation OIDC configuration keys (CWE-798)
		"TRSTCTL_SERVER_TLS_INTERNAL_TRUST_FILE": "/public-trust/control-plane.crt",
		"TRSTCTL_AUTH_OIDC_ENABLED":              "true",
		"TRSTCTL_AUTH_OIDC_ISSUER":               "http://127.0.0.1:18081",
		"TRSTCTL_AUTH_OIDC_AUTH_ENDPOINT":        "http://127.0.0.1:18081/authorize",
		"TRSTCTL_AUTH_OIDC_TOKEN_ENDPOINT":       "http://127.0.0.1:18081/token",
		"TRSTCTL_AUTH_OIDC_REDIRECT_URI":         "https://localhost:8443/auth/callback",
		"TRSTCTL_AUTH_OIDC_JWKS_FILE":            "/local-oidc-public/jwks.json",
	} {
		if got := asEnvString(cp.Environment[key]); got != want {
			t.Errorf("blank evaluation %s = %q, want %q", key, got, want)
		}
	}
	if dep := cp.DependsOn["oidc-keys"].Condition; dep != "service_completed_successfully" {
		t.Errorf("trstctl oidc-keys dependency = %q, want service_completed_successfully", dep)
	}
	if !hasComposeVolumeMount(cp.Volumes, "evaloidcpublic", "/local-oidc-public") {
		t.Errorf("trstctl volumes %v do not mount public local-IdP JWKS", cp.Volumes)
	}
	if hasComposeVolume(cp.Volumes, "evaloidcprivate") {
		t.Errorf("trstctl volumes %v expose the local IdP private-key volume to the control plane", cp.Volumes)
	}
	if !hasComposeVolumeMount(cp.Volumes, "publictrust", "/public-trust") {
		t.Errorf("trstctl volumes %v do not publish the certificate-only browser trust file", cp.Volumes)
	}

	idp := cf.Services["eval-oidc"]
	if idp.NetworkMode != "" {
		t.Errorf("eval OIDC network_mode = %q, want the project network so its host loopback port is publishable", idp.NetworkMode)
	}
	if ports := composePortStrings(idp.Ports); !containsStr(ports, "127.0.0.1:18081:18081") {
		t.Errorf("eval OIDC ports = %v, want an explicit loopback-only host binding", ports)
	}
	if got := asEnvString(idp.Environment["OIDC_REDIRECT_URI"]); got != "https://localhost:8443/auth/callback" {
		t.Errorf("eval OIDC redirect allowlist = %q, want the exact blank callback", got)
	}
	if got := asEnvString(idp.Environment["OIDC_USERS_FILE"]); got != "/local-oidc-private/users.json" {
		t.Errorf("eval OIDC user verifier file = %q, want private-volume roster", got)
	}
	if got := asEnvString(cf.Services["oidc-keys"].Environment["OIDC_CREDENTIALS_FILE"]); got != "/local-oidc-private/operator-credentials.json" {
		t.Errorf("eval OIDC credential bootstrap file = %q, want private-volume credentials", got)
	}
	if got := cf.Services["oidc-loopback"].NetworkMode; got != "service:trstctl" {
		t.Errorf("eval OIDC loopback proxy network_mode = %q, want service:trstctl", got)
	}
	if !cf.Services["oidc-loopback"].DependsOn["trstctl"].Restart {
		t.Error("eval OIDC loopback proxy must restart when Compose replaces/restarts trstctl's network namespace")
	}
	for _, volume := range []string{"evaloidcprivate", "evaloidcpublic", "publictrust"} {
		if _, ok := cf.Volumes[volume]; !ok {
			t.Errorf("blank evaluation compose does not declare %s", volume)
		}
	}

	mustContainAll(t, "blank evaluation shared local IdP", raw,
		"../local-oidc/oidc-keygen.mjs",
		"../local-oidc/oidc-usergen.mjs",
		"../local-oidc/oidc-server.mjs")
	idpSource := readArtifact(t, filepath.Join("..", "local-oidc", "oidc-server.mjs"))
	mustContainAll(t, "shared local IdP security contract", idpSource,
		"timingSafeEqual",
		"code_challenge",
		"code_verifier",
		"authorizationCodes.delete",
		"redirectURI !== configuredRedirectURI")
}

// TestComposeBringsUpEvaluableStack encodes the Compose half of the acceptance:
// `docker compose up` brings up the control plane against Postgres and NATS, wired
// as an EXTERNAL datastore configuration.
//
// Behavioral (OPS-008): the old version string-matched "postgres", "depends_on",
// "TRSTCTL_POSTGRES_MODE", "external" anywhere in the file — it could pass even if
// the dependency graph was wrong or a flag was undefined. This PARSES the compose
// file and asserts the real structure: the four services exist, NATS runs with
// JetStream, the control plane depends on Postgres+NATS being HEALTHY, every
// TRSTCTL_* env it sets is read by the binary, and every command flag the signer
// and control-plane services pass is a flag the corresponding binary DEFINES (the
// signer/control-plane compose flags were previously unchecked entirely).
func TestComposeBringsUpEvaluableStack(t *testing.T) {
	raw := readArtifact(t, "docker-compose.yml")
	var cf composeFile
	if err := yaml.Unmarshal([]byte(raw), &cf); err != nil {
		t.Fatalf("docker-compose.yml is not valid YAML: %v", err)
	}

	// (1) The evaluation stack must declare the four services.
	for _, want := range []string{"postgres", "nats", "trstctl", "signer"} {
		if _, ok := cf.Services[want]; !ok {
			t.Errorf("docker-compose.yml has no %q service", want)
		}
	}

	// (2) NATS must enable JetStream (the AN-2 event spine), read from the parsed
	// command — not a substring anywhere in the file.
	natsCmd := nodeToStrings(cf.Services["nats"].Command)
	if !anyContains(natsCmd, "jetstream") && !anyContains(natsCmd, "-js") {
		t.Errorf("nats service command %v does not enable JetStream (AN-2)", natsCmd)
	}

	// (3) The control plane must wait for Postgres AND NATS to be HEALTHY before
	// starting (the ordered, health-gated startup), as parsed depends_on conditions.
	cp := cf.Services["trstctl"]
	for _, dep := range []string{"postgres", "nats"} {
		d, ok := cp.DependsOn[dep]
		if !ok {
			t.Errorf("trstctl service does not depend_on %q", dep)
			continue
		}
		if d.Condition != "service_healthy" {
			t.Errorf("trstctl depends_on %q with condition %q, want service_healthy (health-gated startup)", dep, d.Condition)
		}
	}

	// (4) The control plane points at the external datastores, asserted on the parsed
	// env VALUES (mode=external), and every TRSTCTL_* key it sets is one the binary
	// reads (reconciled against the config loader).
	known := composeLoaderKeys(t)
	env := cp.Environment
	if asEnvString(env["TRSTCTL_POSTGRES_MODE"]) != "external" {
		t.Errorf("trstctl TRSTCTL_POSTGRES_MODE = %q, want external", asEnvString(env["TRSTCTL_POSTGRES_MODE"]))
	}
	if asEnvString(env["TRSTCTL_NATS_MODE"]) != "external" {
		t.Errorf("trstctl TRSTCTL_NATS_MODE = %q, want external", asEnvString(env["TRSTCTL_NATS_MODE"]))
	}
	for k := range env {
		if strings.HasPrefix(k, "TRSTCTL_") && !known[k] {
			t.Errorf("compose trstctl service sets %s, which the config loader does not read (phantom env, OPS-008)", k)
		}
	}

	// (5) Every flag the signer + control-plane services pass must be defined by the
	// corresponding binary (the compose flags were previously unchecked). The control
	// plane uses --health-check in its healthcheck; the signer uses --socket/--keystore/--kek.
	signerFlags := binaryHelpFlags(t, "trstctl-signer")
	for _, fl := range commandFlagNames(nodeToStrings(cf.Services["signer"].Command)) {
		if !signerFlags[fl] {
			t.Errorf("compose signer service passes --%s, which trstctl-signer does not define (real: %v)", fl, sortedHelpKeys(signerFlags))
		}
	}
	cpFlags := binaryHelpFlags(t, "trstctl")
	for _, fl := range commandFlagNames(nodeToStrings(cp.Healthcheck.Test)) {
		if !cpFlags[fl] {
			t.Errorf("compose trstctl healthcheck passes --%s, which the trstctl binary does not define (real: %v)", fl, sortedHelpKeys(cpFlags))
		}
	}

	// Mutation proof: an injected phantom env key and an undefined command flag are
	// both rejected; the real ones pass.
	t.Run("rejects_phantom_env_and_flag", func(t *testing.T) {
		if known["TRSTCTL_KMS_PROVIDER"] {
			t.Fatal("config loader unexpectedly knows TRSTCTL_KMS_PROVIDER — adjust the negative probe")
		}
		if !known["TRSTCTL_POSTGRES_MODE"] {
			t.Error("the loader-key check wrongly rejected the real TRSTCTL_POSTGRES_MODE")
		}
		if signerFlags["totally-made-up"] {
			t.Fatal("trstctl-signer unexpectedly defines --totally-made-up — adjust the negative probe")
		}
		if !signerFlags["socket"] {
			t.Error("the flag-vs-binary check wrongly rejected the real signer --socket flag")
		}
	})
}

// TestComposeSignerIsSeparateService locks ARCH-005's Docker topology: the eval
// stack must keep the signer as its own process/service, not fold private-key
// custody back into the control plane. The only shared signing channel is the UDS
// volume mounted at /run/trstctl, and the control plane must explicitly dial it as
// an external signer.
func TestComposeSignerIsSeparateService(t *testing.T) {
	raw := readArtifact(t, "docker-compose.yml")
	var cf composeFile
	if err := yaml.Unmarshal([]byte(raw), &cf); err != nil {
		t.Fatalf("docker-compose.yml is not valid YAML: %v", err)
	}

	signer, ok := cf.Services["signer"]
	if !ok {
		t.Fatal("docker-compose.yml has no separate signer service (AN-4)")
	}
	cp, ok := cf.Services["trstctl"]
	if !ok {
		t.Fatal("docker-compose.yml has no control-plane service")
	}

	if ep := strings.Join(signer.Entrypoint, " "); !strings.Contains(ep, "/usr/local/bin/trstctl-signer") {
		t.Errorf("signer entrypoint = %q, want the isolated trstctl-signer binary", ep)
	}
	if !containsStr(nodeToStrings(signer.Command), "--socket=/run/trstctl/signer.sock") {
		t.Errorf("signer command %v does not bind the shared UDS socket", nodeToStrings(signer.Command))
	}
	if len(signer.Ports) != 0 {
		t.Errorf("signer service exposes ports %v; Compose AN-4 topology should use only the shared UDS", signer.Ports)
	}

	dep, ok := cp.DependsOn["signer"]
	if !ok {
		t.Fatal("control-plane service does not depend on the separate signer service")
	}
	if dep.Condition != "service_started" {
		t.Errorf("control-plane depends_on signer condition = %q, want service_started", dep.Condition)
	}
	if asEnvString(cp.Environment["TRSTCTL_SIGNER_MODE"]) != "external" {
		t.Errorf("TRSTCTL_SIGNER_MODE = %q, want external", asEnvString(cp.Environment["TRSTCTL_SIGNER_MODE"]))
	}
	if asEnvString(cp.Environment["TRSTCTL_SIGNER_SOCKET"]) != "/run/trstctl/signer.sock" {
		t.Errorf("TRSTCTL_SIGNER_SOCKET = %q, want /run/trstctl/signer.sock", asEnvString(cp.Environment["TRSTCTL_SIGNER_SOCKET"]))
	}

	if _, ok := cf.Volumes["signersock"]; !ok {
		t.Fatal("compose file does not declare the shared signersock volume")
	}
	if _, ok := cf.Volumes["signerkeys"]; !ok {
		t.Fatal("compose file does not declare the signerkeys custody volume")
	}
	if !hasComposeVolumeMount(signer.Volumes, "signersock", "/run/trstctl") {
		t.Errorf("signer volumes %v do not mount signersock at /run/trstctl", signer.Volumes)
	}
	if !hasComposeVolumeMount(cp.Volumes, "signersock", "/run/trstctl") {
		t.Errorf("control-plane volumes %v do not mount signersock at /run/trstctl", cp.Volumes)
	}
	if !hasComposeVolumeMount(signer.Volumes, "signerkeys", "/data/signer") {
		t.Errorf("signer volumes %v do not mount signerkeys at /data/signer", signer.Volumes)
	}
	if hasComposeVolume(cp.Volumes, "signerkeys") {
		t.Errorf("control-plane volumes %v must not mount the signer's key-custody volume", cp.Volumes)
	}
}

// C0204: the signer never reads a key file from the control plane's data
// volume. A pre-migration audit PEM is imported only through the explicit
// one-time override, read-only, from a file the operator names.
func TestComposeSignerNeverImportsFromTheControlPlaneDataVolume(t *testing.T) {
	var cf composeFile
	if err := yaml.Unmarshal([]byte(readArtifact(t, "docker-compose.yml")), &cf); err != nil {
		t.Fatalf("docker-compose.yml is not valid YAML: %v", err)
	}
	signer := cf.Services["signer"]
	for _, arg := range nodeToStrings(signer.Command) {
		if strings.HasPrefix(arg, "--legacy-audit-key") {
			t.Errorf("signer command imports a legacy audit key by default: %q", arg)
		}
	}
	if hasComposeVolume(signer.Volumes, "trstctldata") {
		t.Errorf("signer volumes %v mount the control plane's data volume", signer.Volumes)
	}

	var override struct {
		Services map[string]struct {
			Command yaml.Node `yaml:"command"`
			Volumes []struct {
				Type     string `yaml:"type"`
				Source   string `yaml:"source"`
				Target   string `yaml:"target"`
				ReadOnly bool   `yaml:"read_only"`
			} `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(readArtifact(t, "docker-compose.legacy-audit-key.yml")), &override); err != nil {
		t.Fatalf("docker-compose.legacy-audit-key.yml is not valid YAML: %v", err)
	}
	if len(override.Services) != 1 {
		t.Fatalf("legacy audit override touches services %v, want the signer only", override.Services)
	}
	ov := override.Services["signer"]
	const target = "/run/trstctl-legacy-audit/signing-key.pem"
	if !containsStr(nodeToStrings(ov.Command), "--legacy-audit-key="+target) {
		t.Errorf("override command %v does not import from %s", nodeToStrings(ov.Command), target)
	}
	base := nodeToStrings(signer.Command)
	for _, arg := range base {
		if !containsStr(nodeToStrings(ov.Command), arg) {
			t.Errorf("override command drops the base signer argument %q", arg)
		}
	}
	if len(ov.Volumes) != 1 || ov.Volumes[0].Type != "bind" || ov.Volumes[0].Target != target || !ov.Volumes[0].ReadOnly ||
		!strings.HasPrefix(ov.Volumes[0].Source, "${TRSTCTL_LEGACY_AUDIT_KEY_FILE:?") {
		t.Errorf("override volumes %+v, want one read-only bind of $TRSTCTL_LEGACY_AUDIT_KEY_FILE at %s", ov.Volumes, target)
	}
}

// nodeToStrings flattens a compose command/test field, which YAML may model as a
// single string or a sequence of strings, into a string slice.
func nodeToStrings(n yaml.Node) []string {
	switch n.Kind {
	case yaml.ScalarNode:
		// A shell-form command string: split on whitespace.
		return strings.Fields(n.Value)
	case yaml.SequenceNode:
		var out []string
		for _, c := range n.Content {
			out = append(out, c.Value)
		}
		return out
	}
	return nil
}

func composePortStrings(ports []any) []string {
	out := make([]string, 0, len(ports))
	for _, port := range ports {
		out = append(out, fmt.Sprint(port))
	}
	return out
}

func hasComposeVolumeMount(volumes []string, volume, mountPath string) bool {
	for _, v := range volumes {
		parts := strings.Split(v, ":")
		if len(parts) >= 2 && parts[0] == volume && parts[1] == mountPath {
			return true
		}
	}
	return false
}

func hasComposeVolume(volumes []string, volume string) bool {
	for _, v := range volumes {
		if strings.Split(v, ":")[0] == volume {
			return true
		}
	}
	return false
}

func anyContains(ss []string, sub string) bool {
	for _, s := range ss {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func asEnvString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// commandFlagNames extracts long-flag names from a command token list.
func commandFlagNames(tokens []string) []string {
	var out []string
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if !strings.HasPrefix(tok, "--") {
			continue
		}
		name := strings.TrimLeft(tok, "-")
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// binaryHelpFlags runs `go run ./cmd/<bin> --help` from the repo root (two levels up
// from deploy/docker) and returns its real flag set.
func binaryHelpFlags(t *testing.T, bin string) map[string]bool {
	t.Helper()
	cmd := exec.Command("go", "run", "./cmd/"+bin, "--help") // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	cmd.Dir = filepath.Join("..", "..")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	// The tags of this run stay: a Core build has no signer without them.
	cmd.Env = append(os.Environ(), "GOFLAGS="+os.Getenv("GOFLAGS")+" -mod=readonly")
	_ = cmd.Run()
	re := regexp.MustCompile(`(?m)^\s+-([A-Za-z][\w-]*)`)
	flags := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(out.String(), -1) {
		flags[m[1]] = true
	}
	if len(flags) == 0 {
		t.Fatalf("could not parse flags from `go run ./cmd/%s --help`:\n%s", bin, out.String())
	}
	return flags
}

// composeLoaderKeys parses internal/config/config.go for the TRSTCTL_* keys the
// loader reads — the binary's env contract.
func composeLoaderKeys(t *testing.T) map[string]bool {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "internal", "config", "config.go"))
	if err != nil {
		t.Fatalf("read internal/config/config.go: %v", err)
	}
	re := regexp.MustCompile(`set(?:String|Bool|BoolPtr|Int|CSV)\(getenv,\s*"(TRSTCTL_[A-Z0-9_]+)"`)
	keys := map[string]bool{"TRSTCTL_CONFIG_FILE": true}
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		keys[m[1]] = true
	}
	// FIPS is a process-startup assertion in both executables, not a field in
	// internal/config. Only admit the Compose key if both process entry points
	// actually read it; this keeps the phantom-environment guard meaningful.
	controlMain := readArtifact(t, filepath.Join("..", "..", "cmd", "trstctl", "main.go"))
	signerMain := readArtifact(t, filepath.Join("..", "..", "cmd", "trstctl-signer", "main.go"))
	if strings.Contains(controlMain, `getenv("TRSTCTL_FIPS")`) && strings.Contains(signerMain, `os.Getenv("TRSTCTL_FIPS")`) {
		keys["TRSTCTL_FIPS"] = true
	}
	if len(keys) < 10 {
		t.Fatalf("parsed only %d loader keys — extractor broken", len(keys))
	}
	return keys
}

func sortedHelpKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestReleaseWorkflowSignsAndAttests encodes "images are cosign-signed and ship
// an SBOM", published to GHCR with a Docker Hub mirror, built reproducibly, and
// gated by an image size budget.
func TestReleaseWorkflowSignsAndAttests(t *testing.T) {
	wf := readArtifact(t, filepath.Join("..", "..", ".github", "workflows", "release.yml"))

	mustContainAll(t, "release cosign signing", wf, "cosign")
	mustContainAny(t, "release CycloneDX SBOM", wf, "cyclonedx", "CycloneDX", "sbom", "SBOM")
	mustContainAll(t, "release GHCR primary", wf, "ghcr.io")
	mustContainAny(t, "release Docker Hub mirror", wf, "docker.io", "DOCKERHUB", "docker-hub", "Docker Hub")
	// Keyless (OIDC) signing needs an id-token.
	mustContainAll(t, "release keyless OIDC permission", wf, "id-token")
	// Reproducible build inputs.
	mustContainAny(t, "release reproducibility", wf, "SOURCE_DATE_EPOCH", "rewrite-timestamp", "reproducib")
	// Both release image gates use the same decimal-byte budget and measure the
	// exported runtime filesystem, not Docker's layer-accounting image size.
	mustContainAll(t, "release image size gate", wf,
		`MAX_IMAGE_BYTES: "300000000"`,
		`docker create trstctl:sizecheck`,
		`docker export "$container" | wc -c`,
	)
	ci := readArtifact(t, filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
	mustContainAll(t, "FIPS image size gate", ci,
		`MAX_FIPS_IMAGE_BYTES: "300000000"`,
		`docker create trstctl:ci-fips`,
		`docker export "$container" | wc -c`,
	)
	// The standard image is held to the same cap in CI, so a release is not
	// the first to see its size.
	mustContainAll(t, "standard image size gate in CI", ci,
		"make image VERSION=ci",
		`MAX_IMAGE_BYTES: "300000000"`,
		`docker create trstctl:ci)`,
	)
}

// TestReleaseWorkflowPublishesSLSAProvenance is the DIST-10 acceptance proof:
// the release workflow no longer stops at BuildKit provenance. It computes
// SLSA subjects for every published release artifact class, hands them to the
// pinned official SLSA generic builder, uploads the resulting in-toto provenance
// to the tag's GitHub Release, and keeps a local verifier so the subject
// hashing/provenance contract is testable without GitHub OIDC.
func TestReleaseWorkflowPublishesSLSAProvenance(t *testing.T) {
	wf := repoFile(t, ".github", "workflows", "release.yml")
	mustContainAll(t, "release SLSA provenance wiring", wf,
		"slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@f7dd8c54c2067bafc12ca7a55595d5ee9b75204a",
		"base64-subjects:",
		"upload-assets: true",
		"id-token: write",
		"contents: write",
		"actions: read",
	)
	if strings.Contains(wf, "scripts/release/slsa-release-provenance.sh") {
		t.Fatal("release.yml must use the official SLSA builder; slsa-release-provenance.sh is only for local dry-run self-tests")
	}
	if regexp.MustCompile(`slsa-framework/slsa-github-generator/\.github/workflows/generator_generic_slsa3\.yml@v[0-9]`).MatchString(wf) {
		t.Fatal("release.yml must not use a semver-tagged SLSA reusable workflow; pin the official builder to a commit SHA")
	}
	for _, job := range []string{"image-provenance", "windows-agent-provenance", "helm-chart-provenance"} {
		if !strings.Contains(wf, job+":") {
			t.Errorf("release.yml missing %s SLSA provenance job", job)
		}
	}
	for _, subject := range []string{
		"trstctl-container-and-manifest.intoto.jsonl",
		"trstctl-agent-windows.intoto.jsonl",
		"trstctl-helm-chart.intoto.jsonl",
		"slsa_subjects",
		"sha256sum",
	} {
		if !strings.Contains(wf, subject) {
			t.Errorf("release.yml SLSA wiring missing %q", subject)
		}
	}

	cmd := exec.Command("bash", filepath.Join("scripts", "release", "slsa-dry-run_selftest.sh")) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	cmd.Dir = filepath.Join("..", "..")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("SLSA release dry-run self-test failed: %v\n%s", err, out)
	}
}

// TestRED005ReleaseIntegrityProofCoversKeyholderArtifacts is the regression for
// RED-005: the release-integrity proof must cover the signer/agent and the other
// shipped binaries with the same strength as the control-plane binary, prove the
// container layers reproducible, emit official SLSA-builder provenance, and scan
// every committed embedded-Postgres architecture with an arch-specific receipt.
func TestRED005ReleaseIntegrityProofCoversKeyholderArtifacts(t *testing.T) {
	mk := repoFile(t, "Makefile")
	target := makeTargetBlock(t, mk, "reproducible-check")
	for _, bin := range []string{
		"trstctl",
		"trstctl-signer",
		"trstctl-agent",
		"trstctl-operator",
		"trstctl-cli",
		"terraform-provider-trstctl",
	} {
		if !strings.Contains(target, bin) {
			t.Errorf("make reproducible-check does not cover shipped binary %q (RED-005)", bin)
		}
	}
	mustContainAll(t, "make reproducible-check image layer proof", target,
		"docker buildx build",
		"--output \"type=oci,dest=$$oci,rewrite-timestamp=true\"",
		"containerimage.digest",
		"layer_digests",
		"reproducible: identical release image digest",
		"reproducible: identical image layers",
	)

	release := repoFile(t, ".github", "workflows", "release.yml")
	mustContainAll(t, "release official SLSA generator wiring", release,
		"slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@f7dd8c54c2067bafc12ca7a55595d5ee9b75204a",
		"base64-subjects:",
		"upload-assets: true",
		"provenance-name:",
	)

	var manifest struct {
		Archives []struct {
			Arch string `json:"arch"`
		} `json:"archives"`
	}
	if err := json.Unmarshal([]byte(repoFile(t, "deploy", "supply-chain", "embedded-postgres.json")), &manifest); err != nil {
		t.Fatalf("parse embedded-postgres manifest: %v", err)
	}
	if len(manifest.Archives) < 2 {
		t.Fatalf("embedded-postgres manifest has too few architecture pins: %d", len(manifest.Archives))
	}
	ci := repoFile(t, ".github", "workflows", "ci.yml")
	mustContainAll(t, "ci embedded-postgres scan matrix", ci,
		"matrix:",
		"embedded-postgres-arch:",
		"ARCH: ${{ matrix.embedded-postgres-arch }}",
	)
	for _, archive := range manifest.Archives {
		if archive.Arch == "" {
			t.Fatal("embedded-postgres archive entry has empty arch")
		}
		mustContainAll(t, "ci embedded-postgres receipt for "+archive.Arch, ci,
			archive.Arch,
			"embedded-postgres-trivy-receipt-${{ matrix.embedded-postgres-arch }}",
		)
	}
}

func makeTargetBlock(t *testing.T, makefile, target string) string {
	t.Helper()
	needle := "\n" + target + ":"
	start := strings.Index(makefile, needle)
	if start == -1 {
		if strings.HasPrefix(makefile, target+":") {
			start = 0
		} else {
			t.Fatalf("Makefile missing %s target", target)
		}
	}
	rest := makefile[start+len(needle):]
	end := strings.Index(rest, "\n.PHONY:")
	if end == -1 {
		return rest
	}
	return rest[:end]
}

// repoFile reads a path relative to the repository root (this package lives at
// deploy/docker, two levels down).
func repoFile(t *testing.T, parts ...string) string {
	t.Helper()
	return readArtifact(t, filepath.Join(append([]string{"..", ".."}, parts...)...))
}

// TestPatchedGoToolchainPinned keeps the build and release toolchain on the
// patched Go line recorded by SUPPLY-001. A vulnerable standard library is still
// reachable if only local developer machines move forward while Docker, CI, or
// source-build docs lag behind.
func TestPatchedGoToolchainPinned(t *testing.T) {
	const patched = "1.26.12"

	gomod := repoFile(t, "go.mod")
	mustContainAll(t, "go.mod pins patched toolchain", gomod,
		"go 1.26.0", "toolchain go"+patched)

	dockerfile := repoFile(t, "deploy", "docker", "Dockerfile")
	mustContainAll(t, "Dockerfile pins patched Go build image", dockerfile,
		"ARG GO_VERSION="+patched,
		"ARG BUILD_IMAGE=golang:"+patched+"-bookworm")
	mustContainAll(t, "external NATS uses the same patched Go toolchain",
		repoFile(t, "deploy", "docker", "Dockerfile.nats"),
		"golang:"+patched+"-bookworm@sha256:")

	ci := repoFile(t, ".github", "workflows", "ci.yml")
	rel := repoFile(t, ".github", "workflows", "release.yml")
	// The workflows name the patched toolchain itself, so each job installs it
	// once instead of installing the go directive's 1.26.0 and then fetching
	// the toolchain line. docs/ci_test_lanes_test.go ties every setup-go step
	// to go.mod's toolchain line and forbids check-latest.
	mustContainAll(t, "ci.yml installs the patched toolchain", ci, `go-version: "`+patched+`"`)
	mustContainAll(t, "release.yml installs the patched toolchain", rel, `go-version: "`+patched+`"`)
	for name, workflow := range map[string]string{"ci.yml": ci, "release.yml": rel} {
		for _, other := range []string{"go-version-file:", "check-latest:"} {
			if strings.Contains(workflow, other) {
				t.Errorf("%s resolves a Go version another way (%q); every setup-go step names the patched toolchain", name, other)
			}
		}
	}

	mustContainAll(t, "README advertises patched Go floor", repoFile(t, "README.md"), "Go-"+patched+"+", "Go "+patched+"+")
	mustContainAll(t, "getting started advertises patched Go floor", repoFile(t, "docs", "getting-started.md"), "Go\n  "+patched+"+")
	mustContainAll(t, "install advertises patched Go floor", repoFile(t, "docs", "install.md"), "Go "+patched+"+")
	mustContainAll(t, "supply-chain records patched Go scanner receipt", repoFile(t, "docs", "supply-chain.md"), "go"+patched, "0 vulnerabilities")
}

func TestProductionInstallPathsAvoidMutableLatest(t *testing.T) {
	forbidden := regexp.MustCompile(`ghcr\.io/ctlplne/trstctl:latest|(?m)^\s*image:\s+.*:latest\b`)
	for _, path := range []string{
		"README.md",
		"deploy/docker/docker-compose.yml",
		"deploy/docker/README.md",
		"deploy/kubernetes/daemonset.yaml",
		"deploy/operator/operator.yaml",
		"docs/install.md",
		"docs/uninstall.md",
	} {
		if body := repoFile(t, strings.Split(path, "/")...); forbidden.MatchString(body) {
			t.Errorf("%s still contains a mutable production image reference", path)
		}
	}
	mustContainAll(t, "Sigstore admission policy", repoFile(t, "deploy", "kubernetes", "sigstore-policy.yaml"),
		"ClusterImagePolicy",
		"ghcr.io/ctlplne/trstctl@sha256:*",
		"https://token.actions.githubusercontent.com",
		"release\\.yml",
		// The policy enforces nothing in a namespace that has not opted in
		// (N0090): the example says so and the shipped namespace opts in.
		"policy.sigstore.dev/include=true",
		"no-match-policy")
	mustContainAll(t, "agent namespace opts in to the admission policy", repoFile(t, "deploy", "kubernetes", "namespace.yaml"),
		`policy.sigstore.dev/include: "true"`)
}

// TestSupplyChainIsScannedPinnedAndRecorded encodes the R3.5 acceptance: the
// vulnerability scanners are PINNED (not @latest), the SCA reaches the npm tree
// and the embedded-postgres binary (the two dependency surfaces outside go.sum),
// a published image's signature is verifiable on install, and the results are
// recorded in a supply-chain page.
func TestSupplyChainIsScannedPinnedAndRecorded(t *testing.T) {
	ci := repoFile(t, ".github", "workflows", "ci.yml")
	mk := repoFile(t, "Makefile")
	rel := repoFile(t, ".github", "workflows", "release.yml")

	// (1) govulncheck is pinned to a fixed version, not @latest, and the pin lives in
	// exactly ONE place — GOVULNCHECK_VERSION in the Makefile — which CI consumes by
	// running `make vuln`, so CI and a local scan cannot drift to different scanners.
	for name, body := range map[string]string{"ci.yml": ci, "Makefile": mk} {
		if strings.Contains(body, "govulncheck@latest") {
			t.Errorf("%s pins govulncheck@latest; pin a fixed version", name)
		}
	}
	if strings.Contains(ci, "govulncheck@v") || !strings.Contains(ci, "run: make vuln") {
		t.Error("ci.yml must run the gate via `make vuln`, not a second literal govulncheck@v pin")
	}
	// The Makefile is the single pin, and the variable is itself a fixed semver.
	mustContainAll(t, "Makefile govulncheck pin", mk, "GOVULNCHECK_VERSION ?= v", "govulncheck@$(GOVULNCHECK_VERSION)")

	// (2) The npm dependency tree is scanned in CI (it lives outside go.sum), with
	// a pinned npm scanner and a release-evidence receipt that records advisory
	// counts by severity.
	mustContainAll(t, "ci.yml npm SCA", ci,
		`NPM_AUDIT_VERSION: "11.16.0"`,
		`npm install -g "npm@${NPM_AUDIT_VERSION}"`,
		"npm audit",
		"TRSTCTL_NPM_AUDIT_EXPECTED_VERSION",
		"TRSTCTL_NPM_AUDIT_RECEIPT",
		"npm-audit-dependency-surfaces",
	)
	mustContainAll(t, "release.yml npm audit evidence", rel,
		`NPM_AUDIT_VERSION: "11.16.0"`,
		"make vuln 2>&1 | tee -a \"$evidence\"",
		"bash scripts/ci/npm-audit-dependency-surfaces.sh 2>&1 | tee -a \"$evidence\"",
		"dist/release-evidence/npm-audit-dependency-surfaces.json",
		"gh release upload \"$GITHUB_REF_NAME\" dist/release-evidence/npm-audit-dependency-surfaces.json --clobber",
	)

	// (3) The embedded-postgres runtime binary is given provenance and a scan: a
	// committed manifest pins the version + source, and CI verifies its checksum.
	manifest := repoFile(t, "deploy", "supply-chain", "embedded-postgres.json")
	mustContainAll(t, "embedded-postgres manifest", manifest, "16.16.0", "sha256")
	mustContainAll(t, "embedded-postgres scanner receipt policy", manifest,
		"receiptArtifact", "embedded-postgres-trivy-receipt", "failOnFixableHighOrCritical",
		"PostgreSQL Global Development Group CVE Numbering Authority", "exactVersionRequired",
		"maxAgeSeconds", "failOnAffectedHighOrCritical", "lastResult")
	if strings.Contains(manifest, "pending first CI run") {
		t.Fatal("embedded-postgres manifest still says the scanner receipt is pending")
	}
	mustContainAny(t, "embedded-postgres manifest source", manifest,
		"embedded-postgres-binaries", "zonky", "repo1.maven.org")
	mustContainAll(t, "ci.yml embedded-postgres scan receipt", ci,
		"TRSTCTL_EMBEDDED_PG_SCAN_DIR", "embedded-postgres-trivy-receipt", "if-no-files-found: error")
	verifyPG := repoFile(t, "scripts", "supply-chain", "verify-embedded-postgres.sh")
	mustContainAll(t, "embedded-postgres Docker Trivy DB receipt path", verifyPG,
		"--list-all-pkgs",
		`trivy_cache="$archWorkdir/trivy-cache"`,
		`-v "${trivy_cache}:/root/.cache/trivy"`,
		`-v "${trivy_cache}:/root/.cache/trivy:ro" "$TRIVY_IMAGE" --version >"$trivy_version_out"`,
		`security_url="https://www.postgresql.org/support/security/${postgres_major}/"`,
		`postgresql-security-catalog.py`,
		`"$security_catalog"`)

	// (4) The manifest pin is the version the SERVED eval path requests (that tie
	// is asserted in internal/server); the tests still pin the library's V16.
	pg := repoFile(t, "internal", "projections", "projections_test.go")
	mustContainAll(t, "projections test pins the PG binary version", pg, "embeddedpostgres.V16")

	// (5) Signature-on-install is documented (cosign verify), and the release
	// publishes signature + SBOM + provenance.
	mustContainAll(t, "install signature verification", repoFile(t, "docs", "install.md"), "cosign verify")
	mustContainAll(t, "release provenance + SBOM + signing", rel, "provenance", "cosign")
	mustContainAny(t, "release SBOM", rel, "sbom", "SBOM", "cyclonedx")

	// (6) The scan results are recorded in a supply-chain page (executed, not just
	// present).
	sc := repoFile(t, "docs", "supply-chain.md")
	mustContainAll(t, "supply-chain page records the SCA surfaces", sc,
		"govulncheck", "npm audit", "embedded-postgres", "Trivy version/DB metadata",
		"npm-audit-dependency-surfaces.json", "severity counts")
}

func TestNpmAuditDependencySurfacesPublishesSeverityReceipt(t *testing.T) {
	root := filepath.Join("..", "..")
	tmp := t.TempDir()
	web := filepath.Join(tmp, "web")
	sdk := filepath.Join(tmp, "sdk")
	pulumi := filepath.Join(tmp, "pulumi")
	for _, dir := range []string{web, sdk, pulumi} {
		if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- npm fixture tree in t.TempDir; mirrors a real package layout, nothing secret (CWE-276)
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"fixture","version":"0.0.0","private":true}`), 0o644); err != nil { // #nosec G306 -- non-secret npm fixture manifest in t.TempDir (CWE-276)
			t.Fatalf("write package.json: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"name":"fixture","version":"0.0.0","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"0.0.0"}}}`), 0o644); err != nil { // #nosec G306 -- fixture file in a test tempdir; the mode is part of the fixture (CWE-276)
			t.Fatalf("write package-lock.json: %v", err)
		}
	}

	// Preserve the severity-receipt assertions with complete npm v2 reports:
	// counts alone must not bypass the production advisory-inventory validator.
	for dir, severities := range map[string][]string{
		web: {"info", "low", "low", "moderate", "moderate", "moderate"},
		sdk: {"moderate"}, pulumi: {},
	} {
		counts := map[string]int{"info": 0, "low": 0, "moderate": 0, "high": 0, "critical": 0, "total": len(severities)}
		vulnerabilities := make(map[string]any)
		for i, severity := range severities {
			name := fmt.Sprintf("fixture-package-%d", i)
			counts[severity]++
			vulnerabilities[name] = map[string]any{
				"name": name, "severity": severity, "isDirect": true,
				"via": []any{map[string]any{"source": i + 1, "name": name, "dependency": name,
					"title": "Receipt fixture advisory", "url": "https://example.invalid/advisory",
					"severity": severity, "range": "<1.0.1"}},
				"effects": []string{}, "nodes": []string{"node_modules/" + name},
				"range": "<1.0.1", "fixAvailable": true,
			}
		}
		report, err := json.Marshal(map[string]any{
			"auditReportVersion": 2, "vulnerabilities": vulnerabilities,
			"metadata": map[string]any{"vulnerabilities": counts, "dependencies": map[string]int{
				"prod": len(severities) + 1, "dev": 0, "optional": 0, "peer": 0, "peerOptional": 0, "total": len(severities),
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "audit.json"), report, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	fakeNPM := filepath.Join(tmp, "npm")
	// #nosec G306 -- fake npm shim in a test tempdir must be executable (CWE-276)
	if err := os.WriteFile(fakeNPM, []byte(`#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--version" ]]; then
  echo "11.16.0"
  exit 0
fi
prefix=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
  if [[ "${args[$i]}" == "--prefix" ]]; then
    prefix="${args[$((i+1))]}"
  fi
done
if [[ " $* " != *" --json "* ]]; then
  echo "missing --json" >&2
  exit 2
fi
cat "$prefix/audit.json"
`), 0o755); err != nil {
		t.Fatalf("write fake npm: %v", err)
	}

	receipt := filepath.Join(tmp, "npm-audit-dependency-surfaces.json")
	cmd := exec.Command("bash", filepath.Join("scripts", "ci", "npm-audit-dependency-surfaces.sh")) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"NPM="+fakeNPM,
		"TRSTCTL_WEB_NPM_PREFIX="+web,
		"TRSTCTL_TS_SDK_NPM_PREFIX="+sdk,
		"TRSTCTL_PULUMI_IAC_NPM_PREFIX="+pulumi,
		"TRSTCTL_NPM_AUDIT_RECEIPT="+receipt,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("npm audit wrapper failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "wrote npm audit receipt") {
		t.Fatalf("npm audit wrapper did not announce the release-evidence receipt:\n%s", out)
	}

	data, err := os.ReadFile(receipt) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("read npm audit receipt: %v", err)
	}
	var got struct {
		Schema  string `json:"schema"`
		Scanner struct {
			Name       string `json:"name"`
			NPMVersion string `json:"npm_version"`
		} `json:"scanner"`
		Surfaces []struct {
			ID     string         `json:"id"`
			Result string         `json:"result"`
			Counts map[string]int `json:"counts"`
		} `json:"surfaces"`
		Totals map[string]int `json:"totals"`
		Result string         `json:"result"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("decode npm audit receipt: %v\n%s", err, data)
	}
	if got.Schema != "trstctl.npm-audit-dependency-surfaces.v1" {
		t.Fatalf("receipt schema = %q", got.Schema)
	}
	if got.Scanner.Name != "npm audit" || got.Scanner.NPMVersion != "11.16.0" {
		t.Fatalf("receipt scanner = %+v", got.Scanner)
	}
	if got.Result != "pass" {
		t.Fatalf("receipt result = %q", got.Result)
	}
	byID := map[string]map[string]int{}
	for _, surface := range got.Surfaces {
		if surface.Result != "pass" {
			t.Fatalf("surface %s result = %q", surface.ID, surface.Result)
		}
		byID[surface.ID] = surface.Counts
	}
	if byID["web"]["moderate"] != 3 || byID["web"]["total"] != 6 {
		t.Fatalf("web severity counts = %+v", byID["web"])
	}
	if byID["typescript-sdk-generator"]["moderate"] != 1 || byID["typescript-sdk-generator"]["total"] != 1 {
		t.Fatalf("SDK severity counts = %+v", byID["typescript-sdk-generator"])
	}
	if got.Totals["moderate"] != 4 || got.Totals["high"] != 0 || got.Totals["critical"] != 0 || got.Totals["total"] != 7 {
		t.Fatalf("total severity counts = %+v", got.Totals)
	}
}

func TestEmbeddedPostgresScanReceiptPolicySelfTest(t *testing.T) {
	cmd := exec.Command("bash", filepath.Join("scripts", "supply-chain", "embedded-postgres-scan-receipt_selftest.sh")) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	cmd.Dir = filepath.Join("..", "..")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("embedded-postgres scan receipt self-test failed: %v\n%s", err, out)
	}
	// SUPPLY-009: the self-test prints one SELFTEST-OK line per case. Pinning the
	// exact count makes deleting a case a failure here rather than a silent
	// reduction in what the receipt policy is proven to reject.
	if got := strings.Count(string(out), "SELFTEST-OK "); got != 13 {
		t.Fatalf("SUPPLY-009/AUD-80: receipt self-test ran %d cases, want 13 — a case was removed\n%s", got, out)
	}
	for _, want := range []string{
		"SELFTEST-OK parses-authoritative-postgresql-catalog",
		"SELFTEST-OK rejects-empty-inventory",
		"SELFTEST-OK rejects-missing-pinned-version-evidence",
		"SELFTEST-OK accepts-wrapper-only-with-clean-official-evidence",
		"SELFTEST-OK rejects-wrapper-only-without-authoritative-evidence",
		"SELFTEST-OK rejects-official-high-server-advisory",
		"SELFTEST-OK rejects-stale-official-evidence",
		"SELFTEST-OK rejects-version-mismatched-official-evidence",
		"SELFTEST-OK rejects-provenance-mismatch",
		"SELFTEST-OK rejects-fixable-high",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("SUPPLY-009: receipt self-test no longer proves %q; the empty-scan vacuity guard is weakened", want)
		}
	}
}

// TestACMEConformanceHarnessIsWired encodes the R4.2 close: the ACME server has a
// real-client conformance suite that exercises HTTP-01 end to end with the
// PRODUCTION validator (not the test-only AcceptAll), and the same
// protocol-conformance routine runs as a differential against the reference CA
// (Pebble) in CI.
func TestACMEConformanceHarnessIsWired(t *testing.T) {
	conf := repoFile(t, "internal", "protocols", "acme", "conformance_test.go")
	mustContainAll(t, "ACME conformance suite", conf,
		"TestACMEConformanceRealHTTP01FullIssuance", // real HTTP-01, full issuance
		"TestACMEConformanceRejectsBadHTTP01",       // fail-closed inverse
		"TestACMEProtocolDifferentialVsPebble",      // the Pebble differential
		"HTTP01Validator",                           // the REAL validator, not AcceptAll
	)
	if strings.Contains(conf, "AcceptAll{") {
		t.Error("the conformance suite must exercise the production validator, not the AcceptAll test double")
	}

	ci := repoFile(t, ".github", "workflows", "ci.yml")
	mustContainAll(t, "ci.yml acme-conformance job", ci,
		"acme-conformance", "pebble", "PEBBLE_DIRECTORY_URL")
	mustContainAny(t, "ci.yml Pebble reference image", ci, "letsencrypt/pebble", "pebble:")
}

// TestDockerignoreKeepsContextSmall encodes that COPY . . cannot see local audit,
// dependency, build, browser, or generated-console artifacts.
func TestDockerignoreKeepsContextSmall(t *testing.T) {
	di := readArtifact(t, filepath.Join("..", "..", ".dockerignore"))
	mustContainAll(t, ".dockerignore", di,
		".sandbox-build/", ".supply-chain/", ".cache/", "node_modules/",
		"internal/webui/dist/", "web/test-results/", "sbom*.json",
		"/trstctl-cli", "/trstctl*.exe",
		"*.key", "*.pem", ".env.*", "**/.fuse_hidden*", "docs/**",
		"!docs/coverage_test.go", "!docs/features/acme-and-dns.md",
		"!docs/features/code-signing-and-timestamping.md", "!docs/features/secrets.md",
	)
	dockerfile := readArtifact(t, "Dockerfile")
	mustContainAll(t, "Dockerfile context audit target", dockerfile,
		"FROM scratch AS context-audit", "COPY . /context",
	)
	script := repoFile(t, "scripts", "ci", "docker-context-audit.sh")
	mustContainAll(t, "Docker context canary gate", script,
		`install -d -m 0700 "$root/.sandbox-build"`,
		".sandbox-build/docker-context-audit", "operator-secret.tmp",
		"--target context-audit", "112 * 1024", "planted secret excluded",
	)
	makefile := repoFile(t, "Makefile")
	mustContainAll(t, "Docker entrypoints run context gate", makefile,
		"image: docker-context-check", "compose-up: docker-context-check",
	)
}

// TestServerCoverageIsReportedAndGated encodes the R4.3 coverage half: the build
// measures coverage with -coverpkg (so the assembled control plane is credited for
// the branches its cross-package e2e exercises), and it both SURFACES and GATES
// the real per-function coverage of internal/server's lifecycle
// (Build/IssueLeaf/Drain/Shutdown) — rather than letting the misleading ~15%
// in-package figure stand. Red before R4.3 (no server floor existed), green after.
func TestServerCoverageIsReportedAndGated(t *testing.T) {
	mk := repoFile(t, "Makefile")
	// Cross-package attribution is on (the merge that credits internal/server with
	// the coverage from the projections e2e).
	mustContainAll(t, "Makefile measures cross-package coverage", mk, "-coverpkg=$(GO_COVER_PACKAGES)", "GO_COVER_PACKAGES")
	// The assembled server's real coverage is surfaced and gated by function.
	mustContainAll(t, "Makefile gates the assembled server lifecycle coverage", mk,
		"SERVER_FUNC_COVERAGE_MIN", "internal/server")
	mustContainAll(t, "Makefile names the assembled-lifecycle functions it gates", mk,
		"Build", "IssueLeaf", "Drain", "Shutdown")
}

// TestReleasePinsContainerBasesByDigest encodes the R4.5/SUPPLY-001 build-comment
// honesty: the Dockerfile no longer hard-codes tag-tracked external bases — it
// takes WEB_BUILD_IMAGE, BUILD_IMAGE, and BASE_IMAGE args — and the release pipeline
// resolves the Node web builder, Go builder, and distroless runtime bases to immutable
// @sha256 digests, builds with them, and records them.
func TestReleasePinsContainerBasesByDigest(t *testing.T) {
	df := readArtifact(t, "Dockerfile")
	mustContainAll(t, "Dockerfile takes pin-able web, Go, and runtime image args", df,
		"ARG WEB_BUILD_IMAGE", "FROM --platform=$BUILDPLATFORM ${WEB_BUILD_IMAGE} AS web-build",
		"ARG BUILD_IMAGE", "FROM --platform=$BUILDPLATFORM ${BUILD_IMAGE} AS build",
		"ARG BASE_IMAGE", "FROM ${BASE_IMAGE}")

	// Both image args must be declared in the GLOBAL scope — before the FIRST FROM.
	// A variable used in a FROM is only substituted from globally-scoped ARGs, so
	// an ARG placed after the build stage's FROM leaves the FROM value blank.
	firstFROM := strings.Index(df, "\nFROM ")
	argWebBuild := strings.Index(df, "ARG WEB_BUILD_IMAGE")
	argBuild := strings.Index(df, "ARG BUILD_IMAGE")
	argBase := strings.Index(df, "ARG BASE_IMAGE")
	if argWebBuild < 0 || firstFROM < 0 || argWebBuild > firstFROM {
		t.Error("ARG WEB_BUILD_IMAGE must be declared before the first FROM (global scope), else FROM ${WEB_BUILD_IMAGE} resolves to blank at build time")
	}
	if argBuild < 0 || firstFROM < 0 || argBuild > firstFROM {
		t.Error("ARG BUILD_IMAGE must be declared before the first FROM (global scope), else FROM ${BUILD_IMAGE} resolves to blank at build time")
	}
	if argBase < 0 || firstFROM < 0 || argBase > firstFROM {
		t.Error("ARG BASE_IMAGE must be declared before the first FROM (global scope), else FROM ${BASE_IMAGE} resolves to blank at build time")
	}

	rel := repoFile(t, ".github", "workflows", "release.yml")
	// The pipeline resolves all three bases to digests, and now does more than
	// that: it requires each resolved digest to match one committed in
	// .github/base-image-digests.env. Resolving a floating tag and checking only
	// that the answer LOOKS like a digest validated its shape, not its identity,
	// so a repointed upstream tag was inherited silently between releases. The
	// imagetools/Manifest.Digest calls this used to anchor now live inside
	// scripts/ci/resolve-pinned-base.sh, which does the comparison.
	mustContainAll(t, "release resolves the web builder, Go builder, and runtime base digests", rel,
		"node:", "golang:", "gcr.io/distroless/static-debian12", "resolve-pinned-base.sh")
	pinScript := repoFile(t, "scripts", "ci", "resolve-pinned-base.sh")
	mustContainAll(t, "the pinning script resolves a digest and enforces the committed pin", pinScript,
		"imagetools inspect", "Manifest.Digest", "base-image-digests.env", "HAS MOVED")
	// ...builds with them...
	mustContainAll(t, "release builds FROM the resolved bases", rel, "WEB_BUILD_IMAGE=", "BUILD_IMAGE=", "BASE_IMAGE=")
	// ...and records it.
	mustContainAny(t, "release records the pinned bases", rel, "GITHUB_STEP_SUMMARY", "pinned container base")
}

// TestPgxIsBumpedAndClean encodes the dependency FLOOR: go.mod must pin
// jackc/pgx/v5 at or above the advisory-clearing v5.9.2, never below it.
//
// This asserted string equality with v5.9.2 until AUD-15, which made it a
// ratchet pointing the wrong way: the comment said "floor" but the check
// blocked every upgrade, so the routine v5.9.2 -> v5.10.0 bump failed a guard
// whose stated purpose it satisfied. A security floor written as an equality
// stops being a floor the first time somebody moves forward, and the pressure
// then is to delete it rather than fix it.
func TestPgxIsBumpedAndClean(t *testing.T) {
	const minMinor, minPatch = 9, 2
	gomod := repoFile(t, "go.mod")
	match := regexp.MustCompile(`github\.com/jackc/pgx/v5 v5\.(\d+)\.(\d+)`).FindStringSubmatch(gomod)
	if match == nil {
		t.Fatal("go.mod does not pin github.com/jackc/pgx/v5 at a readable v5.MINOR.PATCH version")
	}
	minor, err := strconv.Atoi(match[1])
	if err != nil {
		t.Fatalf("unreadable pgx minor %q: %v", match[1], err)
	}
	patch, err := strconv.Atoi(match[2])
	if err != nil {
		t.Fatalf("unreadable pgx patch %q: %v", match[2], err)
	}
	if minor < minMinor || (minor == minMinor && patch < minPatch) {
		t.Errorf("go.mod pins pgx v5.%d.%d, below the advisory-clearing v5.%d.%d floor",
			minor, patch, minMinor, minPatch)
	}
}
