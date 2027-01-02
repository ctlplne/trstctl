// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// makeTestLanes records the local execution order. CI runs packages, server
// slices, rotation fairness and live performance in separate jobs. Its required
// check runs the self-tests, merged coverage floors and live SLO report.
var makeTestLanes = []string{"test-selftests", "test-packages", "test-server", "test-extra-fairness", "test-extra-live", "coverage-gate", "test-live-slo"}

// ciUmbrellaCheck is the required check that the Go test lanes, and the gates
// split out of the old single job, block merge through; dodUmbrellaCheck is the
// one the Definition-of-Done census shards and self-tests block merge through.
const (
	ciUmbrellaCheck   = "build / test / lint"
	dodUmbrellaCheck  = "definition of done / wiring census"
	fuzzUmbrellaCheck = "fuzz (smoke per-PR, deeper nightly)"
)

var makeTestRecipeRe = regexp.MustCompile(`(?m)^test: ## Run all tests[^\n]*\n((?:\t[^\n]*\n)+)`)

func readCIWorkflow(t *testing.T) ciWorkflow {
	t.Helper()
	var wf ciWorkflow
	if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/ci.yml")), &wf); err != nil {
		t.Fatalf("parse .github/workflows/ci.yml: %v", err)
	}
	if len(wf.Jobs) == 0 {
		t.Fatal("parsed no jobs out of ci.yml; the workflow shape changed, so revisit this guard")
	}
	return wf
}

// ciJobByName returns the job whose `name:` (its status-check context) is name.
func ciJobByName(wf ciWorkflow, name string) (string, ciJob, bool) {
	ids := make([]string, 0, len(wf.Jobs))
	for id := range wf.Jobs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if wf.Jobs[id].Name == name {
			return id, wf.Jobs[id], true
		}
	}
	return "", ciJob{}, false
}

// These jobs use tags and ancestry for versioning. Fetching all historical
// binaries in each matrix entry wastes most of the checkout transfer.
func TestVersionedCICheckoutsKeepHistoryAndFetchCurrentFiles(t *testing.T) {
	wf := readCIWorkflow(t)
	for _, id := range []string{
		"go-test-packages", "go-test-server", "go-test-extra",
		"build-lint", "sdk-terraform", "os-package-checks", "perf-gates",
		"core-integration-succession", "core-integration-wire", "build-test-lint", "fips-build",
	} {
		job, ok := wf.Jobs[id]
		if !ok {
			t.Errorf("missing job %s", id)
			continue
		}
		count := 0
		for _, step := range job.Steps {
			if !strings.HasPrefix(step.Uses, "actions/checkout@") {
				continue
			}
			count++
			if fmt.Sprint(step.With["fetch-depth"]) != "0" || step.With["filter"] != "blob:none" {
				t.Errorf("%s checkout must keep all commits and tags and defer file contents until checkout", id)
			}
			if _, sparse := step.With["sparse-checkout"]; sparse {
				t.Errorf("%s needs the complete candidate tree", id)
			}
		}
		if count != 1 {
			t.Errorf("%s has %d source checkouts, want one", id, count)
		}
	}
}

// A second fetch can time out after the complete contract history is already
// available. A push must still compare against the pre-push revision.
func TestProtoContractBaselineUsesCheckoutSnapshot(t *testing.T) {
	job := readCIWorkflow(t).Jobs["proto"]
	checkedOut, compared := false, false
	for _, step := range job.Steps {
		if strings.HasPrefix(step.Uses, "actions/checkout@") {
			checkedOut = fmt.Sprint(step.With["fetch-depth"]) == "0"
		}
		if step.Name != "Materialize the contract baseline" {
			continue
		}
		if !checkedOut || strings.Contains(step.Run, "git fetch") {
			t.Fatal("resolve the baseline from a complete checkout without fetching again")
		}
		if step.Env["PUSH_BEFORE"] != "${{ github.event.before }}" || step.Env["EVENT_NAME"] != "${{ github.event_name }}" {
			t.Fatal("missing event identity for the protocol baseline")
		}
		for _, part := range []string{"baseline=refs/remotes/origin/main", `[ "$EVENT_NAME" = push ]`, `baseline="$PUSH_BEFORE"`, `git rev-parse --verify "${baseline}^{commit}"`, `git update-ref refs/heads/contract-baseline "$baseline_sha"`} {
			if !strings.Contains(step.Run, part) {
				t.Errorf("missing contract baseline operation %q", part)
			}
		}
		compared = true
	}
	if !compared {
		t.Fatal("protocol baseline check missing")
	}
}

func TestWebUmbrellaChecksOutBeforeRunningCoverageGate(t *testing.T) {
	job, ok := readCIWorkflow(t).Jobs["web"]
	if !ok {
		t.Fatal("web umbrella job is missing")
	}
	checkedOut := false
	gateSeen := false
	for _, step := range job.Steps {
		if strings.HasPrefix(step.Uses, "actions/checkout@") {
			checkedOut = true
		}
		if step.Run != "" && !checkedOut {
			t.Fatalf("web umbrella runs %q before checkout creates its web working directory", step.Name)
		}
		if step.Name == "Require every web coverage shard" {
			gateSeen = true
			if strings.TrimSpace(step.Run) != `test "$SHARD_RESULT" = success` || step.Env["SHARD_RESULT"] != "${{ needs.web-test-shards.result }}" {
				t.Fatal("web umbrella must require all coverage shards to succeed")
			}
		}
	}
	if !gateSeen {
		t.Fatal("web umbrella coverage gate is missing")
	}
}

func TestWebCoverageShardRetainsFailureReport(t *testing.T) {
	job, ok := readCIWorkflow(t).Jobs["web-test-shards"]
	if !ok {
		t.Fatal("web coverage shard job is missing")
	}
	for _, step := range job.Steps {
		if step.Name != "Upload this shard's test and coverage report" {
			continue
		}
		if strings.TrimSpace(step.If) != "${{ always() }}" || step.With["if-no-files-found"] != "error" {
			t.Fatal("failed web shards must retain their blob report and still fail when it is absent")
		}
		return
	}
	t.Fatal("web coverage shard report upload is missing")
}

// ciGatesOnlyAlways is the one allowed spelling of an always-running umbrella
// condition besides a bare always(): the release workflow calls ci.yml with
// release_gates_only, which skips every job except the three load gates, so the
// umbrellas (whose lanes are all skipped by design in that call) skip too. In
// every other event the input is unset and the umbrella still runs after a
// failed or skipped lane.
const ciGatesOnlyAlways = "${{ always() && !inputs.release_gates_only && !inputs.windows_agent_only }}"

// ciGatesOnlySkip is the job-level condition every ordinary ci.yml job carries so
// the release's gates-only call skips it; it is true whenever the input is unset.
const ciGatesOnlySkip = "${{ !inputs.release_gates_only && !inputs.windows_agent_only }}"

// ciRunsAlways reports whether an umbrella's `if:` keeps it running after a
// failed lane: bare always(), or always() narrowed only by release_gates_only.
func ciRunsAlways(ifExpr string) bool {
	s := strings.TrimSpace(ifExpr)
	return s == "always()" || s == ciGatesOnlyAlways
}

// ciUmbrellaGatesOnNeeds reports whether step fails unless every job the umbrella
// needs succeeded: a failed, cancelled or skipped lane fails the required check.
func ciUmbrellaGatesOnNeeds(step ciStep) bool {
	return strings.TrimSpace(step.Env["RESULTS"]) == "${{ toJSON(needs) }}" &&
		strings.Contains(step.Run, `v["result"] != "success"`) &&
		strings.Contains(step.Run, "sys.exit(1 if bad else 0)")
}

// ciUmbrellaGate reports whether the umbrella has a needs gate that always runs:
// its first step, or a later step marked if: always() (so a failure earlier in
// the umbrella cannot skip it).
func ciUmbrellaGate(job ciJob) bool {
	for i, step := range job.Steps {
		if ciUmbrellaGatesOnNeeds(step) && (i == 0 || strings.TrimSpace(step.If) == "always()") {
			return true
		}
	}
	return false
}

// ciMatrixSize returns N when the job's matrix key is exactly [0, 1, ..., N-1].
func ciMatrixSize(t *testing.T, job ciJob, key string) int {
	t.Helper()
	values, ok := job.Strategy.Matrix[key].([]any)
	if !ok || len(values) == 0 {
		t.Fatalf("job %q matrix %q is not a list", job.Name, key)
	}
	for i, v := range values {
		if n, ok := v.(int); !ok || n != i {
			t.Fatalf("job %q matrix %q = %v, want exactly 0..%d", job.Name, key, values, len(values)-1)
		}
	}
	return len(values)
}

func ciJobRuns(job ciJob) string {
	var runs []string
	for _, step := range job.Steps {
		runs = append(runs, step.Run)
	}
	return strings.Join(runs, "\n")
}

// ciJobUploadsCoverage reports whether the job uploads an artifact named coverage-*
// (what the umbrella downloads and merges).
func ciJobUploadsCoverage(job ciJob) bool {
	for _, step := range job.Steps {
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && strings.HasPrefix(fmt.Sprint(step.With["name"]), "coverage-") &&
			fmt.Sprint(step.With["if-no-files-found"]) == "error" {
			return true
		}
	}
	return false
}

// TestMakeTestRunsEveryLaneInOrder pins `make test` as the lanes CI runs: a
// recipe of sequential sub-makes (safe under -j), each lane a documented target.
func TestMakeTestRunsEveryLaneInOrder(t *testing.T) {
	mk := read(t, "../Makefile")
	m := makeTestRecipeRe.FindStringSubmatch(mk)
	if m == nil {
		t.Fatal("Makefile test target must be a documented recipe that runs the lanes in order")
	}
	var lanes []string
	for _, line := range strings.Split(strings.TrimRight(m[1], "\n"), "\n") {
		lane, ok := strings.CutPrefix(strings.TrimSpace(line), "@$(MAKE) --no-print-directory ")
		if !ok || strings.ContainsAny(lane, " ;&|$") {
			t.Fatalf("make test recipe line %q is not exactly one lane", line)
		}
		lanes = append(lanes, lane)
	}
	if !slices.Equal(lanes, makeTestLanes) {
		t.Fatalf("make test lanes = %v, want %v", lanes, makeTestLanes)
	}
	for _, lane := range makeTestLanes {
		if !strings.Contains(mk, "\n.PHONY: "+lane+"\n"+lane+": ## ") {
			t.Errorf("lane %s must be a documented .PHONY target", lane)
		}
	}
	if !strings.Contains(mk, "[ -n \"$$units\" ] || { echo \"FAIL: package shard $(TEST_SHARD) of $(TEST_SHARDS) selected no packages\"; exit 1; }") {
		t.Error("an empty package shard must fail rather than let go test fall back to the current directory")
	}
	for _, want := range []string{
		"for i in $$(seq 0 $$(( $(TEST_SHARDS) - 1 ))); do profiles=\"$$profiles $(COVERPROFILE_MAIN).$$i\"; done",
		"for f in $$profiles; do head -n 1 \"$$f\" | grep -qx 'mode: atomic' || { echo \"FAIL: coverage lane profile $$f is missing or not atomic\"; exit 1; }; done",
		"python3 scripts/ci/go-test-shard.py --shard 0 --shards $(TEST_SHARDS) --weights scripts/ci/go-test-weights.json --max-unit-seconds $(TEST_MAX_UNIT_SECONDS) --selftest",
		"PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/go-test-units_selftest.py",
	} {
		if !strings.Contains(mk, want) {
			t.Errorf("coverage-gate must merge every package shard and refuse a missing one: missing %q", want)
		}
	}
}

// TestCIRunsEveryTestLaneAndGatesOnAll binds the parallel CI lanes to `make test`:
// every package shard and server slice runs, each uploads its coverage, and the
// required umbrella check fails unless every lane succeeded, then enforces the
// floors over exactly those shards and slices and reports the live SLO after them.
func TestCIRunsEveryTestLaneAndGatesOnAll(t *testing.T) {
	wf := readCIWorkflow(t)
	packages, okPackages := wf.Jobs["go-test-packages"]
	server, okServer := wf.Jobs["go-test-server"]
	_, okExtra := wf.Jobs["go-test-extra"]
	if !okPackages || !okServer || !okExtra {
		t.Fatal("ci.yml must run the go-test-packages, go-test-server and go-test-extra lanes")
	}
	shards := ciMatrixSize(t, packages, "shard")
	slicesN := ciMatrixSize(t, server, "slice")
	for job, want := range map[string]string{
		"go-test-packages": fmt.Sprintf("make test-packages TEST_SHARD=${{ matrix.shard }} TEST_SHARDS=%d", shards),
		"go-test-server":   fmt.Sprintf("make test-server SERVER_SLICE=${{ matrix.slice }} SERVER_SLICES=%d SERVER_TEST_BINARY=", slicesN),
		"go-test-extra":    "make test-extra-live",
		"go-test-fairness": "make test-extra-fairness SERVER_TEST_BINARY=",
	} {
		if !strings.Contains(ciJobRuns(wf.Jobs[job]), want) {
			t.Errorf("CI lane %s must run %q", job, want)
		}
		if !ciJobUploadsCoverage(wf.Jobs[job]) {
			t.Errorf("CI lane %s must upload its coverage as a coverage-* artifact, failing when a file is missing", job)
		}
	}

	// Every server slice runs the one test binary the build job compiled.
	build, okBuild := wf.Jobs["go-test-server-build"]
	if !okBuild || !strings.Contains(ciJobRuns(build), "make server-test-binary SERVER_TEST_BINARY_OUT=server.test") ||
		!slices.Contains(server.Needs, "go-test-server-build") {
		t.Error("the server slices must need go-test-server-build, which builds the shared test binary")
	}
	uploaded, downloaded := false, false
	for _, step := range build.Steps {
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && fmt.Sprint(step.With["name"]) == "server-test-binary" &&
			fmt.Sprint(step.With["if-no-files-found"]) == "error" {
			uploaded = true
		}
	}
	for _, step := range server.Steps {
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") && fmt.Sprint(step.With["name"]) == "server-test-binary" {
			downloaded = true
		}
	}
	fairness := wf.Jobs["go-test-fairness"]
	mk := read(t, "../Makefile")
	if !regexp.MustCompile(`(?m)^test-extra: ## [^\n]+\n\t@\$\(MAKE\) --no-print-directory test-extra-fairness\n\t@\$\(MAKE\) --no-print-directory test-extra-live\n`).MatchString(mk) ||
		!strings.Contains(mk, "-test.run '$(SERVER_ROTATION_CURSOR_TEST)' -test.timeout=10m -test.coverprofile='$(abspath $(COVERPROFILE_SERVER_ROTATION_CURSOR))'") {
		t.Error("local test-extra must run both CI lanes, and the prebuilt server must run the exact ten-minute fairness proof with coverage")
	}
	if !slices.Contains(fairness.Needs, "go-test-server-build") {
		t.Error("the row-501 fairness test must wait for the shared race and coverage binary")
	}
	fairnessBinary, fairnessProfile, liveProfile := false, false, false
	for _, step := range fairness.Steps {
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") && step.With["name"] == "server-test-binary" {
			fairnessBinary = true
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && step.With["path"] == "cover.out.server-rotation-cursor" && step.With["if-no-files-found"] == "error" {
			fairnessProfile = true
		}
	}
	for _, step := range wf.Jobs["go-test-extra"].Steps {
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && step.With["path"] == "cover.out.liveperf" && step.With["if-no-files-found"] == "error" {
			liveProfile = true
		}
	}
	if !fairnessBinary || !fairnessProfile || !liveProfile {
		t.Error("fairness must download the built server binary, and both it and live perf must publish the required atomic coverage files")
	}
	if !uploaded || !downloaded {
		t.Error("the server test binary must be uploaded by the build job and downloaded by every slice")
	}

	_, umbrella, ok := ciJobByName(wf, ciUmbrellaCheck)
	if !ok {
		t.Fatalf("ci.yml has no %q job", ciUmbrellaCheck)
	}
	if !ciRunsAlways(umbrella.If) {
		t.Errorf("%s must run with if: always(), so a failed or skipped lane fails it instead of skipping it", ciUmbrellaCheck)
	}
	for _, lane := range []string{"go-test-packages", "go-test-server-build", "go-test-server", "go-test-fairness", "go-test-extra"} {
		if !slices.Contains(umbrella.Needs, lane) {
			t.Errorf("%s must need lane %s", ciUmbrellaCheck, lane)
		}
	}
	if len(umbrella.Steps) == 0 || !ciUmbrellaGatesOnNeeds(umbrella.Steps[0]) {
		t.Fatalf("the first step of %s must fail unless every needed job succeeded", ciUmbrellaCheck)
	}
	if !ciUmbrellaGate(umbrella) {
		t.Fatalf("%s has no needs gate that always runs", ciUmbrellaCheck)
	}
	downloads := false
	for _, step := range umbrella.Steps {
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") && fmt.Sprint(step.With["pattern"]) == "coverage-*" && fmt.Sprint(step.With["merge-multiple"]) == "true" {
			downloads = true
		}
	}
	if !downloads {
		t.Errorf("%s must download every lane's coverage-* artifact", ciUmbrellaCheck)
	}
	runs, last := ciJobRuns(umbrella), -1
	for _, want := range []string{
		fmt.Sprintf("make test-selftests TEST_SHARDS=%d", shards),
		fmt.Sprintf("make coverage-gate TEST_SHARDS=%d SERVER_SLICES=%d", shards, slicesN),
		"make test-live-slo",
	} {
		i := strings.Index(runs, want)
		if i < 0 || i < last {
			t.Fatalf("%s must run, in order, the self-tests, the floors over exactly the lanes' shards and slices, then the live SLO report: %q is missing or out of order", ciUmbrellaCheck, want)
		}
		last = i
	}
}

// Lint and tagged builds each keep the full job time budget. A cold default
// go vet on the same runner left less than two minutes for tagged tests and vet.
func TestSourceLintRunsIndependentlyOfEditionBuilds(t *testing.T) {
	wf := readCIWorkflow(t)
	lane, ok := wf.Jobs["source-lint"]
	if !ok || len(lane.Needs) != 0 {
		t.Fatal("source lint must have an independent runner")
	}
	tools, lint := false, false
	for _, step := range lane.Steps {
		switch strings.TrimSpace(step.Run) {
		case "make tools":
			tools = true
		case "make lint":
			lint = tools && step.If == ""
		}
	}
	if !lint {
		t.Fatal("the source lint lane must install its tools and run the complete lint gate")
	}
}

// Run 52737003840 reached tagged vet twelve minutes into a thirty-minute
// job. Both full-tree vet jobs need room for cold builds and a finite guard.
func TestColdVetJobsHaveBoundedTimeForTheWholeTree(t *testing.T) {
	var wf struct {
		Jobs map[string]struct {
			Minutes any `yaml:"timeout-minutes"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/ci.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"source-lint", "build-lint"} {
		if got := wf.Jobs[job].Minutes; got != 45 {
			t.Errorf("%s has %v minutes for the full tree, want a 45-minute hang guard", job, got)
		}
	}
}

// TestEditionsGateTestsThePackagesTheTagChanges keeps the editions gate the owner
// approved on 2026-11-02: build-lint builds the core-only binary and checks its
// graph (zero ee/, every core family), then runs the trstctl_core tests of exactly
// the packages with a file whose //go:build line mentions the tag, derived from the
// files (an empty list fails), and compiles every package and test under the tag
// with go vet. No separate core-pass lanes remain.
func TestEditionsGateTestsThePackagesTheTagChanges(t *testing.T) {
	wf := readCIWorkflow(t)
	lint, ok := wf.Jobs["build-lint"]
	if !ok {
		t.Fatal("ci.yml must have the build-lint job")
	}
	runs := ciJobRuns(lint)
	build, tests := strings.Index(runs, "make editions-gate-build"), strings.Index(runs, "make editions-gate-tests")
	if build < 0 || tests < build {
		t.Error("build-lint must run make editions-gate-build, then make editions-gate-tests")
	}
	if _, lanes := wf.Jobs["editions-gate-tests"]; lanes {
		t.Error("the editions gate's core-pass lanes were dropped (owner decision 2026-11-02); ci.yml still has them")
	}
	makefile := read(t, "../Makefile")
	for _, want := range []string{
		"editions-gate: editions-gate-build editions-gate-tests",
		"$(GO) build -tags trstctl_core -o /dev/null ./cmd/trstctl\n",
		"for pkg in succession agentid reconcile decommission pqc estate adcsforests cmdbsync; do",
		`EDITIONS_TAGGED_PACKAGES = git ls-files -z '*.go' | xargs -0 sh -c 'grep -l -E "^//go:build .*trstctl_core" "$$@" || [ "$$?" -eq 1 ]' sh | { grep -v '/testdata/' || [ "$$?" -eq 1 ]; } | xargs -r -n1 dirname | sort -u | sed 's|^|./|'`,
		`pkgs="$$( $(EDITIONS_TAGGED_PACKAGES) )" || { echo "FAIL: editions package selection failed" >&2; exit 1; };`,
		"PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/editions-gate-selection_selftest.py",
		"the editions gate tests nothing\"; exit 1;",
		"$(GO) test -tags trstctl_core -count=1 $$pkgs",
		"@$(GO) vet -tags trstctl_core ./...",
		"if $(GO) list -tags trstctl_core -deps ./cmd/trstctl | grep -E '^$(MODULE)/ee(/|$$)' >/dev/null; then",
	} {
		if !strings.Contains(makefile, want) {
			t.Errorf("Makefile must contain %q", want)
		}
	}
	if strings.Contains(makefile, "$(EDITIONS_TAGGED_PACKAGES) || true") {
		t.Error("editions selector failure must stop the recipe before Go tests")
	}
}

// TestScheduledCIRunsHaveTheirOwnConcurrencyGroup pins the queue for each
// workflow, event and ref. Each new push replaces the previous one on its branch, even if
// some jobs are still running. Retrying an older push must not cancel a newer
// running build. Manual qualification, scheduled runs and tags stay separate.
func TestScheduledCIRunsHaveTheirOwnConcurrencyGroup(t *testing.T) {
	const cancel = "${{ github.event_name == 'pull_request' || (github.event_name == 'push' && (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/dev') && github.run_attempt == '1') }}"
	for _, tc := range []struct{ file, group string }{
		{"ci.yml", "ci-${{ inputs.release_gates_only && 'release' || github.event_name == 'workflow_dispatch' && (inputs.windows_agent_only && 'windows-agent' || inputs.release_gates && 'full-release') || github.event_name }}-${{ github.ref }}"},
		{"codeql.yml", "codeql-${{ github.event_name }}-${{ github.ref }}"},
		{"security.yml", "security-${{ github.event_name }}-${{ github.ref }}"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			var wf struct {
				On struct {
					Push map[string][]string `yaml:"push"`
				} `yaml:"on"`
				Concurrency struct {
					Group            string `yaml:"group"`
					CancelInProgress string `yaml:"cancel-in-progress"`
				} `yaml:"concurrency"`
			}
			if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/"+tc.file)), &wf); err != nil {
				t.Fatal(err)
			}
			if got := wf.On.Push; len(got) != 1 || !slices.Equal(got["branches"], []string{"main", "dev"}) {
				t.Errorf("push triggers are %v, want unfiltered pushes to both main and dev", got)
			}
			if got := wf.Concurrency.Group; got != tc.group {
				t.Errorf("concurrency group is %q, want %q to isolate workflows, events and refs", got, tc.group)
			}
			if got := wf.Concurrency.CancelInProgress; got != cancel {
				t.Errorf("cancel-in-progress is %q, want %q for pull requests and new pushes to main or dev", got, cancel)
			}
		})
	}
}

func TestFirstAdministratorUsesTheReleaseRehearsal(t *testing.T) {
	job := readCIWorkflow(t).Jobs["license-release-rehearsal"]
	var staged, published bool
	for _, step := range job.Steps {
		if strings.Contains(step.Run, "scripts/ci/license-release-rehearsal.sh") {
			staged = step.If == "" && step.Env["TRSTCTL_FIRST_ADMIN_BROWSER"] == "1"
		}
		if strings.TrimSpace(step.Run) == "python3 -I scripts/ci/first-admin-browser.py --public-baseline" {
			published = step.If == "github.event_name == 'push' || github.event_name == 'workflow_dispatch'"
		}
	}
	if !staged || !published || !strings.Contains(ciJobRuns(job), "python3 -I scripts/release/check-public-installers_selftest.py") {
		t.Fatal("first admin checks need both staged editions, the public installers and the verifier self-test")
	}
}

func TestTrustAuditSeparatesScheduledAndManualRuns(t *testing.T) {
	var wf struct {
		Concurrency struct {
			Group  string `yaml:"group"`
			Cancel bool   `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/trust-audit.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	if wf.Concurrency.Group != "trust-audit-${{ github.event_name }}-${{ github.ref }}" || wf.Concurrency.Cancel {
		t.Errorf("manual and scheduled trust audits must be independent: %+v", wf.Concurrency)
	}
}

func TestReleaseImageChecksRunOnBothBranches(t *testing.T) {
	for _, step := range readCIWorkflow(t).Jobs["build-lint"].Steps {
		if strings.TrimSpace(step.Run) == "bash scripts/ci/verify-release-bases.sh" {
			if step.If != "${{ github.event_name == 'push' }}" {
				t.Fatalf("release image digests must be checked on every branch push, got %q", step.If)
			}
			return
		}
	}
	t.Fatal("missing release image digest check")
}

// TestFuzzSmokeRunsInLanesThatCoverEveryTarget keeps fuzz smoke whole after it
// split into lanes: each lane runs its shard of the same targets at the same
// per-target budget, the lanes match the Makefile's FUZZ_CI_SHARDS (which make
// test-selftests checks holds every target exactly once), shard 0 keeps the
// property and coverage guards, and the required check needs every lane.
func TestFuzzSmokeRunsInLanesThatCoverEveryTarget(t *testing.T) {
	wf := readCIWorkflow(t)
	lanes, okLanes := wf.Jobs["fuzz-shards"]
	umbrella, okUmbrella := wf.Jobs["fuzz"]
	if !okLanes || !okUmbrella {
		t.Fatal("ci.yml must have the fuzz-shards lanes and the fuzz umbrella")
	}
	shards := ciMatrixSize(t, lanes, "shard")
	want := fmt.Sprintf("make fuzz-smoke FUZZ_SMOKE_TIME=${{ github.event_name == 'schedule' && '120s' || '15s' }} FUZZ_SHARD=${{ matrix.shard }} FUZZ_SHARDS=%d", shards)
	if !strings.Contains(ciJobRuns(lanes), want) {
		t.Errorf("the fuzz lanes must run %q", want)
	}
	if !strings.Contains(read(t, "../Makefile"), fmt.Sprintf("FUZZ_CI_SHARDS ?= %d\n", shards)) {
		t.Errorf("Makefile FUZZ_CI_SHARDS must equal the %d fuzz lanes", shards)
	}
	if umbrella.Name != fuzzUmbrellaCheck || !slices.Contains(umbrella.Needs, "fuzz-shards") ||
		!ciRunsAlways(umbrella.If) || len(umbrella.Steps) == 0 || !ciUmbrellaGatesOnNeeds(umbrella.Steps[0]) {
		t.Errorf("%q must need fuzz-shards, always run, and fail unless every lane succeeded", fuzzUmbrellaCheck)
	}
	guards := 0
	for _, step := range lanes.Steps {
		if strings.Contains(step.Run, "go test ./internal/crypto/ -run TestEvery") && strings.TrimSpace(step.If) == "matrix.shard == 0" {
			guards++
		}
	}
	if guards != 2 {
		t.Errorf("fuzz lane 0 must run the property and coverage guards, found %d", guards)
	}
}

// TestCIModuleDownloadsRetryTransientProxyFailures keeps every job's module
// download behind scripts/ci/go-mod-download.sh: a bare `go mod download` let one
// HTTP/2 stream reset from the module proxy fail a whole server lane before any
// test ran (CI 41451560632). The script retries twice and still fails a real error.
func TestCIModuleDownloadsRetryTransientProxyFailures(t *testing.T) {
	wf := readCIWorkflow(t)
	uses := 0
	for id, job := range wf.Jobs {
		for _, step := range job.Steps {
			for _, line := range strings.Split(step.Run, "\n") {
				switch strings.TrimSpace(line) {
				case "go mod download":
					t.Errorf("job %s runs a bare `go mod download`; use scripts/ci/go-mod-download.sh", id)
				case "scripts/ci/go-mod-download.sh":
					uses++
				}
			}
		}
	}
	if uses == 0 {
		t.Error("no CI job downloads modules through scripts/ci/go-mod-download.sh")
	}
	// Every job that sets up Go prefetches through the script before anything
	// compiles: vault compat compiled straight after setup and failed on one
	// stream error from the proxy (CI 41695565837), as fourteen other jobs could.
	compiles := regexp.MustCompile(`(^|\s)(go (build|test|run|vet|install|generate)|make )`)
	for id, job := range wf.Jobs {
		setup, prefetch, build := -1, -1, -1
		for i, step := range job.Steps {
			switch {
			case strings.HasPrefix(step.Uses, "actions/setup-go@") && setup < 0:
				setup = i
			case setup >= 0 && prefetch < 0 && strings.TrimSpace(step.Run) == "scripts/ci/go-mod-download.sh":
				prefetch = i
			case setup >= 0 && build < 0 && compiles.MatchString(step.Run):
				build = i
			}
		}
		if setup >= 0 && (prefetch < 0 || (build >= 0 && build < prefetch)) {
			t.Errorf("job %s sets up Go and compiles before prefetching through scripts/ci/go-mod-download.sh", id)
		}
	}
	script := read(t, "../scripts/ci/go-mod-download.sh")
	for _, want := range []string{"for delay in 10 30; do", "go mod download && exit 0", "exit 1"} {
		if !strings.Contains(script, want) {
			t.Errorf("go-mod-download.sh lost %q", want)
		}
	}
}

// The reference agent is a standalone Go module. Downloading the root
// module cannot prepare the pinned ADK and MCP binaries for the wire test.
func TestDelegationWirePrefetchesReferenceModule(t *testing.T) {
	steps := readCIWorkflow(t).Jobs["core-integration-wire"].Steps
	const module = "test/interop/agentframeworks"
	prefetched := false
	for _, step := range steps {
		if step.WorkingDirectory == module && step.Env["GOWORK"] == "off" &&
			filepath.ToSlash(filepath.Clean(filepath.Join(module, strings.TrimSpace(step.Run)))) == "scripts/ci/go-mod-download.sh" {
			prefetched = true
		}
		if strings.Contains(step.Run, "go test -tags integration ./internal/agentid/intwire/") {
			if !prefetched {
				t.Fatal("the real delegation wire test builds reference binaries before their standalone module is prefetched")
			}
			return
		}
	}
	t.Fatal("delegation wire integration step is missing")
}

// TestImageBuildsRetryTransientProxyFailures holds the image builds to the same
// rule: a bare `RUN go mod download` failed the restore rehearsal's image build
// on one HTTP/2 stream reset from the module proxy (CI 41661778120).
func TestImageBuildsRetryTransientProxyFailures(t *testing.T) {
	retry := "RUN go mod download || { sleep 10; go mod download; } || { sleep 30; go mod download; }"
	files, err := filepath.Glob("../deploy/*/Dockerfile*")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Dockerfiles found: %v", err)
	}
	retried := 0
	for _, path := range files {
		for _, line := range strings.Split(read(t, path), "\n") {
			switch strings.TrimSpace(line) {
			case "RUN go mod download":
				t.Errorf("%s runs a bare `go mod download`; use %q", path, retry)
			case retry:
				retried++
			}
		}
	}
	if retried == 0 {
		t.Error("no image build downloads modules with the retry")
	}
}

// TestServerSliceWallEndsInsideItsJob keeps a hung server test diagnosable on
// CI: a slice's test wall is shorter than its job's timeout (with room for
// setup), so Go's timeout panic writes every goroutine's stack into the part
// log before GitHub cancels the job, and the part logs are uploaded whether the
// slice passed or not (slice 3 of CI run 41485378892 hung and left nothing).
func TestServerSliceWallEndsInsideItsJob(t *testing.T) {
	var wf struct {
		Jobs map[string]struct {
			TimeoutMinutes any `yaml:"timeout-minutes"`
			Steps          []struct {
				Name string         `yaml:"name"`
				If   string         `yaml:"if"`
				With map[string]any `yaml:"with"`
				Run  string         `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/ci.yml")), &wf); err != nil {
		t.Fatalf("parse .github/workflows/ci.yml: %v", err)
	}
	job, ok := wf.Jobs["go-test-server"]
	if !ok {
		t.Fatal("ci.yml has no go-test-server job")
	}
	timeout, ok := job.TimeoutMinutes.(int)
	if !ok {
		t.Fatalf("go-test-server's timeout-minutes is %v, want a fixed number of minutes", job.TimeoutMinutes)
	}
	wall := regexp.MustCompile(`make test-server [^\n]*SERVER_COMPLEMENTARY_TIMEOUT=(\d+)m`)
	uploaded := false
	for _, step := range job.Steps {
		if m := wall.FindStringSubmatch(step.Run); m != nil {
			minutes, err := strconv.Atoi(m[1])
			if err != nil {
				t.Fatalf("server slice wall %q: %v", m[1], err)
			}
			if minutes+5 > timeout {
				t.Errorf("the server slice wall (%d min) plus five minutes of setup exceeds the job's %d minutes", minutes, timeout)
			}
			uploaded = true
		}
		if step.Name == "Upload server slice coverage and census result" {
			if strings.TrimSpace(step.If) != "always()" || !strings.Contains(fmt.Sprint(step.With["path"]), ".shards/part-*.ndjson") {
				t.Error("the server slice upload must run always() and keep the part logs")
			}
		}
	}
	if !uploaded {
		t.Error("the server slice step must set SERVER_COMPLEMENTARY_TIMEOUT to a wall inside the job")
	}
}

// TestEveryPostgresArchiveRestoreSeedsTheBundledSource keeps the restored
// PostgreSQL archive in reach of the bundled server: the cache holds the
// embedded-postgres library's own cache, which the bundled server never reads,
// so jobs downloaded the archive anyway and parallel ones drew HTTP 429 (CI run
// 41479056374). Every restore is followed by the seed script, and the test
// lanes run its self-test.
func TestEveryPostgresArchiveRestoreSeedsTheBundledSource(t *testing.T) {
	wf := readCIWorkflow(t)
	restores := 0
	for id, job := range wf.Jobs {
		for i, step := range job.Steps {
			if step.Name != "Restore the pinned embedded PostgreSQL archive" {
				continue
			}
			restores++
			if i+1 == len(job.Steps) || strings.TrimSpace(job.Steps[i+1].Run) != "scripts/ci/seed-bundled-pg-archive.sh" {
				t.Errorf("job %s restores the PostgreSQL archive without seeding the bundled server's source next", id)
			}
		}
	}
	if restores == 0 {
		t.Error("no CI job restores the pinned PostgreSQL archive")
	}
	// The fuzz lanes start an embedded PostgreSQL too (internal/query's
	// FuzzPlanQuestion); fetching it mid-run failed a lane (CI 41578461348).
	// The chaos, PQC proof and Core edition broker tests also start PostgreSQL.
	for _, id := range []string{"fuzz-shards", "chaos", "pqc-dodproof", "build-lint", "spine-burst", "captured-soak"} {
		restored := false
		for _, step := range wf.Jobs[id].Steps {
			if strings.TrimSpace(step.Run) == "make editions-gate-tests" && !restored {
				t.Error("the Core edition broker test must start with the pinned PostgreSQL archive available")
			}
			if strings.HasPrefix(step.Run, "scripts/perf/run-spine-burst.sh ") ||
				strings.HasPrefix(step.Run, "scripts/perf/capture-soak-series.sh ") ||
				step.Name == "Live load gate (realistic + peak phases)" {
				if !restored {
					t.Errorf("job %s starts its performance capture before restoring PostgreSQL", id)
				}
			}
			restored = restored || step.Name == "Restore the pinned embedded PostgreSQL archive"
		}
		if !restored {
			t.Errorf("job %s starts an embedded PostgreSQL and must restore the pinned archive", id)
		}
	}
	script := read(t, "../scripts/ci/seed-bundled-pg-archive.sh")
	for _, want := range []string{`src="${HOME}/.embedded-postgres-go"`, `dst="${TMPDIR:-/tmp}/trstctl-pg-bin"`, `install -m 600 "$archive"`, `! -L "$archive"`} {
		if !strings.Contains(script, want) {
			t.Errorf("seed-bundled-pg-archive.sh lost %q", want)
		}
	}
	if !strings.Contains(read(t, "../Makefile"), "@bash scripts/ci/seed-bundled-pg-archive_selftest.sh") {
		t.Error("make test-selftests must run the seed script's self-test")
	}
}

// The security workflow's served Gitleaks smoke starts embedded PostgreSQL.
// Without the pinned archive cache, the legacy fixture tries Maven and a
// mirror failure makes the secret scan red before scanning any commit.
func TestSecurityServedSecretScanRestoresPinnedPostgresArchive(t *testing.T) {
	var wf ciWorkflow
	if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/security.yml")), &wf); err != nil {
		t.Fatalf("parse security workflow: %v", err)
	}
	job, ok := wf.Jobs["gitleaks"]
	if !ok {
		t.Fatal("security workflow has no gitleaks job")
	}
	restore, seed, smoke := -1, -1, -1
	for i, step := range job.Steps {
		switch step.Name {
		case "Restore the pinned embedded PostgreSQL archive":
			restore = i
			if step.Uses != "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9" ||
				!strings.Contains(fmt.Sprint(step.With["key"]), "hashFiles('internal/server/bundled_pg_pins.go', 'third_party/embedded-postgres/version_strategy.go')") ||
				!strings.Contains(fmt.Sprint(step.With["path"]), "~/.embedded-postgres-go") {
				t.Error("security archive restore must use the pinned action, manifest-derived key and legacy cache path")
			}
		case "Offer the restored PostgreSQL archive to the bundled server":
			seed = i
			if strings.TrimSpace(step.Run) != "scripts/ci/seed-bundled-pg-archive.sh" {
				t.Error("security archive seed must use the committed pin verifier")
			}
		case "Served Gitleaks scan smoke":
			smoke = i
		}
	}
	if restore < 0 || seed != restore+1 || smoke <= seed {
		t.Errorf("security served scan needs archive restore and seed before smoke: restore=%d seed=%d smoke=%d", restore, seed, smoke)
	}
}

// TestEverySetupGoStepRestoresItsCacheBeforeAToolchainSwitch keeps the fix for a
// cache restore that failed on every job: setup-go installs go.mod's `go`
// version, and with GOTOOLCHAIN=auto its own `go env` fetched the newer
// `toolchain` version into the module cache first, so restoring the cache
// collided with those files. release.yml is left out on purpose: tag builds
// compile from scratch, which a release does not mind.
func TestEverySetupGoStepRestoresItsCacheBeforeAToolchainSwitch(t *testing.T) {
	for _, name := range []string{"ci.yml", "security.yml", "codeql.yml", "trust-audit.yml", "github-action-conformance.yml"} {
		var wf ciWorkflow
		if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/"+name)), &wf); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		steps := 0
		for id, job := range wf.Jobs {
			for _, step := range job.Steps {
				if !strings.HasPrefix(step.Uses, "actions/setup-go@") {
					continue
				}
				steps++
				if step.Env["GOTOOLCHAIN"] != "local" {
					t.Errorf("%s job %s: its setup-go step must set GOTOOLCHAIN: local so the cache restores before any toolchain download", name, id)
				}
			}
		}
		if steps == 0 {
			t.Errorf("%s has no setup-go step; revisit this guard", name)
		}
	}
}

// TestEverySetupGoStepInstallsTheToolchainGoModPins keeps each setup-go step on
// the exact Go version go.mod's `toolchain` line names, with no check-latest.
// go-version-file installed the `go` line (1.26.0) and the go command then
// fetched the toolchain line's Go on every job; naming the version removes that
// download. The version is spelled out per step, so this guard fails the moment
// go.mod's toolchain line moves and a step is left behind.
func TestEverySetupGoStepInstallsTheToolchainGoModPins(t *testing.T) {
	m := regexp.MustCompile(`(?m)^toolchain go(\S+)$`).FindStringSubmatch(read(t, "../go.mod"))
	if m == nil {
		t.Fatal("go.mod has no toolchain line; revisit this guard")
	}
	for _, name := range []string{"ci.yml", "release.yml", "security.yml", "codeql.yml", "trust-audit.yml", "github-action-conformance.yml"} {
		var wf ciWorkflow
		if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/"+name)), &wf); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		steps := 0
		for id, job := range wf.Jobs {
			for _, step := range job.Steps {
				if !strings.HasPrefix(step.Uses, "actions/setup-go@") {
					continue
				}
				steps++
				if got := step.With["go-version"]; got != m[1] {
					t.Errorf("%s job %s: setup-go go-version is %q, want go.mod's toolchain %q", name, id, got, m[1])
				}
				if _, ok := step.With["check-latest"]; ok {
					t.Errorf("%s job %s: setup-go must not set check-latest (it can move off the pinned toolchain)", name, id)
				}
			}
		}
		if steps == 0 {
			t.Errorf("%s has no setup-go step; revisit this guard", name)
		}
	}
}

// K8S-O1: limitations.md says CI proves the k8s_secret dry-run against a kind
// cluster with the agent's least-privilege token. The build-tagged proof sits
// beside its executor, outside test/e2e, so the kind job must name it, in the
// step that has the cluster's coordinates, or the claim would rest on a test
// nobody runs.
func TestCIRunsTheKubernetesSecretDryRunKindProof(t *testing.T) {
	ci := read(t, "../.github/workflows/ci.yml")
	start := strings.Index(ci, "- name: Run the in-cluster e2e")
	if start < 0 {
		t.Fatal("ci.yml has no in-cluster e2e step; revisit this guard")
	}
	step := ci[start:]
	if end := strings.Index(step[len("- name:"):], "- name:"); end >= 0 {
		step = step[:len("- name:")+end]
	}
	const proof = "go test -tags e2e -count=1 -v -run 'TestKubernetesSecretDryRunAgainstACluster' ./internal/agent/relay/"
	if !strings.Contains(step, proof) || !strings.Contains(step, "K8S_TOKEN=") {
		t.Fatalf("the in-cluster e2e step must run %q with the cluster's coordinates", proof)
	}
	source := read(t, "../internal/agent/relay/k8ssecret_kind_e2e_test.go")
	for _, name := range []string{
		"TestKubernetesSecretDryRunAgainstAClusterPlansACreateAndWritesNothing",
		"TestKubernetesSecretDryRunAgainstAClusterPlansAReplaceAndLeavesTheSecretAsItWas",
		"TestKubernetesSecretDryRunAgainstAClusterRefusesANamespaceOutsideTheProfile",
		"TestKubernetesSecretDryRunAgainstAClusterNamesTheAgentsRBAC",
	} {
		if !strings.Contains(source, "func "+name+"(t *testing.T)") {
			t.Errorf("the kind dry-run proof no longer defines %s", name)
		}
	}
}

// Run 49455911175 validated every binary, then lost the checked archive
// when its upload ran into the build deadline. Keep validation bounded
// while reserving time for the separate transfer and setup. The bound is well
// above the slowest build: with 45 minutes, run 51851181042 ended a build that
// other runners finished in 37 to 44.
func TestClusterFuzzCheckedTransferHasItsOwnTime(t *testing.T) {
	var wf struct {
		Jobs struct {
			Build struct {
				Minutes int `yaml:"timeout-minutes"`
				Steps   []struct {
					ID      string `yaml:"id"`
					Minutes int    `yaml:"timeout-minutes"`
				} `yaml:"steps"`
			} `yaml:"clusterfuzzlite-build"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/ci.yml")), &wf); err != nil {
		t.Fatalf("parse CI time limits: %v", err)
	}
	job := wf.Jobs.Build
	var build, transfer int
	for _, step := range job.Steps {
		switch step.ID {
		case "cflite-build":
			build = step.Minutes
		case "checked-transfer":
			transfer = step.Minutes
		}
	}
	if build != 65 || transfer < 10 || job.Minutes < build+transfer+5 {
		t.Fatalf("ClusterFuzzLite has %d minutes for the job, %d for validation and %d for transfer. Keep 65 for validation, at least 10 for upload and 5 for setup and packing", job.Minutes, build, transfer)
	}
}

// Required release contexts keep every correctness/resource verdict. Strict speed
// qualification has a separate named workflow and documented status exemptions.
func TestPerformanceReleaseSeparationKeepsSafetyMandatory(t *testing.T) {
	wf := readCIWorkflow(t)
	if _, present := wf.Jobs["perf-live"]; present {
		t.Fatal("strict live speed qualification must not remain in mandatory CI")
	}
	if !slices.Contains(wf.Jobs["build-test-lint"].Needs, "perf-gates") || !slices.Contains(wf.Jobs["core-from-source"].Needs, "core-from-source-checks") {
		t.Fatal("mandatory smoke/Core correctness lanes were disconnected from required checks")
	}
	var raw struct {
		Jobs map[string]struct {
			ContinueOnError any `yaml:"continue-on-error"`
			Steps           []struct {
				ContinueOnError any    `yaml:"continue-on-error"`
				Run             string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/ci.yml")), &raw); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"core-from-source-checks", "perf-gates", "captured-soak", "spine-burst"} {
		job, present := raw.Jobs[id]
		if !present || (job.ContinueOnError != nil && job.ContinueOnError != false) {
			t.Fatalf("mandatory job %s missing or broadly nonblocking", id)
		}
		for _, step := range job.Steps {
			if (step.ContinueOnError != nil && step.ContinueOnError != false) || strings.Contains(step.Run, "|| true") {
				t.Errorf("mandatory job %s can hide a correctness/resource failure", id)
			}
		}
	}
	for id, steps := range map[string][]string{
		"perf-gates":    {"Perf smoke SLO gate"},
		"spine-burst":   {"Capture CAP-SMALL spine burst", "Analyze spine burst trend"},
		"captured-soak": {"Analyze captured soak trend"},
	} {
		for _, name := range steps {
			found := false
			for _, step := range wf.Jobs[id].Steps {
				if step.Name == name {
					found = step.Env["TRSTCTL_PERF_REPORT_ONLY"] == "1"
				}
			}
			if !found {
				t.Errorf("mandatory step %s/%s lacks explicit narrow speed policy", id, name)
			}
		}
	}
	performanceBody := read(t, "../.github/workflows/performance.yml")
	if strings.Contains(performanceBody, "continue-on-error:") || strings.Contains(performanceBody, "|| true") {
		t.Fatal("strict independent performance failures must remain visible")
	}
	var independent struct {
		On struct {
			Push struct {
				Branches       []string `yaml:"branches"`
				BranchesIgnore []string `yaml:"branches-ignore"`
				Paths          []string `yaml:"paths"`
				PathsIgnore    []string `yaml:"paths-ignore"`
			} `yaml:"push"`
		} `yaml:"on"`
		Env  map[string]string `yaml:"env"`
		Jobs map[string]ciJob  `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(performanceBody), &independent); err != nil {
		t.Fatal(err)
	}
	push := independent.On.Push
	if !slices.Equal(push.Branches, []string{"dev"}) || len(push.BranchesIgnore)+len(push.Paths)+len(push.PathsIgnore) != 0 {
		t.Fatal("independent performance qualification must run on every dev push without default-branch promotion")
	}
	if independent.Env["TRSTCTL_PERF_REPORT_ONLY"] != "0" {
		t.Fatal("independent performance workflow must retain strict defaults")
	}
	for _, id := range []string{"perf-smoke", "perf-live"} {
		job, present := independent.Jobs[id]
		if !present {
			t.Fatalf("independent strict job %s missing", id)
		}
		restored, captured := false, false
		smoke, capacity := -1, -1
		for i, step := range job.Steps {
			if id == "perf-smoke" {
				if step.ID == "smoke" && step.Name == "Perf smoke SLO gate" && strings.Contains(step.Run, "scripts/perf/run-local.sh --profile smoke") {
					smoke = i
				}
				if step.Name == "Perf capacity calibration gate" {
					capacity = i
					if step.If != "${{ !cancelled() && (success() || steps.smoke.outcome == 'failure') }}" {
						t.Error("strict capacity capture must survive an actual smoke failure while skipping setup failures/cancellation")
					}
				}
			}
			if step.Name == "Restore the pinned embedded PostgreSQL archive" {
				restored = i+1 < len(job.Steps) && strings.TrimSpace(job.Steps[i+1].Run) == "scripts/ci/seed-bundled-pg-archive.sh"
			}
			if strings.Contains(step.Run, "scripts/perf/run-local.sh") || strings.TrimSpace(step.Run) == "make perf-live" {
				if !restored {
					t.Errorf("strict %s capture lacks restored/seeded PostgreSQL", id)
				}
				captured = true
			}
			if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && step.If != "always()" {
				t.Errorf("strict %s must retain reports on speed failure", id)
			}
		}
		if !captured {
			t.Errorf("strict %s has no measurement command", id)
		}
		if id == "perf-smoke" && (smoke < 0 || capacity <= smoke) {
			t.Error("independent strict smoke and following capacity captures must both be present")
		}
	}
}
