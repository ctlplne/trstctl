// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// branchProtection mirrors the fields of .github/branch-protection.json this test
// asserts on (TEST-006). Only the fields under test are modeled.
type branchProtection struct {
	RequiredStatusChecks struct {
		Strict   bool     `json:"strict"`
		Contexts []string `json:"contexts"`
	} `json:"required_status_checks"`
	EnforceAdmins              bool `json:"enforce_admins"`
	RequiredPullRequestReviews *struct {
		RequiredApprovingReviewCount int  `json:"required_approving_review_count"`
		RequireCodeOwnerReviews      bool `json:"require_code_owner_reviews"`
	} `json:"required_pull_request_reviews"`
	RequiredLinearHistory bool `json:"required_linear_history"`
	AllowForcePushes      bool `json:"allow_force_pushes"`
	AllowDeletions        bool `json:"allow_deletions"`
}

// jobNameRe extracts the `name:` of each workflow job. We read names rather than job
// keys because GitHub reports the `name:` as the status-check context.
var jobNameRe = regexp.MustCompile(`(?m)^    name:\s*(.+?)\s*$`)

// TestReleaseRunsTheLoadSensitiveGates: captured soak, spine burst and perf
// resource/correctness load run on full releases, scheduled CI and manual qualification. The v0.7
// beta instead exercises the installers and Compose on the release candidate.
func TestReleaseRunsTheLoadSensitiveGates(t *testing.T) {
	var workflow struct {
		On struct {
			Dispatch struct {
				Inputs map[string]struct {
					Type    string `yaml:"type"`
					Default *bool  `yaml:"default"`
				} `yaml:"inputs"`
			} `yaml:"workflow_dispatch"`
		} `yaml:"on"`
		Jobs map[string]struct {
			If  string            `yaml:"if"`
			Env map[string]string `yaml:"env"`
		} `yaml:"jobs"`
	}
	ci := read(t, "../.github/workflows/ci.yml")
	if err := yaml.Unmarshal([]byte(ci), &workflow); err != nil {
		t.Fatal(err)
	}
	const want = "(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || inputs.release_gates) && !inputs.beta_installers && !inputs.windows_agent_only"
	manual := workflow.On.Dispatch.Inputs
	full := manual["release_gates"]
	if full.Type != "boolean" || full.Default == nil || *full.Default {
		t.Fatal("manual CI must offer the full endurance profile and default to the short profile")
	}
	if _, ok := manual["release_gates_only"]; ok {
		t.Fatal("manual endurance qualification must retain the complete CI suite")
	}
	// One manual input runs the Windows agent proofs alone; no other caller sets it.
	const windowsOnly = "!inputs.windows_agent_only"
	if only := manual["windows_agent_only"]; only.Type != "boolean" || only.Default == nil || *only.Default {
		t.Fatal("manual CI must offer the Windows agent proofs alone, switched off by default")
	}
	env := workflow.Jobs["captured-soak"].Env
	const shape = "${{ (github.event_name == 'schedule' || inputs.release_gates) && '%s' || '%s' }}"
	if env["SOAK_CAPTURE_SAMPLES"] != fmt.Sprintf(shape, "480", "24") ||
		env["SOAK_CAPTURE_LOAD_SAMPLES"] != fmt.Sprintf(shape, "160", "8") ||
		env["SOAK_CAPTURE_STEP_SECONDS"] != "15" {
		t.Fatalf("unexpected hosted endurance profile: %v", env)
	}
	for _, id := range []string{"captured-soak", "spine-burst"} {
		job, ok := workflow.Jobs[id]
		if !ok {
			t.Fatalf("ci.yml job %s is missing", id)
		}
		if job.If != want {
			t.Fatalf("ci.yml job %s runs on %q, want %q", id, job.If, want)
		}
	}
	if _, ok := workflow.Jobs["scheduled-freshness"]; ok {
		t.Fatal("a per-change job that reads another commit's nightly result must not gate changes or releases")
	}
	if !strings.Contains(ci, "release_gates:\n        type: boolean") {
		t.Fatal("ci.yml must declare the release_gates workflow_call input")
	}
	if !strings.Contains(ci, "release_gates_only:\n        type: boolean") {
		t.Fatal("ci.yml must declare the release_gates_only workflow_call input")
	}
	release := read(t, "../.github/workflows/release.yml")
	if !strings.Contains(release, "uses: ./.github/workflows/ci.yml") || !strings.Contains(release, "release_gates: true") ||
		!strings.Contains(release, "release_gates_only: true") {
		t.Fatal("release.yml must call ci.yml with release_gates: true and release_gates_only: true")
	}

	const betaInput = "beta_installers: ${{ github.ref_type == 'tag' && startsWith(github.ref_name, 'v0.7.') }}"
	if !strings.Contains(release, betaInput) || !strings.Contains(ci, "beta_installers:\n        type: boolean\n        default: false") {
		t.Fatal("only v0.7 release tags may select the beta installer gates")
	}
	if _, ok := manual["beta_installers"]; ok {
		t.Fatal("manual qualification must retain its capacity checks")
	}
	var all struct {
		Jobs map[string]struct {
			If string `yaml:"if"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ci), &all); err != nil {
		t.Fatal(err)
	}
	gates := map[string]bool{"captured-soak": true, "spine-burst": true}
	for id, job := range all.Jobs {
		skips := strings.Contains(job.If, "!inputs.release_gates_only")
		if id == windowsAgentOnlyJob {
			if job.If != "${{ !inputs.release_gates_only }}" {
				t.Errorf("the Windows agent proofs must run in ordinary and in Windows-only runs, got %s", job.If)
			}
			continue
		}
		if !strings.Contains(job.If, windowsOnly) {
			t.Errorf("ci.yml job %s must carry %s in its if:, or a Windows-only run starts it", id, windowsOnly)
		}
		switch {
		case id == "helm" || id == "compose-e2e":
			if job.If != "${{ (!inputs.release_gates_only || inputs.beta_installers) && !inputs.windows_agent_only }}" {
				t.Errorf("installer or Compose lane %s must run on beta tags and ordinary CI, got %s", id, job.If)
			}
		case gates[id] && strings.Contains(job.If, "release_gates_only"):
			t.Errorf("load gate %s must not read release_gates_only: it runs in the gates-only call", id)
		case !gates[id] && !skips:
			t.Errorf("ci.yml job %s must carry !inputs.release_gates_only in its if:, or the release re-runs it", id)
		}
	}
}

// TestReleasePublishesADraftLast pins the draft-first release page: one early
// job creates the GitHub release as a draft, publishers only upload to it, and
// one last job, needing every other job, makes it public. A failed publisher
// then leaves a draft, never a public release with partial assets.
func TestReleasePublishesADraftLast(t *testing.T) {
	raw := read(t, "../.github/workflows/release.yml")
	var wf struct {
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress bool   `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Jobs map[string]struct {
			If    string   `yaml:"if"`
			Needs []string `yaml:"needs"`
			Env   map[string]string
			Steps []struct {
				ID   string         `yaml:"id"`
				Uses string         `yaml:"uses"`
				Run  string         `yaml:"run"`
				With map[string]any `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wf.Concurrency.Group, "github.ref") || wf.Concurrency.CancelInProgress {
		t.Errorf("release.yml needs a per-ref concurrency group without cancel-in-progress, got %+v", wf.Concurrency)
	}
	publish, ok := wf.Jobs["publish-release"]
	if !ok {
		t.Fatal("release.yml must end with a publish-release job")
	}
	if publish.If != "${{ github.ref_type == 'tag' }}" {
		t.Errorf("publish-release must run only for a tag, got %q", publish.If)
	}
	for id, job := range wf.Jobs {
		if id != "publish-release" && !slices.Contains(publish.Needs, id) {
			t.Errorf("publish-release must need %s, or a failure there would still publish the release", id)
		}
		for _, step := range job.Steps {
			if strings.Contains(step.Run, "gh release create") && id != "draft-release" {
				t.Errorf("job %s creates a release; only draft-release may, and only as a draft", id)
			}
			if strings.Contains(step.Run, "gh release create") && !strings.Contains(step.Run, "--draft") {
				t.Errorf("job %s must create the release as a draft", id)
			}
			if strings.Contains(step.Run, "draft=false") && id != "publish-release" {
				t.Errorf("job %s publishes the release; only publish-release may", id)
			}
		}
	}
	if _, ok := wf.Jobs["draft-release"]; !ok {
		t.Fatal("release.yml must create the draft release in a draft-release job")
	}
	if !slices.Equal(wf.Jobs["release-evidence"].Needs, []string{"draft-release"}) {
		t.Errorf("release-evidence must need only draft-release so it runs beside the load gates, got %v", wf.Jobs["release-evidence"].Needs)
	}
	// Images are pushed by digest, signed, and only then tagged; no job holds
	// the Docker Hub token at job level.
	if len(wf.Jobs["image"].Env) != 0 {
		t.Errorf("image must not set job-level env (secrets belong to the steps that use them): %v", wf.Jobs["image"].Env)
	}
	for _, id := range []string{"image", "hsm-signer-image", "agent-pkcs11-image"} {
		sign, tag := -1, -1
		for i, step := range wf.Jobs[id].Steps {
			// tools/dodcensus pins the build step of image and hsm-signer-image
			// (outputs and tags), so those two push only a per-commit candidate
			// tag; agent-pkcs11-image is free to push by digest alone.
			if strings.HasPrefix(step.Uses, "docker/build-push-action@") && step.With["push"] == true {
				if id == "agent-pkcs11-image" {
					if _, ok := step.With["tags"]; ok || !strings.Contains(fmt.Sprint(step.With["outputs"]), "push-by-digest=true") {
						t.Errorf("job %s must push by digest only, with no tags", id)
					}
				} else if !strings.Contains(fmt.Sprint(step.With["tags"]), "steps.") {
					t.Errorf("job %s must take its build tags from a step that computes only the candidate tag", id)
				}
			}
			if sign < 0 && strings.Contains(step.Run, "cosign sign") {
				sign = i
			}
			if strings.Contains(step.Run, "imagetools create") {
				tag = i
			}
		}
		if sign < 0 || tag < 0 || tag < sign {
			t.Errorf("job %s must add its tags (imagetools create) after cosign sign (sign=%d tag=%d)", id, sign, tag)
		}
	}
}

// workflowJobNames returns the set of job `name:` values declared in a workflow file
// that have a fixed (non-matrix-templated) name. A name containing `${{` is a
// build-matrix template (e.g. CodeQL's `analyze (${{ matrix.language }})`) whose
// real check name is only known at runtime; those are excluded from the required
// set by design, so this helper skips them.
func workflowJobNames(t *testing.T, rel string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	out := map[string]bool{}
	for _, m := range jobNameRe.FindAllStringSubmatch(string(b), -1) {
		name := strings.Trim(m[1], `"'`)
		if strings.Contains(name, "${{") {
			continue // matrix-templated name; not pinned by literal
		}
		out[name] = true
	}
	return out
}

// branchProtectionExemptCIJobs names fixed CI/security jobs that intentionally do
// not block pull-request merges. Every exemption needs a reason so a new job cannot
// silently become "runs but does not protect main" by omission.
var branchProtectionExemptCIJobs = map[string]string{
	"core from source / build":                              "a part of the required check core from source (without ee/), which fails unless every part passed",
	"core from source / vet and performance":                "a part of the required check core from source (without ee/), which fails unless every part passed",
	"core from source / console":                            "a part of the required check core from source (without ee/), which fails unless every part passed",
	"captured soak / leak gate":                             "scheduled/manual-only endurance verifier; it publishes captured soak trend evidence outside the PR path and cannot be required on pull_request",
	"spine burst / replay-outbox gate":                      "scheduled/manual-only event-spine capacity verifier; it boots embedded datastores, publishes replay/outbox trend evidence, and cannot be required on pull_request",
	"performance qualification / strict live":               "independent dev-push/scheduled/manual speed qualification; v0.8 latency/throughput misses are not release blockers; correctness/resource gates remain in CI",
	"performance qualification / strict smoke and capacity": "independent dev-push/scheduled/manual strict speed and capacity evidence; mandatory smoke correctness/resource checks remain in CI",
	"web storybook (workbench build)":                       "advisory component-workbench build (S-C8): it verifies the stories compile against real tokens, and stays non-blocking while story coverage matures so a workbench regression cannot hold product merges",
	"definition of done / arm64 proof profile":              "runs the managed-key proof on a native arm64 runner; it joins the required set once it has run green there, which is the repository owner's branch-protection decision",
	"license states on the release archive and package":     "new job on every push; it joins the required set once it has run green there, which is the repository owner's branch-protection decision",
	"ClusterFuzzLite / coverage (nightly)":                  "scheduled/manual-only coverage recorder (CI-L32): it stores the coverage report that lets each push's code-change fuzzing pick the affected targets; it runs no gate of its own and cannot run on pull_request",
}

// branchProtectionUmbrellaLanes names CI jobs, by job id, that block merge through
// a required umbrella check instead of being required one by one: the old single
// build / test / lint job split into parallel lanes (owner decision 2026-11-02).
// TestBranchProtectionMatchesCIJobs checks that each umbrella is required, needs
// the lane, always runs (a skipped required check would read as passing) and
// fails unless every lane succeeded, so a lane cannot drop out of the gate.
var branchProtectionUmbrellaLanes = map[string]string{
	"go-test-packages":            ciUmbrellaCheck,
	"go-test-server-build":        ciUmbrellaCheck,
	"go-test-server":              ciUmbrellaCheck,
	"go-test-extra":               ciUmbrellaCheck,
	"go-test-fairness":            ciUmbrellaCheck,
	"build-lint":                  ciUmbrellaCheck,
	"source-lint":                 ciUmbrellaCheck,
	"sdk-terraform":               ciUmbrellaCheck,
	"perf-gates":                  ciUmbrellaCheck,
	"core-integration-succession": ciUmbrellaCheck,
	"core-integration-wire":       ciUmbrellaCheck,
	"a239-x86-labs":               ciUmbrellaCheck,
	"a239-x86-hana":               ciUmbrellaCheck,
	"a240-windows-accounts":       ciUmbrellaCheck,
	"a268-windows-native":         ciUmbrellaCheck,
	"a267-windows-dependents":     ciUmbrellaCheck,
	"p9-ksp-windows-build":        ciUmbrellaCheck,
	"p9-windows-signtool":         ciUmbrellaCheck,
	"x5-session-observer":         ciUmbrellaCheck,
	"a266-scale-smoke":            ciUmbrellaCheck,
	"a267-large-manifest":         ciUmbrellaCheck,
	"a271-device-labs":            ciUmbrellaCheck,
	"dod-census":                  dodUmbrellaCheck,
	"dod-selftests":               dodUmbrellaCheck,
	"fuzz-shards":                 fuzzUmbrellaCheck,
	"clusterfuzzlite-build":       "ClusterFuzzLite / OSS-Fuzz (address)",
}

// TestBranchProtectionMatchesCIJobs is the TEST-006 reality-test for the codified
// branch protection: .github/branch-protection.json exists, sets the safety flags
// the policy promises (enforce-admins, code-owner reviews, linear history, no
// force-push/delete, strict + ≥1 review), and — critically — every required status
// check it lists corresponds to a REAL CI/security job name. This binds the required
// set to the workflows so a renamed or removed job cannot silently fall out of the
// "blocks merge" gate (turning a real check into theater), and a typo in the list
// cannot pin a check that never runs (which GitHub would treat as forever-pending).
// It also checks the other direction: every fixed-name CI/security job must either
// be required or have an explicit exemption with a reason.
func TestBranchProtectionMatchesCIJobs(t *testing.T) {
	raw, err := os.ReadFile(filepath.FromSlash("../.github/branch-protection.json"))
	if err != nil {
		t.Fatalf("a codified branch-protection policy must exist at .github/branch-protection.json (TEST-006): %v", err)
	}
	var bp branchProtection
	if err := json.Unmarshal(raw, &bp); err != nil {
		t.Fatalf(".github/branch-protection.json is not valid JSON: %v", err)
	}

	// (1) The safety flags the policy doc promises must actually be set.
	if !bp.EnforceAdmins {
		t.Error("branch-protection.json must set enforce_admins (maintainers are bound by the gate too)")
	}
	// Review requirements are conditional on there being someone to review.
	//
	// trstctl has one maintainer, and GitHub does not let an author approve their
	// own pull request, so requiring an approving review made main unmergeable by
	// the only person who can merge to it. The original policy also named a
	// @ctlplne/security TEAM that does not exist, so require_code_owner_reviews
	// could not have resolved even with a second person.
	//
	// This guard therefore does not demand reviews unconditionally — a requirement
	// nobody can satisfy is not a control, it is a gate that gets routed around.
	// It demands that ONE of the two coherent states holds, so the file can never
	// drift into "reviews disabled and nothing replacing them":
	//
	//   (a) reviews are required, with a code-owner review and >= 1 approval; or
	//   (b) reviews are explicitly null AND the compensating controls are real —
	//       enforce_admins binds the owner to every required check, and the
	//       required-context set is non-empty, so CI is the review.
	//
	// Restore (a) the day a second maintainer exists.
	if bp.RequiredPullRequestReviews == nil {
		if !bp.EnforceAdmins {
			t.Error("branch-protection.json waives pull-request reviews but does not set enforce_admins; " +
				"with neither, nothing binds the maintainer to the gate at all")
		}
		if len(bp.RequiredStatusChecks.Contexts) == 0 {
			t.Error("branch-protection.json waives pull-request reviews but requires no status checks; " +
				"CI is the compensating control for a single maintainer, so it cannot also be empty")
		}
	} else {
		if !bp.RequiredPullRequestReviews.RequireCodeOwnerReviews {
			t.Error("branch-protection.json requires reviews but not code-owner reviews (so the root of trust gets a security review)")
		}
		if bp.RequiredPullRequestReviews.RequiredApprovingReviewCount < 1 {
			t.Error("branch-protection.json requires reviews but sets no approving-review count")
		}
	}
	if !bp.RequiredLinearHistory {
		t.Error("branch-protection.json must require linear history")
	}
	if bp.AllowForcePushes {
		t.Error("branch-protection.json must NOT allow force-pushes (history cannot be rewritten under protection)")
	}
	if bp.AllowDeletions {
		t.Error("branch-protection.json must NOT allow branch deletion")
	}
	if !bp.RequiredStatusChecks.Strict {
		t.Error("branch-protection.json should require branches to be up to date (strict)")
	}
	if len(bp.RequiredStatusChecks.Contexts) == 0 {
		t.Fatal("branch-protection.json lists no required status checks")
	}

	// (2) Every required check must be a real, fixed-name CI/security job, and
	// every fixed-name CI/security job must either be required or explicitly
	// exempted with a reason.
	known := map[string]string{}
	for _, wf := range []string{"../.github/workflows/ci.yml", "../.github/workflows/security.yml", "../.github/workflows/performance.yml"} {
		for name := range workflowJobNames(t, wf) {
			known[name] = wf
		}
	}
	seenRequired := map[string]bool{}
	for _, ctx := range bp.RequiredStatusChecks.Contexts {
		seenRequired[ctx] = true
		if known[ctx] == "" {
			t.Errorf("required check %q in branch-protection.json matches no CI/security job name — a renamed/removed job, or a typo, would make the gate ineffective (TEST-006)", ctx)
		}
	}
	// Lanes that block merge through a required umbrella check, verified here.
	ci := readCIWorkflow(t)
	umbrellaGated := map[string]bool{}
	for id, umbrellaName := range branchProtectionUmbrellaLanes {
		lane, ok := ci.Jobs[id]
		if !ok {
			t.Errorf("umbrella lane %q is not a ci.yml job", id)
			continue
		}
		_, umbrella, ok := ciJobByName(ci, umbrellaName)
		switch {
		case !ok:
			t.Errorf("lane %q names umbrella %q, which is not a ci.yml job", id, umbrellaName)
		case !seenRequired[umbrellaName]:
			t.Errorf("umbrella %q of lane %q must be required in branch-protection.json", umbrellaName, id)
		case !ciRunsAlways(umbrella.If):
			t.Errorf("umbrella %q must run with if: always(), or a failed lane would skip it and read as passing", umbrellaName)
		case !slices.Contains(umbrella.Needs, id):
			t.Errorf("umbrella %q must need lane %q", umbrellaName, id)
		case !ciUmbrellaGate(umbrella):
			t.Errorf("umbrella %q must have a step that always runs and fails unless every needed lane succeeded", umbrellaName)
		default:
			umbrellaGated[lane.Name] = true
		}
	}
	for name, wf := range known {
		if seenRequired[name] || umbrellaGated[name] {
			continue
		}
		if reason := strings.TrimSpace(branchProtectionExemptCIJobs[name]); reason != "" {
			continue
		}
		t.Errorf("CI/security job %q from %s is neither required in branch-protection.json nor explicitly exempted — a real gate would run without blocking merge (TEST-004)", name, wf)
	}
	for name, reason := range branchProtectionExemptCIJobs {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("branch-protection exemption for %q must include a reason", name)
		}
		if known[name] == "" {
			t.Errorf("branch-protection exemption %q matches no fixed CI/security job name", name)
		}
	}

	docBody := read(t, "branch-protection.md")
	for _, ctx := range bp.RequiredStatusChecks.Contexts {
		if !strings.Contains(docBody, "`"+ctx+"`") {
			t.Errorf("branch-protection.md must document required check %q so the human policy stays in sync with branch-protection.json", ctx)
		}
	}

	// (3) The headline CI gate (build/test/lint, which runs make test + the
	// architecture linter), chaos, fuzz, and FIPS gates MUST be required — they
	// are the floor the audit rests on for normal regression, resilience
	// regression, parser hardening, and FIPS-capable builds.
	requiredGates := map[string]string{
		"build / test / lint":                 "make test + trstctllint must block merge",
		"definition of done / wiring census":  "compiled + assembled + non-sentinel served capabilities must block merge (DOD-GATE-001)",
		"chaos (fault injection)":             "make chaos must block merge (RESIL-003)",
		"fuzz (smoke per-PR, deeper nightly)": "fuzz smoke/nightly parser safety net must block merge (FUZZ-003)",
		"fips-capable build (GOFIPS140)":      "FIPS-capable build must block merge (PKIGOV-007)",
		"web e2e (three-browser live routes)": "the supported-browser route matrix must block merge (S-C4)",
	}
	for gate, why := range requiredGates {
		if !seenRequired[gate] {
			t.Errorf("branch-protection.json must require the %q check (%s)", gate, why)
		}
	}
}

// TestChaosGateExecutesFaultMatrix is the RESIL-003 reality test: the required
// GitHub Actions check must literally run `make chaos`, the make target must run
// the chaos-tagged tests, and the committed fault matrix must still name the fault
// directions the audit required. That means deleting a chaos scenario or removing
// the CI step fails locally, before branch protection becomes theater.
func TestChaosGateExecutesFaultMatrix(t *testing.T) {
	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{"name: chaos (fault injection)", "run: make chaos"} {
		if !strings.Contains(ci, want) {
			t.Fatalf("ci.yml must contain %q for the RESIL-003 chaos gate", want)
		}
	}

	makefile := read(t, "../Makefile")
	for _, want := range []string{"chaos:", "-tags=chaos", "-run '^TestChaos'", "./internal/orchestrator/...", "./internal/signing/..."} {
		if !strings.Contains(makefile, want) {
			t.Fatalf("Makefile chaos target must contain %q (RESIL-003)", want)
		}
	}

	matrix := read(t, "../internal/orchestrator/chaos_test.go") + "\n" + read(t, "../internal/signing/chaos_test.go")
	for _, want := range []string{
		"signer-sigkill-mid-issue",
		"nats-restart-partition",
		"postgres-failover-mid-transaction",
		"disk-full-store",
		"restore-interruption",
		"memory-pressure",
	} {
		if !strings.Contains(matrix, want) {
			t.Fatalf("chaos fault matrix no longer names %q (RESIL-003)", want)
		}
	}
}

// TestScheduledAndReleaseGatePromotionsAreRequired is the OPS-CI-101..107
// acceptance: core decommission integration and conformance remain in the
// required build/test/lint job (OPS-CI-103/104), reproducible-check gates
// every PR as its own required job (OPS-CI-102). Strict speed qualification
// runs independently in performance.yml; resource/correctness load gates remain. The other
// load-sensitive verifiers are covered by TestReleaseRunsTheLoadSensitiveGates.
func TestScheduledAndReleaseGatePromotionsAreRequired(t *testing.T) {
	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{
		"go test -tags integration ./internal/decommission/intwire/... -count=1 -timeout=10m",
		"go test -tags integration ./internal/decommission/conformance/... -count=1 -timeout=12m",
		"name: reproducible build (byte-identical rebuild)",
		"run: make reproducible-check",
	} {
		if !strings.Contains(ci, want) {
			t.Fatalf("ci.yml must contain %q (OPS-CI-101..107 gate promotion)", want)
		}
	}
	policy := read(t, "../.github/branch-protection.json")
	for _, want := range []string{
		`"reproducible build (byte-identical rebuild)"`,
	} {
		if !strings.Contains(policy, want) {
			t.Fatalf("branch-protection.json must require %s (OPS-CI-101..107)", want)
		}
	}
}

func TestSPIREContainerE2EGateIsRequired(t *testing.T) {
	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{
		"name: spire container e2e",
		"TRSTCTL_RUN_SPIRE_E2E: \"1\"",
		"go test -tags e2e -count=1 -v ./test/e2e/spire/...",
	} {
		if !strings.Contains(ci, want) {
			t.Fatalf("ci.yml must contain %q so ENGHEALTH-001 cannot regress to a documented-but-unrun SPIRE container proof", want)
		}
	}

	requiredPolicy := read(t, "../.github/branch-protection.json")
	if !strings.Contains(requiredPolicy, `"spire container e2e"`) {
		t.Fatal("branch-protection.json must require the spire container e2e check (ENGHEALTH-001)")
	}
	if !strings.Contains(read(t, "branch-protection.md"), "`spire container e2e`") {
		t.Fatal("branch-protection.md must document the spire container e2e required check (ENGHEALTH-001)")
	}
}

// TestPQCDodproofGateIsRequired locks A0.3f: the PQC census proofs (pure
// ML-DSA-65 EST enrollment with stock OpenSSL, the two-entry hybrid SVID
// response, and the CBOM→migration TLS rollout) run in CI on every push and
// stay in the required-check set, so "PQC issuance is proven" can never
// regress to a locally-invoked build tag nobody runs.
func TestPQCDodproofGateIsRequired(t *testing.T) {
	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{
		"name: pqc e2e (dodproof)",
		"pqc_end_to_end.pure_mldsa_leaf_stock_clients",
		"pqc_end_to_end.multikey_spiffe_hybrid_svid",
		"pqc_end_to_end.automated_rollout_tls_findings",
		`DOD_CAPABILITY="${capability_id}"`,
		"ML-DSA-65",
	} {
		if !strings.Contains(ci, want) {
			t.Fatalf("ci.yml must contain %q so the PQC census proofs cannot regress to a documented-but-unrun claim (A0.3f)", want)
		}
	}
	if strings.Contains(ci, "go test -tags trstctl_dodproof") {
		t.Fatal("ci.yml bypasses the parent DoD gate and runs a proof test without its signed expectation envelope")
	}

	requiredPolicy := read(t, "../.github/branch-protection.json")
	if !strings.Contains(requiredPolicy, `"pqc e2e (dodproof)"`) {
		t.Fatal("branch-protection.json must require the pqc e2e (dodproof) check (A0.3f)")
	}
	if !strings.Contains(read(t, "branch-protection.md"), "`pqc e2e (dodproof)`") {
		t.Fatal("branch-protection.md must document the pqc e2e (dodproof) required check (A0.3f)")
	}
}

// TestBranchProtectionDocExistsAndLinked keeps the human-readable policy present and
// discoverable: docs/branch-protection.md exists, documents the codified gate, and
// is linked from the supply-chain page so a reviewer finds it.
func TestBranchProtectionDocExistsAndLinked(t *testing.T) {
	body := read(t, "branch-protection.md")
	low := strings.ToLower(body)
	for _, want := range []string{"required status checks", "enforce_admins", "codeowners", "branch-protection.json", "code-owner"} {
		if !strings.Contains(low, strings.ToLower(want)) {
			t.Errorf("branch-protection.md should document %q", want)
		}
	}
	// It cites the TEST-006 finding so the doc is traceable to why it exists.
	if !strings.Contains(body, "TEST-006") {
		t.Error("branch-protection.md should cite TEST-006 (the finding it closes)")
	}
	// Discoverable from supply-chain.md (the related process page).
	if !strings.Contains(read(t, "supply-chain.md"), "branch-protection.md") {
		t.Error("supply-chain.md should link to the branch-protection policy so it is discoverable")
	}
}

func TestReleaseRequiresRequiredCheckPreflight(t *testing.T) {
	release := read(t, "../.github/workflows/release.yml")
	for _, want := range []string{
		"required-checks:",
		"name: required checks / live CI preflight",
		"checks: read",
		"statuses: read",
		"TRSTCTL_REQUIRED_CHECKS_PROFILE: release",
		"TRSTCTL_REQUIRED_CHECKS_ATTEMPTS",
		"run: scripts/ci/verify-required-checks.sh",
	} {
		if !strings.Contains(release, want) {
			t.Errorf("release.yml must contain %q so TEST-003 release publishing checks the full required CI/security surface", want)
		}
	}

	preflight := strings.SplitN(release, "\n  required-checks:\n", 2)
	if len(preflight) != 2 || !strings.Contains(strings.SplitN(preflight[1], "\n  release-evidence:", 2)[0], "actions: read") {
		t.Error("release preflight must read the push runs associated with the exact commit")
	}

	for _, job := range []string{"image:", "agent-windows:", "helm-chart:"} {
		start := strings.Index(release, "\n  "+job)
		if start < 0 {
			t.Fatalf("release.yml is missing publishing job %s", job)
		}
		body := release[start+1:]
		if next := regexp.MustCompile(`(?m)^  [A-Za-z0-9_-]+:`).FindAllStringIndex(body, 2); len(next) == 2 {
			body = body[:next[1][0]]
		}
		if !strings.Contains(body, "needs: [test, required-checks, release-evidence]") {
			t.Errorf("publishing job %s must need release-local tests, required-checks preflight, and chaos release evidence (TEST-003/RUNOPS-007)", job)
		}
	}

	ci := read(t, "../.github/workflows/ci.yml")
	if !strings.Contains(ci, "bash scripts/ci/verify-required-checks_selftest.sh") {
		t.Error("ci.yml must self-test the required-check verifier so the release preflight cannot silently weaken")
	}
}

func TestRequiredClusterFuzzContextMatchesRunName(t *testing.T) {
	ci := read(t, "../.github/workflows/ci.yml")
	start := strings.Index(ci, "\n  clusterfuzzlite:\n")
	if start < 0 {
		t.Fatal("CI must define the required ClusterFuzzLite job")
	}
	body := ci[start+1:]
	if next := regexp.MustCompile(`(?m)^  [A-Za-z0-9_-]+:`).FindAllStringIndex(body, 2); len(next) == 2 {
		body = body[:next[1][0]]
	}
	if !strings.Contains(body, "name: ClusterFuzzLite / OSS-Fuzz (address)") {
		t.Fatal("ClusterFuzzLite must retain its required check name")
	}
	if strings.Contains(body, "matrix:") {
		t.Fatal("a matrix adds a suffix to the required ClusterFuzzLite check name")
	}
	if !strings.Contains(body, "sanitizer: address") {
		t.Fatal("ClusterFuzzLite must still run the address sanitizer")
	}
}

func TestValidatedTransferUsesThePostValidationTreeOnEveryEvent(t *testing.T) {
	ci := readCIWorkflow(t)
	build := ci.Jobs["clusterfuzzlite-build"]
	if build.Outputs["artifact-id"] != "${{ steps.checked-transfer.outputs.artifact-id }}" {
		t.Error("the transfer receipt must always come from the checked tree, even when the history upload returned an ID")
	}
	var validated, fingerprinted, packed, uploaded bool
	for _, step := range build.Steps {
		switch step.ID {
		case "cflite-build":
			validated = step.If == "" && step.With["upload-build"] == "${{ github.event_name != 'pull_request' }}"
		case "checked-tree":
			fingerprinted = validated && step.If == "" && strings.Contains(step.Run, "tar -C build-out ")
		case "checked-pack":
			packed = fingerprinted && step.If == "" && strings.Contains(step.Run, `tar -C build-out -cf "$RUNNER_TEMP/checked-address.tar" .`)
		case "checked-transfer":
			uploaded = packed && step.If == "" && strings.HasPrefix(step.Uses, "actions/upload-artifact@") &&
				step.With["name"] == "checked-address-${{ github.run_id }}-${{ github.run_attempt }}" &&
				step.With["path"] == "${{ runner.temp }}/checked-address.tar" && step.With["if-no-files-found"] == "error"
		}
	}
	if !uploaded {
		t.Fatal("after validation, fingerprint and transfer the same directory on every event under a run-specific name")
	}
	for _, step := range ci.Jobs["clusterfuzzlite"].Steps {
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") &&
			step.With["artifact-ids"] == "${{ needs.clusterfuzzlite-build.outputs.artifact-id }}" {
			return
		}
	}
	t.Fatal("the consumer must use the checked transfer's immutable artifact ID")
}

func TestAddressExecutionChecksTheValidatedArtifactBeforeRunning(t *testing.T) {
	ci := readCIWorkflow(t)
	build := ci.Jobs["clusterfuzzlite-build"]
	run := ci.Jobs["clusterfuzzlite"]
	var validated, restored string
	for _, step := range build.Steps {
		if step.Name == "Fingerprint the validated test binaries" {
			validated = step.Run
		}
	}
	verified := false
	for _, step := range run.Steps {
		switch step.Name {
		case "Fingerprint the restored test binaries":
			restored = step.Run
		case "Require the complete validated file set before execution":
			verified = restored != "" && restored == validated &&
				step.Env["VALIDATED"] == "${{ needs.clusterfuzzlite-build.outputs.tree-sha256 }}" &&
				step.Env["RESTORED"] == "${{ steps.restored-tree.outputs.sha256 }}" &&
				strings.TrimSpace(step.Run) == `test "$RESTORED" = "$VALIDATED"`
		}
		if strings.HasPrefix(step.Uses, "google/clusterfuzzlite/actions/run_fuzzers@") {
			if !verified {
				t.Fatal("the address runner must compare the restored binaries with the successful native build before executing them")
			}
			return
		}
	}
	t.Fatal("the required address check must execute the upstream test action")
}

func TestReleasePublishesChaosEvidence(t *testing.T) {
	release := read(t, "../.github/workflows/release.yml")
	for _, want := range []string{
		"release-evidence:",
		"name: release evidence / chaos",
		"needs: [draft-release]",
		"command=make vuln",
		"command=bash scripts/ci/npm-audit-dependency-surfaces.sh",
		"command=make chaos",
		"make chaos 2>&1 | tee -a \"$evidence\"",
		"name: release-chaos-evidence",
		"path: dist/release-evidence/trstctl-chaos-evidence.txt",
		"name: release-npm-audit-evidence",
		"path: dist/release-evidence/npm-audit-dependency-surfaces.json",
		"if-no-files-found: error",
		"gh release upload \"$GITHUB_REF_NAME\" dist/release-evidence/trstctl-chaos-evidence.txt --clobber",
		"gh release upload \"$GITHUB_REF_NAME\" dist/release-evidence/npm-audit-dependency-surfaces.json --clobber",
	} {
		if !strings.Contains(release, want) {
			t.Errorf("release.yml must contain %q so RUNOPS-007 chaos output is published with each GA candidate", want)
		}
	}

	for _, job := range []string{"image:", "agent-windows:", "helm-chart:"} {
		start := strings.Index(release, "\n  "+job)
		if start < 0 {
			t.Fatalf("release.yml is missing publishing job %s", job)
		}
		body := release[start+1:]
		if next := regexp.MustCompile(`(?m)^  [A-Za-z0-9_-]+:`).FindAllStringIndex(body, 2); len(next) == 2 {
			body = body[:next[1][0]]
		}
		if !strings.Contains(body, "needs: [test, required-checks, release-evidence]") {
			t.Errorf("publishing job %s must wait for release-local chaos evidence before emitting GA candidate artifacts (RUNOPS-007)", job)
		}
	}

	doc := read(t, "branch-protection.md")
	for _, want := range []string{
		"`release-evidence` runs `make chaos`",
		"`release-chaos-evidence`",
		"`trstctl-chaos-evidence.txt`",
		"`npm-audit-dependency-surfaces.json`",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("branch-protection.md must document %q for RUNOPS-007 release evidence", want)
		}
	}
}

func TestLiveBranchProtectionAuditIsManual(t *testing.T) {
	for _, file := range []string{"ci.yml", "release.yml"} {
		workflow := read(t, "../.github/workflows/"+file)
		for _, forbidden := range []string{
			"branch-protection-drift:",
			"branch protection / live policy drift",
			"TRSTCTL_BRANCH_PROTECTION_READ_TOKEN",
			"scripts/ci/verify-branch-protection.sh",
			"branch-protection-live-drift-receipt",
			"/branches/main/protection",
		} {
			if strings.Contains(workflow, forbidden) {
				t.Errorf("%s must leave live branch protection to the manual audit, found %q", file, forbidden)
			}
		}
	}
	ci := read(t, "../.github/workflows/ci.yml")
	if !strings.Contains(ci, "bash scripts/ci/verify-branch-protection_selftest.sh") {
		t.Error("keep testing the manual verifier offline with fixture policies")
	}
	body := read(t, "branch-protection.md")
	for _, want := range []string{
		"TRSTCTL_BRANCH_PROTECTION_REPO",
		"TRSTCTL_BRANCH_PROTECTION_RECEIPT",
		"scripts/ci/verify-branch-protection.sh",
		"scripts/ci/verify-required-checks.sh",
		"TEST-001",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("branch-protection.md must explain the manual audit and release checks, missing %q", want)
		}
	}
}

// The same commit must have both security checks before the main merge and on publication.
func TestSecurityScansOnReleaseBranches(t *testing.T) {
	var workflow struct {
		On struct {
			Push struct {
				Branches []string `yaml:"branches"`
			} `yaml:"push"`
		} `yaml:"on"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "../.github/workflows/security.yml")), &workflow); err != nil {
		t.Fatal(err)
	}
	for _, branch := range []string{"main", "dev"} {
		if !slices.Contains(workflow.On.Push.Branches, branch) {
			t.Errorf("security scans must run on pushes to %s", branch)
		}
	}
}
