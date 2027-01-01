// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/perf"
)

func TestPerformanceSLOMatrixHasExecutableEvidence(t *testing.T) {
	doc := read(t, "performance.md")
	artifact := readPerfArtifact(t)
	results := map[string]perf.Result{}
	for _, result := range artifact.Results {
		results[result.HotPath] = result
		if !result.Met {
			t.Errorf("perf artifact marks %s as not met: %+v", result.HotPath, result)
		}
	}
	if !artifact.Summary.OK {
		t.Fatalf("perf artifact summary is not ok: %+v", artifact.Summary)
	}
	for _, slo := range perf.HotPaths() {
		for _, want := range []string{slo.ID, slo.HotPath, slo.Benchmark, slo.Owner, slo.CapacityRef} {
			if !strings.Contains(doc, want) {
				t.Errorf("performance.md missing %q for %s", want, slo.ID)
			}
		}
		result, ok := results[slo.HotPath]
		if !ok {
			t.Errorf("perf artifact missing hot path %s", slo.HotPath)
			continue
		}
		if result.SLOID != slo.ID {
			t.Errorf("%s artifact SLO id = %s, want %s", slo.HotPath, result.SLOID, slo.ID)
		}
		if result.Benchmark != slo.Benchmark {
			t.Errorf("%s artifact benchmark = %s, want %s", slo.HotPath, result.Benchmark, slo.Benchmark)
		}
		if result.P50MS > slo.P50MS || result.P95MS > slo.P95MS || result.P99MS > slo.P99MS {
			t.Errorf("%s latency p50/p95/p99 = %.3f/%.3f/%.3f exceeds %.3f/%.3f/%.3f",
				slo.HotPath, result.P50MS, result.P95MS, result.P99MS, slo.P50MS, slo.P95MS, slo.P99MS)
		}
		if result.ThroughputPerSecond < slo.MinThroughputPerSecond {
			t.Errorf("%s throughput = %.2f, want >= %.2f", slo.HotPath, result.ThroughputPerSecond, slo.MinThroughputPerSecond)
		}
	}
}

func TestPerformanceCapacityModelIsTiedToPerfArtifact(t *testing.T) {
	doc := read(t, "performance-capacity.md")
	for _, want := range []string{perf.MeasurementArtifact, perf.LiveMeasurementArtifact, perf.CapacityMeasurementArtifact, perf.SpineBurstArtifact, "scripts/perf/run-capacity-calibration.sh", "scripts/perf/run-spine-burst.sh"} {
		if !strings.Contains(doc, want) {
			t.Fatalf("performance-capacity.md must cite %s", want)
		}
	}
	artifact := readPerfArtifact(t)
	artifactTiers := map[string]bool{}
	for _, tier := range artifact.CapacityTiers {
		artifactTiers[tier] = true
	}
	capacityArtifact := readCapacityMeasurementArtifact(t)
	if capacityArtifact.MeasurementArtifact != perf.CapacityMeasurementArtifact {
		t.Fatalf("capacity artifact names %q, want %q", capacityArtifact.MeasurementArtifact, perf.CapacityMeasurementArtifact)
	}
	if !capacityArtifact.Summary.OK {
		t.Fatalf("capacity artifact summary is not ok: %+v", capacityArtifact.Summary)
	}
	if got := perf.DeriveCapacityTiers(capacityArtifact); !reflect.DeepEqual(got, capacityArtifact.DerivedCapacityTiers) {
		t.Fatalf("capacity artifact derived tiers no longer match perf.DeriveCapacityTiers:\n got=%+v\nwant=%+v", got, capacityArtifact.DerivedCapacityTiers)
	}
	requiredComponents := map[string]bool{"control_plane": false, "signer": false, "postgresql": false, "jetstream": false}
	for _, item := range capacityArtifact.ResourceMeasurement.ComponentResources {
		if _, ok := requiredComponents[item.Component]; ok {
			requiredComponents[item.Component] = item.Metrics != nil && item.Metrics.CPUCount > 0 && item.Metrics.OpenFDs > 0
		}
	}
	for component, seen := range requiredComponents {
		if !seen {
			t.Fatalf("capacity artifact missing component_resource_metrics for %s", component)
		}
		if !strings.Contains(doc, component) {
			t.Errorf("performance-capacity.md missing component counter contract for %s", component)
		}
	}
	capacityTiers := map[string]perf.CapacityTier{}
	for _, tier := range capacityArtifact.DerivedCapacityTiers {
		capacityTiers[tier.ID] = tier
	}
	for _, tier := range perf.CapacityTiers() {
		measured, ok := capacityTiers[tier.ID]
		if !ok {
			t.Fatalf("capacity artifact missing derived tier %s", tier.ID)
		}
		if !reflect.DeepEqual(tier, measured) {
			t.Fatalf("served tier %s no longer matches measured capacity artifact:\n got=%+v\nwant=%+v", tier.ID, tier, measured)
		}
		for _, want := range []string{
			tier.ID,
			tier.Name,
			formatInt(tier.ManagedCredentials),
			formatGiB(tier.PostgresGiB30Day) + " GiB",
			formatGiB(tier.JetStreamGiB30Day) + " GiB",
			formatUSD(tier.EstimatedMonthlyCostUSD),
			fmt.Sprintf("$%.4f", tier.EstimatedCostPerCredential),
		} {
			if !strings.Contains(doc, want) {
				t.Errorf("performance-capacity.md missing %q for %s", want, tier.ID)
			}
		}
		if !artifactTiers[tier.ID] {
			t.Errorf("perf artifact missing capacity tier %s", tier.ID)
		}
	}
	for _, measurement := range capacityArtifact.StorageMeasurements {
		if measurement.ID == "" || measurement.BytesPerUnit <= 0 || measurement.Samples <= 0 {
			t.Fatalf("capacity artifact has incomplete storage measurement: %+v", measurement)
		}
		if !strings.Contains(doc, measurement.ID) && !strings.Contains(doc, measurement.MeasurementSource) && !strings.Contains(doc, measurement.Unit) {
			t.Errorf("performance-capacity.md missing measured unit evidence for %s", measurement.ID)
		}
	}
}

func TestSpineBurstGateIsExecutableEvidence(t *testing.T) {
	perfDoc := read(t, "performance.md")
	capacityDoc := read(t, "performance-capacity.md")
	for _, want := range []string{
		"make spine-burst",
		"scripts/perf/run-spine-burst.sh --profile cap-small",
		"scripts/perf/soak.sh --in scripts/perf/artifacts/spine-burst-cap-small.json",
		perf.SpineBurstArtifact,
		"embedded PostgreSQL",
		"embedded JetStream",
		"SPINE_BURST_PROFILE=cap-medium",
		"SPINE_BURST_PROFILE=cap-large",
		"external-postgresql+external-jetstream",
		"projection lag",
		"outbox backlog",
		"DB-pool utilization",
		"input_evidence",
	} {
		if !strings.Contains(perfDoc, want) && !strings.Contains(capacityDoc, want) {
			t.Errorf("perf docs missing spine-burst evidence %q", want)
		}
	}
	mk := read(t, "../Makefile")
	for _, want := range []string{"spine-burst:", "SPINE_BURST_PROFILE", "scripts/perf/run-spine-burst.sh --profile \"$$profile\"", "scripts/perf/soak.sh --in"} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile missing spine-burst gate evidence %q", want)
		}
	}
	script := read(t, "../scripts/perf/run-spine-burst.sh")
	for _, want := range []string{"./scripts/perf/cmd/spineburst", "--outbox-items", "--slow-upstream-ms", "--timeout", "TRSTCTL_POSTGRES_DSN", "TRSTCTL_NATS_URL"} {
		if !strings.Contains(script, want) {
			t.Errorf("run-spine-burst.sh missing argument or command evidence %q", want)
		}
	}
	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{"spine burst / replay-outbox gate", "scripts/perf/run-spine-burst.sh --profile cap-small", "spine-burst-trend"} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci.yml missing spine-burst scheduled gate evidence %q", want)
		}
	}
	artifact := readSpineBurstArtifact(t)
	if !artifact.Summary.OK || artifact.MeasurementArtifact != perf.SpineBurstArtifact {
		t.Fatalf("spine burst artifact identity/summary = %q/%+v, want %q and ok", artifact.MeasurementArtifact, artifact.Summary, perf.SpineBurstArtifact)
	}
	if len(artifact.Samples) < 2 || artifact.Workload.EventEquivalent < 1000 || artifact.Workload.OutboxEquivalent < 250 {
		t.Fatalf("spine burst artifact too small: samples=%d workload=%+v", len(artifact.Samples), artifact.Workload)
	}
	report, err := perf.AnalyzeSoak(artifact.Profile, artifact.Samples, perf.DefaultSoakThresholds())
	if err != nil {
		t.Fatalf("analyze spine burst artifact: %v", err)
	}
	if !report.Summary.OK {
		t.Fatalf("spine burst artifact no longer passes soak thresholds: %+v", report.Summary)
	}
}

func TestPerfSmokeScriptAndCIArtifactGateAreCommitted(t *testing.T) {
	script, err := os.ReadFile("../scripts/perf/run-local.sh")
	if err != nil {
		t.Fatalf("read perf script: %v", err)
	}
	for _, want := range []string{"--profile", "--out", "smoke|live", "./scripts/perf/cmd/perfgate"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("scripts/perf/run-local.sh missing %q", want)
		}
	}
	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{"Perf smoke SLO gate", "scripts/perf/run-local.sh --profile smoke", "perf-smoke-slo"} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci.yml missing perf gate evidence %q", want)
		}
	}
	mk := read(t, "../Makefile")
	for _, want := range []string{"perf-capacity:", "scripts/perf/run-capacity-calibration.sh"} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile missing capacity calibration evidence %q", want)
		}
	}
	for _, want := range []string{"Perf capacity calibration gate", "scripts/perf/run-capacity-calibration.sh --out", "perf-capacity-calibration"} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci.yml missing capacity calibration evidence %q", want)
		}
	}
}

func TestMakeTestBoundsMainGraphAndSerializesRealPerformancePackages(t *testing.T) {
	mk := read(t, "../Makefile")
	for _, want := range []string{
		"LIVE_PERF_PACKAGES := ./internal/perf ",
		"LIVE_PERF_IMPORT_RE := $(MODULE)/(internal/perf|scripts/perf/cmd/",
		"LIVE_PERF_SLO_TEST := ^TestPerfLiveMutationHotPathsMeetSLOFromFreshStack$$",
		"PACKAGE_TEST_TIMEOUT := 60m",
		"parallelism=\"$$(scripts/ci/go-package-parallelism.sh)\"",
		"python3 scripts/ci/go-test-units.py --go '$(GO)' --parallelism $$parallelism --timeout $(PACKAGE_TEST_TIMEOUT) --coverpkg '$(GO_COVER_PACKAGES)' --coverprofile $(COVERPROFILE_MAIN).$(TEST_SHARD) $$units",
		"$(GO) test -race -count=1 -p=1 -timeout=$(PACKAGE_TEST_TIMEOUT) -skip '$(LIVE_PERF_SLO_TEST)' -covermode=atomic -coverpkg=$(GO_COVER_PACKAGES) -coverprofile=$(COVERPROFILE_LIVE_PERF) $(LIVE_PERF_PACKAGES)",
		"$(GO_BUILD) -o $(PERF_SIGNER_BIN) ./cmd/trstctl-signer",
		"TRSTCTL_PERF_SIGNER_BIN=$(PERF_SIGNER_BIN) TRSTCTL_PERF_INSTRUMENTED_TIMEOUT=4m $(GO) test -race",
		"TRSTCTL_PERF_REPORT_ONLY=1 TRSTCTL_PERF_SIGNER_BIN=$(PERF_SIGNER_BIN) $(GO) test -v -count=1 -p=1 -run '$(LIVE_PERF_SLO_TEST)' ./internal/perf",
		"profiles=\"$$profiles $(COVERPROFILE_SERVER_ROTATION_CURSOR) $(COVERPROFILE_LIVE_PERF)\"",
		"for f in $$profiles; do tail -n +2 \"$$f\"; done",
	} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile performance test topology missing %q", want)
		}
	}
	// The editions gate tests only the packages the trstctl_core tag changes
	// (owner decision 2026-11-02), so only the package lanes list and bound
	// packages.
	if got := strings.Count(mk, "grep -v -E '^$(LIVE_PERF_IMPORT_RE)$$'"); got != 1 {
		t.Errorf("Makefile excludes the serial performance package set from %d parallel package lists, want the test lanes' list", got)
	}
	if got := strings.Count(mk, "parallelism=\"$$(scripts/ci/go-package-parallelism.sh)\""); got != 1 {
		t.Errorf("Makefile derives descriptor-bounded package parallelism in %d main lanes, want the package lanes", got)
	}
	// The package lane runner keeps race detection, fresh results, the timeout,
	// atomic first-party coverage and the lane's package parallelism.
	runner := read(t, "../scripts/ci/go-test-units.py")
	for _, want := range []string{
		`base = [args.go, "test", "-json", "-race", "-count=1", f"-timeout={args.timeout}", "-covermode=atomic", f"-coverpkg={args.coverpkg}"]`,
		`base + [f"-p={args.parallelism}", f"-toolexec={ONE_LINK}", f"-coverprofile={profile}"] + plain`,
	} {
		if !strings.Contains(runner, want) {
			t.Errorf("package lane runner lost %q", want)
		}
	}
}

func TestMakeTestMeasuresLiveSLOWithoutInstrumentation(t *testing.T) {
	mk := read(t, "../Makefile")
	testStart := strings.Index(mk, ".PHONY: test\n")
	wallStart := strings.Index(mk, ".PHONY: perf-live-wall\n")
	if testStart < 0 || wallStart <= testStart {
		t.Fatal("cannot isolate the Makefile test target")
	}
	testBlock := mk[testStart:wallStart]
	for _, want := range []string{
		"-race -count=1 -p=1 -timeout=$(PACKAGE_TEST_TIMEOUT) -skip '$(LIVE_PERF_SLO_TEST)' -covermode=atomic",
		"TRSTCTL_PERF_REPORT_ONLY=1 TRSTCTL_PERF_SIGNER_BIN=$(PERF_SIGNER_BIN) $(GO) test -v -count=1 -p=1 -run '$(LIVE_PERF_SLO_TEST)' ./internal/perf",
	} {
		if !strings.Contains(testBlock, want) {
			t.Errorf("uninstrumented live SLO contract missing %q", want)
		}
	}
	if strings.Contains(testBlock, "-race -count=1 -p=1 -run '$(LIVE_PERF_SLO_TEST)'") ||
		strings.Contains(testBlock, "-covermode=atomic -run '$(LIVE_PERF_SLO_TEST)'") {
		t.Fatal("live SLO measurement gained race or coverage instrumentation")
	}
	if strings.Contains(testBlock, "|| true") {
		t.Fatal("make test can hide a functional measurement failure")
	}
	if got := strings.Count(testBlock, "-run '$(LIVE_PERF_SLO_TEST)'"); got != 1 {
		t.Fatalf("live SLO exact measurement lanes = %d, want one uninstrumented run", got)
	}
	// A noisy host must not prevent the functional coverage floors from running.
	// The unchanged throughput budget is still measured, after those floors: the
	// floors are coverage-gate, the SLO report is test-live-slo, and both make test
	// and CI's required umbrella check run them in that order.
	slo := strings.Index(testBlock, "test-live-slo: ## ")
	functionalFloor := strings.Index(testBlock, "bash scripts/ci/coverage-critical.sh $(COVERPROFILE).nogen")
	if slo < 0 || functionalFloor < 0 || slo < functionalFloor ||
		!strings.Contains(testBlock[slo:], "TRSTCTL_PERF_REPORT_ONLY=1 TRSTCTL_PERF_SIGNER_BIN=$(PERF_SIGNER_BIN) $(GO) test -v -count=1 -p=1 -run '$(LIVE_PERF_SLO_TEST)' ./internal/perf") {
		t.Fatal("the live throughput SLO report must be its own lane, after the functional coverage floors")
	}
	floorsRun := strings.Index(testBlock, "@$(MAKE) --no-print-directory coverage-gate\n")
	sloRun := strings.Index(testBlock, "@$(MAKE) --no-print-directory test-live-slo\n")
	if floorsRun < 0 || sloRun < floorsRun {
		t.Fatal("make test must run the live throughput SLO report after the functional coverage floors")
	}
	umbrella := read(t, "../.github/workflows/ci.yml")
	if floors, report := strings.Index(umbrella, "make coverage-gate TEST_SHARDS="), strings.Index(umbrella, "make test-live-slo"); floors < 0 || report < floors {
		t.Fatal("CI must report the live throughput SLO after the functional coverage floors")
	}
}

func TestMakeTestShardsRow501ServerProofWithoutDroppingCoverage(t *testing.T) {
	const proof = "TestServedScheduledRotationFairCursorReachesRow501AcrossRestartAUD111AUD113"
	mk := read(t, "../Makefile")
	for _, want := range []string{
		"SERVER_IMPORT := $(MODULE)/internal/server",
		"SERVER_ROTATION_CURSOR_TEST := ^" + proof + "$$",
		"SERVER_COMPLEMENTARY_TIMEOUT := 60m",
		"COVERPROFILE_SERVER := $(COVERPROFILE).server",
		"COVERPROFILE_SERVER_ROTATION_CURSOR := $(COVERPROFILE).server-rotation-cursor",
	} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile server coverage-shard contract missing %q", want)
		}
	}
	testStart := strings.Index(mk, ".PHONY: test\n")
	wallStart := strings.Index(mk, ".PHONY: perf-live-wall\n")
	if testStart < 0 || wallStart <= testStart {
		t.Fatal("cannot isolate the Makefile test target")
	}
	testBlock := mk[testStart:wallStart]
	for _, want := range []string{
		"units=\"$$( $(TEST_PACKAGE_LIST) | python3 scripts/ci/go-test-shard.py --shard $(TEST_SHARD) --shards $(TEST_SHARDS)",
		"PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/server-test-shards_selftest.py",
		"python3 scripts/ci/server-test-shards.py --go '$(GO)' --coverpkg='$(GO_COVER_PACKAGES)' --coverprofile=$(COVERPROFILE_SERVER).$(SERVER_SLICE) --skip '$(SERVER_ROTATION_CURSOR_TEST)' --timeout=$(SERVER_COMPLEMENTARY_TIMEOUT) --package ./internal/server --slice $(SERVER_SLICE) --slices $(SERVER_SLICES)",
		"-coverprofile=$(COVERPROFILE_SERVER_ROTATION_CURSOR) -run '$(SERVER_ROTATION_CURSOR_TEST)' -timeout=10m ./internal/server",
		"python3 scripts/ci/server-test-shards.py --verify-slices $$slices",
		"for i in $$(seq 0 $$(( $(SERVER_SLICES) - 1 ))); do profiles=\"$$profiles $(COVERPROFILE_SERVER).$$i\"; done",
		"profiles=\"$$profiles $(COVERPROFILE_SERVER_ROTATION_CURSOR) $(COVERPROFILE_LIVE_PERF)\"",
		"for f in $$profiles; do tail -n +2 \"$$f\"; done",
	} {
		if !strings.Contains(testBlock, want) {
			t.Errorf("Makefile test target can lose the row-501 server proof or its coverage: missing %q", want)
		}
	}
	if got := strings.Count(testBlock, "--skip '$(SERVER_ROTATION_CURSOR_TEST)'"); got != 1 {
		t.Errorf("row-501 complementary exclusions = %d, want one", got)
	}
	// Inspect each executable recipe. The prebuilt path also lists the test
	// before execution so a missing test cannot silently produce green CI.
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	const profileName = "ci-fairness.cover"
	profile := filepath.ToSlash(filepath.Join(root, profileName))
	for _, binary := range []string{"", "ci-fairness.test"} {
		cmd := exec.Command("make", "--no-print-directory", "-n", "test-extra-fairness",
			"SERVER_TEST_BINARY=$(value TRSTCTL_FAIRNESS_TEST_BINARY)", "COVERPROFILE_SERVER_ROTATION_CURSOR="+profileName)
		cmd.Dir = ".."
		cmd.Env = append(cmd.Environ(), "TRSTCTL_FAIRNESS_TEST_BINARY="+binary)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("print fairness recipe: %v\n%s", err, out)
		}
		recipe := string(out)
		selector := "'^" + proof + "$'"
		if got := strings.Count(recipe, " -run "+selector) + strings.Count(recipe, " -test.run "+selector); got != 1 {
			t.Errorf("dedicated fairness executions = %d, want one:\n%s", got, recipe)
		}
		if binary == "" {
			if !strings.Contains(recipe, "-coverprofile="+profileName+" -run "+selector+" -timeout=10m ./internal/server") {
				t.Errorf("source fairness recipe lost its coverage, selector or deadline:\n%s", recipe)
			}
			continue
		}
		binary = filepath.ToSlash(filepath.Join(root, binary))
		if !strings.Contains(recipe, "'"+binary+"' -test.list "+selector) ||
			!strings.Contains(recipe, "'"+binary+"' -test.v -test.count=1 -test.paniconexit0 -test.run "+selector+" -test.timeout=10m -test.coverprofile='"+profile+"'") {
			t.Errorf("prebuilt fairness recipe lost its binary, census, coverage, selector or deadline:\n%s", recipe)
		}
	}
	if got := strings.Count(testBlock, "--timeout=$(SERVER_COMPLEMENTARY_TIMEOUT) --package ./internal/server"); got != 1 {
		t.Errorf("internal/server complementary shard using its measured budget = %d, want 1", got)
	}
	if got := strings.Count(testBlock, "-timeout=10m ./internal/server"); got != 1 {
		t.Errorf("row-501 shard retaining its ten-minute ceiling = %d, want 1", got)
	}
	if !strings.Contains(mk, "TEST_PACKAGE_LIST = $(GO) list $(GO_PACKAGES) | grep -v -E '^$(LIVE_PERF_IMPORT_RE)$$' | grep -v -E '^$(SERVER_IMPORT)$$'") {
		t.Error("the package lanes must exclude internal/server, which runs as census slices")
	}
	if !anyTestDeclaresUnder(t, "../internal/server", proof) {
		t.Fatalf("dedicated server proof %s is no longer declared", proof)
	}
}

func TestLivePerformanceSLOWallIsDedicatedAndSerialized(t *testing.T) {
	mk := read(t, "../Makefile")
	testStart := strings.Index(mk, ".PHONY: test\n")
	wallStart := strings.Index(mk, ".PHONY: perf-live-wall\n")
	if testStart < 0 || wallStart < 0 || wallStart <= testStart {
		t.Fatal("Makefile no longer exposes separate test and perf-live-wall targets")
	}
	coverageStart := strings.Index(mk[wallStart:], ".PHONY: coverage-critical\n")
	if coverageStart < 0 {
		t.Fatal("Makefile no longer bounds the dedicated perf-live-wall target")
	}
	testBlock := mk[testStart:wallStart]
	wallBlock := mk[wallStart : wallStart+coverageStart]
	if strings.Contains(testBlock, "TestPerfGateRunsLiveProfile") {
		t.Error("ordinary make test still owns the cadence-pinned live SLO wall")
	}
	preflight := strings.Index(wallBlock, `scripts/perf/live-baseline.py preflight "$$baseline" "$$out"`)
	capture := strings.Index(wallBlock, "scripts/perf/run-local.sh --profile live --out")
	if preflight < 0 || preflight >= capture {
		t.Fatal("check for aliased performance receipts before writing the candidate")
	}
	if strings.Contains(wallBlock, "TRSTCTL_PERF_REPORT_ONLY") {
		t.Error("the dedicated release performance wall must enforce the unchanged SLO")
	}
	for _, want := range []string{
		"perf-live-wall:",
		"PERF_LIVE_BASELINE:?Set PERF_LIVE_BASELINE to a stored receipt from this quiet machine",
		"$(GO_BUILD) -o $(PERF_SIGNER_BIN) ./cmd/trstctl-signer",
		"scripts/perf/run-local.sh --profile live --out",
		"scripts/perf/live-baseline.py compare",
	} {
		if !strings.Contains(wallBlock, want) {
			t.Errorf("dedicated live SLO wall missing %q", want)
		}
	}
}

func TestFullBarCachesRemainReproducibleAndPersistent(t *testing.T) {
	mk := read(t, "../Makefile")
	for _, want := range []string{
		"GO_TEST_EXACT_FLAG := $(if $(filter 1 true,$(TRSTCTL_EXACT_TIP)),-count=1,)",
		"DOD_GOCACHE_DEFAULT := $(if $(XDG_CACHE_HOME),$(XDG_CACHE_HOME),$(HOME)/.cache)/trstctl/dodcensus-gocache",
		`TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}"`,
		"scripts/ci/install-web-deps.sh web",
		"TRSTCTL_REQUIRE_BUILT_UI=1 $(GO) test $(GO_TEST_EXACT_FLAG) ./internal/webui/...",
	} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile throughput cache topology missing %q", want)
		}
	}
	if strings.Contains(mk, "$${TMPDIR:-/tmp}/trstctl-dodcensus-gocache") {
		t.Error("DoD Go cache still defaults to boot-ephemeral temporary storage")
	}
}

func TestPerfLiveLoadArtifactCoversServedRealisticAndPeakPhases(t *testing.T) {
	doc := read(t, "performance.md")
	for _, want := range []string{
		"make perf-live",
		"scripts/perf/run-local.sh --profile live",
		perf.LiveMeasurementArtifact,
		"event_spine_burst",
		"realistic",
		"peak",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("performance.md missing live load evidence %q", want)
		}
	}
	capacity := read(t, "performance-capacity.md")
	for _, want := range []string{perf.LiveMeasurementArtifact, "event_spine_burst", perf.SpineBurstArtifact} {
		if !strings.Contains(capacity, want) {
			t.Fatalf("performance-capacity.md must cite %s", want)
		}
	}
	mk := read(t, "../Makefile")
	if !strings.Contains(mk, "perf-live:") || !strings.Contains(mk, "--profile live") {
		t.Fatal("Makefile must expose a perf-live target that runs the live profile")
	}

	artifact := readLivePerfArtifact(t)
	if !artifact.ServedStack || artifact.StackProfile == "" {
		t.Fatalf("live artifact did not record a served stack profile: %+v", artifact)
	}
	if !artifact.Summary.OK {
		t.Fatalf("live artifact summary is not ok: %+v", artifact.Summary)
	}
	if got, want := artifact.Summary.Measurements, len(perf.HotPaths())*2; got != want {
		t.Fatalf("live artifact measurements = %d, want %d", got, want)
	}
	if artifact.EventSpineBurst == nil || artifact.EventSpineBurst.Artifact != perf.SpineBurstArtifact || !strings.Contains(artifact.EventSpineBurst.Command, "scripts/perf/soak.sh --in") {
		t.Fatalf("live artifact missing spine-burst evidence: %+v", artifact.EventSpineBurst)
	}
	results := map[string]perf.Result{}
	for _, result := range artifact.Results {
		results[result.HotPath+"/"+result.Phase] = result
		if !result.ServedStack {
			t.Errorf("%s/%s is not marked served_stack", result.HotPath, result.Phase)
		}
		transport := strings.ToLower(result.Transport)
		if !strings.Contains(result.Transport, "served-route:") || strings.Contains(transport, "/perf/live/") || strings.Contains(transport, "http-handler") || strings.Contains(transport, "httptest") || strings.Contains(transport, "bufconn") {
			t.Errorf("%s/%s transport = %q, want committed served-route evidence with no perf-only mux", result.HotPath, result.Phase, result.Transport)
		}
		if result.MaxMS <= 0 || result.MaxMS < result.P99MS {
			t.Errorf("%s/%s max latency %.4f must be present and >= p99 %.4f", result.HotPath, result.Phase, result.MaxMS, result.P99MS)
		}
		if result.ThroughputPerSecond <= 0 || result.TargetRatePerSecond <= 0 {
			t.Errorf("%s/%s missing throughput evidence: %+v", result.HotPath, result.Phase, result)
		}
		if result.Errors != 0 {
			t.Errorf("%s/%s recorded errors: %+v", result.HotPath, result.Phase, result.Failures)
		}
		if result.ResourceMetrics == nil || result.ResourceMetrics.Goroutines <= 0 || result.ResourceMetrics.CPUCount <= 0 {
			t.Errorf("%s/%s missing resource metrics: %+v", result.HotPath, result.Phase, result.ResourceMetrics)
		}
		if !result.Met {
			t.Errorf("%s/%s failed live SLO: %+v", result.HotPath, result.Phase, result.Failures)
		}
	}
	for _, slo := range perf.HotPaths() {
		for _, phase := range []string{"realistic", "peak"} {
			key := slo.HotPath + "/" + phase
			result, ok := results[key]
			if !ok {
				t.Errorf("live artifact missing %s", key)
				continue
			}
			if result.SLOID != slo.ID || result.Benchmark != slo.Benchmark {
				t.Errorf("%s metadata = %s/%s, want %s/%s", key, result.SLOID, result.Benchmark, slo.ID, slo.Benchmark)
			}
		}
	}
}

// TestSoakEnduranceGateIsExecutableEvidence pins TRACE-009: the performance/scale
// NFRs are not just prose — the sustained-load (endurance) NFR is backed by an
// executable soak gate (PERF-004). This binds the docs claim to the shipped
// `make soak` target, the soak script, and the analyzer denominator in
// internal/perf, in BOTH directions: if the gate is removed the docs over-claim
// "measured endurance", and if the docs drop the reference the evidence is no longer
// discoverable. It is the served-evidence proof for the soak NFR.
func TestSoakEnduranceGateIsExecutableEvidence(t *testing.T) {
	// The performance doc must point at the executable soak gate so an operator can
	// run the evidence, not just read about it. Rebound off the internal "AnalyzeSoak"
	// symbol and "internal/perf" package path to the customer-facing properties the
	// page states: a runnable soak gate (`make soak` / `scripts/perf/soak.sh`) held to
	// a pass/fail threshold contract that fails on a leak slope or an SLO breach. These
	// keep the "executable evidence, not prose" intent without an internal symbol — if
	// the page stopped describing the gate as a runnable pass/fail contract, this fails.
	doc := read(t, "performance.md")
	for _, want := range []string{"make soak", "make soak-capture", "scripts/perf/capture-soak-series.sh", "scripts/perf/soak.sh", "pass/fail threshold contract", "leak slope or an SLO breach"} {
		if !strings.Contains(doc, want) {
			t.Errorf("performance.md must reference the executable soak gate evidence %q (PERF-004) — TRACE-009", want)
		}
	}

	// The shipped soak gate exists and is a self-testing pass/fail gate (an induced
	// leak MUST fail; a healthy series MUST pass), so it is real evidence not theater.
	mk := read(t, "../Makefile")
	if !strings.Contains(mk, "soak:") {
		t.Error("Makefile no longer defines the `soak` target; the TRACE-009 endurance evidence is gone — revisit this reality test")
	}
	soakTargetStart := strings.Index(mk, "soak: ##")
	if soakTargetStart < 0 {
		t.Fatal("cannot isolate the Makefile soak target")
	}
	soakTargetEnd := strings.Index(mk[soakTargetStart:], "\n.PHONY: soak-capture")
	if soakTargetEnd < 0 {
		t.Fatal("cannot isolate the Makefile soak target")
	}
	soakTarget := mk[soakTargetStart : soakTargetStart+soakTargetEnd]
	if !strings.Contains(soakTarget, "set -e;") {
		t.Error("Makefile soak target must fail closed when the healthy analyzer cannot run; a trailing success message must not mask its exit status")
	}
	if !strings.Contains(mk, "soak-capture:") || !strings.Contains(mk, "scripts/perf/soak.sh --in") {
		t.Error("Makefile no longer defines the captured `soak-capture` target that feeds scripts/perf/soak.sh --in — PERF-003")
	}
	for _, want := range []string{"--selftest-fail", "--selftest-ok"} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile soak target no longer self-tests with %q; the soak gate is not provably fail-on-leak — TRACE-009", want)
		}
	}
	script := read(t, "../scripts/perf/soak.sh")
	if !strings.Contains(script, "internal/perf") {
		t.Error("scripts/perf/soak.sh no longer consumes the internal/perf denominator; docs, gate, and CI would diverge — TRACE-009")
	}
	capture := read(t, "../scripts/perf/capture-soak-series.sh")
	for _, want := range []string{"./scripts/perf/cmd/soakcapture", "--load-samples", "--step-seconds"} {
		if !strings.Contains(capture, want) {
			t.Errorf("capture-soak-series.sh missing captured-stack argument %q — PERF-003", want)
		}
	}
	ci := read(t, "../.github/workflows/ci.yml")
	for _, want := range []string{
		"captured soak / leak gate",
		"scripts/perf/capture-soak-series.sh --out",
		"scripts/perf/soak.sh --in",
		"captured-soak-trend",
		"soak-induced-leak.json",
		"--selftest-fail",
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci.yml missing captured soak evidence %q — PERF-003", want)
		}
	}

	// The analyzer denominator the docs cite must exist and expose its threshold
	// contract, so a real captured series can be turned into a pass/fail verdict.
	soak := read(t, "../internal/perf/soak.go")
	for _, sym := range []string{"func DefaultSoakThresholds()", "func AnalyzeSoak("} {
		if !strings.Contains(soak, sym) {
			t.Fatalf("internal/perf/soak.go no longer exposes %q; the TRACE-009 endurance evidence has no code anchor — revisit this reality test", sym)
		}
	}
}

func readPerfArtifact(t *testing.T) perf.Report {
	t.Helper()
	var report perf.Report
	data := read(t, "../"+perf.MeasurementArtifact)
	if err := json.Unmarshal([]byte(data), &report); err != nil {
		t.Fatalf("parse %s: %v", perf.MeasurementArtifact, err)
	}
	return report
}

func readLivePerfArtifact(t *testing.T) perf.Report {
	t.Helper()
	var report perf.Report
	data := read(t, "../"+perf.LiveMeasurementArtifact)
	if err := json.Unmarshal([]byte(data), &report); err != nil {
		t.Fatalf("parse %s: %v", perf.LiveMeasurementArtifact, err)
	}
	return report
}

func readCapacityMeasurementArtifact(t *testing.T) perf.CapacityMeasurementReport {
	t.Helper()
	var report perf.CapacityMeasurementReport
	data := read(t, "../"+perf.CapacityMeasurementArtifact)
	if err := json.Unmarshal([]byte(data), &report); err != nil {
		t.Fatalf("parse %s: %v", perf.CapacityMeasurementArtifact, err)
	}
	return report
}

type spineBurstDocArtifact struct {
	Profile             string             `json:"profile"`
	MeasurementArtifact string             `json:"measurement_artifact"`
	Workload            spineBurstWorkload `json:"workload"`
	Samples             []perf.SoakSample  `json:"samples"`
	Summary             struct {
		OK bool `json:"ok"`
	} `json:"summary"`
}

type spineBurstWorkload struct {
	EventEquivalent  int `json:"event_equivalent"`
	OutboxEquivalent int `json:"outbox_equivalent"`
}

func readSpineBurstArtifact(t *testing.T) spineBurstDocArtifact {
	t.Helper()
	var report spineBurstDocArtifact
	data := read(t, "../"+perf.SpineBurstArtifact)
	if err := json.Unmarshal([]byte(data), &report); err != nil {
		t.Fatalf("parse %s: %v", perf.SpineBurstArtifact, err)
	}
	return report
}

func formatInt(n int) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var out []byte
	head := len(s) % 3
	if head == 0 {
		head = 3
	}
	out = append(out, s[:head]...)
	for i := head; i < len(s); i += 3 {
		out = append(out, ',')
		out = append(out, s[i:i+3]...)
	}
	return string(out)
}

func formatGiB(v float64) string {
	if v == float64(int(v)) {
		return fmt.Sprintf("%d", int(v))
	}
	return fmt.Sprintf("%.1f", v)
}

func formatUSD(n int) string {
	s := formatInt(n)
	return "$" + s
}

// A266: the enterprise-scale harness is executable evidence. The docs say how
// to run it and where its receipt is, the Makefile and CI run it, the served
// scale plan's gate reproduces the committed receipt, and that receipt is a
// passing run at estate size in which every imported row became a
// certificate and every fleet identity was renewed once and its successor
// delivered.
func TestEnterpriseScaleHarnessIsExecutableEvidence(t *testing.T) {
	doc := read(t, "performance.md")
	for _, want := range []string{"make perf-scale", "scripts/perf/run-scale.sh", perf.ScaleMeasurementArtifact, "--fleet-lifetime",
		"switching kit", "Renewal storm", "a266 scale smoke"} {
		if !strings.Contains(doc, want) {
			t.Errorf("performance.md missing enterprise-scale evidence %q", want)
		}
	}
	if mk := read(t, "../Makefile"); !strings.Contains(mk, "perf-scale:") || !strings.Contains(mk, "scripts/perf/run-scale.sh") {
		t.Error("Makefile missing the perf-scale target")
	}
	script := read(t, "../scripts/perf/run-scale.sh")
	for _, want := range []string{"./scripts/perf/cmd/scalegate", "--inventory", "--renewals", "--chunk", "--fleet-lifetime", "--timeout", "--seed"} {
		if !strings.Contains(script, want) {
			t.Errorf("run-scale.sh missing %q", want)
		}
	}
	if ci := read(t, "../.github/workflows/ci.yml"); !strings.Contains(ci, "name: a266 scale smoke") || !strings.Contains(ci, "run: scripts/perf/run-scale.sh --inventory") {
		t.Error("ci.yml missing the a266 scale smoke job")
	}

	raw, err := os.ReadFile("../" + perf.ScaleMeasurementArtifact)
	if err != nil {
		t.Fatalf("read the committed scale receipt: %v", err)
	}
	var receipt perf.ScaleReport
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatalf("decode the committed scale receipt: %v", err)
	}
	cfg := receipt.Config
	if receipt.Schema != "trstctl.scale.v1" || !receipt.OK || len(receipt.Failures) != 0 {
		t.Fatalf("scale receipt %s ok=%t failures=%v, want a passing trstctl.scale.v1 run", receipt.Schema, receipt.OK, receipt.Failures)
	}
	if cfg.Inventory < 100_000 || cfg.Renewals < 1_000 {
		t.Fatalf("scale receipt sized %d certificates and %d renewals; the baseline is an estate-size run, not a smoke", cfg.Inventory, cfg.Renewals)
	}
	if inv := receipt.Inventory; inv.RowsTotal != cfg.Inventory || inv.RowsApplied != cfg.Inventory || inv.Certificates < cfg.Inventory {
		t.Fatalf("scale receipt inventory = %+v, want all %d rows applied as certificates", inv, cfg.Inventory)
	}
	if st := receipt.Storm; st.Due != cfg.Renewals || st.Renewed != cfg.Renewals || st.Delivered != cfg.Renewals ||
		st.NotRenewed != 0 || st.RenewedTwice != 0 || st.DeadLetters != 0 {
		t.Fatalf("scale receipt storm = %+v, want all %d renewed once and delivered", st, cfg.Renewals)
	}
	phases := map[string]bool{}
	for _, p := range receipt.Phases {
		phases[p.Name] = true
	}
	for _, want := range []string{"inventory.import", "inventory.record", "fleet.request", "fleet.issue_deploy", "fleet.age", "storm.renew"} {
		if !phases[want] {
			t.Errorf("scale receipt missing phase %s", want)
		}
	}
	var gate *perf.ScaleReleaseGate
	for _, g := range perf.ScaleOrchestration("").ReleaseGates {
		if g.ID == "enterprise-scale" {
			gate = &g
		}
	}
	reproduce := fmt.Sprintf("scripts/perf/run-scale.sh --inventory %d --renewals %d --clients %d --out %s", cfg.Inventory, cfg.Renewals,
		cfg.Clients, perf.ScaleMeasurementArtifact)
	if gate == nil || !gate.Required || gate.Artifact != perf.ScaleMeasurementArtifact || gate.Command != reproduce {
		t.Fatalf("served enterprise-scale gate = %+v, want required %q", gate, reproduce)
	}
}
