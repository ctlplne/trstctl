# trstctl --- build, test, lint, run.
#
# Reproducible builds: -trimpath strips local filesystem paths, CGO is disabled
# for the shipped binaries, and version metadata is derived from git (with safe
# fallbacks) and injected via -ldflags so that rebuilding the same commit yields
# identical binaries. The architecture linter (tools/trstctllint) is part of
# `make lint` so architecture drift fails locally and in CI.

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

MODULE  := trstctl.com/trstctl
BIN_DIR := bin
CMDS    := trstctl trstctl-signer trstctl-agent trstctl-operator trstctl-cli trstctl-license trstctl-spire-upstream-authority trstctl-authority

GO          ?= go
CGO_ENABLED ?= 0
# Fast/intermediate gates may use Go's test cache. Exact-tip and dod_proof runs
# set TRSTCTL_EXACT_TIP=1 so every otherwise-cacheable Go test gets -count=1.
GO_TEST_EXACT_FLAG := $(if $(filter 1 true,$(TRSTCTL_EXACT_TIP)),-count=1,)

# Version metadata, git-derived with fallbacks so builds work outside a checkout.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo none)
# Commit timestamp in strict ISO-8601; sourced from the commit (not wall-clock)
# so the build is reproducible regardless of when or where it runs.
# Read only metadata. Even 'show -s' can inspect the parent's files to
# detect renames, requiring a second network fetch in a partial clone.
DATE    ?= $(shell git log -1 --format=%cI HEAD 2>/dev/null || echo unknown)

BUILDINFO := $(MODULE)/internal/buildinfo
LICENSEINFO := $(MODULE)/internal/license
LICENSE_KEYS_B64 ?=
LDFLAGS   := -s -w \
	-X $(BUILDINFO).version=$(VERSION) \
	-X $(BUILDINFO).commit=$(COMMIT) \
	-X $(BUILDINFO).date=$(DATE) \
	-X trstctl.com/trstctl/internal/agentupgrade.officialPublisherKeysB64=$(AGENT_RELEASE_PUBLIC_KEY_B64) \
	-X $(LICENSEINFO).builtinPubKeysB64=$(LICENSE_KEYS_B64)
GO_BUILD  := CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags '$(LDFLAGS)'
# The Terraform provider is its own MPL-2.0 module under clients/terraform (see its
# go.mod): it is built with -C and carries its own version symbol.
TF_PROVIDER_DIR := clients/terraform
TF_LDFLAGS      := -s -w -X trstctl.com/terraform-provider/internal/version.version=$(VERSION)
GO_BUILD_TF     := CGO_ENABLED=$(CGO_ENABLED) $(GO) build -C $(TF_PROVIDER_DIR) -trimpath -ldflags '$(TF_LDFLAGS)'
# npm installs may include Go helper packages inside web/node_modules. web/ is
# gated by npm scripts; Go gates enumerate first-party Go roots by construction.
# ./ee/... is scanned separately by `make ee-lint-ratchet`, with uncapped
# findings and native completion checks. The committed .ee-lint-baseline is
# the count authority; historical audit counts are not a current baseline.
# The current zero baseline rejects every new EE finding. The separate target
# remains explicit so its scanner-error handling is tested independently.
# docs/golangci_caps_test.go prevents overlapping EE routes through both gates.
GO_PACKAGES ?= ./clients/... ./cmd/... ./deploy/... ./docs/... ./internal/... ./scripts/... ./tools/...
GO_COVER_PACKAGES ?= ./clients/...,./cmd/...,./deploy/...,./docs/...,./internal/...,./scripts/...,./tools/...
GO_PACKAGE_DIRS ?= $(GO_PACKAGES)
# The first lane runs hundreds of functional tests under race and whole-tree
# atomic coverage. Its package clock must allow loaded-host instrumentation to
# finish; the separate uninstrumented live wall retains every performance SLO.
PACKAGE_TEST_TIMEOUT := 60m
# These packages boot real embedded PostgreSQL/JetStream spines. Run them in a
# serial lane so the all-package race/coverage gate does not make independent
# database bootstraps contend for the same host resources. The live mutation
# latency/throughput test runs uninstrumented after the signer is built. The
# remaining live-package correctness tests retain race and atomic coverage with
# a longer harness deadline for instrumented startup and the same functional
# package clock; Go's implicit 10m clock cut off the last soak test under load.
# No production SLO is lowered.
LIVE_PERF_PACKAGES := ./internal/perf ./scripts/perf/cmd/capacitycalibrate ./scripts/perf/cmd/perfgate ./scripts/perf/cmd/soakcapture ./scripts/perf/cmd/spineburst
LIVE_PERF_IMPORT_RE := $(MODULE)/(internal/perf|scripts/perf/cmd/(capacitycalibrate|perfgate|soakcapture|spineburst))
LIVE_PERF_SLO_TEST := ^TestPerfLiveMutationHotPathsMeetSLOFromFreshStack$$
# internal/server has one deliberately large fairness/restart acceptance proof.
# Keep that proof and every assertion, but give it an independent package clock.
# The remaining tests run in two processes with independent databases and signer
# helpers. Their complete compiled census has one shared 60m wall so loaded
# hosts can finish every functional test; this is not a performance budget.
# Race detection and full first-party coverage remain enabled. Compilation/listing is
# timed separately, as with go test -timeout. The isolated row-501 proof retains
# its separate 10m ceiling.
SERVER_IMPORT := $(MODULE)/internal/server
SERVER_ROTATION_CURSOR_TEST := ^TestServedScheduledRotationFairCursorReachesRow501AcrossRestartAUD111AUD113$$
SERVER_COMPLEMENTARY_TIMEOUT := 60m
SERVER_LARGE_MANIFEST_TEST := ^TestServedLargeSealedManifestExecutesEveryDependentA267$$

GOLANGCI_LINT_VERSION ?= v2.12.2
ACTIONLINT_VERSION ?= v1.7.7
# Supply-chain tooling, pinned so the vulnerability gate and SBOM are deterministic.
GOVULNCHECK_VERSION ?= v1.11.0
CYCLONEDX_GOMOD_VERSION ?= v1.10.0
GO_ENV_GOBIN = $(shell $(GO) env GOBIN)
GO_ENV_GOPATH = $(shell $(GO) env GOPATH)
GO_TOOL_BIN ?= $(if $(GO_ENV_GOBIN),$(GO_ENV_GOBIN),$(GO_ENV_GOPATH)/bin)
GOVULNCHECK = $(GO_TOOL_BIN)/govulncheck
CYCLONEDX_GOMOD = $(GO_TOOL_BIN)/cyclonedx-gomod
WEB_NPM ?= npm --prefix web
FEATURE_PARITY_REPORT_OUT ?= bin/frontend-parity-control-panel.html
FEATURE_PARITY_CANDIDATE ?= $(shell git rev-parse HEAD)

# Minimum total test coverage (percent), enforced by `make test`. Generated code
# (*.pb.go) is excluded from the measurement. Measured 70.5% on 2026-08-02 from
# cover.out.nogen, so this aggregate floor already has only 0.5 points of margin
# and is deliberately NOT ratcheted alongside the per-package floors below
# (TEST-COVFLOOR-002). Raise it when the aggregate gains real headroom; the
# per-package floors are what actually bite today. Never lower it.
COVERAGE_MIN ?= 70
COVERPROFILE := cover.out
COVERPROFILE_MAIN := $(COVERPROFILE).main
COVERPROFILE_SERVER := $(COVERPROFILE).server
COVERPROFILE_SERVER_ROTATION_CURSOR := $(COVERPROFILE).server-rotation-cursor
COVERPROFILE_LIVE_PERF := $(COVERPROFILE).liveperf
PERF_SIGNER_BIN := $(abspath $(BIN_DIR)/trstctl-signer-perf)
AUDIT_OUTPUTS ?= ../trustctl-audit/outputs

# Minimum coverage (percent) for the assembled control plane's core lifecycle
# functions (server.Build / IssueLeaf / Drain / Shutdown). These are exercised by
# the cross-package projections e2e, so the in-package figure badly understates
# them (Build/Drain/Shutdown read 0% measured in-package); the merged -coverpkg
# profile shows their real ~80-100%. This floor surfaces and guards that real
# number so CI reports the assembled server honestly, not the misleading 15%
# in-package figure (R4.3).
SERVER_FUNC_COVERAGE_MIN ?= 70
SERVER_LIFECYCLE_FUNCS := Build|IssueLeaf|Drain|Shutdown

# Minimum coverage (percent) that EACH security-critical package must independently
# meet — a stronger bar than the single aggregate COVERAGE_MIN above, which a
# critical package can hide behind when the average passes. Computed from the same
# merged -coverpkg profile, so it counts coverage delivered by cross-package
# integration tests. Enforced by `make test` and the CI coverage gate (SF.1).
# These are the TIER DEFAULTS. Packages that measure well above them carry their
# own floor in scripts/ci/coverage-critical.sh (TEST-COVFLOOR-002), because one
# flat number cannot ratchet a 98%-covered package and a 70%-covered one together:
# the flat number must sit under the weakest member, leaving every stronger member
# 20+ points of headroom a regression can fall through without crossing the bar.
CRITICAL_COVERAGE_MIN ?= 70
CRITICAL_COVERAGE_MIN_TIER2 ?= 70
# After the core-family moves, the remaining ee/ measured 70.7% on 2026-09-23
# in the complete race/coverage ee-test gate. Raise the floor from 65 to 70
# (R-09 shared edition consequences): 0.7 points of measured margin instead of
# retaining a floor calibrated against the former, larger ee/ tree. Never lower it.
EE_COVERAGE_MIN ?= 70

.PHONY: help
help: ## Show this help
	@awk 'BEGIN{FS=":.*##"; printf "Usage: make <target>\n\nTargets:\n"} /^[a-zA-Z0-9_.-]+:.*?##/{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: build
build: ## Build all binaries into ./bin
	@command -v "$(firstword $(GO))" >/dev/null || { \
		version=$$(awk '/^toolchain / {sub(/^go/, "", $$2); print $$2}' go.mod); \
		echo "Building from source requires Go $$version or later. Install Go from https://go.dev/dl/ and retry make build. For a prebuilt binary, see docs/install.md." >&2; exit 1; \
	}
	@mkdir -p $(BIN_DIR)
	@set -e; for cmd in $(CMDS); do \
		echo ">> build $$cmd"; \
		$(GO_BUILD) -o $(BIN_DIR)/$$cmd ./cmd/$$cmd; \
	done
	@echo ">> build terraform-provider-trstctl ($(TF_PROVIDER_DIR) module)"
	@$(GO_BUILD_TF) -o $(CURDIR)/$(BIN_DIR)/terraform-provider-trstctl .

.PHONY: signing-clients
signing-clients: ## Build the Notation plugin and the PKCS #11 module (needs cgo) from clients/signing into ./bin
	@mkdir -p $(BIN_DIR)
	$(GO) build -C clients/signing -trimpath -o $(CURDIR)/$(BIN_DIR)/notation-trstctl ./cmd/notation-trstctl
	CGO_ENABLED=1 $(GO) build -C clients/signing -trimpath -buildmode=c-shared -o $(CURDIR)/$(BIN_DIR)/libtrstctl-pkcs11.so ./pkcs11

# The Windows CNG key storage provider is cross-compiled with MinGW-w64 (Debian:
# gcc-mingw-w64-x86-64 and binutils-mingw-w64-x86-64); its registration tool is
# pure Go.
MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_OBJDUMP ?= x86_64-w64-mingw32-objdump

.PHONY: signing-ksp-windows
signing-ksp-windows: ## Cross-compile the Windows signing adapter (trstctl-ksp.dll, needs MinGW-w64) and trstctl-ksp-register.exe from clients/signing into ./bin, and check the DLL's exports and imports
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=1 GOOS=windows GOARCH=amd64 CC=$(MINGW_CC) $(GO) build -C clients/signing -trimpath -buildmode=c-shared -o $(CURDIR)/$(BIN_DIR)/trstctl-ksp.dll ./ksp
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -C clients/signing -trimpath -o $(CURDIR)/$(BIN_DIR)/trstctl-ksp-register.exe ./cmd/trstctl-ksp-register
	$(MINGW_OBJDUMP) -p $(BIN_DIR)/trstctl-ksp.dll > $(BIN_DIR)/trstctl-ksp.objdump
	bash scripts/ci/check-ksp-dll-test.sh
	scripts/ci/check-ksp-dll.sh $(BIN_DIR)/trstctl-ksp.objdump

.PHONY: sessionobserve-bpf
sessionobserve-bpf: ## Rebuild the host TLS session observer's BPF objects (X5) for x86-64 and arm64 in a pinned Debian container; commit them with bpf/sessionobserve.bpf.c.sha256
	scripts/gen-sessionobserve-bpf.sh

.PHONY: build-trstctl
build-trstctl: ## Build the default static control-plane artifact used by the DoD profile
	@mkdir -p $(BIN_DIR)
	@$(GO_BUILD) -o $(BIN_DIR)/trstctl ./cmd/trstctl

.PHONY: dist-cli
dist-cli: ## Build checksum-pinned trstctl-cli release archives (VERSION=vX.Y.Z)
	@scripts/release/cli-assets.sh "$(VERSION)" "$(DIST_DIR)/cli"

.PHONY: airgap-bundle
airgap-bundle: ## Build a platform-specific offline bundle (requires VERSION=vX.Y.Z and PLATFORM=linux/amd64|linux/arm64; docker unless TRSTCTL_AIRGAP_SKIP_IMAGES=1)
	@scripts/airgap-bundle.sh

# GOFIPS140 value for the regulated FIPS-capable build. The default pins the
# audited Go FIPS module selector used in the product evidence profile; operators
# can override it only when their evidence pack names the replacement selector.
# The Go toolchain rejects GOFIPS140=on — valid values are off|latest|inprocess|
# certified|vX.Y.Z — so approved deployments use a concrete vX.Y.Z selector.
GOFIPS140 ?= v1.0.0
# CGO must stay disabled for the FIPS build too; the Go FIPS module is pure-Go and
# needs no C toolchain (unlike the old GOEXPERIMENT=boringcrypto path).
GO_BUILD_FIPS := GOFIPS140=$(GOFIPS140) CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags '$(LDFLAGS)'

.PHONY: fips-build
fips-build: ## Build all binaries with the Go FIPS 140-3 Cryptographic Module enabled (PKIGOV-007); fails closed at runtime under --fips if inactive
	@mkdir -p $(BIN_DIR)
	@echo ">> FIPS-capable build (GOFIPS140=$(GOFIPS140)) — routes crypto/* through the Go FIPS 140-3 Cryptographic Module"
	@echo ">> NOTE: this is FIPS-*capable* (validated Go module). The trstctl product NIST CMVP certificate is a separate, external process."
	@set -e; for cmd in $(CMDS); do \
		echo ">> fips-build $$cmd"; \
		$(GO_BUILD_FIPS) -o $(BIN_DIR)/$$cmd-fips ./cmd/$$cmd; \
	done
	@# Prove the produced binary actually has the FIPS module ACTIVE — not merely
	@# that it compiled. The control plane reports its module posture via the AN-3
	@# boundary in --check-config; assert it says module_active:true, and that the
	@# --fips power-on self-test (POST) boots cleanly rather than failing closed.
	@echo ">> verify the FIPS module is active in the built binary"
	@set -o pipefail; $(BIN_DIR)/trstctl-fips --check-config 2>/dev/null | grep -Fx 'crypto.fips.module_active: true' >/dev/null \
		|| { echo "FAIL: fips-build produced a binary whose FIPS module is NOT active" >&2; exit 1; }
	@echo ">> FIPS build verified: crypto.fips.module_active: true"
	@echo ">> verify post-quantum operations are refused while the FIPS module is active"
	@GODEBUG=fips140=on $(GO) test ./internal/pqc -run 'TestRefusalFollowsTheRealFIPSModuleState' -count=1

# CI runs the test lanes as parallel jobs (owner decision 2026-11-02: split the Go
# test jobs): TEST_SHARDS package shards balanced by measured weights, SERVER_SLICES
# server-census slices, and the extra lane. coverage-gate then merges exactly those
# profiles and enforces every floor, and the live SLO is reported after the floors.
# Locally `make test` runs the same lanes in that order.
TEST_SHARD ?= 0
TEST_SHARDS ?= 1
SERVER_SLICE ?= 0
SERVER_SLICES ?= 1
# The package lanes: every package except internal/server (sliced by its census)
# and the serial live perf set.
TEST_PACKAGE_LIST = $(GO) list $(GO_PACKAGES) | grep -v -E '^$(LIVE_PERF_IMPORT_RE)$$' | grep -v -E '^$(SERVER_IMPORT)$$'
# A package measured above this many seconds runs as test slices spread over the
# lanes (scripts/ci/go-test-shard.py), so no lane waits on one large package.
TEST_MAX_UNIT_SECONDS ?= 360
# The packages the trstctl_core build changes: every directory with a tracked Go file whose //go:build line
# mentions trstctl_core (testdata excluded). The editions gate tests these under the tag.
# grep returns 1 for a valid batch with no match; normalize only that status.
EDITIONS_TAGGED_PACKAGES = git ls-files -z '*.go' | xargs -0 sh -c 'grep -l -E "^//go:build .*trstctl_core" "$$@" || [ "$$?" -eq 1 ]' sh | { grep -v '/testdata/' || [ "$$?" -eq 1 ]; } | xargs -r -n1 dirname | sort -u | sed 's|^|./|'
# CI builds the internal/server race + coverage test binary once (make
# server-test-binary) and every server slice runs it (SERVER_TEST_BINARY);
# locally each slice builds its own.
SERVER_TEST_BINARY ?=
SERVER_TEST_BINARY_OUT ?= server.test

.PHONY: test
test: ## Run all tests (race + coverage) and enforce the coverage minimum
	@$(MAKE) --no-print-directory test-selftests
	@$(MAKE) --no-print-directory test-packages
	@$(MAKE) --no-print-directory test-server
	@$(MAKE) --no-print-directory test-extra-fairness
	@$(MAKE) --no-print-directory test-extra-live
	@$(MAKE) --no-print-directory coverage-gate
	@$(MAKE) --no-print-directory test-live-slo

.PHONY: test-selftests
test-selftests: ## The test lanes' own self-tests (server slices, package shards, live baseline)
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/clusterfuzz_artifacts_test.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/clusterfuzz_build_test.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/server-test-shards_selftest.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/demo-seed-convergence_test.py
	@bash scripts/ci/seed-bundled-pg-archive_selftest.sh
	@bash scripts/labs/active-directory/check-passes-test.sh
	@bash scripts/supply-chain/fetch-maven-central-jar_selftest.sh
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/seed-pg-legacy-cache_test.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/wait_outbox_terminal_test.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/verify_web_vitest_blobs_test.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/verify_go_passes_test.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/perf/live-baseline_selftest.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/perf/verify-soak-leak_test.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/go-test-units_selftest.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/editions-gate-selection_selftest.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/core-from-source_selftest.py
	@bash scripts/ci/go-package-parallelism_selftest.sh
	@set -euo pipefail; $(TEST_PACKAGE_LIST) | \
		python3 scripts/ci/go-test-shard.py --shard 0 --shards $(TEST_SHARDS) --weights scripts/ci/go-test-weights.json --max-unit-seconds $(TEST_MAX_UNIT_SECONDS) --selftest
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/fuzz-shard_selftest.py
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/fuzz-outcome_selftest.py
	@set -euo pipefail; grep -rEl '^func Fuzz[A-Za-z0-9_]+\(' --include='*_test.go' internal ee | while read -r f; do \
		pkg="./$$(dirname "$$f")"; \
		grep -oE '^func (Fuzz[A-Za-z0-9_]+)\(' "$$f" | sed -E 's/^func //; s/\(//' | while read -r fn; do echo "$$pkg $$fn"; done; \
	done | sort -u | python3 scripts/ci/fuzz-shard.py --shard 0 --shards $(FUZZ_CI_SHARDS) --selftest

.PHONY: test-packages
test-packages: ## go test (race + coverage) over package shard TEST_SHARD of TEST_SHARDS (all but internal/server and live perf)
	@echo ">> go test (race + merged first-party coverage), package shard $(TEST_SHARD) of $(TEST_SHARDS)"
	@set -euo pipefail; parallelism="$$(scripts/ci/go-package-parallelism.sh)"; \
	units="$$( $(TEST_PACKAGE_LIST) | python3 scripts/ci/go-test-shard.py --shard $(TEST_SHARD) --shards $(TEST_SHARDS) --weights scripts/ci/go-test-weights.json --max-unit-seconds $(TEST_MAX_UNIT_SECONDS) )"; \
	[ -n "$$units" ] || { echo "FAIL: package shard $(TEST_SHARD) of $(TEST_SHARDS) selected no packages"; exit 1; }; \
	python3 scripts/ci/go-test-units.py --go '$(GO)' --parallelism $$parallelism --timeout $(PACKAGE_TEST_TIMEOUT) --coverpkg '$(GO_COVER_PACKAGES)' --coverprofile $(COVERPROFILE_MAIN).$(TEST_SHARD) $$units

.PHONY: test-server
test-server: ## internal/server census slice SERVER_SLICE of SERVER_SLICES (race + coverage, isolated parts)
	@echo ">> go test internal/server complementary shard, slice index $(SERVER_SLICE) of $(SERVER_SLICES) (race + merged first-party coverage)"
	@python3 scripts/ci/server-test-shards.py --go '$(GO)' --coverpkg='$(GO_COVER_PACKAGES)' --coverprofile=$(COVERPROFILE_SERVER).$(SERVER_SLICE) --skip '$(SERVER_ROTATION_CURSOR_TEST)' --timeout=$(SERVER_COMPLEMENTARY_TIMEOUT) --package ./internal/server --slice $(SERVER_SLICE) --slices $(SERVER_SLICES)$(if $(SERVER_TEST_BINARY), --test-binary '$(SERVER_TEST_BINARY)' --import-path $(SERVER_IMPORT))

.PHONY: server-test-binary
server-test-binary: ## Build the internal/server race + coverage test binary the CI server slices share
	@$(GO) test -c -race -covermode=atomic -coverpkg=$(GO_COVER_PACKAGES) -o $(SERVER_TEST_BINARY_OUT) ./internal/server

.PHONY: test-large-manifest
test-large-manifest: ## The 1,536-dependent sealed rotation, uninstrumented (too slow for its review window under -race)
	@echo ">> go test internal/server large sealed manifest execution (uninstrumented)"
	@log="$${TMPDIR:-/tmp}/trstctl-large-manifest.log"; status=0; \
	$(GO) test -count=1 -p=1 -run '$(SERVER_LARGE_MANIFEST_TEST)' -timeout=55m -v ./internal/server > "$$log" 2>&1 || status=$$?; \
	grep -E '^(--- |ok|FAIL|PASS)|A267_LARGE|A267_REPORT_RPC' "$$log"; \
	if [ $$status -ne 0 ] || ! grep -q -- '^--- PASS: TestServedLargeSealedManifestExecutesEveryDependentA267' "$$log"; then \
		echo "FAIL: the large sealed manifest test did not pass (exit $$status); last output:"; tail -n 200 "$$log"; exit 1; \
	fi; \
	if ! grep -Eq 'A267_REPORT_RPC action=all count=6656 p50=[^ ]+ p95=[^ ]+ max=[^ ]+' "$$log"; then \
		echo "FAIL: the served report latency receipt for all 6,656 effects is missing"; exit 1; \
	fi

.PHONY: test-extra
test-extra: ## The internal/server row-501 fairness shard and the live perf correctness lane (race + coverage)
	@$(MAKE) --no-print-directory test-extra-fairness
	@$(MAKE) --no-print-directory test-extra-live

.PHONY: test-extra-fairness
test-extra-fairness: ## Run the row-501 fairness proof with its complete atomic coverage profile
	@echo ">> go test internal/server row-501 fairness shard (race + merged first-party coverage)"
ifneq ($(strip $(SERVER_TEST_BINARY)),)
	@set -euo pipefail; cd internal/server; \
	'$(abspath $(SERVER_TEST_BINARY))' -test.list '$(SERVER_ROTATION_CURSOR_TEST)' | grep -Ex '$(SERVER_ROTATION_CURSOR_TEST)'; \
	'$(abspath $(SERVER_TEST_BINARY))' -test.v -test.count=1 -test.paniconexit0 -test.run '$(SERVER_ROTATION_CURSOR_TEST)' -test.timeout=10m -test.coverprofile='$(abspath $(COVERPROFILE_SERVER_ROTATION_CURSOR))'
else
	@$(GO) test -race -count=1 -p=1 -covermode=atomic -coverpkg=$(GO_COVER_PACKAGES) -coverprofile=$(COVERPROFILE_SERVER_ROTATION_CURSOR) -run '$(SERVER_ROTATION_CURSOR_TEST)' -timeout=10m ./internal/server
endif

.PHONY: test-extra-live
test-extra-live: ## Run the serial live performance correctness packages with race and coverage
	@echo ">> go test live perf packages (serial race + coverage correctness lane)"
	@mkdir -p $(BIN_DIR)
	@$(GO_BUILD) -o $(PERF_SIGNER_BIN) ./cmd/trstctl-signer
	@TRSTCTL_PERF_REPORT_ONLY=1 TRSTCTL_PERF_SIGNER_BIN=$(PERF_SIGNER_BIN) TRSTCTL_PERF_INSTRUMENTED_TIMEOUT=4m $(GO) test -race -count=1 -p=1 -timeout=$(PACKAGE_TEST_TIMEOUT) -skip '$(LIVE_PERF_SLO_TEST)' -covermode=atomic -coverpkg=$(GO_COVER_PACKAGES) -coverprofile=$(COVERPROFILE_LIVE_PERF) $(LIVE_PERF_PACKAGES)

.PHONY: coverage-gate
coverage-gate: ## Merge every lane's profile (shards 0..TEST_SHARDS-1, slices 0..SERVER_SLICES-1) and enforce the coverage floors
	@set -euo pipefail; slices=""; for i in $$(seq 0 $$(( $(SERVER_SLICES) - 1 ))); do slices="$$slices $(COVERPROFILE_SERVER).$$i.shards/result.json"; done; \
	python3 scripts/ci/server-test-shards.py --verify-slices $$slices
	@set -euo pipefail; profiles=""; \
	for i in $$(seq 0 $$(( $(TEST_SHARDS) - 1 ))); do profiles="$$profiles $(COVERPROFILE_MAIN).$$i"; done; \
	for i in $$(seq 0 $$(( $(SERVER_SLICES) - 1 ))); do profiles="$$profiles $(COVERPROFILE_SERVER).$$i"; done; \
	profiles="$$profiles $(COVERPROFILE_SERVER_ROTATION_CURSOR) $(COVERPROFILE_LIVE_PERF)"; \
	for f in $$profiles; do head -n 1 "$$f" | grep -qx 'mode: atomic' || { echo "FAIL: coverage lane profile $$f is missing or not atomic"; exit 1; }; done; \
	{ echo 'mode: atomic'; for f in $$profiles; do tail -n +2 "$$f"; done; } > $(COVERPROFILE)
	@set -euo pipefail; grep -v -E '\.pb\.go:' $(COVERPROFILE) | scripts/ci/coverage-normalize.sh - $(COVERPROFILE).nogen
	@total=$$($(GO) tool cover -func=$(COVERPROFILE).nogen | awk '/^total:/ {print $$3}' | tr -d '%'); \
	echo ">> coverage: $$total% (minimum $(COVERAGE_MIN)%, generated *.pb.go excluded)"; \
	awk -v t="$$total" -v m=$(COVERAGE_MIN) 'BEGIN { if (t+0 < m+0) exit 1 }' || \
		{ echo "FAIL: coverage $$total% is below the required $(COVERAGE_MIN)%"; exit 1; }
	@echo ">> internal/server assembled-lifecycle coverage (merged via -coverpkg; exercised by the cross-package e2e, not in-package):"
	@# The lifecycle floor is a self-tested script (TEST-007), not inline awk, so the
	@# gate-of-the-gate is itself covered (scripts/ci/coverage-server-lifecycle_selftest.sh).
	@$(GO) tool cover -func=$(COVERPROFILE).nogen | \
		SERVER_LIFECYCLE_FUNCS='$(SERVER_LIFECYCLE_FUNCS)' SERVER_FUNC_COVERAGE_MIN=$(SERVER_FUNC_COVERAGE_MIN) \
		bash scripts/ci/coverage-server-lifecycle.sh
	@CRITICAL_COVERAGE_MIN=$(CRITICAL_COVERAGE_MIN) CRITICAL_COVERAGE_MIN_TIER2=$(CRITICAL_COVERAGE_MIN_TIER2) bash scripts/ci/coverage-critical.sh $(COVERPROFILE).nogen

.PHONY: test-live-slo
test-live-slo: ## Report the live mutation SLO, uninstrumented, after coverage (speed is qualified independently by perf-live-wall)
	@echo ">> report live mutation SLO (uninstrumented; speed is qualified independently by perf-live-wall)"
	@mkdir -p $(BIN_DIR)
	@$(GO_BUILD) -o $(PERF_SIGNER_BIN) ./cmd/trstctl-signer
	@TRSTCTL_PERF_REPORT_ONLY=1 TRSTCTL_PERF_SIGNER_BIN=$(PERF_SIGNER_BIN) $(GO) test -v -count=1 -p=1 -run '$(LIVE_PERF_SLO_TEST)' ./internal/perf

.PHONY: perf-live-wall
perf-live-wall: ## Run independent strict speed qualification; v0.8 release safety remains mandatory
	@echo ">> live performance SLO wall (serial, uninstrumented, uncached)"
	@set -euo pipefail; baseline="$${PERF_LIVE_BASELINE:?Set PERF_LIVE_BASELINE to a stored receipt from this quiet machine}"; \
	 out="$${PERF_LIVE_OUT:-$${TMPDIR:-/tmp}/trstctl-perf-live-wall.json}"; \
	 python3 scripts/perf/live-baseline.py preflight "$$baseline" "$$out"; \
	 mkdir -p $(BIN_DIR); \
	 $(GO_BUILD) -o $(PERF_SIGNER_BIN) ./cmd/trstctl-signer; \
	 env -u TRSTCTL_PERF_INSTRUMENTED_TIMEOUT TRSTCTL_PERF_SIGNER_BIN=$(PERF_SIGNER_BIN) scripts/perf/run-local.sh --profile live --out "$$out"; \
	 python3 scripts/perf/live-baseline.py compare "$$baseline" "$$out"

.PHONY: coverage-critical
coverage-critical: ## Enforce the per-package coverage floor on security-critical packages (consumes cover.out.nogen from `make test`)
	@CRITICAL_COVERAGE_MIN=$(CRITICAL_COVERAGE_MIN) CRITICAL_COVERAGE_MIN_TIER2=$(CRITICAL_COVERAGE_MIN_TIER2) bash scripts/ci/coverage-critical.sh $(COVERPROFILE).nogen

.PHONY: cover
cover: test ## Alias for `make test`; writes cover.out and prints per-function coverage
	@$(GO) tool cover -func=$(COVERPROFILE).nogen | tail -1

DOD_CENSUS_OUT ?= wiring-census.json
DOD_CARD ?=
DOD_CAPABILITY ?=
# Keep compilation artifacts across reboots by default. Operators can still
# isolate or relocate the cache with TRSTCTL_DOD_GOCACHE.
DOD_GOCACHE_DEFAULT := $(if $(XDG_CACHE_HOME),$(XDG_CACHE_HOME),$(HOME)/.cache)/trstctl/dodcensus-gocache
DOD_SELECTION :=
ifneq ($(strip $(DOD_CARD)),)
DOD_SELECTION += --card $(DOD_CARD)
endif
ifneq ($(strip $(DOD_CAPABILITY)),)
DOD_SELECTION += --capability $(DOD_CAPABILITY)
endif

.PHONY: dod-gate
dod-gate: ## Prove every required capability is compiled, production-assembled, and non-sentinel served
	@echo ">> definition-of-done wiring census (manifest-pinned shipped profiles)"
	@if [ -n "$(strip $(DOD_CARD))" ] && [ -n "$(strip $(DOD_CAPABILITY))" ]; then \
		echo "dod-gate: choose only one of DOD_CARD or DOD_CAPABILITY" >&2; exit 2; \
	fi
	@$(MAKE) --no-print-directory dod-selftests
	@TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" $(GO) run ./tools/dodcensus \
		--repo . --manifest tools/dodcensus/manifest.json --out "$(DOD_CENSUS_OUT)" $(DOD_SELECTION)

# CI runs the census as parallel shards (owner decision 2026-11-02: split the Go
# test jobs, dod-gate included): each shard runs the runtime groups the measured
# partition gives it (tools/dodcensus/shard-weights.json), and the required
# check merges the shard receipts into wiring-census.json and checks the product
# claims against it. `make dod-gate` runs the same census whole.
DOD_SHARD ?= 0
DOD_SHARDS ?= 1

.PHONY: dod-cache
dod-cache:
	@set -eu; cache="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}"; \
		if [ ! -e "$$cache" ]; then (umask 077; mkdir -p "$$cache"); fi

.PHONY: dod-selftests
dod-selftests: dod-cache ## The census tool's own tests and the production-assembly canary
	@PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/dodcensus/substrates -p 'pqc_interop_test.py' -v
	@TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" $(GO) test ./tools/dodcensus/... -count=1
	@TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" $(GO) test ./internal/server -run '^TestDODGateProductionAssemblyCanary$$' -count=1
	@TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" $(GO) test -tags 'trstctl_dodproof trstctl_dodprojectiontest' ./internal/server -run '^TestDODPendingManagedKeyApprovalWaitsForProjection$$' -count=1

.PHONY: dod-census-shard
dod-census-shard: dod-cache ## Run census shard DOD_SHARD of DOD_SHARDS into wiring-census.part-DOD_SHARD.json
	@echo ">> definition-of-done wiring census, shard $(DOD_SHARD) of $(DOD_SHARDS)"
	@TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" $(GO) run ./tools/dodcensus \
		--repo . --manifest tools/dodcensus/manifest.json --shard $(DOD_SHARD) --shards $(DOD_SHARDS) --out wiring-census.part-$(DOD_SHARD).json

.PHONY: dod-census-merge
dod-census-merge: dod-cache ## Merge shards 0..DOD_SHARDS-1 into wiring-census.json and check the product claims against it
	@set -eu; parts=""; for i in $$(seq 0 $$(( $(DOD_SHARDS) - 1 ))); do parts="$$parts wiring-census.part-$$i.json"; done; \
	TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" $(GO) run ./tools/dodcensus \
		--repo . --manifest tools/dodcensus/manifest.json --merge --out "$(DOD_CENSUS_OUT)" $$parts

DOD_ARM64_CENSUS_OUT ?= wiring-census-arm64.json

# The arm64 proof profile runs the managed-key production assembly against the
# release jobs' linux/arm64 artifacts. Emulation cannot qualify those bytes, so
# the target refuses anything but a native arm64 Docker host.
.PHONY: dod-gate-arm64
dod-gate-arm64: ## Prove managed-key custody on the linux/arm64 release artifacts (native arm64 Docker host)
	@echo ">> definition-of-done arm64 proof profile (tools/dodcensus/manifest-arm64.json)"
	@if [ -n "$(strip $(DOD_CARD))" ] && [ -n "$(strip $(DOD_CAPABILITY))" ]; then \
		echo "dod-gate-arm64: choose only one of DOD_CARD or DOD_CAPABILITY" >&2; exit 2; \
	fi
	@arch="$$(docker info --format '{{.Architecture}}' 2>/dev/null || true)"; \
		case "$$arch" in aarch64|arm64) ;; \
		*) echo "dod-gate-arm64: needs a native arm64 Docker host, found '$$arch'" >&2; exit 2 ;; esac
	@set -eu; cache="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}"; \
		if [ ! -e "$$cache" ]; then (umask 077; mkdir -p "$$cache"); fi
	@TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" $(GO) test ./tools/dodcensus/... -count=1
	@TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" $(GO) run ./tools/dodcensus \
		--repo . --manifest tools/dodcensus/manifest-arm64.json --out "$(DOD_ARM64_CENSUS_OUT)" $(DOD_SELECTION)

PQC_OPERATOR_LAB_OUT ?= dist/pqc-operator-lab-licensed.tar.gz

.PHONY: pqc-operator-lab
pqc-operator-lab: ## Run the offline shipped-binary PQC rehearsal and archive non-secret receipts
	@TRSTCTL_DOD_GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" GOCACHE="$${TRSTCTL_DOD_GOCACHE:-$(DOD_GOCACHE_DEFAULT)}" \
		$(GO) run ./tools/pqclab --repo . --out "$(PQC_OPERATOR_LAB_OUT)"

.PHONY: journey-census journey-census-check
journey-census: ## Regenerate journey served badges and console data from wiring-census.json
	@python3 scripts/docs/render-journey-served.py

journey-census-check: ## Fail when journey served claims drift from a fresh wiring census
	@python3 scripts/docs/render-journey-served.py --check

# Per-target fuzz budget for the smoke run (FUZZ-003). Short enough for a per-PR
# CI gate; the nightly job overrides it (e.g. FUZZ_SMOKE_TIME=120s) for depth.
FUZZ_SMOKE_TIME ?= 10s
# Run one fuzz worker per target by default. The smoke target already visits every
# FuzzXxx serially; ten workers made CPU-heavy parsers miss Go's shutdown deadline
# and produced a red result on a different healthy target each run. Nightly or lab
# jobs can raise this explicitly when the runner has a measured CPU budget.
FUZZ_SMOKE_PARALLEL ?= 1
# CI splits the targets over FUZZ_SHARDS lanes (scripts/ci/fuzz-shard.py: a package's
# targets stay together, packages balanced by target count): 148 targets at 15 s each
# outgrew one job's 30 minutes (owner decision 2026-11-02: split, never shorten).
# FUZZ_CI_SHARDS is the ci.yml matrix; make test-selftests checks the partition.
FUZZ_SHARD ?= 0
FUZZ_SHARDS ?= 1
FUZZ_CI_SHARDS ?= 8

.PHONY: fuzz-smoke
fuzz-smoke: ## Run every Go fuzz target for a short budget against its committed seed corpus (FUZZ-003)
	@echo ">> fuzz-smoke (each FuzzXxx for $(FUZZ_SMOKE_TIME); committed seeds replayed first; shard $(FUZZ_SHARD) of $(FUZZ_SHARDS))"
	@set -euo pipefail; \
	fail=0; \
	while read -r pkg fn; do \
		echo ">> $$pkg $$fn"; \
		out="$$(mktemp)"; status=0; \
		if [[ "$$pkg" == ./internal/crypto/crewjamsaml/* ]]; then \
			(cd internal/crypto/crewjamsaml && $(GO) test "./$${pkg#./internal/crypto/crewjamsaml/}" -run='^$$' -fuzz="^$$fn$$" -fuzztime=$(FUZZ_SMOKE_TIME) -parallel=$(FUZZ_SMOKE_PARALLEL)) 2>&1 | tee "$$out" || status=$$?; \
		else \
			$(GO) test "$$pkg" -run='^$$' -fuzz="^$$fn$$" -fuzztime=$(FUZZ_SMOKE_TIME) -parallel=$(FUZZ_SMOKE_PARALLEL) 2>&1 | tee "$$out" || status=$$?; \
		fi; \
		python3 scripts/ci/fuzz-outcome.py --target "$$fn" --status "$$status" --budget "$(FUZZ_SMOKE_TIME)" < "$$out" || fail=1; \
		rm -f "$$out"; \
	done < <( \
		grep -rEl '^func Fuzz[A-Za-z0-9_]+\(' --include='*_test.go' internal ee | while read -r f; do \
			pkg="./$$(dirname "$$f")"; \
			grep -oE '^func (Fuzz[A-Za-z0-9_]+)\(' "$$f" | sed -E 's/^func //; s/\(//' | while read -r fn; do \
				echo "$$pkg $$fn"; \
			done; \
		done | sort -u | python3 scripts/ci/fuzz-shard.py --shard $(FUZZ_SHARD) --shards $(FUZZ_SHARDS) \
	); \
	if [ "$$fail" -ne 0 ]; then echo "FAIL: a fuzz target crashed (see above)"; exit 1; fi; \
	echo ">> fuzz-smoke: all targets clean"

.PHONY: chaos
chaos: ## Run the fault-injection / chaos suite over the embedded spine (RESIL-005)
	@echo ">> chaos: fault injection over embedded PostgreSQL + in-process NATS (build tag: chaos)"
	$(GO) test -tags=chaos -race -count=1 -run '^TestChaos' ./internal/orchestrator/... ./internal/signing/...
	@echo ">> chaos: all fault-injection scenarios held the safe failure direction"

.PHONY: perf-smoke
perf-smoke: ## Run the committed hot-path performance SLO smoke gate (PERF-001/002/003)
	@out="$${PERF_OUT:-$${TMPDIR:-/tmp}/trstctl-perf-smoke.json}"; \
	echo ">> perf-smoke ($$out)"; \
	scripts/perf/run-local.sh --profile smoke --out "$$out"

.PHONY: perf-live
perf-live: ## Run the served hot-path live load gate with realistic and peak phases (PERF-001)
	@set -euo pipefail; out="$${PERF_LIVE_OUT:-$${TMPDIR:-/tmp}/trstctl-perf-live.json}"; \
	case "$${PERF_BETA_ISSUANCE:-false}" in false) profile=live ;; true) profile=live-beta ;; *) echo "PERF_BETA_ISSUANCE must be true or false" >&2; exit 2 ;; esac; \
	echo ">> perf-live ($$profile, $$out)"; \
	mkdir -p $(BIN_DIR); \
	$(GO_BUILD) -o $(PERF_SIGNER_BIN) ./cmd/trstctl-signer; \
	env -u TRSTCTL_PERF_INSTRUMENTED_TIMEOUT TRSTCTL_PERF_SIGNER_BIN=$(PERF_SIGNER_BIN) scripts/perf/run-local.sh --profile "$$profile" --out "$$out"

.PHONY: perf-capacity
perf-capacity: ## Recompute the measured capacity and cost calibration artifact (PERF-004)
	@out="$${PERF_CAPACITY_OUT:-scripts/perf/artifacts/capacity-measurement-baseline.json}"; \
	echo ">> perf-capacity ($$out)"; \
	scripts/perf/run-capacity-calibration.sh --out "$$out"

.PHONY: usability-first-run
usability-first-run: ## Regenerate and verify the first-run usability receipt (TRACE-010)
	@echo ">> usability-first-run"
	node scripts/usability/measure-first-run.mjs
	python3 scripts/usability/verify-release-evidence.py

.PHONY: usability-release-check
usability-release-check: ## Fail release notes that claim NPS/operator satisfaction without measured evidence
	@notes="$${TRSTCTL_RELEASE_NOTES_FILE:-}"; \
	if [ -n "$$notes" ]; then \
		python3 scripts/usability/verify-release-evidence.py --release-notes "$$notes"; \
	else \
		python3 scripts/usability/verify-release-evidence.py --release-notes-text "$${TRSTCTL_RELEASE_NOTES_TEXT:-trstctl local release}"; \
	fi

.PHONY: soak
soak: ## Run the endurance/soak gate self-test: fail on an induced leak, pass on a healthy series (PERF-004)
	@set -e; out="$${SOAK_OUT:-$${TMPDIR:-/tmp}/trstctl-soak.json}"; \
	echo ">> soak: self-test (induced leak must fail, healthy series must pass) -> $$out"; \
	scripts/perf/soak.sh --selftest-fail --verify-leak --out "$$out.fail"; \
	scripts/perf/soak.sh --selftest-ok --out "$$out"; \
	echo ">> soak: healthy series passed; trend report at $$out"

.PHONY: soak-capture
soak-capture: ## Capture and analyze a real local eval-stack sustained-load soak series (PERF-003)
	@set -e; \
	series="$${SOAK_SERIES_OUT:-$${TMPDIR:-/tmp}/trstctl-soak-series.json}"; \
	report="$${SOAK_REPORT_OUT:-$${TMPDIR:-/tmp}/trstctl-soak-trend.json}"; \
	echo ">> soak-capture: series=$$series report=$$report"; \
	scripts/perf/capture-soak-series.sh --out "$$series"; \
	scripts/perf/soak.sh --in "$$series" --out "$$report" --profile captured-soak; \
	echo ">> soak-capture: trend report at $$report"

.PHONY: spine-burst
spine-burst: ## Capture and analyze an event-spine burst artifact (SPINE-002; default CAP-SMALL)
	@set -e; \
	profile="$${SPINE_BURST_PROFILE:-cap-small}"; \
	default_series="scripts/perf/artifacts/spine-burst-$${profile}.json"; \
	series="$${SPINE_BURST_OUT:-$$default_series}"; \
	report="$${SPINE_BURST_REPORT_OUT:-$${TMPDIR:-/tmp}/trstctl-spine-burst-trend.json}"; \
	echo ">> spine-burst: profile=$$profile series=$$series report=$$report"; \
	scripts/perf/run-spine-burst.sh --profile "$$profile" --out "$$series"; \
	scripts/perf/soak.sh --in "$$series" --out "$$report" --profile "spine-burst-$$profile"; \
	echo ">> spine-burst: trend report at $$report"

.PHONY: perf-scale
perf-scale: ## Run the enterprise-scale harness once (A266): switching-kit inventory, a fleet on ACM targets, a renewal storm (SCALE_INVENTORY, SCALE_RENEWALS, SCALE_CLIENTS, SCALE_OUT)
	scripts/perf/run-scale.sh

.PHONY: lint lint-partial lint-go
lint-partial: ## Run gofmt, go vet, architecture lint, and action-pin checks; warn if optional lint tools (golangci-lint, actionlint, node for the web console checks) are absent
	@$(MAKE) -f $(firstword $(MAKEFILE_LIST)) lint LINT_ALLOW_PARTIAL=1

lint-go: ## Run both Go modules through golangci-lint; any failure stops the gate
	@set -e; golangci_lint=""; \
	if command -v golangci-lint >/dev/null 2>&1; then golangci_lint="golangci-lint"; \
	elif [ -x "$(GO_TOOL_BIN)/golangci-lint" ]; then golangci_lint="$(GO_TOOL_BIN)/golangci-lint"; fi; \
	if [ -n "$$golangci_lint" ]; then \
		echo ">> golangci-lint"; \
		if [ "$$golangci_lint" = "golangci-lint" ]; then golangci-lint run $(GO_PACKAGE_DIRS); else "$$golangci_lint" run $(GO_PACKAGE_DIRS); fi; \
		echo ">> golangci-lint (Go SDK module, from its own root; A250-L1)"; \
		(cd clients/sdk/go && if [ "$$golangci_lint" = "golangci-lint" ]; then golangci-lint run ./...; else "$$golangci_lint" run ./...; fi); \
	elif [ "$${LINT_ALLOW_PARTIAL:-0}" = "1" ]; then \
		echo "!! ============================================================"; \
		echo "!! WARNING: golangci-lint NOT installed — SKIPPING it (CODE-005)."; \
		echo "!! errcheck / staticcheck / unused did NOT run; this is a PARTIAL"; \
		echo "!! lint. Run 'make tools' and then 'make lint' for the full gate."; \
		echo "!! ============================================================"; \
	else \
		echo "FAIL: golangci-lint is not installed, so make lint would skip errcheck/staticcheck/unused. Run 'make tools' or use 'make lint-partial' deliberately." >&2; \
		exit 1; \
	fi

lint: ## Run the full lint gate: gofmt, go vet, architecture lint, golangci-lint, actionlint, web console eslint/prettier/embed-freshness, and action-pin checks
	@echo ">> gofmt"
	@set -euo pipefail; \
	unformatted=$$(git ls-files -z --cached --others --exclude-standard -- '*.go' ':!:**/testdata/**' | xargs -0 sh -c 'for file do if [ -f "$$file" ]; then gofmt -l -s "$$file" || exit; fi; done' sh); \
	if [ -n "$$unformatted" ]; then \
		echo "These files are not gofmt-clean (run: gofmt -w -s .):"; \
		echo "$$unformatted"; \
		exit 1; \
	fi
	@echo ">> go vet"
	$(GO) vet $(GO_PACKAGES)
	@echo ">> trstctllint (architecture rules: AN-1, AN-3, AN-5, AN-8, crypto-agility)"
	@set -eu; \
	vettool=$$(mktemp "$${TMPDIR:-/tmp}/trstctllint.XXXXXX"); \
	test -n "$$vettool"; test -f "$$vettool"; \
	trap 'rm -f "$$vettool"' EXIT; \
	$(GO) build -o "$$vettool" ./tools/trstctllint; \
	$(GO) vet -vettool="$$vettool" $(GO_PACKAGES)
	@# golangci-lint carries errcheck/staticcheck/unused — a real part of the gate.
	@# When it is missing we must NOT pass silently (CODE-005): make lint is the
	@# full gate and fails closed by default. Developers who explicitly want only
	@# the cheap local subset must run the intentionally named make lint-partial.
	@python3 scripts/ci/lint_go_gate_test.py
	@$(MAKE) --no-print-directory lint-go
	@actionlint_bin=$$(command -v actionlint 2>/dev/null || true); \
	if [ -z "$$actionlint_bin" ] && [ -x "$(GO_TOOL_BIN)/actionlint" ]; then actionlint_bin="$(GO_TOOL_BIN)/actionlint"; fi; \
	if [ -n "$$actionlint_bin" ]; then \
		echo ">> actionlint (GitHub Actions workflows)"; "$$actionlint_bin"; \
	elif [ "$${LINT_ALLOW_PARTIAL:-0}" = "1" ]; then \
		echo "!! WARNING: actionlint NOT installed — SKIPPING workflow lint (install with: make tools)"; \
	else \
		echo "FAIL: actionlint is not installed, so make lint would skip workflow lint. Run 'make tools' or use 'make lint-partial' deliberately." >&2; \
		exit 1; \
	fi
	@# OPP-C05/OPP-C02: the web console is part of the served product, so its
	@# eslint, prettier and embed-freshness checks are part of the gate; that drift
	@# used to accumulate silently because make lint ran Go checks only. Node is an
	@# optional tool on a Go-only machine, so the block follows the golangci-lint /
	@# actionlint convention (CODE-005): present -> run; missing -> fail closed, or
	@# skip loudly under lint-partial. It sits after those discoveries on purpose:
	@# a machine without golangci-lint must still fail with the CODE-005 message.
	@if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then \
		echo ">> web deps (exact lock digest)" && \
		scripts/ci/install-web-deps.sh web >/dev/null && \
		echo ">> web lint (eslint --max-warnings=0)" && \
		$(WEB_NPM) run lint && \
		echo ">> web format:check (prettier)" && \
		$(WEB_NPM) run format:check && \
		echo ">> web embed freshness (OPP-C02: dist must be built from the checked-in console source)" && \
		scripts/ci/web-source-digest.sh --check; \
	elif [ "$${LINT_ALLOW_PARTIAL:-0}" = "1" ]; then \
		echo "!! WARNING: node/npm NOT installed — SKIPPING the web console eslint, prettier and embed-freshness checks (OPP-C05/OPP-C02); this is a PARTIAL lint."; \
	else \
		echo "FAIL: node/npm are not installed, so make lint would skip the web console eslint/prettier/embed-freshness checks. Install Node.js 22.13+ (22.x), 24.x, or 26.x and npm 10+ from https://nodejs.org/en/download or use 'make lint-partial' deliberately." >&2; \
		exit 1; \
	fi
	@echo ">> third-party GitHub Actions are SHA-pinned (SUPPLY-002)"
	@bash scripts/ci/check-actions-pinned_selftest.sh >/dev/null
	@bash scripts/ci/check-actions-pinned.sh .
	@echo ">> release Go setup cache policy"
	@python3 scripts/ci/check-release-go-cache_test.py
	@python3 scripts/ci/check-release-go-cache.py .github/workflows/release.yml
	@echo ">> web dependency reuse guard self-test"
	@bash scripts/ci/install-web-deps_selftest.sh >/dev/null
	@# ee/ ratchet runs LAST, deliberately: as a prerequisite it executed before the
	@# golangci-lint discovery above and made `make lint` fail with "golangci-lint is
	@# required" instead of the fail-closed message CODE-005 asserts. It also honors
	@# LINT_ALLOW_PARTIAL, because lint-partial is the explicit escape hatch for a
	@# machine without the optional tools and must stay usable there.
	@if [ "$${LINT_ALLOW_PARTIAL:-0}" = "1" ]; then \
		echo "!! WARNING: ee/ lint ratchet NOT run by lint-partial; run 'make ee-lint-ratchet' for it."; \
	else \
		$(MAKE) -f $(firstword $(MAKEFILE_LIST)) ee-lint-ratchet; \
	fi

.PHONY: editions-gate editions-gate-build editions-gate-tests paid-code-check paid-code-release-check license-keys-check
# All stock client cases that need only the bundled database. Kubernetes
# and LocalStack exercise separate substrates and require their own labs.
VAULT_CLI_CASES := TestVaultCLICompatibilityAgainstServedHandler|TestServedVaultDatabaseCredentialsWithTheStockCLI|TestServedVaultEngineConfigPathsWithTheStockCLIA203L2|TestVaultCLIShowsWhyPKIIssueIsRefused|TestServedDynamicProvidersInRestrictedEnvironmentsA235L2

.PHONY: vault-compat-gate
vault-compat-gate: ## Run the Vault/OpenBao shim acceptance against a real CLI (TEST-VAULT-001)
	@echo ">> vault-compat-gate (real vault/openbao CLI, non-skipped)"
	@if [ -z "$${TRSTCTL_VAULT_BIN:-}" ] && ! command -v vault >/dev/null 2>&1; then 		echo "FAIL: TEST-VAULT-001 requires a real vault/openbao CLI; set TRSTCTL_VAULT_BIN or install 'vault'" >&2; 		exit 1; 	fi
	@set -eo pipefail; $(GO) test ./internal/server -run '^($(VAULT_CLI_CASES))$$' -count=1 -json | \
		python3 -I scripts/ci/verify_go_passes.py '$(VAULT_CLI_CASES)'

# A parent test can pass even if its engine skipped every review scenario.
# Require each named decision, disconnect and capacity check independently.
.PHONY: pam-database-reviews
pam-database-reviews: ## Exercise command approval on pinned MySQL, MongoDB, Redis and ClickHouse fixtures
	@set -euo pipefail; \
	for engine in MySQL Mongo Redis ClickHouse; do \
		test="TestServed$${engine}CommandReviewWaitsAndCancelsA262"; \
		children="$$test/approve|$$test/disconnect"; \
		if [[ "$$engine" == ClickHouse ]]; then children+="|$$test/pipeline_disconnect|$$test/capacity"; fi; \
		$(GO) test ./internal/server -run "^$$test\$$" -count=1 -json | \
			python3 -I scripts/ci/verify_go_passes.py "$$test" "$$children"; \
	done

# A separate stock client must cross the CLI's same-user admission check.
# The in-process command review tests cannot exercise that OS boundary.
.PHONY: pam-database-clients
pam-database-clients: ## Verify gateway sessions and command refusals with four stock database clients
	@set -euo pipefail; \
	for engine in MySQL Mongo Redis ClickHouse; do \
		cases="TestServed$${engine}CommandRuleBlocksAndRecordsA262|TestServedGateway$${engine}SessionsA256"; \
		$(GO) test ./internal/server -run "^($$cases)\$$" -count=1 -json | \
			python3 -I scripts/ci/verify_go_passes.py "$$cases"; \
	done

.PHONY: ee-test
ee-test: ## Run the ee/ unit tests with a coverage floor (TEST-EE-CI-001)
	@echo ">> ee/ unit tests (race + coverage floor $(EE_COVERAGE_MIN)%)"
	@set -euo pipefail; \
	packages=(); while IFS= read -r package; do \
		if [ "$$package" != 'trstctl.com/trstctl/ee/enterpriseauth' ]; then packages+=("$$package"); fi; \
	done < <($(GO) list ./ee/...); \
	test "$${#packages[@]}" -gt 0; \
	python3 scripts/ci/go-test-units.py --go '$(GO)' --parallelism 2 --timeout 10m --coverpkg './ee/...' --coverprofile $(COVERPROFILE).ee \
		"$${packages[@]}" ./ee/enterpriseauth#0/3 ./ee/enterpriseauth#1/3 ./ee/enterpriseauth#2/3; \
	$(GO) test ./internal/estate -run '^TestEstateReadingMemoryIsBounded$$' -count=1 -timeout 10m; \
	scripts/ci/coverage-normalize.sh $(COVERPROFILE).ee $(COVERPROFILE).ee.normalized; \
	mv $(COVERPROFILE).ee.normalized $(COVERPROFILE).ee; \
	total=$$($(GO) tool cover -func=$(COVERPROFILE).ee | awk '/^total:/ {print $$3}' | tr -d '%'); \
	echo ">> ee/ coverage: $$total% (minimum $(EE_COVERAGE_MIN)%)"; \
	awk -v t="$$total" -v m=$(EE_COVERAGE_MIN) 'BEGIN { if (t+0 < m+0) exit 1 }' || \
		{ echo "FAIL: ee/ coverage $$total% is below the required $(EE_COVERAGE_MIN)%"; exit 1; }

editions-gate: editions-gate-build editions-gate-tests ## Prove the editions one-way valve and core-only build

paid-code-check: ## Fail when paid code is outside ee/ without an entry in tools/paidcode/paid-code.yaml
	@echo ">> paid code list (tools/paidcode/paid-code.yaml)"
	@$(GO) run ./tools/paidcode -check

paid-code-release-check: ## As paid-code-check, and also fail while anything still has to move (release candidates)
	@$(GO) run ./tools/paidcode -release

license-keys-check: ## Every recipe that builds a program which checks a license bakes the vendor's public keys in
	@python3 scripts/release/check-license-keys.py
	@python3 scripts/release/check-license-keys_selftest.py

editions-gate-build: paid-code-check license-keys-check ## The paid code list, the editions import guard, the trstctl_core build and its dependency graph (zero ee/)
	@echo ">> editions import guard self-test"
	@SELFTEST=1 ./scripts/check_editions_imports.sh
	@echo ">> trstctl_core build"
	@$(GO) build -tags trstctl_core -o /dev/null ./cmd/trstctl
	@$(GO) build -tags trstctl_core -o /dev/null ./cmd/trstctl-signer
	@echo ">> trstctl_core dependency graph links zero ee/"
	@# A failed dependency query must never look like an empty list of commercial imports.
	@$(GO) list -tags trstctl_core -deps ./cmd/trstctl ./cmd/trstctl-signer ./cmd/trstctl-agent >/dev/null
	@$(GO) list -deps ./cmd/trstctl-cli ./cmd/trstctl-operator ./cmd/trstctl-authority ./cmd/trstctl-agent >/dev/null
	@if $(GO) list -tags trstctl_core -deps ./cmd/trstctl | grep -E '^$(MODULE)/ee(/|$$)' >/dev/null; then \
		echo "FAIL: trstctl_core build links ee/ packages" >&2; \
		$(GO) list -tags trstctl_core -deps ./cmd/trstctl | grep -E '^$(MODULE)/ee(/|$$)' >&2; \
		exit 1; \
	fi
	@echo ">> the core signer, the core agent, the command line, the operator and the authority link zero ee/"
	@if $(GO) list -tags trstctl_core -deps ./cmd/trstctl-signer ./cmd/trstctl-agent | grep -E '^$(MODULE)/ee(/|$$)'; then \
		echo "FAIL: the trstctl_core signer or agent links ee/ packages" >&2; \
		exit 1; \
	fi
	@if $(GO) list -deps ./cmd/trstctl-cli ./cmd/trstctl-operator ./cmd/trstctl-authority | grep -E '^$(MODULE)/ee(/|$$)'; then \
		echo "FAIL: a program without an attach file links ee/ packages" >&2; \
		exit 1; \
	fi
	@echo ">> the ordinary agent links no ee/ package but the one for keys in an appliance's HSM"
	@if $(GO) list -deps ./cmd/trstctl-agent | grep -E '^$(MODULE)/ee(/|$$)' | grep -v -x -F '$(MODULE)/ee/appliancehsm/device'; then \
		echo "FAIL: the ordinary agent links another ee/ package" >&2; \
		exit 1; \
	fi
	@echo ">> trstctl_core dependency graph links the core families, consolidated CBOM, forest migration and ServiceNow sync"
	@for pkg in succession agentid reconcile decommission pqc estate adcsforests cmdbsync; do \
		if ! $(GO) list -tags trstctl_core -deps ./cmd/trstctl | grep -qE "^$(MODULE)/internal/$$pkg(/|$$)"; then \
			echo "FAIL: trstctl_core build does not link internal/$$pkg; the core families attach in every build" >&2; exit 1; \
		fi; \
	done

# editions-gate-tests (owner decision 2026-11-02): the trstctl_core build changes only the packages with a file whose
# //go:build line mentions it (today cmd/trstctl and cmd/trstctl-signer); every other package's test binary is the
# default build's, which the race lanes run. So the gate runs the tests of exactly those packages under the tag,
# derived from the files so a newly tagged file is tested automatically (an empty list fails), and compiles every
# package and test under the tag with go vet.
editions-gate-tests: ## trstctl_core: test the packages the tag changes, and compile every package and test under it
	@set -euo pipefail; pkgs="$$( $(EDITIONS_TAGGED_PACKAGES) )" || { echo "FAIL: editions package selection failed" >&2; exit 1; }; \
	[ -n "$$pkgs" ] || { echo "FAIL: no tracked Go file carries a trstctl_core build constraint; the editions gate tests nothing"; exit 1; }; \
	echo ">> trstctl_core tests of the packages the tag changes: $$(echo $$pkgs)"; \
	GOFLAGS="$${GOFLAGS:-} -timeout=$(SERVER_COMPLEMENTARY_TIMEOUT)" $(GO) test -tags trstctl_core -count=1 $$pkgs
	@echo ">> trstctl_core compile of every package and test (go vet -tags trstctl_core ./...)"
	@$(GO) vet -tags trstctl_core ./...

.PHONY: claim-traceability-check
claim-traceability-check: ## Verify ee/docs/claim-traceability.md regenerates byte-identical from core and ee/ claim citations, with zero integrity findings
	@echo ">> claim-traceability-check (ee/docs/claim-traceability.md is generated; a stale table or any integrity finding fails)"
	@python3 scripts/ci/extract-claim-traceability.py --check --strict

.PHONY: cwe-docs-check
cwe-docs-check: ## Verify docs/security/cwe-register.md + cwe-coverage.md regenerate byte-identical from the tree's #nosec waivers
	@echo ">> cwe-docs-check (CWE register/coverage are generated; a stale page or reasonless waiver fails)"
	@python3 scripts/ci/gen-cwe-docs.py --check

.PHONY: cbom-docs-check
cbom-docs-check: ## Verify docs/design/cbom-coverage.md regenerates byte-identical from the internal/cbom/coverage model
	@echo ">> cbom-docs-check (the CBOM coverage design doc is generated from the envelope registry; a stale page fails)"
	@$(GO) run ./tools/cbomcoveragedoc -check

.PHONY: connector-support-docs-check
connector-support-docs-check: ## Verify docs/features/connector-support-matrix.md regenerates byte-identical from the internal/connector census
	@echo ">> connector-support-docs-check (E3: the support matrix is generated from the census; a hand-edited or stale page fails)"
	@$(GO) run ./tools/connectorsupportdoc -check

.PHONY: security-review
security-review: editions-gate ## Security-focused local review for signer, remediation, connectors, XREC, VDEC, and agent delegation delivery paths
	@echo ">> security-review (privileged signer/server/orchestrator/connectors/XREC/VDEC/agent delegation package tests)"
	@$(GO) test ./internal/signing ./internal/server ./internal/orchestrator ./internal/connector/... ./internal/reconcile/... ./internal/decommission/... -count=1
	@$(GO) test -tags integration ./internal/reconcile/intwire/... ./internal/reconcile/conformance/... ./internal/decommission/intwire/... ./internal/decommission/conformance/... ./internal/agentid/intwire/... -count=1 -timeout=15m

.PHONY: web-typecheck web-lint web-format-check web-check
web-typecheck: ## Run the frontend TypeScript no-emit check from the repository root (CODE-002)
	@echo ">> web typecheck"
	@$(WEB_NPM) run typecheck

web-lint: ## Run frontend ESLint from the repository root (CODE-002)
	@echo ">> web lint"
	@$(WEB_NPM) run lint

web-format-check: ## Check frontend formatting from the repository root (CODE-002)
	@echo ">> web format:check"
	@$(WEB_NPM) run format:check

web-check: web-typecheck web-lint web-format-check ## Run the frontend TypeScript, lint, and formatter gates from the repository root (CODE-002)

.PHONY: run
run: ## Build and run the control plane (pass args via ARGS, e.g. ARGS=--version)
	$(GO) run ./cmd/trstctl $(ARGS)

DIST_DIR ?= dist
WIN_ARCH ?= amd64

.PHONY: windows-build
windows-build: ## Cross-compile every package for windows/amd64 (compile check)
	GOOS=windows GOARCH=$(WIN_ARCH) $(GO) build ./...
	GOOS=windows GOARCH=$(WIN_ARCH) $(GO) vet ./...

.PHONY: dist-windows
dist-windows: ## Build the Windows agent + MSI, remote-sign when WINDOWS_CODESIGN_URL is set, and publish SHA-256 sums
	@mkdir -p $(DIST_DIR)
	@echo ">> cross-build trstctl-agent.exe (windows/$(WIN_ARCH))"
	GOOS=windows GOARCH=$(WIN_ARCH) $(GO_BUILD) -o $(DIST_DIR)/trstctl-agent.exe ./cmd/trstctl-agent
	@cp deploy/windows/trstctl-agent.wxs $(DIST_DIR)/trstctl-agent.wxs
	@# Authenticode-sign the binary through the CI remote signer when configured.
	@# The release workflow grants GitHub OIDC to this job; the signing service
	@# holds the HSM/cloud code-signing authority. No PKCS#12 secret is materialized
	@# on the runner.
	@if [ -n "$$WINDOWS_CODESIGN_URL" ]; then \
		echo ">> remote Authenticode-sign trstctl-agent.exe"; \
		scripts/ci/sign-windows-artifact-oidc.sh $(DIST_DIR)/trstctl-agent.exe && \
		echo ">> verify trstctl-agent.exe signature" && \
		scripts/ci/verify-windows-signature.sh $(DIST_DIR)/trstctl-agent.exe; \
	else \
		echo ">> WINDOWS_CODESIGN_URL not set; leaving trstctl-agent.exe unsigned"; \
	fi
	@# The license files of the program: inside the installer, and in a zip beside
	@# the plain download.
	bash scripts/release/legal-files.sh "$(VERSION)" $(DIST_DIR)/licenses $(DIST_DIR)/trstctl-agent.exe
	python3 scripts/release/legal-archive.py $(DIST_DIR)/licenses $(DIST_DIR)/trstctl-agent-windows-licenses.zip
	@# Native WiX v3 supports all service and upgrade elements in the template.
	@if command -v candle.exe >/dev/null 2>&1 && command -v light.exe >/dev/null 2>&1; then \
		set -eu; \
		bash scripts/release/windows-msi.sh "$(DIST_DIR)" "$${TRSTCTL_MSI_VERSION:-}" trstctl-agent.msi "$(WIN_ARCH)"; \
		if [ -n "$${WINDOWS_CODESIGN_URL:-}" ]; then \
			echo ">> remote Authenticode-sign trstctl-agent.msi"; \
			scripts/ci/sign-windows-artifact-oidc.sh $(DIST_DIR)/trstctl-agent.msi && \
			echo ">> verify trstctl-agent.msi signature" && \
			scripts/ci/verify-windows-signature.sh $(DIST_DIR)/trstctl-agent.msi; \
		else \
			echo ">> WINDOWS_CODESIGN_URL not set; leaving trstctl-agent.msi unsigned"; \
		fi; \
	elif [ "$${OS:-}" = Windows_NT ] || [ -n "$${TRSTCTL_MSI_VERSION:-}" ]; then \
		echo "WiX v3 candle.exe and light.exe are required to build the Windows MSI" >&2; exit 1; \
	else \
		if [ -e "$(DIST_DIR)/trstctl-agent.msi" ]; then echo "Existing MSI in $(DIST_DIR) cannot be verified without WiX v3; use a clean DIST_DIR" >&2; exit 1; fi; \
		echo ">> built Windows executable; use native WiX v3 on Windows for the MSI"; \
	fi
	@echo ">> publish SHA-256 sums"
	@( cd $(DIST_DIR) && sha256sum $$(ls trstctl-agent.exe trstctl-agent.msi trstctl-agent-windows-licenses.zip 2>/dev/null) > SHA256SUMS && cat SHA256SUMS )

.PHONY: tools
tools: ## Install developer tooling (golangci-lint v2, govulncheck, actionlint)
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	$(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	$(GO) install github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION)

.PHONY: vuln
vuln: ## Reachability-aware vulnerability scan (pinned govulncheck) over shipped packages
	$(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	$(GOVULNCHECK) ./...
	cd clients/sdk/go && $(abspath $(GOVULNCHECK)) ./...
	cd clients/signing && $(abspath $(GOVULNCHECK)) ./...
	cd $(TF_PROVIDER_DIR) && $(abspath $(GOVULNCHECK)) ./...

.PHONY: audit-verify
audit-verify: ## Verify audit corpus citation, score, and cross-reference integrity (VERIFY-101..103)
	node scripts/audit/verify-corpus.mjs --audit-dir "$(AUDIT_OUTPUTS)" --repo "$(CURDIR)"

.PHONY: sbom
sbom: ## Generate a CycloneDX SBOM of the Go module graph (dist/release-evidence/)
	$(GO) install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@$(CYCLONEDX_GOMOD_VERSION)
	@# Written under dist/release-evidence/ beside the license-audit receipts, not at
	@# the repo root: /dist/ is gitignored, so this generated dependency dump can never
	@# appear as an untracked-and-unignored path that a bulk `git add -A` would stage.
	@mkdir -p dist/release-evidence
	$(CYCLONEDX_GOMOD) mod -json -licenses -output dist/release-evidence/sbom.module.cyclonedx.json
	@test -s dist/release-evidence/sbom.module.cyclonedx.json && echo ">> wrote dist/release-evidence/sbom.module.cyclonedx.json"

.PHONY: license-audit
license-audit: ## Audit shipped Go programs and all npm dependency surfaces (D9)
	@python3 scripts/ci/npm-license-audit_selftest.py
	@python3 scripts/ci/license-audit_selftest.py
	@echo ">> dependency license audit (shipped binaries)"
	@mkdir -p dist/release-evidence
	@python3 scripts/ci/license-audit.py --json dist/release-evidence/license-audit.json
	@python3 scripts/ci/license-audit.py --module sdk --json dist/release-evidence/license-audit-sdk.json
	@python3 scripts/ci/license-audit.py --module signing --json dist/release-evidence/license-audit-signing.json
	@python3 scripts/ci/license-audit.py --module terraform --json dist/release-evidence/license-audit-terraform.json
	@# npm build and deployment dependencies are outside the Go module closure.
	@echo ">> dependency license audit (all npm trees)"
	@python3 scripts/ci/npm-license-audit.py --strict-dev --json dist/release-evidence/npm-license-audit.json
	@python3 scripts/ci/npm-license-audit.py --strict-dev --lock clients/sdk/typescript/package-lock.json --json dist/release-evidence/npm-license-audit-sdk.json
	@python3 scripts/ci/npm-license-audit.py --strict-dev --lock deploy/iac/pulumi/trstctl-resources/package-lock.json --json dist/release-evidence/npm-license-audit-pulumi.json

.PHONY: dependency-freshness
dependency-freshness: ## Validate dependency freshness SLO report and owner queue (CODE-005)
	@echo ">> dependency freshness SLO"
	@node scripts/ci/check-dependency-freshness.mjs

.PHONY: sca
sca: ## Software-composition analysis across all dependency surfaces (Go + npm + embedded-postgres)
	@echo ">> Go module SCA (pinned govulncheck)"; $(MAKE) --no-print-directory vuln
	@echo ">> npm dependency tree SCA (web + TypeScript SDK generator + Pulumi IaC)"; bash scripts/ci/npm-audit-dependency-surfaces.sh
	@echo ">> embedded-postgres runtime-binary provenance + scan"; scripts/supply-chain/verify-embedded-postgres.sh

.PHONY: supply-chain
supply-chain: sbom sca dependency-freshness ## Full supply-chain pass: module SBOM, SCA, and dependency freshness SLO

.PHONY: connector-wasm
connector-wasm: ## Rebuild the embedded first-party connector module (run after changing a connector family)
	@mkdir -p $(BIN_DIR)
	GOFLAGS= GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -buildmode=c-shared -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o $(BIN_DIR)/connector-module.wasm ./internal/connector/wasm/module
	go run ./internal/connector/wasm/host/gen $(BIN_DIR)/connector-module.wasm

.PHONY: generate
generate: ## Regenerate code from .proto (needs protoc + protoc-gen-go + protoc-gen-go-grpc)
	protoc -I . \
		--go_out=. --go_opt=paths=source_relative \
		--go-grpc_out=. --go-grpc_opt=paths=source_relative \
		internal/signing/proto/signer.proto

.PHONY: tidy
tidy: ## Tidy and verify the module graph
	$(GO) mod tidy
	$(GO) mod verify

.PHONY: clean
clean: ## Remove build artifacts
	rm -rf $(BIN_DIR)

.PHONY: web-core
web-core: ## Build the Core console, without ee/, in a throwaway copy of this checkout
	scripts/ci/build-core-console.sh

.PHONY: web
web: ## Install deps, build the web console into internal/webui/dist (embedded by the binary), and verify the embed is a REAL Vite build
	@# Local repeats reuse only a tree stamped for the exact lock digest. CI and
	@# exact-tip proofs force npm ci with CI=true or TRSTCTL_WEB_CLEAN_INSTALL=1.
	scripts/ci/install-web-deps.sh web
	$(WEB_NPM) run build
	@# Stamp only after the build succeeds, before Go embeds and checks this build.
	@scripts/ci/web-source-digest.sh --write
	@# SURFACE-001/006: prove the bundle we just embedded is a real build, not the
	@# "not built" placeholder. `npm run build` already runs the FE↔BE contract check
	@# (gen:api --check); this asserts the embedded artifact end-to-end on the Go side.
	@echo ">> verify embedded console is a real build (TRSTCTL_REQUIRE_BUILT_UI=1)"
	TRSTCTL_REQUIRE_BUILT_UI=1 $(GO) test $(GO_TEST_EXACT_FLAG) ./internal/webui/...

.PHONY: web-contract
web-contract: ## Regenerate FE OpenAPI and capability contracts; commit the reviewed diff
	cd web && npm run gen:api
	cd web && npm run gen:feature-contracts

.PHONY: feature-parity-check
feature-parity-check: ## Fail on invalid capability stages, stale generated contracts, backend-without-UI, or ghost UI
	$(GO) test $(GO_TEST_EXACT_FLAG) ./internal/featureparity ./tools/featureparityreport
	cd web && npm run gen:feature-contracts -- --check
	cd web && npm run test -- --run web/src/__tests__/feature_contract.test.ts web/src/__tests__/feature_contract_parity.test.ts

.PHONY: feature-parity-report
feature-parity-report: ## Write the standalone HTML parity panel (override FEATURE_PARITY_REPORT_OUT=...)
	$(GO) run ./tools/featureparityreport --out "$(FEATURE_PARITY_REPORT_OUT)" --candidate "$(FEATURE_PARITY_CANDIDATE)"

.PHONY: sdk
sdk: ## Regenerate the published client SDKs (Go + TypeScript + Python + Java) from the served OpenAPI contract (PRODUCT-007); commit the diff
	./scripts/gen-sdk.sh

.PHONY: sdk-check
sdk-check: ## Verify the published client SDKs are in sync with the served OpenAPI contract; fail on drift (PRODUCT-007)
	./scripts/gen-sdk.sh --check

.PHONY: sdk-test
sdk-test: ## Build and test the Go, TypeScript, Python, and Java client SDKs, the signing clients, and the Terraform provider module
	cd clients/sdk/go && $(GO) build ./... && $(GO) vet ./... && $(GO) test ./... -count=1
	cd clients/signing && $(GO) build ./... && $(GO) vet ./... && $(GO) test ./... -count=1
	cd clients/signing && CGO_ENABLED=0 $(GO) build ./...
	cd $(TF_PROVIDER_DIR) && $(GO) build ./... && $(GO) vet ./... && $(GO) test ./... -count=1
	npm --prefix clients/sdk/typescript ci
	npm --prefix clients/sdk/typescript run typecheck
	npm --prefix clients/sdk/typescript test
	PYTHONPYCACHEPREFIX=$${TMPDIR:-/tmp}/trstctl-sdk-pycache PYTHONPATH=clients/sdk/python/src python3 -m compileall -q clients/sdk/python/src clients/sdk/python/tests
	PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=clients/sdk/python/src python3 -m unittest discover -s clients/sdk/python/tests -v
	clients/sdk/java/scripts/run_tests.sh

.PHONY: sdk-packages
sdk-packages: ## Build the four client SDKs as installable packages of SDK_VERSION into SDK_REGISTRY_DIR (a local registry directory; publishes nothing)
	scripts/release/sdk-packages.sh $(or $(SDK_VERSION),0.1.0) $(or $(SDK_REGISTRY_DIR),dist/sdk-registry)

.PHONY: sdk-install-check
sdk-install-check: ## A250: build the SDK packages, serve them as local registries, install each by exact version in a clean environment and run auth, read, rotate and revoke against a served control plane
	npm --prefix clients/sdk/typescript ci
ifeq ($(TRSTCTL_REQUIRE_JAVA_SDK),1)
	@set -euo pipefail; \
	name=TestServedSDKsInstallFromALocalRegistryA250; \
	log=$$(mktemp "$${TMPDIR:-/tmp}/trstctl-sdk-install.XXXXXX"); \
	if TRSTCTL_SDK_REGISTRY_INSTALL=1 $(GO) test -count=1 -run "^$$name\$$" -json ./internal/server/ > "$$log" && \
		python3 -I scripts/ci/verify_go_passes.py "$$name" "$$name/go|$$name/npm|$$name/pypi|$$name/maven" < "$$log"; then \
		rm -f -- "$$log"; \
	else \
		status=$$?; \
		echo "SDK registry check failed. Private test log at $$log" >&2; \
		grep -Eo 'sdk_registry_install_served_test[.]go:[0-9]+' "$$log" | sort -u >&2 || :; \
		exit "$$status"; \
	fi
else
	TRSTCTL_SDK_REGISTRY_INSTALL=1 $(GO) test -count=1 -run 'TestServedSDKsInstallFromALocalRegistryA250' ./internal/server/
endif

.PHONY: docker-context-check
docker-context-check: ## Prove ignored caches/secrets cannot enter any Docker build stage
	$(if $(filter yes,$(check_compose)),@sh scripts/check-compose.sh)
	./scripts/ci/docker-context-audit.sh

.PHONY: image
image: docker-context-check ## Build the control-plane container image (deploy/docker/Dockerfile)
	docker build -f deploy/docker/Dockerfile \
		--target release \
		--build-arg AGENT_RELEASE_PUBLIC_KEY_B64=$(AGENT_RELEASE_PUBLIC_KEY_B64) \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) \
		-t trstctl:$(VERSION) .

.PHONY: trust-audit
trust-audit: ## Build every image and compare the roots Go loads from each with Mozilla's websites list and the distrust list (network: CCADB only)
	./scripts/ci/trust-audit.sh

.PHONY: fips-image
fips-image: docker-context-check ## Build a FIPS-capable control-plane/signer image using the pinned Go module
	docker build -f deploy/docker/Dockerfile \
		--target release \
		--build-arg GOFIPS140=$(GOFIPS140) --build-arg LICENSE_KEYS_B64=$(LICENSE_KEYS_B64) \
		--build-arg AGENT_RELEASE_PUBLIC_KEY_B64=$(AGENT_RELEASE_PUBLIC_KEY_B64) \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) \
		-t trstctl:$(VERSION)-fips .

# Pinned base references for the cgo agent image. Release resolves both to
# repository@sha256 digests; a local build defaults to the toolchain's tags.
AGENT_PKCS11_BUILD_IMAGE ?= golang:$(shell awk '/^toolchain / {sub(/^go/, "", $$2); print $$2}' go.mod)-bookworm
AGENT_PKCS11_BASE_IMAGE ?= debian:bookworm-slim

.PHONY: agent-pkcs11-image
agent-pkcs11-image: ## Build the cgo agent image that inventories PKCS#11 tokens (deploy/docker/Dockerfile.agent-pkcs11; set BUILD_IMAGE/BASE_IMAGE to pinned refs)
	docker build -f deploy/docker/Dockerfile.agent-pkcs11 $(if $(wildcard ee),,--build-arg EDITION_TAGS=trstctl_core) \
		--build-arg BUILD_IMAGE=$(AGENT_PKCS11_BUILD_IMAGE) --build-arg BASE_IMAGE=$(AGENT_PKCS11_BASE_IMAGE) \
		--build-arg AGENT_RELEASE_PUBLIC_KEY_B64=$(AGENT_RELEASE_PUBLIC_KEY_B64) \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) \
		-t trstctl-agent-pkcs11:$(VERSION) .

.PHONY: compose-up
compose-up: check_compose := yes
compose-up: docker-context-check ## Bring up the evaluation stack (Postgres + NATS + trstctl)
	docker compose -f deploy/docker/docker-compose.yml up --build

.PHONY: reproducible-check
reproducible-check: ## Build shipped binaries and image layers twice; verify byte/layer-identical output
	@set -euo pipefail; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	reproducible_cmds="trstctl trstctl-signer trstctl-agent trstctl-operator trstctl-cli trstctl-license trstctl-spire-upstream-authority trstctl-authority"; \
	for cmd in $$reproducible_cmds; do \
		a="$$tmp/$$cmd.a"; b="$$tmp/$$cmd.b"; \
		echo ">> reproducible binary $$cmd"; \
		$(GO_BUILD) -buildvcs=false -o "$$a" ./cmd/$$cmd; \
		$(GO_BUILD) -buildvcs=false -o "$$b" ./cmd/$$cmd; \
		if cmp -s "$$a" "$$b"; then \
			echo "reproducible: identical binary $$cmd"; \
		else \
			echo "NOT reproducible: $$cmd differs" >&2; \
			exit 1; \
		fi; \
	done; \
	echo ">> reproducible binary terraform-provider-trstctl ($(TF_PROVIDER_DIR) module)"; \
	$(GO_BUILD_TF) -buildvcs=false -o "$$tmp/terraform-provider-trstctl.a" .; \
	$(GO_BUILD_TF) -buildvcs=false -o "$$tmp/terraform-provider-trstctl.b" .; \
	cmp -s "$$tmp/terraform-provider-trstctl.a" "$$tmp/terraform-provider-trstctl.b" || { echo "NOT reproducible: terraform-provider-trstctl differs" >&2; exit 1; }; \
	echo "reproducible: identical binary terraform-provider-trstctl"; \
	echo "reproducible: identical binaries ($$reproducible_cmds terraform-provider-trstctl)"; \
	command -v docker >/dev/null 2>&1 || { echo "docker is required for the reproducible image-layer check" >&2; exit 1; }; \
	docker buildx version >/dev/null 2>&1 || { echo "docker buildx is required for the reproducible image-layer check" >&2; exit 1; }; \
	command -v python3 >/dev/null 2>&1 || { echo "python3 is required for the reproducible image metadata check" >&2; exit 1; }; \
	tag_a="trstctl:reproducible-a"; tag_b="trstctl:reproducible-b"; \
	oci_a="$$tmp/reproducible-a.oci"; oci_b="$$tmp/reproducible-b.oci"; \
	meta_a="$$tmp/reproducible-a.json"; meta_b="$$tmp/reproducible-b.json"; \
	image_digest() { \
		python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["containerimage.digest"])' "$$1"; \
	}; \
	layer_digests() { \
		python3 -c 'import json, sys, tarfile; tf = tarfile.open(sys.argv[1]); idx = json.load(tf.extractfile("index.json")); manifest_digest = idx["manifests"][0]["digest"].split(":", 1)[1]; manifest = json.load(tf.extractfile("blobs/sha256/" + manifest_digest)); print("\n".join(layer["digest"] for layer in manifest["layers"]))' "$$1"; \
	}; \
	build_image() { \
		local tag="$$1"; local oci="$$2"; local meta="$$3"; \
		echo ">> reproducible image layers $$tag"; \
		DOCKER_BUILDKIT=1 SOURCE_DATE_EPOCH=$$(git log -1 --format=%ct HEAD 2>/dev/null || echo 0) \
		docker buildx build \
			--target release \
			--provenance=false \
			--sbom=false \
			--output "type=oci,dest=$$oci,rewrite-timestamp=true" \
			--metadata-file "$$meta" \
			-f deploy/docker/Dockerfile \
			--build-arg VERSION=$(VERSION) \
			--build-arg COMMIT=$(COMMIT) \
			--build-arg DATE=$(DATE) \
			-t "$$tag" . >/dev/null; \
	}; \
	build_image "$$tag_a" "$$oci_a" "$$meta_a"; \
	build_image "$$tag_b" "$$oci_b" "$$meta_b"; \
	image_digest_a=$$(image_digest "$$meta_a"); \
	image_digest_b=$$(image_digest "$$meta_b"); \
	if [ "$$image_digest_a" = "$$image_digest_b" ]; then \
		echo "reproducible: identical release image digest $$image_digest_a"; \
	else \
		echo "NOT reproducible: release image digest differs" >&2; \
		echo "first:  $$image_digest_a" >&2; \
		echo "second: $$image_digest_b" >&2; \
		exit 1; \
	fi; \
	layers_a=$$(layer_digests "$$oci_a"); \
	layers_b=$$(layer_digests "$$oci_b"); \
	if [ "$$layers_a" = "$$layers_b" ]; then \
		echo "reproducible: identical image layers"; \
	else \
		echo "NOT reproducible: image layer digests differ" >&2; \
		echo "first:  $$layers_a" >&2; \
		echo "second: $$layers_b" >&2; \
		exit 1; \
	fi

.PHONY: helm-lint
helm-lint: ## Lint + render the control-plane Helm chart (requires helm)
	helm lint deploy/helm/trstctl \
		--set postgres.dsn='postgres://u:p@pg:5432/trstctl?sslmode=require' \
		--set nats.url='tls://nats:4222' --set nats.existingSecret=trstctl-nats-identity --set kek.generate=true \
		--set signer.auth.tokenCommand=/opt/trstctl-auth/bin/signer-token-provider
	helm template trstctl deploy/helm/trstctl --namespace trstctl \
		--set postgres.dsn='postgres://u:p@pg:5432/trstctl?sslmode=require' \
		--set nats.url='tls://nats:4222' --set nats.existingSecret=trstctl-nats-identity --set kek.generate=true \
		--set signer.auth.tokenCommand=/opt/trstctl-auth/bin/signer-token-provider >/dev/null
	@echo ">> helm chart lints and renders"

.PHONY: ee-lint-ratchet
ee-lint-ratchet: ## Lint ee/ uncapped and fail if the finding count grew past .ee-lint-baseline
	@echo ">> ee lint ratchet (ee/ is not yet in GO_PACKAGES; this stops it getting worse)"
	@set -eu; golangci_lint=""; \
	if command -v golangci-lint >/dev/null 2>&1; then golangci_lint="golangci-lint"; \
	elif [ -x "$(GO_TOOL_BIN)/golangci-lint" ]; then golangci_lint="$(GO_TOOL_BIN)/golangci-lint"; fi; \
	if [ -z "$$golangci_lint" ]; then \
		echo "FAIL: golangci-lint is required for the ee/ ratchet (make install-tools)" >&2; \
		exit 1; \
	fi; \
	python3 scripts/ci/ee-lint-ratchet.py --baseline .ee-lint-baseline -- \
		"$$golangci_lint" run --timeout 25m --issues-exit-code=1 \
		--max-issues-per-linter=0 --max-same-issues=0 --uniq-by-line=false \
		--output.text.path=/dev/null --output.json.path=stdout --show-stats=false ./ee/...

.PHONY: splunk-app
splunk-app: ## Build the deterministic trstctl Splunk app package (no vendor runtime included)
	@mkdir -p bin
	PYTHONDONTWRITEBYTECODE=1 python3 deploy/splunk/tools/package_app.py --output bin/trstctl-splunk.spl

.PHONY: siem-content
siem-content: ## Build the deterministic Elasticsearch/OpenSearch and rsyslog content packs for the audit feeds (P5-L5)
	@mkdir -p bin
	$(GO) run ./tools/siempack --pack elastic --repo . --out bin/trstctl-elastic-content.tar.gz
	$(GO) run ./tools/siempack --pack rsyslog --repo . --out bin/trstctl-rsyslog-content.tar.gz
