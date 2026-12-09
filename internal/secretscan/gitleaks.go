// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/safefile"
)

const (
	// GitleaksPinnedVersion is the scanner version trstctl validates and documents
	// for the served secret-scan bridge. The binary does the detection; this package
	// only invokes it and parses the redacted report metadata.
	GitleaksPinnedVersion = "v8.27.2"
	// GitleaksDefaultRulesActive is the number of rules in the pinned version's
	// embedded default gitleaks.toml. It gives the served API an auditable floor for
	// "the real default scanner is active" without importing the scanner library.
	GitleaksDefaultRulesActive = 213
	GitleaksMinRulesActive     = 140
)

var (
	ErrGitleaksBinaryNotFound = errors.New("secretscan: gitleaks binary not found")
	ErrInvalidScanTarget      = errors.New("secretscan: invalid scan target")
	ErrInvalidScanMode        = errors.New("secretscan: invalid scan mode")
	ErrInvalidCustomRules     = errors.New("secretscan: invalid custom rules")
)

const (
	ScanModeWorkspace  = "workspace"
	ScanModeGitHistory = "git_history"
)

// ScanOptions controls the Gitleaks execution mode. Workspace scans inspect the
// current filesystem; git_history scans every reachable commit in a local Git repo.
type ScanOptions struct {
	Mode            string
	CustomRulesPath string
}

// Report is the redacted metadata returned by a Gitleaks run.
type Report struct {
	Scanner       string
	EngineVersion string
	RulesActive   int
	Mode          string
	CustomRules   bool
	Capabilities  []string
	Findings      []Finding
	// Truncated means the scanner reported more findings than a run keeps
	// (MaxFindingsPerRun); the rest were dropped, not scanned clean.
	Truncated bool
}

// Plan is the effect-free, filesystem-validated description of one future
// Gitleaks run. It contains configuration metadata only. Building it never
// starts Git, Gitleaks, or any other process and never creates a report/config
// file, which makes it safe to expose through an authenticated review route.
type Plan struct {
	TargetPath        string
	TargetRoot        string
	Mode              string
	CustomRulesPath   string
	CustomRulesSHA256 string
	CustomRules       bool
	RulesActive       int
	Capabilities      []string
}

// GitleaksRunner invokes the pinned Gitleaks CLI as a subprocess.
type GitleaksRunner struct {
	Binary             string
	Timeout            time.Duration
	MaxTargetMegabytes int
	// AllowedRoots confines scan targets and custom rules. An empty allowlist
	// admits no local path. The CLI constructor explicitly sets its workspace.
	AllowedRoots        []string
	served              bool
	tenantID            string
	rulesActiveOverride int
}

// NewGitleaksRunner returns a runner. An empty CLI binary resolves from
// TRSTCTL_GITLEAKS_BIN, tools/bin/gitleaks, then PATH at scan time.
func NewGitleaksRunner(binary string) *GitleaksRunner {
	return &GitleaksRunner{Binary: strings.TrimSpace(binary), Timeout: 2 * time.Minute, MaxTargetMegabytes: 50, AllowedRoots: []string{"."}}
}

// NewServedGitleaksRunner uses only the operator's roots for local paths and
// requires an absolute scanner path from configuration or TRSTCTL_GITLEAKS_BIN.
func NewServedGitleaksRunner(binary string, roots []string) *GitleaksRunner {
	runner := NewGitleaksRunner(binary)
	runner.AllowedRoots = append([]string(nil), roots...)
	runner.served = true
	return runner
}

// ForTenant binds every served local file operation to the tenant's dedicated
// directory beneath each operator root. A missing directory grants no path.
func (r *GitleaksRunner) ForTenant(tenantID string) (*GitleaksRunner, error) {
	if r == nil || !r.served || !canonicalScanTenant(tenantID) {
		return nil, fmt.Errorf("%w: tenant scan authority is unavailable", ErrInvalidScanTarget)
	}
	bound := *r
	bound.tenantID = tenantID
	if _, err := bound.scanRoots(); err != nil {
		return nil, err
	}
	return &bound, nil
}

func (r *GitleaksRunner) scanRoots() ([]string, error) {
	if !r.served {
		return r.AllowedRoots, nil
	}
	if !canonicalScanTenant(r.tenantID) {
		return nil, fmt.Errorf("%w: tenant scan authority is unavailable", ErrInvalidScanTarget)
	}
	parents, err := safefile.ScanRoots(r.AllowedRoots)
	if err != nil {
		return nil, fmt.Errorf("%w: operator scan roots must be dedicated directories", ErrInvalidScanTarget)
	}
	roots := make([]string, 0, len(parents))
	for _, parent := range parents {
		child := filepath.Join(parent, r.tenantID)
		info, err := os.Lstat(child)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: tenant scan directory is unavailable", ErrInvalidScanTarget)
		}
		resolved, err := filepath.EvalSymlinks(child)
		if err != nil || !safefile.ContainsPath(parent, resolved) {
			return nil, fmt.Errorf("%w: tenant scan directory is unavailable", ErrInvalidScanTarget)
		}
		roots = append(roots, resolved)
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("%w: tenant scan directory is unavailable", ErrInvalidScanTarget)
	}
	return roots, nil
}

func canonicalScanTenant(tenantID string) bool {
	parsed, err := uuid.Parse(tenantID)
	return err == nil && parsed.String() == tenantID
}

// ValidateLocalTarget performs only filesystem admission. A repository webhook
// uses it before queueing local checkout work, and the worker checks again.
func (r *GitleaksRunner) ValidateLocalTarget(path string) error {
	roots, err := r.scanRoots()
	if err != nil {
		return err
	}
	_, _, err = normalizeTarget(path, roots)
	return err
}

// allowedLocalFile opens the operator-approved root again for each file
// operation. The descriptor-based helper then confines every path component
// even if a tenant swaps a symlink after the preliminary path check.
func (r *GitleaksRunner) allowedLocalFile(path string) (*os.Root, string, error) {
	roots, err := r.scanRoots()
	if err != nil {
		return nil, "", err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", err
	}
	resolved, configuredRoot, err := resolveAllowedPath(abs, roots)
	if err != nil {
		return nil, "", fmt.Errorf("%w: path is outside configured scan roots", ErrInvalidScanTarget)
	}
	rel, err := filepath.Rel(configuredRoot, resolved)
	if err != nil || rel == "." {
		return nil, "", fmt.Errorf("%w: path must name a file inside a scan root", ErrInvalidScanTarget)
	}
	root, err := os.OpenRoot(configuredRoot)
	return root, rel, err
}

// ReadLocalRegular reads a bounded signature file under an operator scan root.
func (r *GitleaksRunner) ReadLocalRegular(ctx context.Context, path string, maxBytes int64) ([]byte, error) {
	root, rel, err := r.allowedLocalFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return safefile.ReadRegularFileNoFollow(ctx, root, rel, maxBytes)
}

// HashLocalRegular streams an artifact digest from a root-confined descriptor.
func (r *GitleaksRunner) HashLocalRegular(ctx context.Context, path string, maxBytes int64) ([]byte, error) {
	root, rel, err := r.allowedLocalFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return safefile.SHA256RegularFileNoFollow(ctx, root, rel, maxBytes)
}

// CopyLocalRegular copies one artifact under an operator scan root into dst
// through a single checked descriptor (M0055).
func (r *GitleaksRunner) CopyLocalRegular(ctx context.Context, path, dst string, maxBytes int64) (int64, error) {
	root, rel, err := r.allowedLocalFile(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = root.Close() }()
	return safefile.CopyRegularFileNoFollow(ctx, root, rel, dst, maxBytes)
}

// RemoveLocalRegular removes only one file under an operator scan root.
func (r *GitleaksRunner) RemoveLocalRegular(path string) error {
	root, rel, err := r.allowedLocalFile(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(rel)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return safefile.ErrNotRegular
	}
	return root.Remove(rel)
}

// Scan runs the default workspace scan for compatibility with older embedders.
func (r *GitleaksRunner) Scan(ctx context.Context, target string) (Report, error) {
	return r.ScanWithOptions(ctx, target, ScanOptions{})
}

// ScanClone scans a checkout this process cloned into its own temporary
// directory. That checkout alone is authorized as this scan's target root.
func (r *GitleaksRunner) ScanClone(ctx context.Context, dir string) (Report, error) {
	clone := *r
	clone.AllowedRoots = []string{dir}
	clone.served = false
	clone.tenantID = ""
	return clone.ScanWithOptions(ctx, dir, ScanOptions{})
}

// Plan validates the exact target, confinement boundary, mode, scanner binary,
// and additive custom rules without starting a process or writing a file.
func (r *GitleaksRunner) Plan(target string, opts ScanOptions) (Plan, error) {
	return r.PlanContext(context.Background(), target, opts)
}

// PlanContext applies the caller's deadline to bounded custom-rule reads.
func (r *GitleaksRunner) PlanContext(ctx context.Context, target string, opts ScanOptions) (Plan, error) {
	mode, err := NormalizeScanMode(opts.Mode)
	if err != nil {
		return Plan{}, err
	}
	roots, err := r.scanRoots()
	if err != nil {
		return Plan{}, err
	}
	targetPath, targetRoot, err := normalizeTarget(target, roots)
	if err != nil {
		return Plan{}, err
	}
	if mode == ScanModeGitHistory {
		root, err := gitRootWithoutProcess(targetPath)
		if err != nil {
			return Plan{}, err
		}
		root, _, err = resolveAllowedPath(root, roots)
		if err != nil {
			return Plan{}, fmt.Errorf("%w: repository root is outside the configured scan roots", ErrInvalidScanTarget)
		}
		targetPath, targetRoot = root, root
	}
	if _, err := r.resolveBinary(); err != nil {
		return Plan{}, err
	}
	rulesActive := GitleaksDefaultRulesActive + TrstctlRulesActive
	if repo, data, repoErr := loadRepositoryGitleaksConfig(ctx, targetPath); repoErr != nil {
		return Plan{}, repoErr
	} else if repo != "" {
		base, _ := countGitleaksRulesData(data)
		rulesActive = base + TrstctlRulesActive
	}
	customRulesPath := ""
	customRulesSHA256 := ""
	if strings.TrimSpace(opts.CustomRulesPath) != "" {
		var data []byte
		customRulesPath, data, err = loadCustomRulesFragment(ctx, opts.CustomRulesPath, roots)
		if err != nil {
			return Plan{}, err
		}
		rulesActive += countCustomRuleTables(data)
		digest, digestErr := boundarycrypto.Digest(boundarycrypto.SHA256, data)
		if digestErr != nil {
			return Plan{}, fmt.Errorf("secretscan: digest custom rules: %w", digestErr)
		}
		customRulesSHA256 = hex.EncodeToString(digest)
	}
	return Plan{
		TargetPath: targetPath, TargetRoot: targetRoot, Mode: mode,
		CustomRulesPath: customRulesPath, CustomRulesSHA256: customRulesSHA256, CustomRules: customRulesPath != "",
		RulesActive: rulesActive, Capabilities: ScanCapabilities(mode, customRulesPath != ""),
	}, nil
}

// ScanWithOptions runs gitleaks against a directory, file, or full Git history. The
// command is executed without a shell, with a report path outside the target tree,
// and with full secret redaction.
func (r *GitleaksRunner) ScanWithOptions(ctx context.Context, target string, opts ScanOptions) (Report, error) {
	mode, err := NormalizeScanMode(opts.Mode)
	if err != nil {
		return Report{}, err
	}
	roots, err := r.scanRoots()
	if err != nil {
		return Report{}, err
	}
	targetPath, targetRoot, err := normalizeTarget(target, roots)
	if err != nil {
		return Report{}, err
	}
	if mode == ScanModeGitHistory {
		root, err := GitTopLevel(ctx, targetPath)
		if err != nil {
			return Report{}, fmt.Errorf("%w: git history scan requires a local repository: %v", ErrInvalidScanTarget, err)
		}
		root, _, err = resolveAllowedPath(root, roots)
		if err != nil {
			return Report{}, fmt.Errorf("%w: repository root is outside the configured scan roots", ErrInvalidScanTarget)
		}
		targetPath = root
		targetRoot = root
	}
	bin, err := r.resolveBinary()
	if err != nil {
		return Report{}, err
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	report, err := os.CreateTemp("", "trstctl-gitleaks-*.json")
	if err != nil {
		return Report{}, fmt.Errorf("secretscan: create gitleaks report: %w", err)
	}
	reportPath := report.Name()
	_ = report.Close()
	defer func() { _ = os.Remove(reportPath) }()

	maxMB := r.MaxTargetMegabytes
	if maxMB <= 0 {
		maxMB = 50
	}
	configPath, configCleanup, err := prepareCustomRulesConfig(ctx, opts.CustomRulesPath, roots, targetPath)
	if err != nil {
		return Report{}, err
	}
	defer configCleanup()
	command := "dir"
	if mode == ScanModeGitHistory {
		command = "git"
	}
	args := []string{
		command,
		"--no-banner",
		"--redact",
		"--exit-code", "0",
		"--report-format", "json",
		"--report-path", reportPath,
		"--max-target-megabytes", fmt.Sprintf("%d", maxMB),
	}
	if configPath != "" {
		args = append(args, "--config", configPath)
	}
	// The scanned tree's own .gitleaksignore must not hide findings (N0060): point
	// Gitleaks at an empty directory outside the target.
	ignoreDir, err := os.MkdirTemp("", "trstctl-gitleaks-ignore-*")
	if err != nil {
		return Report{}, fmt.Errorf("secretscan: create gitleaks ignore directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(ignoreDir) }()
	args = append(args, "--gitleaks-ignore-path", ignoreDir)
	if mode == ScanModeGitHistory {
		args = append(args, "--log-opts", "--all")
	}
	args = append(args, targetPath)
	cmd := exec.CommandContext(ctx, bin, args...) // #nosec G204 -- fixed git/gitleaks binaries over the operator's own repository (CWE-78)
	cmd.Dir = targetRoot
	cmd.Env = sanitizedGitleaksEnv(os.Environ())
	var stderr limitedBuffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return Report{}, fmt.Errorf("secretscan: gitleaks timed out after %s", timeout)
		}
		return Report{}, fmt.Errorf("secretscan: gitleaks failed: %w%s", err, stderr.suffix())
	}
	data, err := readBoundedReport(reportPath)
	if err != nil {
		return Report{}, err
	}
	findings, err := ParseGitleaks(data)
	if err != nil {
		return Report{}, err
	}
	truncated := false
	if len(findings) > MaxFindingsPerRun {
		findings, truncated = findings[:MaxFindingsPerRun], true
	}
	relativizeFindings(findings, targetRoot)
	// A config extends the default rule set with trstctl's own rules (P14-L4)
	// and any custom rules, so the default count does not describe what ran:
	// rules_active is documented as "an auditable floor for the real default
	// scanner is active". Count what the config actually declares.
	rules, err := countGitleaksRules(configPath)
	if err != nil {
		return Report{}, err
	}
	customRules := strings.TrimSpace(opts.CustomRulesPath) != ""
	if r.rulesActiveOverride > 0 {
		rules = r.rulesActiveOverride
	}
	return Report{
		Scanner:       "gitleaks",
		EngineVersion: GitleaksPinnedVersion,
		RulesActive:   rules,
		Mode:          mode,
		CustomRules:   customRules,
		Capabilities:  ScanCapabilities(mode, customRules),
		Findings:      findings,
		Truncated:     truncated,
	}, nil
}

// MaxFindingsPerRun bounds the findings one scan keeps. Repository content
// chooses how many lines match, and every kept finding costs the consumer file
// reads and an event, so an unbounded report is a work amplifier (M0062).
const MaxFindingsPerRun = 5000

const maxGitleaksReportBytes = 64 << 20

func readBoundedReport(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the report file this process asked gitleaks to write in its own tempdir (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("secretscan: read gitleaks report: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxGitleaksReportBytes+1))
	if err != nil {
		return nil, fmt.Errorf("secretscan: read gitleaks report: %w", err)
	}
	if len(data) > maxGitleaksReportBytes {
		return nil, fmt.Errorf("secretscan: gitleaks report exceeds %d bytes", maxGitleaksReportBytes)
	}
	return data, nil
}

// NormalizeScanMode accepts the wire values used by the API and CLI docs.
func NormalizeScanMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ScanModeWorkspace:
		return ScanModeWorkspace, nil
	case ScanModeGitHistory, "history", "deep":
		return ScanModeGitHistory, nil
	default:
		return "", fmt.Errorf("%w: %s", ErrInvalidScanMode, raw)
	}
}

// prepareCustomRulesConfig writes the scan's config from the pinned defaults or
// an admitted snapshot of the repository config, then adds trstctl's rules
// (P14-L4) and the operator's custom rules, if any.
func prepareCustomRulesConfig(ctx context.Context, customRulesPath string, allowedRoots []string, targetPath string) (string, func(), error) {
	cleanup := func() {}
	header := "[extend]\nuseDefault = true\n\n"
	repo, repoData, err := loadRepositoryGitleaksConfig(ctx, targetPath)
	if err != nil {
		return "", cleanup, err
	}
	if repo != "" {
		snapshot, err := os.CreateTemp("", "trstctl-gitleaks-repository-*.toml")
		if err != nil {
			return "", cleanup, fmt.Errorf("secretscan: create repository config snapshot: %w", err)
		}
		snapshotPath := snapshot.Name()
		_, writeErr := snapshot.Write(repoData)
		closeErr := snapshot.Close()
		if writeErr != nil || closeErr != nil {
			_ = os.Remove(snapshotPath)
			return "", cleanup, fmt.Errorf("secretscan: write repository config snapshot: %w", errors.Join(writeErr, closeErr))
		}
		cleanup = func() { _ = os.Remove(snapshotPath) }
		header = "[extend]\npath = " + tomlString(snapshotPath) + "\n\n"
	}
	data := trstctlRulesFragment()
	if customRulesPath = strings.TrimSpace(customRulesPath); customRulesPath != "" {
		_, custom, err := loadCustomRulesFragment(ctx, customRulesPath, allowedRoots)
		if err != nil {
			cleanup()
			return "", cleanup, err
		}
		data = append(append(data, '\n'), custom...)
	}
	cfg, err := os.CreateTemp("", "trstctl-gitleaks-config-*.toml")
	if err != nil {
		cleanup()
		return "", cleanup, fmt.Errorf("secretscan: create gitleaks config: %w", err)
	}
	configPath := cfg.Name()
	priorCleanup := cleanup
	cleanup = func() { _ = os.Remove(configPath); priorCleanup() }
	_, writeErr := cfg.Write([]byte(header))
	if writeErr == nil {
		_, writeErr = cfg.Write(data)
	}
	closeErr := cfg.Close()
	if writeErr != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("secretscan: write gitleaks config: %w", writeErr)
	}
	if closeErr != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("secretscan: close gitleaks config: %w", closeErr)
	}
	return configPath, cleanup, nil
}

func loadCustomRulesFragment(ctx context.Context, customRulesPath string, allowedRoots []string) (string, []byte, error) {
	abs, err := filepath.Abs(strings.TrimSpace(customRulesPath))
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidCustomRules, err)
	}
	abs = filepath.Clean(abs)
	abs, rootPath, err := resolveAllowedPath(abs, allowedRoots)
	if err != nil {
		return "", nil, fmt.Errorf("%w: custom rules path is outside the configured scan roots", ErrInvalidCustomRules)
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidCustomRules, err)
	}
	defer func() { _ = root.Close() }()
	name, err := filepath.Rel(rootPath, abs)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidCustomRules, err)
	}
	data, err := safefile.ReadRegularFile(ctx, root, name, 1<<20)
	if errors.Is(err, safefile.ErrFileLimit) {
		return "", nil, fmt.Errorf("%w: custom rules file is larger than 1 MiB", ErrInvalidCustomRules)
	}
	if err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrInvalidCustomRules, err)
	}
	if err := validateCustomRulesFragment(data); err != nil {
		return "", nil, err
	}
	return abs, data, nil
}

func countCustomRuleTables(data []byte) int {
	rules := 0
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[[rules]]") {
			rules++
		}
	}
	return rules
}

func gitRootWithoutProcess(target string) (string, error) {
	info, err := os.Stat(target)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidScanTarget, err)
	}
	dir := target
	if !info.IsDir() {
		dir = filepath.Dir(target)
	}
	for {
		if gitInfo, statErr := os.Stat(filepath.Join(dir, ".git")); statErr == nil && (gitInfo.IsDir() || gitInfo.Mode().IsRegular()) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("%w: git history scan requires a local repository", ErrInvalidScanTarget)
		}
		dir = parent
	}
}

func validateCustomRulesFragment(data []byte) error {
	lower := strings.ToLower(string(data))
	for _, blocked := range []string{"[extend]", "allowlist", "disabledrules"} {
		if strings.Contains(lower, blocked) {
			return fmt.Errorf("%w: custom rules may add rules but may not extend, allowlist, or disable defaults", ErrInvalidCustomRules)
		}
	}
	if !strings.Contains(lower, "[[rules]]") {
		return fmt.Errorf("%w: custom rules must contain at least one [[rules]] block", ErrInvalidCustomRules)
	}
	return nil
}

func ScanCapabilities(mode string, customRules bool) []string {
	caps := []string{"pattern-rules", "entropy-rules", "default-rules-100-plus"}
	if mode == ScanModeGitHistory {
		caps = append(caps, "full-git-history")
	} else {
		caps = append(caps, "workspace")
	}
	if customRules {
		caps = append(caps, "custom-rules")
	}
	return caps
}

func (r *GitleaksRunner) resolveBinary() (string, error) {
	candidate := strings.TrimSpace(r.Binary)
	if candidate == "" {
		candidate = strings.TrimSpace(os.Getenv("TRSTCTL_GITLEAKS_BIN"))
	}
	if candidate == "" && r.served {
		return "", ErrGitleaksBinaryNotFound
	}
	if candidate != "" {
		return r.resolveBinaryCandidate(candidate)
	}
	if path, err := r.resolveBinaryCandidate(filepath.Join("tools", "bin", "gitleaks")); err == nil {
		return path, nil
	}
	return r.resolveBinaryCandidate("gitleaks")
}

func (r *GitleaksRunner) resolveBinaryCandidate(candidate string) (string, error) {
	if r.served && !filepath.IsAbs(candidate) {
		return "", ErrGitleaksBinaryNotFound
	}
	if !filepath.IsAbs(candidate) && !strings.ContainsRune(candidate, filepath.Separator) {
		path, err := exec.LookPath(candidate)
		if err != nil {
			return "", ErrGitleaksBinaryNotFound
		}
		candidate = path
	}
	absolute, err := filepath.Abs(candidate)
	if err != nil {
		return "", ErrGitleaksBinaryNotFound
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", ErrGitleaksBinaryNotFound
	}
	info, err := os.Stat(resolved) // #nosec G703 -- scanner path is resolved before it is used
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		return "", ErrGitleaksBinaryNotFound
	}
	for _, root := range r.AllowedRoots {
		root, err = filepath.Abs(root)
		if err != nil {
			return "", ErrGitleaksBinaryNotFound
		}
		root, err = filepath.EvalSymlinks(root)
		if err != nil {
			return "", ErrGitleaksBinaryNotFound
		}
		if safefile.ContainsPath(root, resolved) {
			return "", ErrGitleaksBinaryNotFound
		}
	}
	return resolved, nil
}

func normalizeTarget(target string, allowedRoots []string) (targetPath string, root string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", fmt.Errorf("%w: path is required", ErrInvalidScanTarget)
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidScanTarget, err)
	}
	abs = filepath.Clean(abs)
	abs, _, err = resolveAllowedPath(abs, allowedRoots)
	if err != nil {
		return "", "", fmt.Errorf("%w: path is outside the configured scan roots", ErrInvalidScanTarget)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidScanTarget, err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("%w: scan path must be a directory or regular file", ErrInvalidScanTarget)
	}
	root = abs
	if !info.IsDir() {
		root = filepath.Dir(abs)
	}
	return abs, root, nil
}

func resolveAllowedPath(path string, allowedRoots []string) (string, string, error) {
	if len(allowedRoots) == 0 {
		return "", "", errors.New("no configured scan roots")
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", "", err
	}
	for _, configuredRoot := range allowedRoots {
		configuredRoot = strings.TrimSpace(configuredRoot)
		if configuredRoot == "" {
			continue
		}
		root, err := filepath.Abs(configuredRoot)
		if err != nil {
			continue
		}
		root, err = filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		if safefile.ContainsPath(root, resolvedPath) {
			return resolvedPath, root, nil
		}
	}
	return "", "", errors.New("path is outside configured roots")
}

func relativizeFindings(findings []Finding, root string) {
	for i := range findings {
		reported := findings[i].File
		file := filepath.Clean(reported)
		if rel, err := filepath.Rel(root, file); err == nil && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." {
			file = filepath.ToSlash(rel)
			// A directory scan's fingerprint starts with the path gitleaks
			// reported. Keep the finding's identity independent of where the
			// checkout sat: a clone lands in a new temporary directory on every
			// scan, and the same leak must stay the same finding (P6).
			if rest, ok := strings.CutPrefix(findings[i].Fingerprint, reported+":"); ok {
				findings[i].Fingerprint = file + ":" + rest
			}
		}
		findings[i].File = file
		findings[i].CredentialRef = findings[i].RuleID + "@" + file
	}
}

func sanitizedGitleaksEnv(env []string) []string {
	out := make([]string, 0, 4)
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") || strings.HasPrefix(kv, "HOME=") {
			out = append(out, kv)
		}
	}
	out = append(out, "NO_COLOR=1", "GITLEAKS_NO_UPDATE_CHECK=true")
	return out
}

// Keep the buffer private so io.Copy cannot bypass Write via bytes.Buffer.ReadFrom.
type limitedBuffer struct {
	buf       bytes.Buffer
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := min(len(p), 4096-b.buf.Len())
	_, _ = b.buf.Write(p[:n])
	if n < len(p) {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) suffix() string {
	msg := strings.TrimSpace(b.buf.String())
	if msg == "" {
		return ""
	}
	return ": " + msg
}

// countGitleaksRules reports how many rules a gitleaks config actually activates.
//
// It counts [[rules]] tables and adds the pinned default count when the config
// extends the defaults ([extend] useDefault = true), which is how a gitleaks
// config layers on top of the built-in set.
//
// This scans lines rather than parsing TOML. That is a deliberate trade: the
// package has no TOML dependency, and the two constructs it needs — a [[rules]]
// table header and a useDefault key — are unambiguous at the start of a line.
// Getting the count slightly wrong for an exotic config is a much smaller problem
// than reporting a number that describes a rule set which never ran.
func countGitleaksRules(configPath string) (int, error) {
	return countGitleaksRulesIn(configPath, true)
}

// countGitleaksRulesIn counts one config; with follow, a config that extends
// another by path (the scan's own config extending a repository's, P14-L4)
// adds that config's count, one level deep.
func countGitleaksRulesIn(configPath string, follow bool) (int, error) {
	dir, name := filepath.Split(configPath)
	if dir == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, fmt.Errorf("secretscan: open gitleaks config directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	body, err := safefile.ReadRegularFileNoFollow(context.Background(), root, name, 2<<20)
	if err != nil {
		return 0, fmt.Errorf("secretscan: read gitleaks config to count active rules: %w", err)
	}
	rules, extendsPath := countGitleaksRulesData(body)
	if follow && extendsPath != "" {
		base, err := countGitleaksRulesIn(extendsPath, false)
		if err != nil {
			return 0, err
		}
		rules += base
	}
	return rules, nil
}

func countGitleaksRulesData(body []byte) (int, string) {
	rules, extendsDefault, extendsPath, table := 0, false, "", ""
	for _, line := range strings.Split(string(body), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "[[rules]]") {
			rules++
		}
		if strings.HasPrefix(trimmed, "[") {
			table = trimmed
			continue
		}
		if strings.HasPrefix(trimmed, "useDefault") && strings.Contains(trimmed, "true") {
			extendsDefault = true
		}
		// Only [extend]'s path names another config; a rule's path is a
		// file-path pattern.
		if key, value, ok := strings.Cut(trimmed, "="); ok && strings.TrimSpace(key) == "path" && table == "[extend]" {
			extendsPath = strings.Trim(strings.TrimSpace(value), `'"`)
		}
	}
	if extendsDefault {
		rules += GitleaksDefaultRulesActive
	}
	return rules, extendsPath
}

func loadRepositoryGitleaksConfig(ctx context.Context, targetPath string) (string, []byte, error) {
	path := repositoryGitleaksConfig(targetPath)
	if path == "" {
		return "", nil, nil
	}
	root, err := os.OpenRoot(targetPath)
	if err != nil {
		return "", nil, fmt.Errorf("%w: open repository config directory: %w", ErrInvalidCustomRules, err)
	}
	defer func() { _ = root.Close() }()
	data, err := safefile.ReadRegularFileNoFollow(ctx, root, ".gitleaks.toml", 1<<20)
	if err != nil {
		return "", nil, fmt.Errorf("%w: repository config must be a regular file of at most 1 MiB: %w", ErrInvalidCustomRules, err)
	}
	if err := validateRepositoryGitleaksConfig(data); err != nil {
		return "", nil, err
	}
	return path, sanitizeRepositoryGitleaksConfig(data), nil
}

// sanitizeRepositoryGitleaksConfig keeps what a scanned repository may add to
// a scan (N0060): its own rules and their own allowlists. The result always
// extends the pinned defaults, and its global allowlists, its [extend] table
// and its disabledRules are dropped, so repository content cannot switch off
// a default rule or hide a finding of the default or trstctl rules.
func sanitizeRepositoryGitleaksConfig(data []byte) []byte {
	var out strings.Builder
	out.WriteString("[extend]\nuseDefault = true\n\n")
	table, drop := "", false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			header := strings.Map(func(r rune) rune {
				if r == ' ' || r == '\t' || r == '\r' {
					return -1
				}
				return r
			}, strings.TrimSpace(strings.SplitN(line, "#", 2)[0]))
			table = strings.ToLower(strings.Trim(header, "[]"))
			drop = table == "extend" || table == "allowlist" || table == "allowlists" ||
				strings.HasPrefix(table, "allowlist.") || strings.HasPrefix(table, "allowlists.") ||
				strings.HasPrefix(table, "extend.")
		}
		if !drop && table == "" {
			key := strings.ToLower(strings.TrimSpace(strings.SplitN(line, "=", 2)[0]))
			if strings.HasPrefix(key, "allowlist") || strings.HasPrefix(key, "extend") || strings.HasPrefix(key, "disabledrules") {
				continue
			}
		}
		if drop {
			continue
		}
		out.WriteString(raw)
		out.WriteByte('\n')
	}
	return []byte(out.String())
}

func validateRepositoryGitleaksConfig(data []byte) error {
	inExtend := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			header := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
			if strings.ContainsAny(header, `"'\`) {
				return fmt.Errorf("%w: repository config table names must be plain", ErrInvalidCustomRules)
			}
			inExtend = strings.Map(func(r rune) rune {
				if r == ' ' || r == '\t' {
					return -1
				}
				return r
			}, header) == "[extend]"
			continue
		}
		key, _, assignment := strings.Cut(line, "=")
		if !assignment {
			continue
		}
		if strings.ContainsRune(key, '\\') {
			return fmt.Errorf("%w: repository config keys must be plain", ErrInvalidCustomRules)
		}
		key = strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\'' || r == '"' {
				return -1
			}
			return r
		}, key)
		if inExtend && key != "useDefault" || strings.HasPrefix(key, "extend.") || key == "extend" {
			return fmt.Errorf("%w: repository config may extend defaults but not load another path", ErrInvalidCustomRules)
		}
	}
	return nil
}

// repositoryGitleaksConfig finds a scanned directory's own .gitleaks.toml for
// bounded admission and snapshotting; "" means it has no regular config.
func repositoryGitleaksConfig(targetPath string) string {
	if strings.TrimSpace(targetPath) == "" {
		return ""
	}
	path := filepath.Join(targetPath, ".gitleaks.toml")
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() { // #nosec G703 -- the scan target's own config file, under an allowed root (CWE-22)
		return path
	}
	return ""
}

// tomlString quotes s as a TOML string: a literal string, or a basic string
// with its backslashes and quotes escaped when s holds a single quote.
func tomlString(s string) string {
	if !strings.ContainsRune(s, '\'') {
		return "'" + s + "'"
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
