// SPDX-License-Identifier: BUSL-1.1

// Package netexec enforces the SEC-005 hardening guardrail: new outbound HTTP
// and process-exec surfaces must use the shared SSRF primitives or validated
// argv paths instead of ambient defaults.
package netexec

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// Analyzer blocks unreviewed additions of unsafe outbound and process execution
// surfaces. Existing call sites in provider SDK wrappers, signer supervision, and
// test utilities are allowlisted by file and function so new surfaces fail closed.
var Analyzer = &analysis.Analyzer{
	Name: "netexec",
	Doc:  "SEC-005: new outbound HTTP and exec surfaces must use netsec/egress clients or validated argv, not ambient DefaultClient, ambient http.Client construction, package-level http.Get/Post helpers, or shell interpreters.",
	Run:  run,
}

var reviewedDefaultClientUses = map[string]map[string]bool{
	// PinClient only compares a caller's client with http.DefaultClient so it
	// can refuse to pin the process-wide client in place; it never sends through
	// it (CR-008).
	"internal/outboundcred/outboundcred.go": {
		"PinClient": true,
	},
	"internal/spireupstream/plugin.go": {
		"New":        true,
		"httpClient": true,
	},
}

// ambientHTTPClientGuardPackages are the two packages that IMPLEMENT the
// sanctioned outbound path. They must build *http.Client values by hand — that
// is their whole job — so the ambient-construction rule cannot apply to them
// without becoming circular. This exemption is permanent by design and is
// deliberately package-scoped and tiny: every OTHER package has to obtain its
// client from netsec.SafeClient / netsec.InsecureLoopbackClient /
// egress.Guard.Client, or carry a reviewed row in reviewedAmbientHTTPClients.
var ambientHTTPClientGuardPackages = map[string]bool{
	"trstctl.com/trstctl/internal/netsec": true,
	"trstctl.com/trstctl/internal/egress": true,
}

// reviewedAmbientHTTPClients is the SEC-005 burn-down ledger, not a permanent
// exemption list. It is pre-sized to the ambient `&http.Client{...}` sites that
// already existed when the rule landed, so the rule could be turned on without a
// 27-file big-bang. Every row is debt: it means that call site still builds its
// own client instead of going through the reviewed netsec/egress path. Rows come
// OUT as sites migrate; no row may be added for new code. The first burn-down
// pass took it from 27 to 20: the CT-log fetcher and the ARI client now default
// to netsec.SafeClient, and the agent HTTP enroller, the ACME HTTP-01
// conformance escape hatch, the perf live stack, and the PQC lab now default to
// netsec.InsecureLoopbackClient.
var reviewedAmbientHTTPClients = map[string]map[string]bool{
	"internal/crypto/mtls/server.go": {
		"LoopbackProbeClient": true,
	},
	// A3 relay runtime. This is the one outbound surface in the tree that
	// deliberately does NOT carry the SSRF transport or the egress guard, and
	// the reason is architectural rather than convenient: a network relay exists
	// to reach appliances on private, non-routable addresses inside its own
	// segment — an F5 management interface on 10.x, a NetScaler on a management
	// VLAN — which is precisely the destination class those controls are built
	// to refuse. Wrapping this client would not harden the relay; it would stop
	// it working at all, and the pressure would then be to punch holes in the
	// guard for private ranges globally, which is worse.
	//
	// What replaces the control here is placement: the endpoint is validated at
	// target-config ADMISSION on the control plane (validateConnectorEndpoint),
	// the relay only ever receives targets that passed it, and an operator
	// granting the network role is granting reachability into that segment
	// explicitly. docs/limitations.md states the reduction rather than leaving
	// it to be discovered.
	"cmd/trstctl-agent/relayloop.go": {
		"relayHTTPClient": true,
	},
	// Moved from internal/observ/otlp.go (same construction, same rationale)
	// when the exporter was split out so the observ metrics core could stay
	// linkable by the agent binary (A3 import boundary). The exporter's endpoint
	// comes from operator configuration and is egress-guarded by the caller
	// (otlpExporterFromConfig wraps the transport); the ambient client here is
	// the pre-guard base that the wrap replaces.
	"tools/dodcensus/proof/launched.go": {
		"Do": true,
	},
	"tools/dodcensus/proof/proof.go": {
		"brokerRequest": true,
		"cleanup":       true,
	},
}

var reviewedExecUses = map[string]map[string]bool{
	// The RDP helper executes only its already-open, protected regular file
	// through /proc/self/fd/3. Its environment and one inherited descriptor
	// are pinned by process_linux_test.go and the signer FD audit.
	"internal/crypto/rdp/process_linux.go": {
		"nativeCommand": true,
	},
	// The bootstrap re-executes only this binary with validated helper arguments.
	// The helper receives the launcher's argv after a -- separator and executes
	// it without a shell in a private user/network namespace after dropping
	// CAP_NET_ADMIN. The Linux integration test proves only operator-declared
	// loopback forwards remain reachable.
	"internal/netconfine/netconfine_linux.go": {
		"RunBootstrap": true,
		"RunHelper":    true,
	},
	// Native certificate inventory needs separate stdout/stderr evidence, which
	// the activation-only localOps executor deliberately does not return. This
	// boundary accepts an operator-owned absolute regular executable, builds
	// fixed s_client options from validated address/SNI/ALPN tokens, sends no
	// application stdin, uses one deadline, and reads bounded output directly
	// into locked buffers before wiping it. No tenant-supplied executable or
	// shell is accepted. Runtime negative controls live in crypto/tlsprobe;
	// TestNativeProbeExecBoundary keeps this review file-and-function specific.
	"internal/crypto/tlsprobe/openssl.go": {
		"ProbeWithOpenSSL": true,
	},
	// The vendored embedded-Postgres launcher executes only fixed PostgreSQL
	// utilities from the checksum-pinned archive (plus the fixed local `uname`
	// probe). No shell is involved, the password uses a mode-0600 file, and the
	// exact function set is pinned by TestReviewedExecAllowlistPinsEmbeddedPostgres.
	"third_party/embedded-postgres/embedded_postgres.go": {
		"startPostgres": true,
		"stopPostgres":  true,
	},
	"third_party/embedded-postgres/prepare_database.go": {
		"runInitdb": true,
	},
	"third_party/embedded-postgres/version_strategy.go": {
		"linuxMachineName": true,
	},
	// A5's single-box demo spawns the SIBLING trstctl-agent binary. Reviewed
	// rather than refactored because there is nothing to validate away: the
	// program is resolved beside this executable (or from PATH) and never comes
	// from a request, every argv entry is built from this process's own
	// configuration, and no shell is involved. Exec is also the POINT — the
	// agent binary must not link the control plane
	// (docs/agent_binary_import_boundary_test.go), so a demo that avoided the
	// process boundary would violate a stronger rule than this one.
	//
	// Covered by cmd/trstctl/demo_test.go, which pins that the demo execs rather
	// than imports the agent and that the bootstrap token travels by 0600 file
	// rather than as an argument.
	"cmd/trstctl/demo.go": {
		"runDemoAgent": true,
	},
	// `trstctl stack restore` starts the signer of its own image for the second
	// step of a restore and stops it again. The program is the fixed path of the
	// image, every argument is a fixed flag with a path from the stack's own
	// settings, no shell is involved, and nothing comes from a request. The
	// signer stays a separate process (AN-4), so the restore never loads a
	// signing key itself. Pinned by TestReviewedExecAllowlistPinsStackRestoreSigner.
	"cmd/trstctl/stack.go": {
		"startRestoreSigner": true,
	},
	// A80's NTLM login relays the handshake to a domain-joined helper. In
	// command mode the helper is an operator-pinned absolute executable from
	// deployment configuration (validated at startup), its argv is the fixed
	// squid-2.5-ntlmssp protocol flag or operator-configured args, no shell is
	// involved, no request byte reaches argv (the NTLM messages travel on
	// stdin as base64 lines), one process serves one handshake under a
	// deadline and is killed on close. Pinned by TestReviewedExecAllowlistPinsNTLMHelper.
	"ee/enterpriseauth/ntlm.go": {
		"NTLMCommandHelper": true,
	},
	// Asks the Go toolchain for one fixed setting while a package is built.
	"tools/notices/notices.go": {
		"goEnv": true,
	},
	"tools/pqclab/main.go": {
		"newValidatedCommand": true,
	},
	"tools/dodcensus/main.go": {
		"Run": true,
	},
	"tools/dodcensus/proof/proof.go": {
		"StartCommand":   true,
		"StartContainer": true,
	},
	"tools/dodcensus/proof/launched.go": {
		"buildShippedProcess":        true,
		"companionProductionClosure": true,
		"CreateToken":                true,
		// CR-297's one-shot signer ceremony executes only the gate-built,
		// identity-checked companion with fixed flag names and operator-owned
		// fixture paths. It serves no socket and accepts only a public binding.
		"ProvisionSignerVerdictTrust": true,
		"Start":                       true,
	},
	"tools/dodcensus/runtime_runner.go": {
		"runHostCommandEnv": true,
	},
	"tools/dodcensus/substrate_broker.go": {
		"launch": true,
	},
	"cmd/trstctl-agent/sshtrust.go": {
		"runCommandLine": true,
	},
	// The upgrade guard replaces the agent's program with rights that the agent
	// may not have. runCommand runs the fixed commands of the platform's service
	// manager, or the restart command that the administrator wrote on the guard's
	// own command line; nothing from the agent's inbox, a rollout or the control
	// plane reaches an argument. programVersion asks a program for its version and
	// is given the installed one, never a build whose publisher's signature was not
	// checked. startGuard starts a copy of the running program. No shell is
	// involved. Pinned by TestReviewedExecAllowlistPinsTheUpgradeGuard.
	"cmd/trstctl-agent/upgrade.go": {
		"runCommand":     true,
		"programVersion": true,
	},
	"cmd/trstctl-agent/upgrade_windows.go": {
		"startGuard": true,
	},
	// A162's AD CS work on a domain-joined Windows relay runs certutil. The
	// binary is the relay operator's --adcs-certutil (certutil.exe by default)
	// and never comes from a job; every argv entry is a fixed action flag or a
	// value validated as one non-option argument (the certsrv CA identifier, a
	// hex serial, a 0-5 reason code); no shell is involved, output is bounded,
	// and only counts or a revocation readback leave the relay. Pinned by
	// TestReviewedExecAllowlistPinsADCSCertutil; the relay tests pin the argv.
	"internal/agent/relay/adcsdatabase.go": {
		"readCertutilCSV": true,
		"runCertutil":     true,
	},
	// A238's secret renderer runs the reload argv the operator put in the
	// renderer's own configuration file, after it atomically rewrote a file for
	// the application. The argv comes only from that file (never from the
	// control plane or a secret), runs with no shell, a 30-second deadline and
	// discarded output. Pinned by TestReviewedExecAllowlistPinsSecretRenderHook.
	"internal/agent/secretrender/secretrender.go": {
		"runHook": true,
	},
	"internal/ca/shellca/shellca.go": {
		"run": true,
	},
	// X6's `cbom scan-image` runs the CBOM scanner the operator installed
	// (cbomkit-theia) on the operator's own machine. The executable is the
	// operator's --scanner argument and the argv after `--` is theirs, passed
	// unchanged with no shell; trstctl never downloads the scanner. The run
	// has a deadline, its output is bounded (64 MiB) and kept only when it
	// parses as an importable CycloneDX CBOM. Pinned by
	// TestReviewedExecAllowlistPinsCBOMScanImage; internal/cli's
	// TestCBOMScanImageAndSourceWriteImportableCBOMs pins the pass-through and
	// the CBOM check.
	"internal/cli/cbom_scan.go": {
		"runCBOMScanImage": true,
	},
	"internal/connector/localops.go": {
		"ExecContext": true,
	},
	"internal/perf/live.go": {
		"liveSignerBinary": true,
		"commandOutput":    true,
	},
	"internal/crypto/kmswrap/external_kms.go": {
		"run": true,
	},
	"internal/secretscan/gitdiff.go": {
		"gitOutput": true,
	},
	"internal/secretscan/gitleaks.go": {
		"ScanWithOptions": true,
	},
	// Query only the version of the same resolved scanner before it receives
	// scan input. The argv is fixed; the environment is sanitized, output is
	// capped at 4 KiB, and the caller-clipped deadline is at most five seconds.
	// No repository path, config or credential is passed to this metadata query.
	// The exact file/function and adjacent refusals are pinned by tests.
	"internal/secretscan/gitleaks_version.go": {
		"verifyPinnedGitleaksVersion": true,
	},
	// P6's `secrets scans move` re-finds one leaked value in the operator's
	// own checkout. The binary is the pinned gitleaks (resolved like every
	// scan's); every argv entry is a fixed flag, the scan command ("dir" or
	// "git") or the checkout confined to the runner's allowed roots; no shell
	// is involved. The unredacted report goes to stdout only (never a file),
	// is bounded (64 MiB), and every value but the one the finding names is
	// wiped. Pinned by TestReviewedExecAllowlistPinsSecretMoveLocate;
	// internal/secretscan's TestLocateSecretForMoveFindsTheValueAndItsHistoryP6
	// pins the locate.
	"internal/secretscan/move.go": {
		"unredactedReport": true,
	},
	// runGit wraps runGitUnbounded with the clone size watch (N0244); the
	// process is started in the inner function, with the same fixed git
	// binary and argv as before.
	"internal/secretscan/repository.go": {
		"runGitUnbounded": true,
	},
	"internal/secretscli/secretscli.go": {
		"InjectIO": true,
	},
	"internal/server/bundled_pg_verify.go": {
		"unameMachine": true,
	},
	// First-boot signer trust (single binary): the control plane runs the
	// sibling trstctl-signer's own one-shot --agid-provision-trust command, so the
	// signer binary validates and writes its trust (AN-4). The program is the
	// sibling binary resolved beside this executable, argv is fixed flags plus a
	// path to a public binding the control plane just wrote 0600 in a private
	// temp directory, no secret is passed, no shell is involved, and the run is
	// bounded by a timeout. Pinned by TestReviewedExecAllowlistPinsSignerTrustOneShot;
	// internal/server's TestAutoTrust* tests pin the behavior.
	"internal/server/agid_auto_trust.go": {
		"runSignerTrustOneShot": true,
	},
	"internal/server/signer_token_command.go": {
		"Authorize": true,
	},
	// The tenant approval messenger (zero-trust operator mode) runs one
	// operator-configured absolute path with no arguments, the request on
	// stdin, under a timeout, like the sign-token command above. Pinned by
	// TestReviewedExecAllowlistPinsTenantApprovalCommand; internal/server's
	// TestTenantApprovalCommandCarriesTheRequestAndTheAnswer pins the behavior.
	"internal/server/tenant_approval_command.go": {
		"ApproveTenantSign": true,
	},
	"internal/signing/supervisor.go": {
		"Start":      true,
		"StartChild": true,
		"run":        true,
	},
	"internal/testutil/openssltest/openssltest.go": {
		"SupportsVerifyPartialChain": true,
		"commandOK":                  true,
	},
}

var shellInterpreters = map[string]bool{
	"bash":       true,
	"cmd":        true,
	"dash":       true,
	"fish":       true,
	"ksh":        true,
	"powershell": true,
	"pwsh":       true,
	"sh":         true,
	"zsh":        true,
}

func run(pass *analysis.Pass) (interface{}, error) {
	for _, file := range pass.Files {
		if isTestFile(pass, file) {
			continue
		}
		checkFile(pass, file)
	}
	return nil, nil
}

func checkFile(pass *analysis.Pass, file *ast.File) {
	checkNode := func(funcName string, n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if isHTTPDefaultClient(pass, x) && !reviewedUse(pass, x.Pos(), funcName, reviewedDefaultClientUses) {
				pass.Reportf(x.Pos(), "http.DefaultClient is not allowed in new outbound surfaces (SEC-005); use internal/netsec.SafeClient or add a reviewed package-specific client seam")
			}
		case *ast.CompositeLit:
			if isHTTPClientLiteral(pass, x) && !isAmbientHTTPGuardPackage(pass) && !reviewedUse(pass, x.Pos(), funcName, reviewedAmbientHTTPClients) {
				pass.Reportf(x.Pos(), "ambient http.Client construction is not allowed in new outbound surfaces (SEC-005); use internal/netsec.SafeClient, internal/netsec.InsecureLoopbackClient, or egress.Guard.Client so the SSRF and egress checks cannot be bypassed")
			}
			if kind := outboundTransportLiteralKind(pass, x); kind != "" && !isAmbientHTTPGuardPackage(pass) && !isCryptoBoundaryPackage(pass) && !reviewedUse(pass, x.Pos(), funcName, reviewedTransportLiterals) {
				pass.Reportf(x.Pos(), "%s construction is not allowed outside internal/netsec, internal/egress and the crypto boundary (SEC-005): a transport built here trusts the system store without the runtime distrust list; use netsec.SafeTransport/SafeClient, netsec.HardenedDefaultTransport, or a crypto-boundary builder (in %s)", kind, funcName)
			}
		case *ast.CallExpr:
			if isAmbientHTTPPackageCall(pass, x) {
				pass.Reportf(x.Pos(), "http.Get/http.Head/http.Post/http.PostForm are not allowed (SEC-005); these use http.DefaultClient implicitly, so call the method on a client from internal/netsec or egress.Guard instead")
				return true
			}
			if isExecCommandCall(pass, x) {
				if commandIsShell(pass, x) {
					pass.Reportf(x.Pos(), "direct shell interpreter execution is not allowed (SEC-005); pass validated argv to the target binary instead")
					return true
				}
				if !reviewedUse(pass, x.Pos(), funcName, reviewedExecUses) {
					pass.Reportf(x.Pos(), "exec.Command is not allowed in new process surfaces (SEC-005); use an existing validated argv primitive or add a reviewed allowlist entry with tests")
				}
			}
		}
		return true
	}
	for _, decl := range file.Decls {
		var funcName string
		if fn, ok := decl.(*ast.FuncDecl); ok {
			funcName = fn.Name.Name
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			return checkNode(funcName, n)
		})
	}
}

func isHTTPDefaultClient(pass *analysis.Pass, sel *ast.SelectorExpr) bool {
	obj := pass.TypesInfo.Uses[sel.Sel]
	if obj == nil || obj.Name() != "DefaultClient" || obj.Pkg() == nil || obj.Pkg().Path() != "net/http" {
		return false
	}
	_, ok := obj.(*types.Var)
	return ok
}

// isHTTPClientLiteral reports whether a composite literal constructs a
// net/http.Client. It resolves the literal's type, so an import alias, a dot
// import, or a type alias cannot spell its way past the rule.
func isHTTPClientLiteral(pass *analysis.Pass, lit *ast.CompositeLit) bool {
	tv, ok := pass.TypesInfo.Types[lit]
	if !ok || tv.Type == nil {
		return false
	}
	named, ok := types.Unalias(tv.Type).(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	return obj != nil && obj.Name() == "Client" && obj.Pkg() != nil && obj.Pkg().Path() == "net/http"
}

// isAmbientHTTPPackageCall reports whether a call is one of the package-level
// net/http helpers that silently use http.DefaultClient. The receiver check is
// load-bearing: client.Get(url) on a reviewed *http.Client is exactly the shape
// we want callers to use, and must not be flagged.
func isAmbientHTTPPackageCall(pass *analysis.Pass, call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	fn, ok := pass.TypesInfo.Uses[sel.Sel].(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "net/http" {
		return false
	}
	if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
		return false
	}
	switch fn.Name() {
	case "Get", "Head", "Post", "PostForm":
		return true
	}
	return false
}

// outboundTransportLiteralKind names a composite literal that builds a
// net/http.Transport or a crypto/tls.Config, the two values through which an
// outbound client decides what it trusts. Resolved by type, so aliases cannot
// spell past the rule.
func outboundTransportLiteralKind(pass *analysis.Pass, lit *ast.CompositeLit) string {
	tv, ok := pass.TypesInfo.Types[lit]
	if !ok || tv.Type == nil {
		return ""
	}
	named, ok := types.Unalias(tv.Type).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return ""
	}
	switch named.Obj().Pkg().Path() + "." + named.Obj().Name() {
	case "net/http.Transport":
		return "http.Transport"
	case "crypto/tls.Config":
		return "tls.Config"
	}
	return ""
}

// isCryptoBoundaryPackage reports whether the package lives under
// internal/crypto, the one tree allowed to build TLS configurations directly
// (AN-3); its builders carry the distrust list themselves.
func isCryptoBoundaryPackage(pass *analysis.Pass) bool {
	if pass.Pkg == nil {
		return false
	}
	path := basePackagePath(pass.Pkg.Path())
	return path == "trstctl.com/trstctl/internal/crypto" || strings.HasPrefix(path, "trstctl.com/trstctl/internal/crypto/")
}

// reviewedTransportLiterals is the Part 2 burn-down ledger for outbound
// transports and TLS configurations built outside the sanctioned builders. Every
// row is a client that still trusts the system store ambiently; rows leave as
// clients move onto netsec/egress or a crypto-boundary builder. No row may be
// added for new code.
var reviewedTransportLiterals = map[string]map[string]bool{
	// Seeded 2026-10-23 from the inventory at 4c80f7746 (see the Part 2 ledger).

}

func isAmbientHTTPGuardPackage(pass *analysis.Pass) bool {
	if pass.Pkg == nil {
		return false
	}
	return ambientHTTPClientGuardPackages[basePackagePath(pass.Pkg.Path())]
}

// basePackagePath strips the go/packages test-variant suffix ("p [p.test]").
// Without it a guard package would lose its exemption the moment `go vet`
// re-analyzed it as part of its own test binary, and `make lint` would fail on
// internal/netsec itself.
func basePackagePath(path string) string {
	if i := strings.Index(path, " ["); i >= 0 {
		return path[:i]
	}
	return path
}

func isExecCommandCall(pass *analysis.Pass, call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	obj := pass.TypesInfo.Uses[sel.Sel]
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "os/exec" {
		return false
	}
	return obj.Name() == "Command" || obj.Name() == "CommandContext"
}

func commandIsShell(pass *analysis.Pass, call *ast.CallExpr) bool {
	cmdArg := 0
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "CommandContext" {
		cmdArg = 1
	}
	if len(call.Args) <= cmdArg {
		return false
	}
	tv, ok := pass.TypesInfo.Types[call.Args[cmdArg]]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return false
	}
	raw := constant.StringVal(tv.Value)
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(raw)), ".exe")
	return shellInterpreters[base]
}

func reviewedUse(pass *analysis.Pass, pos token.Pos, funcName string, allow map[string]map[string]bool) bool {
	file := normalizedFilename(pass, pos)
	for suffix, funcs := range allow {
		if strings.HasSuffix(file, suffix) && funcs[funcName] {
			return true
		}
	}
	return false
}

func normalizedFilename(pass *analysis.Pass, pos token.Pos) string {
	name := pass.Fset.Position(pos).Filename
	name = filepath.ToSlash(name)
	if i := strings.Index(name, "/trstctl.com/trstctl/"); i >= 0 {
		return name[i+len("/trstctl.com/trstctl/"):]
	}
	return strings.TrimPrefix(name, "./")
}

func isTestFile(pass *analysis.Pass, file *ast.File) bool {
	return strings.HasSuffix(pass.Fset.File(file.Pos()).Name(), "_test.go")
}
