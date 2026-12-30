// SPDX-License-Identifier: BUSL-1.1

// Package cli implements trstctl's command-line interface: a thin, scriptable
// client at parity with the REST API (F11). Every core API operation has a
// command; output is machine-readable JSON; authentication is a CI-friendly API
// token. The command set is data-driven (see command.go) and proven complete by
// a parity test against the API route table.
package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/lifetime"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/secretjson"
	"trstctl.com/trstctl/internal/secretscli"
)

// Env carries the CLI's connection configuration and an optional injected HTTP
// client (for tests). Flags override these.
type Env struct {
	Server         string
	Token          string
	Tenant         string
	CAFile         string
	IdempotencyKey string
	HTTPClient     *http.Client
	// AllowInsecureHTTP permits a cleartext http:// server URL on a host that is
	// not loopback (C0393). It is an explicit, named opt-in.
	AllowInsecureHTTP bool
	// ConfigDir is the folder for the CLI's own files; empty means trstctl in the
	// user's configuration folder.
	ConfigDir string
	// TokenFile names a file that holds the token. Token, a flag and --token-file come first.
	TokenFile string
	// NoKeyMemory turns off the memory of Idempotency-Keys of commands that wait for an approval.
	NoKeyMemory bool
	// Timeout is how long one request may take; zero means the default of its command. It
	// does not shorten a command that needs longer, which only the flag does.
	Timeout time.Duration

	timeoutFlag bool
	notices     io.Writer // where Run says what the operator should know beside the answer
}

// Run parses args, performs the requested API operation, prints the JSON
// response to stdout, and returns a process exit code: 0 on success, 1 on a
// request/response error, 2 on a usage error.
func Run(ctx context.Context, args []string, env Env, stdin io.Reader, stdout, stderr io.Writer) int {
	env.notices = stderr
	if commandHelpRequested(args) {
		usage(stdout)
		return 0
	}
	fs := flag.NewFlagSet("trstctl-cli", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", env.Server, "control-plane base URL (env TRSTCTL_SERVER)")
	token := fs.String("token", env.Token, "API token (env TRSTCTL_TOKEN)")
	tokenFile := fs.String("token-file", "", "file holding the API token (env TRSTCTL_TOKEN_FILE; preferred over --token, which shows in process arguments)")
	tenant := fs.String("tenant", env.Tenant, "tenant id for header auth (env TRSTCTL_TENANT)")
	caFile := fs.String("ca-file", env.CAFile, "PEM CA bundle for control-plane TLS (env TRSTCTL_CA_FILE)")
	idem := fs.String("idempotency-key", env.IdempotencyKey, "Idempotency-Key for a mutation (generated if unset)")
	allowInsecure := fs.Bool("allow-insecure-http", env.AllowInsecureHTTP || os.Getenv("TRSTCTL_ALLOW_INSECURE_HTTP") == "1", "permit an http:// control-plane URL on a non-loopback host (the token then crosses the network in clear text; env TRSTCTL_ALLOW_INSECURE_HTTP)")
	timeout := fs.Duration("timeout", 0, "how long to wait for the server's answer, for example 5m (env TRSTCTL_TIMEOUT; the default is 2m, and more for commands that take longer)")
	noKeyMemory := fs.Bool("no-key-memory", env.NoKeyMemory, "do not remember the Idempotency-Key of a command that waits for an approval (env TRSTCTL_NO_KEY_MEMORY=1)")
	globalForce := fs.Bool("force", false, "allow a destructive command")
	showVersion := false
	fs.BoolVar(&showVersion, "version", false, "print client version information and exit")
	fs.Usage = func() { usage(stderr) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *timeout < 0 {
		_, _ = fmt.Fprintln(stderr, "error: --timeout must be a positive duration, for example 5m")
		return 2
	}
	if *timeout > 0 {
		env.Timeout, env.timeoutFlag = *timeout, true
	}
	rest := fs.Args()
	if len(rest) > 0 && rest[0] == "completion" {
		return writeCompletion(rest[1:], fs, stdout, stderr)
	}
	callerTokenInArguments := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "token" {
			callerTokenInArguments = true
		}
	})
	delegatedCommand := len(rest) > 0 && (rest[0] == "run" ||
		(len(rest) >= 2 && rest[0] == "access" && (rest[1] == "agent" || rest[1] == "run")) ||
		(len(rest) >= 2 && rest[0] == "mcp" && rest[1] == "serve") ||
		(len(rest) >= 3 && rest[0] == "access" && rest[1] == "sessions" && rest[2] == "watch"))
	if callerTokenInArguments && delegatedCommand {
		_, _ = fmt.Fprintln(stderr, "error: long-running and child-launching commands require TRSTCTL_TOKEN from the environment or --token-file; --token exposes the caller credential in process arguments")
		return 2
	}
	namedBy := "--token-file"
	if *tokenFile == "" && !callerTokenInArguments && env.Token == "" && env.TokenFile != "" {
		*tokenFile = env.TokenFile
		namedBy = "TRSTCTL_TOKEN_FILE"
	}
	if callerTokenInArguments && *tokenFile != "" {
		_, _ = fmt.Fprintln(stderr, "error: --token and --token-file are mutually exclusive")
		return 2
	}
	if *tokenFile != "" {
		raw, err := os.ReadFile(*tokenFile) // #nosec G304 -- the operator names their own token file (CWE-22)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: read %s: %v\n", namedBy, err)
			return 2
		}
		trimmed := strings.TrimSpace(string(raw))
		for i := range raw {
			raw[i] = 0
		}
		if trimmed == "" {
			_, _ = fmt.Fprintf(stderr, "error: the file that %s names is empty\n", namedBy)
			return 2
		}
		*token = trimmed
	} else if callerTokenInArguments {
		_, _ = fmt.Fprintln(stderr, "warning: --token puts the API token in process arguments; prefer TRSTCTL_TOKEN or --token-file")
	}
	if showVersion {
		_, _ = fmt.Fprintln(stdout, buildinfo.String("trstctl-cli"))
		return 0
	}
	if len(rest) == 0 {
		usage(stderr)
		return 2
	}
	if rest[0] == "certs" {
		rest = append([]string{"certificates"}, rest[1:]...)
	}
	if slices.Equal(rest, []string{"help", "--markdown"}) {
		writeCommandReference(stdout)
		return 0
	}
	if slices.Equal(rest, []string{"help", "--all"}) {
		for _, c := range helpCommands() {
			_, _ = fmt.Fprintf(stdout, "  %-26s %s\n", strings.Join(c.Name, " "), c.Summary)
		}
		return 0
	}
	if rest[0] == "version" {
		_, _ = fmt.Fprintln(stdout, buildinfo.String("trstctl-cli"))
		return 0
	}
	if err := requireSecureServerURL(*server, *allowInsecure); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if rest[0] == "run" {
		if commandHelpRequested(rest[1:]) {
			runUsage(stdout)
			return 0
		}
		return runWithSecrets(ctx, rest[1:], env, stdin, stdout, stderr, *server, *token, *tenant, *caFile)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"access", "sessions", "connect"}) {
		return runAccessConnect(ctx, rest[3:], env, stdout, stderr, *server, *token, *tenant, *caFile)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"access", "sessions", "watch"}) {
		return runAccessWatch(ctx, rest[3:], env, stdout, stderr, *server, *token, *tenant, *caFile)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"access", "agent"}) {
		if commandHelpRequested(rest[2:]) {
			accessAgentUsage(stdout)
			return 0
		}
		return runAccessAgent(ctx, rest[2:], env, stdin, stdout, stderr, *server, *token, *tenant, *caFile)
	}
	if len(rest) == 3 && hasPrefix(rest, []string{"profiles", "protect-names"}) {
		if commandHelpRequested(rest[2:]) {
			_, _ = fmt.Fprintln(stdout, "Usage: trstctl-cli profiles protect-names <rule>\nMakes a rule that needs approval cover its names, whichever other rule or way asks for them.")
			return 0
		}
		return runProfileProtectNames(ctx, rest[2], env, stdout, stderr, *server, *token, *tenant, *caFile, *idem)
	}
	if takesBackFromFiles(rest) {
		return runCertificateTakeBack(ctx, rest[2:], env, stdout, stderr, *server, *token, *tenant, *caFile, *idem)
	}
	if len(rest) == 3 && hasPrefix(rest, []string{"certificates", "take-back"}) && commandHelpRequested(rest[2:]) {
		certificateTakeBackUsage(stdout)
		return 0
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"revocation", "compare"}) {
		if commandHelpRequested(rest[2:]) {
			revocationCompareUsage(stdout)
			return 0
		}
		return runRevocationsCompare(ctx, rest[2:], env, stdout, stderr, *server, *token, *tenant, *caFile)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"access", "run"}) {
		if commandHelpRequested(rest[2:]) {
			accessRunUsage(stdout)
			return 0
		}
		return runAccessRun(ctx, rest[2:], env, stdin, stdout, stderr, *server, *token, *tenant, *caFile)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"switching", "import"}) {
		if len(rest) == 2 || commandHelpRequested(rest[2:]) {
			switchingImportUsage(stdout, "")
			return 0
		}
		if commandHelpRequested(rest[3:]) {
			switchingImportUsage(stdout, rest[2])
			return 0
		}
		return runSwitchingImport(ctx, rest[2:], env, stdout, stderr, *server, *token, *tenant, *caFile, *idem)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"ai", "questions"}) {
		return runAIQuestions(rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"mcp", "serve"}) {
		return runMCPServe(ctx, rest[2:], env, stdin, stdout, stderr, *server, *token, *tenant, *caFile)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"audit", "verify"}) {
		if commandHelpRequested(rest[2:]) {
			auditVerifyUsage(stdout)
			return 0
		}
		return runAuditVerify(rest[2:], stdin, stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"audit", "feeds", "compare"}) {
		if commandHelpRequested(rest[3:]) {
			auditFeedCompareUsage(stdout)
			return 0
		}
		return runAuditFeedCompare(rest[3:], stdin, stdout, stderr)
	}
	if len(rest) >= 4 && hasPrefix(rest, []string{"secrets", "scans", "hooks", "test"}) {
		if commandHelpRequested(rest[4:]) {
			secretScanHookTestUsage(stdout)
			return 0
		}
		return runSecretScanHookTest(ctx, rest[4:], env, stdout, stderr, *server, *caFile)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"secrets", "scans", "move"}) {
		if commandHelpRequested(rest[3:]) {
			secretScanMoveUsage(stdout)
			return 0
		}
		return runSecretScanMove(ctx, rest[3:], env, stdout, stderr, *server, *token, *tenant, *caFile)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"secrets", "scans", "staged-diff"}) {
		if commandHelpRequested(rest[3:]) {
			secretScanStagedDiffUsage(stdout)
			return 0
		}
		return runSecretScanStagedDiff(ctx, rest[3:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"ssh", "krl", "host-job"}) {
		if commandHelpRequested(rest[3:]) {
			sshKRLHostJobUsage(stdout)
			return 0
		}
		return runSSHKRLHostJob(rest[3:], *server, stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"cbom", "scan-source"}) {
		if commandHelpRequested(rest[2:]) {
			cbomScanSourceUsage(stdout)
			return 0
		}
		return runCBOMScanSource(ctx, rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"cbom", "scan-image"}) {
		if commandHelpRequested(rest[2:]) {
			cbomScanImageUsage(stdout)
			return 0
		}
		return runCBOMScanImage(ctx, rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"cbom", "inspect-import"}) {
		if commandHelpRequested(rest[2:]) {
			inspectImportUsage(stdout)
			return 0
		}
		return runInspectImport(rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"cbom", "trace-application"}) {
		if commandHelpRequested(rest[2:]) {
			traceApplicationUsage(stdout)
			return 0
		}
		return runTraceApplication(rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"ordered-rollouts", "verify-record"}) {
		if commandHelpRequested(rest[2:]) {
			orderedRolloutVerifyUsage(stdout)
			return 0
		}
		return runOrderedRolloutRecordVerify(rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"cbom", "verify-application"}) {
		if commandHelpRequested(rest[2:]) {
			verifyApplicationUsage(stdout)
			return 0
		}
		return runVerifyApplication(rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"cbom", "compare-application"}) {
		if commandHelpRequested(rest[2:]) {
			compareApplicationUsage(stdout)
			return 0
		}
		return runCompareApplication(rest[2:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"access", "sessions", "verify-recording"}) {
		if commandHelpRequested(rest[3:]) {
			recordingVerifyUsage(stdout)
			return 0
		}
		return runRecordingVerify(rest[3:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"access", "cases", "verify-export"}) {
		if commandHelpRequested(rest[3:]) {
			caseVerifyUsage(stdout)
			return 0
		}
		return runCaseVerifyExport(rest[3:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"adcs-forests", "verify-evidence"}) {
		if commandHelpRequested(rest[2:]) {
			adcsForestsVerifyUsage(stdout)
			return 0
		}
		return runADCSForestsVerifyEvidence(rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"estate", "verify-evidence"}) {
		if commandHelpRequested(rest[2:]) {
			estateVerifyUsage(stdout)
			return 0
		}
		return runEstateVerifyEvidence(rest[2:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"access", "campaigns", "verify-result"}) {
		if commandHelpRequested(rest[3:]) {
			accessCampaignVerifyUsage(stdout)
			return 0
		}
		return runAccessCampaignVerify(rest[3:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"cbom", "verify-cyclonedx"}) {
		if commandHelpRequested(rest[2:]) {
			cbomVerifyCycloneDXUsage(stdout)
			return 0
		}
		return runCBOMVerifyCycloneDX(rest[2:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"access", "reviews", "verify-result"}) {
		if commandHelpRequested(rest[3:]) {
			accessReviewVerifyResultUsage(stdout)
			return 0
		}
		return runAccessReviewVerifyResult(rest[3:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"compliance", "evidence-pack", "verify"}) {
		if commandHelpRequested(rest[3:]) {
			complianceEvidencePackVerifyUsage(stdout)
			return 0
		}
		return runComplianceEvidencePackVerify(rest[3:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"compliance", "report-runs", "verify"}) {
		if commandHelpRequested(rest[3:]) {
			complianceReportRunVerifyUsage(stdout)
			return 0
		}
		return runComplianceReportRunVerify(rest[3:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"certificates", "verify-assurance-record"}) {
		if commandHelpRequested(rest[2:]) {
			certificateVerifyAssuranceRecordUsage(stdout)
			return 0
		}
		return runCertificateVerifyAssuranceRecord(rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"agent-delegation", "build"}) {
		if commandHelpRequested(rest[2:]) {
			agentDelegationBuildUsage(stdout)
			return 0
		}
		return runAgentDelegationBuild(rest[2:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"agent-delegation", "issuance", "wait"}) {
		if commandHelpRequested(rest[3:]) {
			agentDelegationWaitUsage(stdout)
			return 0
		}
		return runAgentDelegationWait(ctx, args, len(args)-len(rest)+2, env, stdin, stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"agent-delegation", "verify"}) {
		if commandHelpRequested(rest[2:]) {
			agentDelegationVerifyUsage(stdout)
			return 0
		}
		return runAgentDelegationVerify(rest[2:], *tenant, stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"certificates", "new-request"}) {
		if commandHelpRequested(rest[2:]) {
			certificateNewRequestUsage(stdout)
			return 0
		}
		return runCertificateNewRequest(rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && hasPrefix(rest, []string{"certificates", "verify-key-attestation"}) {
		if commandHelpRequested(rest[2:]) {
			certificateVerifyKeyAttestationUsage(stdout)
			return 0
		}
		return runCertificateVerifyKeyAttestation(rest[2:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"ca", "authorities", "wrap-key"}) {
		if commandHelpRequested(rest[3:]) {
			caWrapKeyUsage(stdout)
			return 0
		}
		return runCAWrapKey(rest[3:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"pcas", "kem", "envelope"}) {
		if commandHelpRequested(rest[3:]) {
			pcasKEMEnvelopeUsage(stdout)
			return 0
		}
		return runPCASKEMEnvelope(rest[3:], stdout, stderr)
	}
	if len(rest) >= 3 && hasPrefix(rest, []string{"pcas", "succession", "approval"}) {
		if commandHelpRequested(rest[3:]) {
			pcasSuccessionApprovalUsage(stdout)
			return 0
		}
		return runPCASSuccessionApproval(rest[3:], *tenant, stdout, stderr)
	}
	if len(rest) >= 4 && hasPrefix(rest, []string{"secrets", "scans", "pre-commit", "install"}) {
		if commandHelpRequested(rest[4:]) {
			secretScanPreCommitInstallUsage(stdout)
			return 0
		}
		return runSecretScanPreCommitInstall(ctx, rest[4:], stdout, stderr)
	}

	cmd, cmdArgs, ok := matchCommand(rest)
	if !ok {
		group := rest
		if commandHelpRequested(rest[len(rest)-1:]) {
			group = rest[:len(rest)-1]
		}
		if len(group) > 0 && printGroupUsage(stdout, group) {
			return 0
		}
		if hasPrefix(rest, []string{"audit", "jwks"}) {
			_, _ = fmt.Fprintln(stderr, "error: the keys that verify audit exports come from 'trstctl-cli audit verification-keys > audit.jwks.json'")
			return 2
		}
		_, _ = fmt.Fprintf(stderr, "error: unknown command %q (try 'trstctl-cli version' or --help)\n", strings.Join(rest, " "))
		return 2
	}
	certificateList := cmd.Path == "/api/v1/certificates" && cmd.Method == http.MethodGet
	if commandHelpRequested(cmdArgs) {
		commandUsage(stdout, cmd)
		printGroupUsage(stdout, cmd.Name)
		return 0
	}
	if *server == "" {
		_, _ = fmt.Fprintln(stderr, "error: --server (or TRSTCTL_SERVER) is required")
		return 2
	}

	if certificateList {
		cmd.Query = append(slices.Clone(cmd.Query), "expiring_in", "output")
	}
	cmdArgs, all := takeAll(cmd, cmdArgs)
	cmdArgs, yes := takeYes(cmd, cmdArgs)
	path, query, body, force, err := buildRequest(cmd, cmdArgs, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	auditExport := cmd.Method == http.MethodGet && cmd.Path == "/api/v1/audit/export"
	outPath := ""
	if auditExport {
		outPath = query.Get("out")
		query.Del("out")
	}
	var certView certificateListView
	if certificateList {
		certView, err = prepareCertificateList(query, time.Now())
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}
	if cmd.Destructive() && !*globalForce && !force {
		if id, ok := offboardedAgent(cmd, path); ok {
			tellWhatOffboardingLeaves(ctx, stderr, id, func(page url.Values) (int, []byte, error) {
				client, err := httpClientForEnv(env, *caFile, cmd.RequestTimeout)
				if err != nil {
					return 0, nil, err
				}
				return do(ctx, client, *server, http.MethodGet, "/api/v1/agents", page, nil, *token, *tenant, "", "")
			})
		}
		_, _ = fmt.Fprintf(stderr, "error: %s is destructive; rerun with --force after reviewing the command-specific help\n", strings.Join(cmd.Name, " "))
		return 2
	}
	warnUndocumentedFields(stderr, cmd, body)

	// Mutations require an Idempotency-Key (AN-5); generate a fresh one per
	// invocation unless the caller supplies a stable key for safe retries.
	idemKey := ""
	var memory *approvalMemory
	if cmd.Method != http.MethodGet && !cmd.ReadOnly {
		idemKey = mutationIdempotencyKey(*idem)
		env.NoKeyMemory = *noKeyMemory
		memory = openApprovalMemory(env, *server, *tenant, cmd.Method, path, query, body, cmd.ContentType)
		if *idem == "" {
			if key, ok := memory.recall(); ok {
				idemKey = key
				_, _ = fmt.Fprintln(stderr, "Using the Idempotency-Key of the first attempt of this command, which waited for an approval.")
			}
		}
	}

	client, err := httpClientForEnv(env, *caFile, cmd.RequestTimeout)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: CA file: %v\n", err)
		return 2
	}
	if turnsSingleOperatorOn(cmd, body) && !yes {
		status, current, err := do(ctx, client, *server, http.MethodGet, path, nil, nil, *token, *tenant, "", "")
		if err != nil || status/100 != 2 {
			_, _ = fmt.Fprintf(stderr, "error: could not read the setting before changing it: %v\n", cmp.Or(err, errors.New(refusedLine(status, current))))
			return 1
		}
		askSingleOperator(stderr, current)
		return 2
	}
	send := func(query url.Values) (int, []byte, error) {
		return doBounded(ctx, client, *server, cmd.Method, path, query, body, *token, *tenant, idemKey, cmd.ContentType, cmd.MaxResponseBytes)
	}
	if all {
		if slices.Contains(cmd.Query, "limit") && !query.Has("limit") {
			query.Set("limit", largestPage(cmd.Path))
		}
		one := send
		send = func(query url.Values) (int, []byte, error) { return readAllPages(query, one) }
	}
	status, respBody, err := send(query)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		var waiting net.Error
		if errors.As(err, &waiting) && waiting.Timeout() {
			_, _ = fmt.Fprintln(stderr, stoppedWaiting(idemKey))
		}
		return 1
	}

	if found, allowed, asks := privateRecovery(cmd, status, respBody); asks {
		if !yes {
			defer askPrivateAddress(stderr, found)
		} else {
			// Another body is another request, so it has its own key.
			body, idemKey = allowed, idemKey+"-private-address"
			if status, respBody, err = send(query); err != nil {
				_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
		}
	}
	rememberApprovalKey(memory, status, respBody, idemKey, stderr)
	if auditExport {
		if code, handled := finishAuditExport(send, query, outPath, status, respBody, stdout, stderr); handled {
			return code
		}
	}
	if status/100 == 2 && (certView.table || certView.relativeCutoff != "") {
		if err := certView.writePage(stdout, stderr, respBody); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	} else if cmd.RawResponse {
		_, _ = stdout.Write(respBody)
	} else if status/100 == 2 && len(bytes.TrimSpace(respBody)) == 0 {
		// The server has nothing to add, for example after a revocation.
		_, _ = fmt.Fprintf(stderr, "%s: done\n", strings.Join(cmd.Name, " "))
	} else {
		writeJSON(stdout, respBody)
		if status/100 == 2 {
			sayInventoryLimits(stderr, cmd, respBody)
			sayRunWaiting(stderr, cmd, respBody)
		}
		// Who gave neither a size nor a cursor may take the first page for the whole list.
		if status/100 == 2 && cmd.paged() && !query.Has("limit") && !query.Has("cursor") {
			sayThereIsMore(stderr, respBody)
		}
	}
	if status/100 != 2 {
		_, _ = fmt.Fprintln(stderr, refusedLine(status, respBody))
		if status == http.StatusForbidden && idemKey != "" && approvalIsWaiting(respBody) {
			_, _ = fmt.Fprintf(stderr, "hint: approval is pending. After approval, run the same command again.%s\n", sameKeyHint(memory, idemKey))
		}
		if status == http.StatusForbidden && idemKey != "" && approvalEndedFor(respBody) {
			_, _ = fmt.Fprintln(stderr, "hint: the request for this command ended. Run the command again to ask anew; it starts with a new Idempotency-Key.")
		}
		if status == http.StatusBadRequest && *tenant == "" && slices.Equal(cmd.Name, []string{"secrets", "login"}) {
			_, _ = fmt.Fprintln(stderr, "hint: machine login needs a tenant; pass --tenant <tenant-id> or set TRSTCTL_TENANT")
		}
		return 1
	}
	return 0
}

// ParseTimeout reads the TRSTCTL_TIMEOUT setting; empty means the default.
func ParseTimeout(raw string) (time.Duration, error) {
	if raw = strings.TrimSpace(raw); raw == "" {
		return 0, nil
	}
	timeout, err := time.ParseDuration(raw)
	if err != nil || timeout <= 0 {
		return 0, fmt.Errorf("%q is not a duration such as 90s or 5m", raw)
	}
	return timeout, nil
}

// The server gives up on an answer after two minutes, so before that a client that still
// waits may get one.
const defaultHTTPTimeout = 2 * time.Minute

// stoppedWaiting says what an operator can do after a timeout. A change is not undone by it:
// the server goes on with what it has begun.
func stoppedWaiting(idemKey string) string {
	const longer = "To wait longer, use --timeout or TRSTCTL_TIMEOUT, for example --timeout 5m."
	if idemKey == "" {
		return "The server did not answer in time. " + longer
	}
	return "The server did not answer in time and may still finish this change. To get its result without doing it twice, repeat the same command with --idempotency-key " +
		idemKey + ". " + longer
}

func httpClientForEnv(env Env, caFile string, minimumTimeout ...time.Duration) (*http.Client, error) {
	client, err := baseHTTPClientForEnv(env, caFile, minimumTimeout...)
	if err != nil {
		return nil, err
	}
	return withTokenEndNotice(client, env.notices), nil
}

func baseHTTPClientForEnv(env Env, caFile string, minimumTimeout ...time.Duration) (*http.Client, error) {
	timeout := defaultHTTPTimeout
	if env.Timeout > 0 {
		timeout = env.Timeout
	}
	if len(minimumTimeout) > 0 && minimumTimeout[0] > timeout && !env.timeoutFlag {
		timeout = minimumTimeout[0]
	}
	if env.HTTPClient != nil {
		// A zero timeout is an explicit unbounded injected client. Otherwise,
		// clone rather than mutate caller-owned transport configuration.
		if env.HTTPClient.Timeout == 0 || env.HTTPClient.Timeout >= timeout {
			return env.HTTPClient, nil
		}
		client := *env.HTTPClient
		client.Timeout = timeout
		return &client, nil
	}
	if caFile == "" {
		return netsec.HardenedClient(timeout), nil
	}
	caPEM, err := os.ReadFile(caFile) // #nosec G304 -- the operator explicitly names the public trust-bundle path (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", caFile, err)
	}
	transport, err := mtls.ControlPlaneHTTPTransport(caPEM)
	if err != nil {
		return nil, err
	}
	return netsec.ClientFor(transport, timeout, nil), nil
}

func runWithSecrets(ctx context.Context, args []string, env Env, stdin io.Reader, stdout, stderr io.Writer, server, token, tenant, caFile string) int {
	fs := flag.NewFlagSet("trstctl-cli run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var secretFlags runSecretFlags
	fs.Var(&secretFlags, "secret", "secret mapping in ENV=secret/path form (repeatable)")
	fs.Var(&secretFlags, "env", "alias for --secret")
	resolve := fs.Bool("resolve", false, "resolve ${secret.path} references before injection")
	fs.Usage = func() { runUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	argv := fs.Args()
	if len(argv) == 0 {
		runUsage(stderr)
		return 2
	}
	if len(secretFlags) == 0 {
		_, _ = fmt.Fprintln(stderr, "error: trstctl-cli run needs at least one --secret ENV=secret/path mapping")
		return 2
	}
	if server == "" {
		_, _ = fmt.Fprintln(stderr, "error: --server (or TRSTCTL_SERVER) is required")
		return 2
	}

	mappings := make([]runSecretMapping, 0, len(secretFlags))
	seen := map[string]bool{}
	for _, raw := range secretFlags {
		mapping, err := parseRunSecretMapping(raw)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		if seen[mapping.EnvVar] {
			_, _ = fmt.Fprintf(stderr, "error: duplicate secret env var %s\n", mapping.EnvVar)
			return 2
		}
		seen[mapping.EnvVar] = true
		mappings = append(mappings, mapping)
	}
	protected, err := protectLauncherProcess()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: protect launcher process: %v\n", err)
		return 1
	}
	if !protected {
		_, _ = fmt.Fprintln(stderr, "warning: this system cannot hide the launcher's process environment from a command running as the same OS user")
	}

	httpClient, err := httpClientForEnv(env, caFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: CA file: %v\n", err)
		return 2
	}
	client := secretAPIClient{
		client:  httpClient,
		server:  server,
		token:   token,
		tenant:  tenant,
		resolve: *resolve,
	}
	runner := secretscli.New(tenant, client, auditsink.Nop{})
	secrets := make(map[string][]byte, len(mappings))
	defer func() {
		for _, value := range secrets {
			secret.Wipe(value)
		}
	}()
	for _, mapping := range mappings {
		value, err := runner.Fetch(ctx, mapping.Path)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		secrets[mapping.EnvVar] = value
	}

	if err := runner.InjectIO(ctx, secrets, argv, stdin, stdout, stderr); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

type runSecretFlags []string

func (f *runSecretFlags) String() string { return strings.Join(*f, ",") }

func (f *runSecretFlags) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("--secret requires ENV=secret/path")
	}
	*f = append(*f, value)
	return nil
}

type runSecretMapping struct {
	EnvVar string
	Path   string
}

func parseRunSecretMapping(raw string) (runSecretMapping, error) {
	envVar, path, ok := strings.Cut(strings.TrimSpace(raw), "=")
	envVar = strings.TrimSpace(envVar)
	path = strings.TrimSpace(path)
	if !ok || envVar == "" || path == "" {
		return runSecretMapping{}, fmt.Errorf("--secret must be ENV=secret/path")
	}
	if !validEnvName(envVar) {
		return runSecretMapping{}, fmt.Errorf("invalid environment variable name %q", envVar)
	}
	return runSecretMapping{EnvVar: envVar, Path: path}, nil
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (i > 0 && c >= '0' && c <= '9')
		if !ok || (i == 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

type secretAPIClient struct {
	client  *http.Client
	server  string
	token   string
	tenant  string
	resolve bool
}

func (c secretAPIClient) Fetch(ctx context.Context, path string) ([]byte, error) {
	query := url.Values{}
	if c.resolve {
		query.Set("resolve", "true")
	}
	status, body, err := do(ctx, c.client, c.server, http.MethodGet, secretStorePath(path), query, nil, c.token, c.tenant, "", "")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(body)
	if status/100 != 2 {
		return nil, fmt.Errorf("fetch secret %q: server returned status %d", path, status)
	}
	var decoded struct {
		Value secretjson.StringBytes `json:"value"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		secret.Wipe(decoded.Value)
		return nil, fmt.Errorf("fetch secret %q: decode response: %w", path, err)
	}
	return []byte(decoded.Value), nil
}

func (c secretAPIClient) Set(context.Context, string, []byte) error {
	return errors.New("secret API client Set is not used by trstctl run")
}

func secretStorePath(name string) string {
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return "/api/v1/secrets/store/" + strings.Join(parts, "/")
}

// codeSigningKeyBody builds the body of the commands that make, certify and exchange a
// code-signing key from their flags, and takes those flags out of the query.
func codeSigningKeyBody(cmd Command, query url.Values) ([]byte, error) {
	required := map[bodyMode][]string{
		bodyKeyCertificate: {"ca", "profile"}, bodyNewSigningKey: {"name"}, bodyKeyExchange: {"new_key", "reason"},
	}
	for _, name := range required[cmd.Body] {
		if strings.TrimSpace(query.Get(name)) == "" {
			return nil, fmt.Errorf("%s requires --%s", strings.Join(cmd.Name, " "), strings.ReplaceAll(name, "_", "-"))
		}
	}
	fields := map[string]string{
		"ca": "ca_id", "profile": "profile_name", "common_name": "common_name", "name": "key_id", "algorithm": "algorithm",
		"new_key": "new_key_id", "reason": "reason",
	}
	body := map[string]any{}
	for flagName, field := range fields {
		if value := strings.TrimSpace(query.Get(flagName)); value != "" {
			body[field] = value
		}
		query.Del(flagName)
	}
	if ttl := strings.TrimSpace(query.Get("ttl")); ttl != "" {
		seconds, err := parseCertificateTTL(ttl)
		if err != nil {
			return nil, err
		}
		body["ttl_seconds"] = seconds
	}
	query.Del("ttl")
	return json.Marshal(body)
}

// buildRequest resolves the path (substituting path params), query string, and
// request body for a command from its arguments.
func buildRequest(cmd Command, args []string, stdin io.Reader) (path string, query url.Values, body []byte, force bool, err error) {
	queryNames := cmd.Query
	if cmd.Body == bodyTransition {
		queryNames = append(append([]string(nil), cmd.Query...), "csr")
	}
	if cmd.Body == bodyEnabledFlag {
		queryNames = append(append([]string(nil), cmd.Query...), "enabled", "reason")
	}
	if cmd.Body == bodyScheduleFlag {
		queryNames = append(slices.Clone(cmd.Query), "enabled")
	}
	if cmd.Body == bodyUncertainRelease {
		queryNames = append(append([]string(nil), cmd.Query...), "reason", "acknowledge", "approval_request_id")
	}
	if cmd.Body == bodyReasonFlag || cmd.Body == bodyReasonOrFile {
		queryNames = append(append([]string(nil), cmd.Query...), "reason")
	}
	if cmd.Body == bodyRoleAnswer {
		queryNames = append(append([]string(nil), cmd.Query...), "answer", "reason", "role")
	}
	if cmd.Body == bodyNewSigningKey {
		queryNames = append(append([]string(nil), cmd.Query...), "name", "algorithm")
	}
	if cmd.Body == bodyKeyExchange {
		queryNames = append(append([]string(nil), cmd.Query...), "new_key", "reason")
	}
	if cmd.Body == bodyIntentDigest {
		queryNames = append(append([]string(nil), queryNames...), "reason")
	}
	if cmd.SingleOperator {
		queryNames = append(append([]string(nil), queryNames...), "single_operator")
	}
	positionals, query, bodyFilePath, force, err := splitArgs(args, queryNames, cmd.Body)
	if err != nil {
		return "", nil, nil, false, err
	}
	singleOperator := false
	if cmd.SingleOperator {
		if raw, ok := query["single_operator"]; ok {
			singleOperator, err = strconv.ParseBool(strings.TrimSpace(raw[0]))
			if err != nil {
				return "", nil, nil, false, fmt.Errorf("--single-operator takes true or false")
			}
			query.Del("single_operator")
		}
	}
	if cmd.Body == bodyUncertainRelease {
		release := map[string]string{"reason": query.Get("reason"), "acknowledge": query.Get("acknowledge")}
		if id := strings.TrimSpace(query.Get("approval_request_id")); id != "" {
			release["approval_request_id"] = id
		}
		// Completing an approved request takes both from the request.
		for _, name := range []string{"reason", "acknowledge"} {
			if strings.TrimSpace(release[name]) == "" {
				if release["approval_request_id"] == "" {
					return "", nil, nil, false, fmt.Errorf("%s requires --%s", strings.Join(cmd.Name, " "), name)
				}
				delete(release, name)
			}
		}
		query.Del("reason")
		query.Del("acknowledge")
		query.Del("approval_request_id")
		body, err = json.Marshal(release)
		if err != nil {
			return "", nil, nil, false, err
		}
	}
	if cmd.Body == bodyRoleAnswer {
		answer := map[string]string{"answer": strings.TrimSpace(query.Get("answer"))}
		if answer["answer"] != "accepted" && answer["answer"] != "declined" {
			return "", nil, nil, false, fmt.Errorf("%s requires --answer accepted or --answer declined", strings.Join(cmd.Name, " "))
		}
		for _, name := range []string{"reason", "role"} {
			if value := strings.TrimSpace(query.Get(name)); value != "" {
				answer[name] = value
			}
		}
		if answer["answer"] == "declined" && answer["reason"] == "" {
			return "", nil, nil, false, fmt.Errorf("%s --answer declined requires --reason: say why not", strings.Join(cmd.Name, " "))
		}
		for _, name := range []string{"answer", "reason", "role"} {
			query.Del(name)
		}
		body, err = json.Marshal(answer)
		if err != nil {
			return "", nil, nil, false, err
		}
	}
	if cmd.Body == bodyReasonOrFile && bodyFilePath != "" {
		if query.Has("reason") {
			return "", nil, nil, false, errors.New("supply the reason once, with --reason or -f")
		}
		body, err = readBody(bodyFilePath, stdin)
		if err != nil {
			return "", nil, nil, false, err
		}
		// Preserve the exact bytes of a request being repeated after approval.
		var fields map[string]string
		if err := json.Unmarshal(body, &fields); err != nil || len(fields) != 1 || strings.TrimSpace(fields["reason"]) == "" {
			return "", nil, nil, false, errors.New(`supply a JSON object with a non-empty "reason" string`)
		}
	} else if cmd.Body == bodyReasonFlag || cmd.Body == bodyReasonOrFile {
		reason := strings.TrimSpace(query.Get("reason"))
		if reason == "" {
			return "", nil, nil, false, fmt.Errorf("%s requires --reason: say why", strings.Join(cmd.Name, " "))
		}
		query.Del("reason")
		body, err = json.Marshal(map[string]string{"reason": reason})
		if err != nil {
			return "", nil, nil, false, err
		}
	}
	if cmd.Body == bodyKeyCertificate || cmd.Body == bodyKeyExchange || cmd.Body == bodyNewSigningKey {
		if body, err = codeSigningKeyBody(cmd, query); err != nil {
			return "", nil, nil, false, err
		}
	}
	if cmd.Body == bodyEnabledFlag || cmd.Body == bodyScheduleFlag {
		raw := strings.TrimSpace(query.Get("enabled"))
		enabled, err := strconv.ParseBool(raw)
		if err != nil || (cmd.Body == bodyScheduleFlag && raw != "true" && raw != "false") {
			return "", nil, nil, false, fmt.Errorf("%s requires --enabled=true or --enabled=false", strings.Join(cmd.Name, " "))
		}
		query.Del("enabled")
		setting := map[string]any{"enabled": enabled}
		if reason := strings.TrimSpace(query.Get("reason")); reason != "" {
			setting["reason"] = reason
		}
		query.Del("reason")
		body, err = json.Marshal(setting)
		if err != nil {
			return "", nil, nil, false, err
		}
	}
	for _, name := range cmd.RequiredQuery {
		if strings.TrimSpace(query.Get(name)) == "" {
			return "", nil, nil, false, fmt.Errorf("%s requires --%s", strings.Join(cmd.Name, " "), name)
		}
	}

	if cmd.Body == bodyCypher {
		if len(positionals) == 0 {
			return "", nil, nil, false, fmt.Errorf("%s needs a query argument", strings.Join(cmd.Name, " "))
		}
		body, err = json.Marshal(map[string]string{"query": strings.Join(positionals, " ")})
		if err != nil {
			return "", nil, nil, false, err
		}
		return cmd.Path, query, body, force, nil
	}

	params := cmd.pathParams()
	bodyParams := []string(nil)
	switch cmd.Body {
	case bodyIntentDigest:
		bodyParams = []string{"intent_digest"}
	case bodyIntentDigestReason:
		bodyParams = []string{"intent_digest", "reason"}
	case bodyChangeSetApply:
		bodyParams = []string{"plan_digest"}
	}
	expectedParams := append(append([]string(nil), params...), bodyParams...)
	if len(positionals) != len(expectedParams) {
		return "", nil, nil, false, fmt.Errorf("%s expects %d argument(s) (%s), got %d",
			strings.Join(cmd.Name, " "), len(expectedParams), strings.Join(expectedParams, ", "), len(positionals))
	}
	path = cmd.Path
	for i, p := range params {
		path = strings.Replace(path, "{"+p+"}", url.PathEscape(positionals[i]), 1)
	}

	if cmd.Body == bodyTransition {
		csrPath, hasCSR := query["csr"]
		query.Del("csr")
		if hasCSR {
			if bodyFilePath != "" || csrPath[0] == "" {
				return "", nil, nil, false, fmt.Errorf("supply one public --csr file or a JSON request with -f")
			}
			body, err = issuanceBodyFromCSR(csrPath[0], stdin)
		} else if bodyFilePath != "" {
			body, err = readBody(bodyFilePath, stdin)
		} else {
			return "", nil, nil, false, fmt.Errorf("%s needs --csr <public-request.pem|-> for issuance or -f <request.json|-> for a lifecycle transition", strings.Join(cmd.Name, " "))
		}
		if err != nil {
			return "", nil, nil, false, err
		}
	} else if cmd.Body == bodyFile || cmd.Body == bodyApprovalFile || cmd.Body == bodyCertificateFile {
		if bodyFilePath == "" {
			return "", nil, nil, false, fmt.Errorf("%s needs a request body: -f <file> or -f - for stdin", strings.Join(cmd.Name, " "))
		}
		body, err = readBody(bodyFilePath, stdin)
		if err != nil {
			return "", nil, nil, false, err
		}
		if cmd.Body == bodyCertificateFile {
			body, err = certificateIngestBody(body)
			if err != nil {
				return "", nil, nil, false, err
			}
		}
		if cmd.Body == bodyApprovalFile {
			if err := validateExactApprovalBody(cmd, body); err != nil {
				return "", nil, nil, false, err
			}
		}
	} else if cmd.Body == bodyChangeSetFile || cmd.Body == bodyChangeSetApply {
		if bodyFilePath == "" {
			return "", nil, nil, false, fmt.Errorf("%s needs a change set: -f <file.yaml|file.json> or -f - for stdin", strings.Join(cmd.Name, " "))
		}
		raw, err := readBody(bodyFilePath, stdin)
		if err != nil {
			return "", nil, nil, false, err
		}
		body, err = changeSetJSON(raw)
		if err != nil {
			return "", nil, nil, false, err
		}
		if cmd.Body == bodyChangeSetApply {
			body, err = json.Marshal(map[string]any{"change_set": json.RawMessage(body), "plan_digest": positionals[len(params)]})
			if err != nil {
				return "", nil, nil, false, err
			}
		}
	} else if cmd.Body == bodyOptionalFile && bodyFilePath != "" {
		body, err = readBody(bodyFilePath, stdin)
		if err != nil {
			return "", nil, nil, false, err
		}
	} else if cmd.Body == bodyIntentDigest {
		approval := map[string]any{"intent_digest": positionals[len(params)]}
		if singleOperator {
			approval["single_operator"] = true
		}
		if reason := strings.TrimSpace(query.Get("reason")); reason != "" {
			approval["reason"] = reason
		}
		query.Del("reason")
		body, err = json.Marshal(approval)
		if err != nil {
			return "", nil, nil, false, err
		}
	} else if singleOperator && body == nil {
		body, err = json.Marshal(map[string]bool{"single_operator": true})
		if err != nil {
			return "", nil, nil, false, err
		}
	} else if cmd.Body == bodyIntentDigestReason {
		body, err = json.Marshal(map[string]string{
			"intent_digest": positionals[len(params)],
			"reason":        positionals[len(params)+1],
		})
		if err != nil {
			return "", nil, nil, false, err
		}
	}
	return path, query, body, force, nil
}

// changeSetJSON reads a change set written as YAML or JSON — GitOps keeps them
// in YAML — and returns it as JSON.
func changeSetJSON(raw []byte) ([]byte, error) {
	var v any
	if err := yaml.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("the change set is neither YAML nor JSON: %w", err)
	}
	if _, ok := v.(map[string]any); !ok {
		return nil, errors.New("a change set is a mapping with a name and its objects")
	}
	return json.Marshal(v)
}

// certificateIngestBody preserves the API's JSON form for owner/source metadata
// while making the documented -f server.pem path work without hand-built JSON.
func certificateIngestBody(body []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		remaining := trimmed
		for len(remaining) > 0 {
			if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
				return nil, errors.New("certificate ingest PEM may contain only public CERTIFICATE blocks")
			}
			block, rest := pem.Decode(remaining)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, errors.New("certificate ingest expects unencrypted public CERTIFICATE blocks")
			}
			remaining = bytes.TrimSpace(rest)
		}
		return json.Marshal(map[string]string{"pem": string(body)})
	}
	if json.Valid(trimmed) {
		return body, nil
	}
	return nil, errors.New("certificate ingest expects a PEM certificate or JSON request body")
}

func validateExactApprovalBody(cmd Command, body []byte) error {
	var decision struct {
		Action       string `json:"action"`
		RequestID    string `json:"request_id"`
		IntentDigest string `json:"intent_digest"`
	}
	if err := json.Unmarshal(body, &decision); err != nil {
		return fmt.Errorf("%s request body must be valid JSON: %w", strings.Join(cmd.Name, " "), err)
	}
	if strings.TrimSpace(decision.Action) == "" || strings.TrimSpace(decision.RequestID) == "" || strings.TrimSpace(decision.IntentDigest) == "" {
		return fmt.Errorf("%s request body requires action, request_id, and intent_digest", strings.Join(cmd.Name, " "))
	}
	if cmd.Action != "" && decision.Action != cmd.Action {
		return fmt.Errorf("%s request body action must be %q", strings.Join(cmd.Name, " "), cmd.Action)
	}
	return nil
}

// splitArgs separates positional arguments, recognized query flags, and the -f
// body file from a command's arguments, in any order.
func splitArgs(args, queryNames []string, mode bodyMode) (positionals []string, query url.Values, bodyFile string, force bool, err error) {
	allowed := map[string]bool{}
	for _, q := range queryNames {
		allowed[q] = true
	}
	query = url.Values{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-f" || a == "--file" || strings.HasPrefix(a, "-f="):
			if mode == bodyScheduleFlag {
				return nil, nil, "", false, errors.New("use --enabled=true or --enabled=false to set a schedule")
			}
			file, inline := strings.CutPrefix(a, "-f=")
			if !inline {
				i++
				if i >= len(args) {
					return nil, nil, "", false, errors.New("-f requires a value")
				}
				file = args[i]
			}
			if mode == bodyReasonOrFile && (bodyFile != "" || strings.TrimSpace(file) == "") {
				return nil, nil, "", false, errors.New("supply one reason with --reason or one request file")
			}
			bodyFile = file
		case a == "--force":
			force = true
		case strings.HasPrefix(a, "--force="):
			val := strings.TrimPrefix(a, "--force=")
			if val != "true" {
				return nil, nil, "", false, fmt.Errorf("--force only accepts true when specified with a value")
			}
			force = true
		case strings.HasPrefix(a, "--"):
			name := strings.TrimPrefix(a, "--")
			var val string
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name, val = name[:eq], name[eq+1:]
			} else {
				i++
				if i >= len(args) {
					return nil, nil, "", false, fmt.Errorf("flag --%s requires a value", name)
				}
				val = args[i]
				if mode == bodyReasonOrFile && name == "reason" && strings.HasPrefix(val, "-") {
					return nil, nil, "", false, errors.New("supply text after --reason or use --reason=text")
				}
			}
			// Operator-facing flags may spell an existing API query with hyphens.
			// Keep the wire key exact and still reject every undeclared query.
			canonicalName := name
			if !allowed[canonicalName] {
				canonicalName = strings.ReplaceAll(name, "-", "_")
			}
			if !allowed[canonicalName] {
				if slices.Contains([]string{"server", "token", "token-file", "tenant", "ca-file", "idempotency-key", "no-key-memory", "allow-insecure-http", "timeout"}, name) {
					return nil, nil, "", false, fmt.Errorf("--%s goes before the command: trstctl-cli --%s ... <command>", name, name)
				}
				return nil, nil, "", false, fmt.Errorf("unknown flag --%s", name)
			}
			if (mode == bodyScheduleFlag || mode == bodyReasonOrFile) && query.Has(canonicalName) {
				return nil, nil, "", false, fmt.Errorf("supply --%s only once", name)
			}
			if canonicalName == "csr" && query.Has(canonicalName) {
				return nil, nil, "", false, fmt.Errorf("--csr accepts exactly one public request")
			}
			query.Set(canonicalName, val)
		default:
			positionals = append(positionals, a)
		}
	}
	return positionals, query, bodyFile, force, nil
}

// readBody reads a request body from a file, or stdin when the path is "-". A field that
// stands twice in a JSON file is refused here, before a command rewrites the body.
func readBody(path string, stdin io.Reader) (body []byte, err error) {
	if path == "-" {
		body, err = io.ReadAll(stdin)
	} else {
		body, err = os.ReadFile(path) // #nosec G304 -- operator-passed local file argument on their own command line (CWE-22)
	}
	if err != nil || !startsJSON(body) {
		return body, err
	}
	// The names under values, data and input are the operator's own.
	if err := inputtext.OneSpelling(body, "values", "data", "input"); errors.Is(err, inputtext.ErrSecondSpelling) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return body, nil
}

func startsJSON(body []byte) bool {
	body = bytes.TrimSpace(body)
	return len(body) > 0 && (body[0] == '{' || body[0] == '[')
}

// do performs the HTTP request and returns the status and response body.
func mutationIdempotencyKey(requested string) string {
	if requested != "" {
		return requested
	}
	return generateIdempotencyKey()
}

// generateIdempotencyKey returns a fresh key. It needs uniqueness, not
// unpredictability, so math/rand/v2 (not crypto/*) keeps this outside the crypto
// boundary (AN-3).
func generateIdempotencyKey() string {
	return fmt.Sprintf("cli-%016x%016x", rand.Uint64(), rand.Uint64()) // #nosec G404 -- idempotency-key uniqueness suffix; deliberately outside the AN-3 boundary, not a secret (CWE-338)
}

func do(ctx context.Context, client *http.Client, server, method, path string, query url.Values, body []byte, token, tenant, idem, contentType string) (int, []byte, error) {
	return doBounded(ctx, client, server, method, path, query, body, token, tenant, idem, contentType, 0)
}

// doBounded is do with a command's own bound on the answer; zero is 64 MiB.
func doBounded(ctx context.Context, client *http.Client, server, method, path string, query url.Values, body []byte, token, tenant, idem, contentType string, maxResponseBytes int64) (int, []byte, error) {
	u := strings.TrimRight(server, "/") + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return 0, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	if body != nil {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if maxResponseBytes <= 0 {
		maxResponseBytes = 64 << 20
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if int64(len(data)) > maxResponseBytes {
		return resp.StatusCode, nil, fmt.Errorf("response exceeds %d MiB CLI limit", maxResponseBytes>>20)
	}
	return resp.StatusCode, data, nil
}

// writeJSON pretty-prints a JSON response, or writes it verbatim if it is not
// JSON. Either way the output is scriptable.
func writeJSON(w io.Writer, body []byte) {
	if len(bytes.TrimSpace(body)) == 0 {
		return
	}
	var v any
	if json.Unmarshal(body, &v) == nil {
		if pretty, err := json.MarshalIndent(v, "", "  "); err == nil {
			_, _ = w.Write(pretty)
			_, _ = w.Write([]byte("\n"))
			return
		}
	}
	_, _ = w.Write(body)
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "trstctl-cli — command-line interface for the trstctl control plane")
	_, _ = fmt.Fprintln(w, "\nUsage: trstctl-cli [--server URL] [--token-file PATH | --token TOKEN] [--tenant ID] [--ca-file PATH] [--idempotency-key KEY] <command> [args]")
	_, _ = fmt.Fprintln(w, "\nStart with 'trstctl-cli certificates --help' to browse certificate commands.")
	_, _ = fmt.Fprintln(w, "Use 'trstctl-cli help --all' to list every command or 'trstctl-cli help --markdown' for the full reference.")
	printGroupUsage(w, nil)
}

// helpCommands includes client-side verbs that do not represent a REST operation.
func helpCommands() []Command {
	return append(Commands(),
		Command{Name: []string{"completion", "bash"}, Summary: "Generate local Bash command completion"},
		Command{Name: []string{"completion", "zsh"}, Summary: "Generate local Zsh command completion"},
		Command{Name: []string{"version"}, Summary: "Print client version information"},
		Command{Name: []string{"mcp", "serve"}, Summary: "Serve MCP requests over standard input and output"},
		Command{Name: []string{"access", "sessions", "connect"}, Summary: "Connect to an authorized session"},
		Command{Name: []string{"access", "sessions", "watch"}, Summary: "Watch an authorized session"},
		Command{Name: []string{"trust-bundle"}, Summary: "Filter, probe, list or audit a trust bundle offline"})
}

func printGroupUsage(w io.Writer, prefix []string) bool {
	children := make(map[string]string)
	for _, cmd := range helpCommands() {
		if len(cmd.Name) <= len(prefix) || !hasPrefix(cmd.Name, prefix) {
			continue
		}
		next := cmd.Name[len(prefix)]
		if len(cmd.Name) == len(prefix)+1 {
			children[next] = cmd.Summary
		} else if _, exists := children[next]; !exists {
			children[next] = ""
		}
	}
	if len(children) == 0 {
		return false
	}
	names := slices.Sorted(maps.Keys(children))
	if len(prefix) == 0 {
		_, _ = fmt.Fprintln(w, "\nCommand groups and local commands:")
		for len(names) > 0 {
			n := min(4, len(names))
			_, _ = fmt.Fprintln(w, "  "+strings.Join(names[:n], "   "))
			names = names[n:]
		}
		return true
	}
	_, _ = fmt.Fprintf(w, "Usage: trstctl-cli %s <command> [args]\n\n", strings.Join(prefix, " "))
	for _, name := range names {
		description := children[name]
		if description == "" {
			description = "Command group"
		}
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", name, description)
	}
	_, _ = fmt.Fprintf(w, "\nRun 'trstctl-cli %s <command> --help' for arguments and examples.\n", strings.Join(prefix, " "))
	return true
}

func commandHelpRequested(args []string) bool {
	return len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help")
}

func commandUsage(w io.Writer, cmd Command) {
	name := strings.Join(cmd.Name, " ")
	_, _ = fmt.Fprintf(w, "Usage: trstctl-cli %s", name)
	for _, p := range cmd.pathParams() {
		_, _ = fmt.Fprintf(w, " <%s>", p)
	}
	if cmd.Body == bodyFile || cmd.Body == bodyApprovalFile || cmd.Body == bodyCertificateFile {
		_, _ = fmt.Fprint(w, " -f <file|->")
	}
	if cmd.Body == bodyTransition {
		_, _ = fmt.Fprint(w, " (--csr <public-request.pem|-> | -f <request.json|->)")
	}
	if cmd.Body == bodyEnabledFlag || cmd.Body == bodyScheduleFlag {
		_, _ = fmt.Fprint(w, " --enabled=true|false")
	}
	if cmd.Body == bodyReasonOrFile {
		_, _ = fmt.Fprint(w, " (--reason text | -f <request.json|->)")
	}
	if cmd.Body == bodyReasonFlag {
		_, _ = fmt.Fprint(w, " --reason text")
	}
	if cmd.Body == bodyRoleAnswer {
		_, _ = fmt.Fprint(w, " --answer accepted|declined [--reason text] [--role owner|backup]")
	}
	if cmd.Body == bodyNewSigningKey {
		_, _ = fmt.Fprint(w, " --name key-id [--algorithm ecdsa-p256]")
	}
	if cmd.Body == bodyKeyExchange {
		_, _ = fmt.Fprint(w, " --new-key key-id --reason text")
	}
	if cmd.Body == bodyUncertainRelease {
		_, _ = fmt.Fprint(w, " (--reason text --acknowledge text | --approval-request-id id)")
	}
	if cmd.Body == bodyIntentDigest {
		_, _ = fmt.Fprint(w, " <intent_digest> [--reason text]")
	}
	if cmd.SingleOperator {
		_, _ = fmt.Fprint(w, " [--single-operator=true]")
	}
	if cmd.Body == bodyIntentDigestReason {
		_, _ = fmt.Fprint(w, " <intent_digest> <reason>")
	}
	if cmd.Body == bodyChangeSetFile {
		_, _ = fmt.Fprint(w, " -f <file.yaml|file.json|->")
	}
	if cmd.Body == bodyChangeSetApply {
		_, _ = fmt.Fprint(w, " -f <file.yaml|file.json|-> <plan_digest>")
	}
	if cmd.Body == bodyOptionalFile {
		_, _ = fmt.Fprint(w, " [-f <file|->]")
	}
	if cmd.Body == bodyCypher {
		_, _ = fmt.Fprint(w, " <query>")
	}
	for _, q := range cmd.Query {
		option := strings.ReplaceAll(q, "_", "-")
		if slices.Contains(cmd.RequiredQuery, q) {
			_, _ = fmt.Fprintf(w, " --%s value", option)
		} else {
			_, _ = fmt.Fprintf(w, " [--%s value]", option)
		}
	}
	if cmd.paged() {
		_, _ = fmt.Fprint(w, " [--all]")
	}
	if cmd.Destructive() {
		_, _ = fmt.Fprint(w, " --force")
	}
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintf(w, "\n%s\n", cmd.Summary)
	_, _ = fmt.Fprintf(w, "\nExample: %s\n", commandExample(cmd))
	if (cmd.Method == http.MethodPost && cmd.Path == "/api/v1/owners") ||
		(cmd.Method == http.MethodPut && cmd.Path == "/api/v1/owners/{id}") {
		_, _ = fmt.Fprintln(w, "Provide kind and a nonblank name. Choose a kind from user, team, workload, service, vendor.")
		if cmd.Method == http.MethodPut {
			_, _ = fmt.Fprintln(w, "This replaces the owner record. Include every optional field you want to keep.")
		}
		_, _ = fmt.Fprintln(w, "\nMinimal request.json")
		_, _ = fmt.Fprintln(w, `{"kind":"team","name":"Payments"}`)
	}
	if cmd.paged() {
		_, _ = fmt.Fprintln(w, "The answer is one page. --all reads every page and prints the rows together.")
	}
	writeRequestBodyHelp(w, cmd)
	if cmd.Path == "/api/v1/certificates" && cmd.Method == http.MethodGet {
		_, _ = fmt.Fprintln(w, "Use --q VALUE to search the inventory, --expiring-in 30d for a relative cutoff, and --output table for a readable page (default json).")
	}

}

func commandExample(cmd Command) string {
	parts := []string{"trstctl-cli"}
	parts = append(parts, cmd.Name...)
	for _, p := range cmd.pathParams() {
		parts = append(parts, "<"+p+">")
	}
	if cmd.Body == bodyFile || cmd.Body == bodyApprovalFile {
		exampleFile := cmd.ExampleFile
		if exampleFile == "" {
			exampleFile = "request.json"
		}
		parts = append(parts, "-f", exampleFile)
	}
	if cmd.Body == bodyTransition {
		parts = append(parts, "--csr", "payments.csr")
	}
	if cmd.Body == bodyCertificateFile {
		parts = append(parts, "-f", "server.pem")
	}
	if cmd.Body == bodyEnabledFlag || cmd.Body == bodyScheduleFlag {
		parts = append(parts, "--enabled=true")
	}
	if cmd.Body == bodyReasonOrFile {
		parts = append(parts, "--reason", `"CHG0040012 - keep approved certificate fields current"`)
	}
	if cmd.Body == bodyReasonFlag {
		parts = append(parts, "--reason", "\"the host is retired\"")
	}
	if cmd.Body == bodyRoleAnswer {
		parts = append(parts, "--answer", "declined", "--reason", "\"my team does not run it\"")
	}
	if cmd.Body == bodyNewSigningKey {
		parts = append(parts, "--name", "release-2027")
	}
	if cmd.Body == bodyKeyExchange {
		parts = append(parts, "--new-key", "release-2028", "--reason", "\"yearly exchange\"")
	}
	if cmd.Body == bodyUncertainRelease {
		parts = append(parts, "--reason", "\"the CA was decommissioned\"", "--acknowledge", "\"the remote system may have completed this work\"")
	}
	if cmd.Body == bodyIntentDigest {
		parts = append(parts, "<intent_digest>")
	}
	if cmd.Body == bodyIntentDigestReason {
		parts = append(parts, "<intent_digest>", "\"review reason\"")
	}
	if cmd.Body == bodyChangeSetFile || cmd.Body == bodyChangeSetApply {
		parts = append(parts, "-f", cmd.ExampleFile)
	}
	if cmd.Body == bodyChangeSetApply {
		parts = append(parts, "<plan_digest>")
	}
	if cmd.Body == bodyOptionalFile {
		parts = append(parts, "-f", "request.json")
	}
	if cmd.Body == bodyCypher {
		parts = append(parts, "\"MATCH (n) RETURN n\"")
	}
	// The example spells flags as the usage line does; both spellings parse.
	if len(cmd.RequiredQuery) > 0 {
		for _, q := range cmd.RequiredQuery {
			parts = append(parts, "--"+strings.ReplaceAll(q, "_", "-"), "value")
		}
	} else if len(cmd.Query) > 0 {
		parts = append(parts, "--"+strings.ReplaceAll(cmd.Query[0], "_", "-"), "value")
	}
	if cmd.Destructive() {
		parts = append(parts, "--force")
	}
	return strings.Join(parts, " ")
}

func runUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli run --secret ENV=secret/path [--secret ENV2=path] [--resolve] -- <cmd> [args]")
	_, _ = fmt.Fprintln(w, "Example: trstctl-cli run --secret APP_TOKEN=apps/reporter/token -- ./report")
	_, _ = fmt.Fprintln(w, "\nFetches named secrets from /api/v1/secrets/store/{name} and injects them only into the child process environment.")
	_, _ = fmt.Fprintln(w, "Use TRSTCTL_TOKEN for the caller credential. On Linux the launcher blocks the command from reading its process environment; on other systems, use only commands trusted as your OS user.")
}

// requireSecureServerURL refuses a cleartext control-plane URL on a host that is
// not loopback, because the bearer token would cross the network unprotected.
// allow is the explicit opt-in (C0393).
func requireSecureServerURL(raw string, allow bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || allow {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return nil
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing http://%s: the API token would be sent in clear text; use https, or pass --allow-insecure-http (env TRSTCTL_ALLOW_INSECURE_HTTP) to accept that", u.Host)
}

// approvalIsWaiting reports a refusal that waits for a reviewer: it names an
// approval request and is not a denial.
func approvalIsWaiting(body []byte) bool {
	var problem struct {
		Code              string `json:"code"`
		Detail            string `json:"detail"`
		ApprovalRequestID string `json:"approval_request_id"`
	}
	if json.Unmarshal(body, &problem) != nil || approvalEndedCode(problem.Code) || approvalEndedInText(problem.Detail) {
		return false
	}
	return problem.ApprovalRequestID != "" || strings.Contains(problem.Detail, "approval_required:")
}

// approvalEndedFor reports a refusal that says the approval request of the command ended
// without being used.
func approvalEndedFor(body []byte) bool {
	return classifyApprovalAnswer(body) == approvalFinished
}

// rememberApprovalKey keeps the key of a command that waits for an approval and
// drops it once the command is finished: done, denied, expired or used.
func rememberApprovalKey(memory *approvalMemory, status int, body []byte, key string, warn io.Writer) {
	if memory == nil {
		return
	}
	switch status / 100 {
	case 2:
		memory.forget(warn)
	case 4:
		switch classifyApprovalAnswer(body) {
		case approvalWaiting:
			memory.remember(key, warn)
		case approvalFinished:
			memory.forget(warn)
		}
	}
}

// sameKeyHint names the key when the CLI does not remember it for the operator.
func sameKeyHint(memory *approvalMemory, key string) string {
	if memory != nil {
		return " It reuses the Idempotency-Key of this attempt, so the approval still counts."
	}
	return " Use --idempotency-key " + key + " so the approval still counts."
}

// parseCertificateTTL reads a validity such as 90d, 2160h or 7776000s into seconds.
func parseCertificateTTL(text string) (int64, error) {
	d, err := lifetime.Parse(text)
	if err != nil || d < time.Second {
		return 0, fmt.Errorf("--ttl %q: write a life %s", text, lifetime.Example)
	}
	return int64(d / time.Second), nil
}
