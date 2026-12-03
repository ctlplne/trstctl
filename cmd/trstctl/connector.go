// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	internalcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/netsec"
)

var connectorHTTPClient = netsec.HardenedClient(30 * time.Second)

type connectorCLIConfig struct {
	baseURL        string
	token          string
	tenant         string
	idempotencyKey string
	httpClient     *http.Client
}

func runConnector(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) < 1 || args[0] != "target" {
		return errors.New("usage: trstctl connector target <list|get|create|update|delete|bind|test|deploy|rollback|contain-preview|contain|compromise-preview|compromise|compromise-status>")
	}
	return runConnectorTarget(ctx, args[1:], getenv, stdout, stderr)
}

func runConnectorTarget(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: trstctl connector target <list|get|create|update|delete|bind|test|deploy|rollback|contain-preview|contain|compromise-preview|compromise|compromise-status>")
	}
	cfg, err := connectorCLIConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		return connectorCLIRequest(ctx, stdout, cfg, http.MethodGet, "/api/v1/connectors/targets", nil, false)
	case "get":
		fs := flag.NewFlagSet("trstctl connector target get", flag.ContinueOnError)
		fs.SetOutput(stderr)
		targetID := fs.String("target", "", "deployment target id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*targetID) == "" {
			return errors.New("connector target get: --target is required")
		}
		return connectorCLIRequest(ctx, stdout, cfg, http.MethodGet, "/api/v1/connectors/targets/"+url.PathEscape(*targetID), nil, false)
	case "create":
		return runConnectorTargetUpsert(ctx, stdout, stderr, cfg, args[1:], "")
	case "update":
		fs := flag.NewFlagSet("trstctl connector target update", flag.ContinueOnError)
		fs.SetOutput(stderr)
		targetID := fs.String("target", "", "deployment target id")
		name := fs.String("name", "", "target display/route name")
		connector := fs.String("connector", "", "served connector name")
		configJSON := fs.String("config-json", "{}", "non-secret connector config JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*targetID) == "" {
			return errors.New("connector target update: --target is required")
		}
		return connectorTargetUpsert(ctx, stdout, cfg, *targetID, *name, *connector, *configJSON)
	case "delete":
		fs := flag.NewFlagSet("trstctl connector target delete", flag.ContinueOnError)
		fs.SetOutput(stderr)
		targetID := fs.String("target", "", "deployment target id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*targetID) == "" {
			return errors.New("connector target delete: --target is required")
		}
		return connectorCLIRequest(ctx, stdout, cfg, http.MethodDelete, "/api/v1/connectors/targets/"+url.PathEscape(*targetID), nil, true)
	case "bind":
		fs := flag.NewFlagSet("trstctl connector target bind", flag.ContinueOnError)
		fs.SetOutput(stderr)
		identityID := fs.String("identity", "", "identity id")
		targetID := fs.String("target", "", "deployment target id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*identityID) == "" || strings.TrimSpace(*targetID) == "" {
			return errors.New("connector target bind: --identity and --target are required")
		}
		return connectorCLIRequest(ctx, stdout, cfg, http.MethodPost, "/api/v1/identities/"+url.PathEscape(*identityID)+"/connector-target", map[string]string{"target_id": *targetID}, true)
	case "test", "deploy", "rollback":
		return runConnectorTargetAction(ctx, stdout, stderr, cfg, args[0], args[1:])
	case "contain-preview":
		return runConnectorContainmentPreview(ctx, stdout, stderr, cfg, args[1:])
	case "contain":
		return runConnectorContainment(ctx, stdout, stderr, cfg, args[1:])
	case "compromise-preview":
		return runConnectorCompromisePreview(ctx, stdout, stderr, cfg, args[1:])
	case "compromise":
		return runConnectorCompromise(ctx, stdout, stderr, cfg, args[1:])
	case "compromise-status":
		return runConnectorCompromiseStatus(ctx, stdout, stderr, cfg, args[1:])
	default:
		return fmt.Errorf("unknown connector target command %q", args[0])
	}
}

func runConnectorCompromisePreview(ctx context.Context, stdout, stderr io.Writer, cfg connectorCLIConfig, args []string) error {
	fs := flag.NewFlagSet("trstctl connector target compromise-preview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	identityID := fs.String("identity", "", "exact compromised lifecycle identity id")
	targetID := fs.String("target", "", "exact enrolled host target id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*identityID) == "" || strings.TrimSpace(*targetID) == "" {
		return errors.New("connector target compromise-preview: --identity and --target are required")
	}
	return connectorCLIRequest(ctx, stdout, cfg, http.MethodPost,
		"/api/v1/identities/"+url.PathEscape(*identityID)+"/compromise/preview",
		map[string]string{"target_id": *targetID}, false)
}

// The CLI reads the complete effect-free preview that the operator saved and
// reviewed. It copies only public exact bindings; the server repeats all CA,
// identity, target, agent, and leaf checks under the mutation boundary.
func runConnectorCompromise(ctx context.Context, stdout, stderr io.Writer, cfg connectorCLIConfig, args []string) error {
	fs := flag.NewFlagSet("trstctl connector target compromise", flag.ContinueOnError)
	fs.SetOutput(stderr)
	previewFile := fs.String("preview-file", "", "path to reviewed compromise-preview JSON")
	requestKey := fs.String("idempotency-key", cfg.idempotencyKey, "stable key for this reviewed incident and status readback")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*requestKey) == "" {
		return errors.New("connector target compromise: set --idempotency-key or TRSTCTL_IDEMPOTENCY_KEY so both effects can be followed")
	}
	cfg.idempotencyKey = strings.TrimSpace(*requestKey)
	if strings.TrimSpace(*previewFile) == "" {
		return errors.New("connector target compromise: --preview-file is required")
	}
	file, err := os.Open(*previewFile) // #nosec G304 -- the operator names their reviewed public preview file (CWE-22)
	if err != nil {
		return fmt.Errorf("read key-compromise preview: %w", err)
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return errors.New("connector target compromise: preview file is unreadable or larger than 1 MiB")
	}
	var preview struct {
		Ready              bool   `json:"ready"`
		EffectFree         bool   `json:"effect_free"`
		IdentityID         string `json:"identity_id"`
		ExpectedVersion    uint64 `json:"expected_version"`
		PreviewFingerprint string `json:"preview_fingerprint"`
		Target             struct {
			TargetID            string `json:"target_id"`
			TargetName          string `json:"target_name"`
			TargetRevision      string `json:"target_revision"`
			Connector           string `json:"connector"`
			IdentityID          string `json:"identity_id"`
			ExpectedFingerprint string `json:"expected_fingerprint"`
			RequiredAgentID     string `json:"required_agent_id"`
		} `json:"target"`
	}
	if err := json.Unmarshal(raw, &preview); err != nil {
		return fmt.Errorf("connector target compromise: invalid preview JSON: %w", err)
	}
	if !preview.Ready || !preview.EffectFree || preview.IdentityID == "" ||
		preview.Target.IdentityID != preview.IdentityID || preview.Target.TargetID == "" ||
		preview.Target.TargetRevision == "" || preview.Target.TargetName == "" ||
		preview.Target.Connector == "" || preview.Target.ExpectedFingerprint == "" ||
		preview.Target.RequiredAgentID == "" || preview.PreviewFingerprint == "" {
		return errors.New("connector target compromise: preview is unready or lacks an exact host/identity binding")
	}
	body := map[string]any{
		"target_id":            preview.Target.TargetID,
		"target_revision":      preview.Target.TargetRevision,
		"target_name":          preview.Target.TargetName,
		"connector":            preview.Target.Connector,
		"identity_id":          preview.IdentityID,
		"expected_fingerprint": preview.Target.ExpectedFingerprint,
		"required_agent_id":    preview.Target.RequiredAgentID,
		"expected_version":     preview.ExpectedVersion,
		"preview_fingerprint":  preview.PreviewFingerprint,
	}
	return connectorCLIRequest(ctx, stdout, cfg, http.MethodPost,
		"/api/v1/identities/"+url.PathEscape(preview.IdentityID)+"/compromise", body, true)
}

func runConnectorCompromiseStatus(ctx context.Context, stdout, stderr io.Writer, cfg connectorCLIConfig, args []string) error {
	fs := flag.NewFlagSet("trstctl connector target compromise-status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	identityID := fs.String("identity", "", "exact compromised lifecycle identity id")
	requestKey := fs.String("request-key", "", "original key used for the compound command")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *identityID == "" || *requestKey == "" {
		return errors.New("connector target compromise-status: --identity and --request-key are required")
	}
	query := url.Values{"request_key": {*requestKey}}
	return connectorCLIRequest(ctx, stdout, cfg, http.MethodGet,
		"/api/v1/identities/"+url.PathEscape(*identityID)+"/compromise?"+query.Encode(), nil, false)
}

func runConnectorContainmentPreview(ctx context.Context, stdout, stderr io.Writer, cfg connectorCLIConfig, args []string) error {
	fs := flag.NewFlagSet("trstctl connector target contain-preview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetID := fs.String("target", "", "exact host deployment target id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*targetID) == "" {
		return errors.New("connector target contain-preview: --target is required")
	}
	return connectorCLIRequest(ctx, stdout, cfg, http.MethodGet,
		"/api/v1/connectors/targets/"+url.PathEscape(*targetID)+"/contain/preview", nil, false)
}

// The reviewed preview is a separate file so an incident operator can inspect
// the target, identity, leaf and agent before authorizing a host stop. The API
// rechecks the same binding at execution time and rejects a stale preview.
func runConnectorContainment(ctx context.Context, stdout, stderr io.Writer, cfg connectorCLIConfig, args []string) error {
	fs := flag.NewFlagSet("trstctl connector target contain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetID := fs.String("target", "", "exact host deployment target id")
	previewFile := fs.String("preview-file", "", "path to reviewed contain-preview JSON")
	reason := fs.String("reason", "", "incident reason recorded in the audit event")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*targetID) == "" || strings.TrimSpace(*previewFile) == "" || strings.TrimSpace(*reason) == "" {
		return errors.New("connector target contain: --target, --preview-file and --reason are required")
	}
	file, err := os.Open(*previewFile) // #nosec G304 -- the operator names their reviewed public preview file (CWE-22)
	if err != nil {
		return fmt.Errorf("read containment preview: %w", err)
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return errors.New("connector target contain: preview file is unreadable or larger than 1 MiB")
	}
	var preview struct {
		Ready               bool   `json:"ready"`
		TargetID            string `json:"target_id"`
		TargetRevision      string `json:"target_revision"`
		IdentityID          string `json:"identity_id"`
		ExpectedFingerprint string `json:"expected_fingerprint"`
		RequiredAgentID     string `json:"required_agent_id"`
		PreviewFingerprint  string `json:"preview_fingerprint"`
	}
	if err := json.Unmarshal(raw, &preview); err != nil {
		return fmt.Errorf("connector target contain: invalid preview JSON: %w", err)
	}
	if !preview.Ready || preview.TargetID != strings.TrimSpace(*targetID) ||
		preview.TargetRevision == "" || preview.IdentityID == "" ||
		preview.ExpectedFingerprint == "" || preview.RequiredAgentID == "" || preview.PreviewFingerprint == "" {
		return errors.New("connector target contain: preview is unready, incomplete or names another target")
	}
	body := map[string]string{
		"target_revision": preview.TargetRevision, "identity_id": preview.IdentityID,
		"expected_fingerprint": preview.ExpectedFingerprint, "required_agent_id": preview.RequiredAgentID,
		"preview_fingerprint": preview.PreviewFingerprint, "reason": strings.TrimSpace(*reason),
	}
	return connectorCLIRequest(ctx, stdout, cfg, http.MethodPost,
		"/api/v1/connectors/targets/"+url.PathEscape(preview.TargetID)+"/contain", body, true)
}

func runConnectorTargetUpsert(ctx context.Context, stdout, stderr io.Writer, cfg connectorCLIConfig, args []string, targetID string) error {
	fs := flag.NewFlagSet("trstctl connector target create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "target display/route name")
	connector := fs.String("connector", "", "served connector name")
	configJSON := fs.String("config-json", "{}", "non-secret connector config JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return connectorTargetUpsert(ctx, stdout, cfg, targetID, *name, *connector, *configJSON)
}

func connectorTargetUpsert(ctx context.Context, stdout io.Writer, cfg connectorCLIConfig, targetID, name, connectorName, configJSON string) error {
	name = strings.TrimSpace(name)
	connectorName = strings.TrimSpace(connectorName)
	if name == "" || connectorName == "" {
		return errors.New("connector target create/update: --name and --connector are required")
	}
	var config map[string]any
	if err := json.Unmarshal([]byte(configJSON), &config); err != nil || config == nil {
		return errors.New("connector target create/update: --config-json must be a JSON object")
	}
	body := map[string]any{"name": name, "connector": connectorName, "config": config}
	method, path := http.MethodPost, "/api/v1/connectors/targets"
	if targetID != "" {
		method, path = http.MethodPut, "/api/v1/connectors/targets/"+url.PathEscape(targetID)
	}
	return connectorCLIRequest(ctx, stdout, cfg, method, path, body, true)
}

func runConnectorTargetAction(ctx context.Context, stdout, stderr io.Writer, cfg connectorCLIConfig, action string, args []string) error {
	fs := flag.NewFlagSet("trstctl connector target "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetID := fs.String("target", "", "deployment target id")
	identityID := fs.String("identity", "", "identity id")
	reason := fs.String("reason", "", "operator reason")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*targetID) == "" {
		return fmt.Errorf("connector target %s: --target is required", action)
	}
	body := map[string]string{}
	if strings.TrimSpace(*identityID) != "" {
		body["identity_id"] = strings.TrimSpace(*identityID)
	}
	if strings.TrimSpace(*reason) != "" {
		body["reason"] = strings.TrimSpace(*reason)
	}
	if action == "deploy" && body["identity_id"] == "" {
		return errors.New("connector target deploy: --identity is required")
	}
	return connectorCLIRequest(ctx, stdout, cfg, http.MethodPost, "/api/v1/connectors/targets/"+url.PathEscape(*targetID)+"/"+action, body, true)
}

func connectorCLIConfigFromEnv(getenv func(string) string) (connectorCLIConfig, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(firstEnv(getenv, "TRSTCTL_URL", "TRSTCTL_API_URL")), "/")
	token := strings.TrimSpace(firstEnv(getenv, "TRSTCTL_TOKEN", "TRSTCTL_API_TOKEN"))
	tenant := strings.TrimSpace(getenv("TRSTCTL_TENANT"))
	idempotencyKey := strings.TrimSpace(getenv("TRSTCTL_IDEMPOTENCY_KEY"))
	caFile := strings.TrimSpace(getenv("TRSTCTL_CA_FILE"))
	privateCIDRs := strings.TrimSpace(getenv("TRSTCTL_EGRESS_ALLOW_PRIVATE_CIDRS"))
	if baseURL == "" || token == "" || tenant == "" {
		return connectorCLIConfig{}, errors.New("connector CLI requires TRSTCTL_URL, TRSTCTL_TOKEN, and TRSTCTL_TENANT")
	}
	if err := validateControlPlaneOrigin(baseURL); err != nil {
		return connectorCLIConfig{}, fmt.Errorf("TRSTCTL_URL: %w", err)
	}
	httpClient, err := connectorCLIHTTPClient(baseURL, caFile, privateCIDRs)
	if err != nil {
		return connectorCLIConfig{}, fmt.Errorf("TRSTCTL_CA_FILE: %w", err)
	}
	return connectorCLIConfig{
		baseURL: baseURL, token: token, tenant: tenant,
		idempotencyKey: idempotencyKey, httpClient: httpClient,
	}, nil
}

func connectorCLIHTTPClient(baseURL, caFile, privateCIDRs string) (*http.Client, error) {
	if caFile == "" {
		// A copy that never follows a redirect: the bearer token goes to the named origin only.
		client := *connectorHTTPClient
		client.CheckRedirect = refuseControlPlaneRedirect
		return &client, nil
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("control-plane URL is not an absolute HTTP(S) URL")
	}
	var client *http.Client
	if netsec.IsLoopbackHost(u.Hostname()) {
		client = netsec.InsecureLoopbackClient(30 * time.Second)
	} else {
		opts := netsec.SafeClientOptions{}
		for _, raw := range splitCSV(privateCIDRs) {
			prefix, parseErr := netsec.ParseEgressAllowPrefix(raw)
			if parseErr != nil {
				return nil, fmt.Errorf("TRSTCTL_EGRESS_ALLOW_PRIVATE_CIDRS: %w", parseErr)
			}
			opts.AllowPrivateCIDRs = append(opts.AllowPrivateCIDRs, prefix)
		}
		client = netsec.SafeClientWithOptions(30*time.Second, opts)
	}
	caPEM, err := os.ReadFile(caFile) // #nosec G304 -- the operator explicitly names the public trust-bundle path (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", caFile, err)
	}
	transport, err := mtls.ControlPlaneHTTPTransport(caPEM)
	if err != nil {
		return nil, err
	}
	guarded, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("reviewed network client does not expose its guarded HTTP transport")
	}
	transport.DialContext = guarded.DialContext
	transport.DialTLSContext = nil
	transport.TLSHandshakeTimeout = guarded.TLSHandshakeTimeout
	transport.ResponseHeaderTimeout = guarded.ResponseHeaderTimeout
	transport.DisableKeepAlives = true
	bound, err := netsec.BindTransportToOrigin(baseURL, transport)
	if err != nil {
		return nil, err
	}
	client.Transport = bound
	client.CheckRedirect = refuseControlPlaneRedirect
	return client, nil
}

func refuseControlPlaneRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// validateControlPlaneOrigin accepts only an absolute origin (no userinfo, query,
// fragment, or path) that is https, or http on a loopback host, because the CLI sends
// the bearer token there (C0194).
func validateControlPlaneOrigin(raw string) error {
	base, err := url.Parse(raw)
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") ||
		base.User != nil || base.RawQuery != "" || base.Fragment != "" || (base.Path != "" && base.Path != "/") {
		return errors.New("must be an HTTP(S) origin without credentials, query, or path")
	}
	if base.Scheme == "http" && !netsec.IsLoopbackHost(base.Hostname()) {
		return errors.New("requires HTTPS except for a loopback development origin")
	}
	return nil
}

func firstEnv(getenv func(string) string, keys ...string) string {
	for _, key := range keys {
		if v := getenv(key); strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func connectorCLIRequest(ctx context.Context, stdout io.Writer, cfg connectorCLIConfig, method, path string, body any, mutation bool) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		defer secret.Wipe(raw)
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, cfg.baseURL+path, rdr) // #nosec G704 -- CLI calling the operator-specified connector base URL; their own target (CWE-918)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.token)
	req.Header.Set("X-Tenant-ID", cfg.tenant)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if mutation {
		idempotencyKey := cfg.idempotencyKey
		if idempotencyKey == "" {
			idempotencyKey = "cli-" + time.Now().UTC().Format("20060102T150405Z") + "-" + randomHex8()
		}
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	client := cfg.httpClient
	if client == nil {
		client = connectorHTTPClient
	}
	resp, err := client.Do(req) // #nosec G704 -- CLI calling the operator-specified connector base URL; their own target (CWE-918)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("connector API %s %s returned %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode != http.StatusNoContent {
		_, _ = stdout.Write(raw)
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			_, _ = io.WriteString(stdout, "\n")
		}
	}
	return nil
}

func randomHex8() string {
	b, err := internalcrypto.RandomBytes(4)
	if err != nil {
		return "00000000"
	}
	return hex.EncodeToString(b)
}
