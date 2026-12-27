// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"syscall"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/pluginhost"
)

// A193: what a third-party connector receives for one deploy or test, and the
// HTTP calls the relay makes on its behalf.
//
// The guest reads public inputs only: the certificate chain it deploys, the
// fingerprint, the target name and the target's configuration (which names
// credential references, never their values). It sends the private key and
// calls the appliance as its administrator by asking the relay: a request
// names the key by reference ({"$input": "private_key_pem"} in a JSON body, or
// body_input) and asks for "basic", "bearer" or "header" auth, and the relay
// adds the redeemed credential, sends the request through the agent's egress
// policy, and removes every redeemed value from the response before the guest
// reads it.

// maxPluginResponseBody bounds an appliance response the relay reads for a guest.
const maxPluginResponseBody = 256 << 10

// pluginReadableInputs are the inputs a guest may read; pluginSplicedInputs
// may only be named in a request body, never read.
var (
	pluginReadableInputs = map[string]string{
		"certificate_pem": "credential.cert_pem",
	}
	pluginSplicedInputs = map[string]string{
		"certificate_pem": "credential.cert_pem",
		"private_key_pem": "credential.key_pem",
	}
)

// pluginTargetConfig is the part of a target's configuration the relay reads to
// add a plugin request's credential.
type pluginTargetConfig struct {
	Username    string `json:"username"`
	PasswordRef string `json:"password_ref"`
	TokenRef    string `json:"token_ref"`
	// Endpoint is the one host (host, host:port or an https URL) the target's
	// credential and key may be sent to; without it neither is sent (C0445).
	Endpoint string `json:"endpoint"`
}

// pluginInvocation assembles one call's inputs and HTTP service.
func pluginInvocation(client *http.Client, intent DeployIntent, material Material, readOnly bool) pluginhost.Invocation {
	inputs := map[string][]byte{
		"fingerprint": []byte(intent.Fingerprint),
		"target":      []byte(intent.Target),
	}
	if len(intent.TargetConfig) > 0 {
		inputs["target_config"] = append([]byte(nil), intent.TargetConfig...)
	}
	for name, key := range pluginReadableInputs {
		if value := material[key]; len(value) > 0 {
			inputs[name] = append([]byte(nil), value...)
		}
	}
	return pluginhost.Invocation{Inputs: inputs, HTTP: pluginHTTPDoer(client, intent, material), ReadOnly: readOnly}
}

// pluginHTTPDoer makes a guest's request with the target's credential added.
func pluginHTTPDoer(client *http.Client, intent DeployIntent, material Material) pluginhost.HTTPDoer {
	return func(ctx context.Context, req pluginhost.HTTPRequest) (pluginhost.HTTPResponse, error) {
		if m := strings.ToUpper(strings.TrimSpace(req.Method)); m == http.MethodTrace || m == http.MethodConnect {
			return pluginhost.HTTPResponse{}, refused("a plugin may not use the %s method", m)
		}
		body, err := pluginRequestBody(req, material)
		if err != nil {
			return pluginhost.HTTPResponse{}, err
		}
		r, err := http.NewRequestWithContext(ctx, req.Method, req.URL, bytes.NewReader(body))
		if err != nil {
			return pluginhost.HTTPResponse{}, refused("the request could not be built")
		}
		for name, value := range req.Headers {
			canonical := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name))
			if canonical == "Authorization" || canonical == "Proxy-Authorization" || canonical == "Cookie" ||
				(req.Auth == "header" && strings.EqualFold(canonical, req.AuthHeader)) {
				return pluginhost.HTTPResponse{}, refused("a plugin may not set the %s header; the relay adds the credential", canonical)
			}
			r.Header.Set(canonical, value)
		}
		if err := checkCredentialedDestination(r.URL, req, intent); err != nil {
			return pluginhost.HTTPResponse{}, err
		}
		if err := addPluginAuth(r, req, intent, material); err != nil {
			return pluginhost.HTTPResponse{}, err
		}
		resp, err := client.Do(r)
		if err != nil {
			// The reason is the relay's own sentence; the transport's error can
			// quote what the other side sent.
			return pluginhost.HTTPResponse{}, refusedRequest{reason: requestFailureReason(err)}
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxPluginResponseBody+1))
		if err != nil {
			return pluginhost.HTTPResponse{}, refused("the answer could not be read")
		}
		// C0261: redact the sent credential and every re-encoding of a redeemed
		// value, and do it before the body is cut so a value straddling the
		// limit is not left half-visible.
		redaction := redactionMaterial(r, material)
		defer redaction.wipe()
		truncated := len(data) > maxPluginResponseBody
		scrubbed := redactReflectedCredentials(redactRedeemed(string(data), redaction.material))
		if truncated && len(scrubbed) > maxPluginResponseBody {
			scrubbed = scrubbed[:maxPluginResponseBody]
		}
		out := pluginhost.HTTPResponse{Status: resp.StatusCode, Truncated: truncated, Headers: map[string]string{}}
		for _, name := range []string{"Content-Type", "Location", "Etag", "Retry-After"} {
			if value := resp.Header.Get(name); value != "" {
				out.Headers[name] = redactReflectedCredentials(redactRedeemed(value, redaction.material))
			}
		}
		out.Body = scrubbed
		return out, nil
	}
}

// refusedRequest is a request that did not happen, with the relay's own words
// for why. They hold no credential and nothing the module chose beyond a header
// or input name.
type refusedRequest struct{ reason string }

func (e refusedRequest) Error() string         { return "relay: " + e.reason }
func (e refusedRequest) RefusalReason() string { return e.reason }

func refused(format string, args ...any) error {
	return refusedRequest{reason: fmt.Sprintf(format, args...)}
}

// requestFailureReason names why the relay could not reach the other side.
func requestFailureReason(err error) string {
	var dns *net.DNSError
	var network net.Error
	if reason := crypto.CertificateTrustReason(err); reason != "" {
		return reason + "; add the CA that issued it with --relay-ca-bundle on this relay"
	}
	switch {
	case errors.As(err, &dns):
		return "the host name does not resolve on this relay"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the connection was refused; nothing listens there or a firewall answered"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout():
		return "limit reached: no answer in time"
	case errors.Is(err, netsec.ErrRelayEgressBlocked) || errors.Is(err, netsec.ErrHTTPPolicyBlocked) || errors.Is(err, netsec.ErrSSRFBlocked):
		return "the relay's egress policy does not allow this address"
	}
	return "the connection failed before an answer"
}

// pluginRedaction is the redeemed material plus the derived forms a server can
// reflect back: the credential headers actually sent and the base64, URL, hex
// and JSON encodings of each redeemed value.
type pluginRedaction struct {
	material Material
	derived  [][]byte
}

func (p pluginRedaction) wipe() {
	for _, d := range p.derived {
		secret.Wipe(d)
	}
}

func redactionMaterial(r *http.Request, material Material) pluginRedaction {
	out := pluginRedaction{material: Material{}}
	add := func(key string, value []byte) {
		out.material[key] = value
		out.derived = append(out.derived, value)
	}
	for key, value := range material {
		out.material[key] = value
		trimmed := bytes.TrimSpace(value)
		if len(trimmed) < 4 {
			continue
		}
		add(key+"#b64", []byte(base64.StdEncoding.EncodeToString(trimmed)))
		add(key+"#b64url", []byte(base64.URLEncoding.EncodeToString(trimmed)))
		add(key+"#b64raw", []byte(base64.RawStdEncoding.EncodeToString(trimmed)))
		add(key+"#hex", []byte(hex.EncodeToString(trimmed)))
		add(key+"#url", []byte(url.QueryEscape(string(trimmed))))
		if j, err := json.Marshal(string(trimmed)); err == nil && len(j) > 2 {
			add(key+"#json", j[1:len(j)-1])
		}
	}
	for name, values := range r.Header {
		switch textproto.CanonicalMIMEHeaderKey(name) {
		case "Content-Type", "Accept", "User-Agent", "Content-Length", "Accept-Encoding":
			continue
		}
		for _, v := range values {
			if len(strings.TrimSpace(v)) >= 4 {
				add("header#"+name, []byte(strings.TrimSpace(v)))
				// "Basic <base64>" and "Bearer <token>": the part after the scheme
				// is what a server echoes.
				if _, rest, ok := strings.Cut(strings.TrimSpace(v), " "); ok && len(rest) >= 4 {
					add("header#"+name+"#value", []byte(rest))
				}
			}
		}
	}
	return out
}

// redactReflectedCredentials removes an authorization header or scheme token a
// server echoed in a form no redeemed value matches byte for byte.
func redactReflectedCredentials(text string) string {
	text = authHeaderPattern.ReplaceAllString(text, "$1$2[redacted]")
	return authSchemePattern.ReplaceAllString(text, "$1 [redacted]")
}

// checkCredentialedDestination keeps the target's credential and the
// certificate's private key off plain http and away from hosts the target does
// not name (C0445). A request that carries either must use https and must go to
// the endpoint the target's configuration names; without one it is refused. A
// module's grant alone can name many authorities, and nothing else ties a
// request to the deploy's own target.
func checkCredentialedDestination(u *url.URL, req pluginhost.HTTPRequest, intent DeployIntent) error {
	if req.Auth == "" && req.BodyInput != "private_key_pem" && !bytes.Contains(req.JSON, []byte(`"private_key_pem"`)) {
		return nil
	}
	if u.Scheme != "https" {
		return refused("a plugin request that carries the target's credential or the private key must use https")
	}
	var cfg pluginTargetConfig
	if len(intent.TargetConfig) > 0 {
		if err := json.Unmarshal(intent.TargetConfig, &cfg); err != nil {
			return refused("target configuration is not JSON")
		}
	}
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		return refused("a plugin request that carries the target's credential or the private key needs the target's endpoint in its configuration")
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	e, err := url.Parse(endpoint)
	if err != nil || e.Hostname() == "" || e.Scheme != "https" {
		return refused("the target's endpoint is not an https host")
	}
	port := func(x *url.URL) string {
		if p := x.Port(); p != "" {
			return p
		}
		return "443"
	}
	if !strings.EqualFold(e.Hostname(), u.Hostname()) || port(e) != port(u) {
		return refused("a plugin request that carries the target's credential or the private key may go only to the target's endpoint, not %s", u.Host)
	}
	return nil
}

// pluginRequestBody builds the body a guest asked for, splicing in the inputs it
// named by reference.
func pluginRequestBody(req pluginhost.HTTPRequest, material Material) ([]byte, error) {
	set := 0
	for _, used := range []bool{req.Body != "", req.BodyInput != "", len(req.JSON) > 0} {
		if used {
			set++
		}
	}
	if set > 1 {
		return nil, refused("a plugin request names more than one body")
	}
	switch {
	case req.BodyInput != "":
		return splicedInput(req.BodyInput, material)
	case len(req.JSON) > 0:
		var doc any
		if err := json.Unmarshal(req.JSON, &doc); err != nil {
			return nil, refused("plugin JSON body: %v", err)
		}
		resolved, err := spliceJSONInputs(doc, material)
		if err != nil {
			return nil, err
		}
		return json.Marshal(resolved)
	default:
		return []byte(req.Body), nil
	}
}

func splicedInput(name string, material Material) ([]byte, error) {
	key, ok := pluginSplicedInputs[name]
	if !ok {
		return nil, refused("a plugin request names unknown input %q", name)
	}
	value := material[key]
	if len(value) == 0 {
		return nil, refused("input %q is not available for this deploy", name)
	}
	return value, nil
}

// spliceJSONInputs replaces each {"$input": "<name>"} object with that input's
// text.
func spliceJSONInputs(node any, material Material) (any, error) {
	switch v := node.(type) {
	case map[string]any:
		if name, ok := v["$input"].(string); ok && len(v) == 1 {
			value, err := splicedInput(name, material)
			if err != nil {
				return nil, err
			}
			return string(value), nil
		}
		for key, child := range v {
			resolved, err := spliceJSONInputs(child, material)
			if err != nil {
				return nil, err
			}
			v[key] = resolved
		}
		return v, nil
	case []any:
		for i, child := range v {
			resolved, err := spliceJSONInputs(child, material)
			if err != nil {
				return nil, err
			}
			v[i] = resolved
		}
		return v, nil
	default:
		return v, nil
	}
}

// addPluginAuth adds the target's credential to r as the request asked.
func addPluginAuth(r *http.Request, req pluginhost.HTTPRequest, intent DeployIntent, material Material) error {
	if req.Auth == "" {
		return nil
	}
	var cfg pluginTargetConfig
	if len(intent.TargetConfig) > 0 {
		if err := json.Unmarshal(intent.TargetConfig, &cfg); err != nil {
			return refused("target configuration is not JSON")
		}
	}
	redeemed := func(ref string) ([]byte, error) {
		value := material[strings.TrimSpace(ref)]
		if strings.TrimSpace(ref) == "" || len(value) == 0 {
			return nil, refused("%s auth needs a credential reference this deploy redeemed", req.Auth)
		}
		return value, nil
	}
	switch req.Auth {
	case "basic":
		password, err := redeemed(cfg.PasswordRef)
		if err != nil {
			return err
		}
		pair := append(append([]byte(cfg.Username), ':'), password...)
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(pair))
		clear(pair)
	case "bearer":
		token, err := redeemed(cfg.TokenRef)
		if err != nil {
			return err
		}
		r.Header.Set("Authorization", "Bearer "+string(token))
	case "header":
		name := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(req.AuthHeader))
		if name == "" || name == "Host" {
			return refused("header auth needs a header name")
		}
		token, err := redeemed(cfg.TokenRef)
		if err != nil {
			return err
		}
		r.Header.Set(name, string(token))
	default:
		return refused("unknown plugin auth %q; expected basic, bearer or header", req.Auth)
	}
	return nil
}

// runPluginTest runs a verified plugin's test entry point for connector.test
// (A193). A module without one is refused before anything is redeemed; one
// with one runs read-only with the attempt's credentials added to its requests.
func runPluginTest(ctx context.Context, ch Channel, client *http.Client, plugins *PluginRuntime, job Job, intent DeployIntent) bool {
	plan := Plan{Connector: intent.Connector, Target: intent.Target}
	if err := plugins.Ready(intent.Connector); err != nil {
		// A module awaiting approval, or one this relay cannot run, is not
		// invoked for a test either (A242).
		plan.Steps = []PlanStep{{
			Name: "connector", Status: StepFailed,
			Detail: err.Error() + "; no credential was redeemed and the module was not invoked",
		}}
		return reportConnectorTestPlan(ctx, ch, job, plan)
	}
	if !plugins.HasTest(intent.Connector) {
		plan.Steps = []PlanStep{{
			Name: "connector", Status: StepFailed,
			Detail: "this verified plugin has no test entry point; no credential was redeemed and the plugin was not invoked",
		}}
		return reportConnectorTestPlan(ctx, ch, job, plan)
	}
	items, err := ch.RedeemJobCredential(ctx, job.JobID, job.Attempt)
	if err != nil {
		return reportConnectorTestPlan(ctx, ch, job, blockedConnectorTestPlan(intent,
			"credentials", "credential redemption was not granted for this test attempt"))
	}
	material, destroy, err := AdoptMaterial(items)
	if err != nil {
		return reportConnectorTestPlan(ctx, ch, job, blockedConnectorTestPlan(intent,
			"credentials", "redeemed material could not be protected in locked memory"))
	}
	defer destroy()
	if err := plugins.Test(ctx, intent.Connector, PluginCall{Intent: intent, Material: material, Client: client}); err != nil {
		// The module's own words stay on this host, as a deploy's do.
		log.Printf("trstctl-agent: job %d: plugin %s test failed: %s", job.JobID, intent.Connector, scrubFailure(err.Error(), material))
		detail := "the plugin's read-only test failed or tried to change the target; nothing was written"
		var failure *ModuleFailure
		if errors.As(err, &failure) {
			// What the host observed, never the module's words (A242).
			detail = failure.Error() + "; nothing was written"
		}
		plan.Steps = []PlanStep{{Name: "connector", Status: StepFailed, Detail: detail}}
		return reportConnectorTestPlan(ctx, ch, job, plan)
	}
	plan.Steps = []PlanStep{{Name: "connector", Status: StepOK, Detail: "the plugin's read-only test passed; nothing was written"}}
	plan.Ready = true
	return reportConnectorTestPlan(ctx, ch, job, plan)
}

// deployPlugin runs a module's deploy for one attempt. A retry of a module
// whose deploy creates objects or reads the target first asks its readback
// before running again (A242): when the earlier attempt already landed, the
// deploy is not repeated, so a crash between the target's write and the report
// cannot make a duplicate.
func deployPlugin(ctx context.Context, plugins *PluginRuntime, job Job, call PluginCall) error {
	if job.Attempt > 1 && !plugins.RetriesBlindly(call.Intent.Connector) {
		if verdict, _ := plugins.Readback(ctx, call.Intent.Connector, call); verdict == connector.ReadbackServing {
			log.Printf("trstctl-agent: job %d attempt %d: %s already holds this deploy; not repeating it",
				job.JobID, job.Attempt, call.Intent.Target)
			return nil
		}
	}
	return plugins.Deploy(ctx, call.Intent.Connector, call)
}
