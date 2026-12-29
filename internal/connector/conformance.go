// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"sort"
	"strings"

	"trstctl.com/trstctl/internal/pluginhost"
)

// conformance sample credential: a real ECDSA P-256 certificate and key, so the
// suite works for connectors that parse the certificate (compute a thumbprint,
// build a PFX) as well as those that treat it as opaque bytes.
var (
	conformanceCert = []byte(`-----BEGIN CERTIFICATE-----
MIIBiDCCAS2gAwIBAgIBATAKBggqhkjOPQQDAjAlMSMwIQYDVQQDExpjb25mb3Jt
YW5jZS5jb25uZWN0b3IudGVzdDAeFw0yNTAxMDEwMDAwMDBaFw0zNTAxMDEwMDAw
MDBaMCUxIzAhBgNVBAMTGmNvbmZvcm1hbmNlLmNvbm5lY3Rvci50ZXN0MFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAE4TYNtNbbVlPcVpyznJuujANXTbsaRNL5D41K
VfB5GdJEG372Pgtn59Mp7+1+PUbyHTbaKJ1RU0n6vgW5/BCC1aNOMEwwDgYDVR0P
AQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMCUGA1UdEQQeMByCGmNvbmZv
cm1hbmNlLmNvbm5lY3Rvci50ZXN0MAoGCCqGSM49BAMCA0kAMEYCIQD2NqiRyoq8
T1vJogCsCMRDiEMMsA04Qhbs5uF149egpgIhALTX3I6Xe4dQk3GMTEaXC5GWXkaj
O9xXOtFRqPTY0dXn
-----END CERTIFICATE-----
`)
	conformanceKey = []byte(`-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2drNvkGQeqFUx3xE
zejpKQlXChZFd7J3qw/JXoL+x72hRANCAAThNg201ttWU9xWnLOcm66MA1dNuxpE
0vkPjUpV8HkZ0kQbfvY+C2fn0ynv7X49RvIdNtoonVFTSfq+Bbn8EILV
-----END PRIVATE KEY-----
`)
)

const conformanceTarget = "conformance.target"

// Check is one conformance check and its outcome.
type Check struct {
	Name   string
	Passed bool
	Detail string
}

// Report is the result of running the connector conformance suite.
type Report struct {
	Checks []Check
}

// OK reports whether every check passed (and at least one ran).
func (r Report) OK() bool {
	for _, c := range r.Checks {
		if !c.Passed {
			return false
		}
	}
	return len(r.Checks) > 0
}

func (r *Report) add(name string, passed bool, detail string) {
	r.Checks = append(r.Checks, Check{Name: name, Passed: passed, Detail: detail})
}

// Conformance runs the shared connector conformance suite against c. It is what
// a connector author runs to self-validate and the contract every connector
// from this template must satisfy: name itself, declare at least one capability
// (and no more than it uses — least privilege), deploy a credential through the
// sandbox, do so idempotently, and have operations outside its grant denied.
func Conformance(ctx context.Context, c Connector) Report {
	var r Report

	r.add("names itself", c.Name() != "", c.Name())

	grant := c.Capabilities()
	declares := grant.Has(pluginhost.CapFSRead) || grant.Has(pluginhost.CapFSWrite) ||
		grant.Has(pluginhost.CapNetDial) || grant.Has(CapExec)
	r.add("declares at least one capability", declares, "")

	ops := &conformanceTargetOps{MemoryOps: NewMemoryOps()}
	dep := NewDeployment(conformanceTarget, conformanceCert, conformanceKey)
	if _, err := Run(ctx, c, ops, dep); err != nil {
		r.add("deploys a credential", false, err.Error())
		return r
	}
	r.add("deploys a credential", true, "")

	performed := len(ops.Targets()) > 0 || len(ops.Files()) > 0 || len(ops.Execs()) > 0 || len(ops.Requests()) > 0
	r.add("performs a deployment operation", performed, "")

	// Idempotency is over persistent target state (files + sent), not over
	// side-effecting reloads, which may safely repeat.
	before := stateSignature(ops.MemoryOps)
	if _, err := Run(ctx, c, ops, dep); err != nil {
		r.add("redeploy is idempotent", false, err.Error())
		return r
	}
	r.add("redeploy is idempotent", stateSignature(ops.MemoryOps) == before, "")

	// Least privilege: every capability the connector did not request is denied
	// by the sandbox, and it requests fewer than all of them.
	r.add("denies operations outside its grant", deniesUngranted(grant), "")

	return r
}

// conformanceTargetOps records every request through MemoryOps, including
// the profile check and the operation result required by appliance and cloud
// deployments. A bare HTTP 200 is insufficient evidence of either.
type conformanceTargetOps struct {
	*MemoryOps
	// What a LoadMaster was told to hold, so that its lists say so.
	loadMasterCerts []string
	loadMasterList  string
}

// loadMaster answers one LoadMaster command for the virtual service that the
// conformance deployment names.
func (o *conformanceTargetOps) loadMaster(body []byte) string {
	var in struct {
		Cmd      string `json:"cmd"`
		Cert     string `json:"cert"`
		CertFile string `json:"CertFile"`
	}
	_ = json.Unmarshal(body, &in)
	out := map[string]any{"code": http.StatusOK, "status": "ok"}
	switch in.Cmd {
	case "addcert":
		o.loadMasterCerts = append(o.loadMasterCerts, in.Cert)
	case "modvs":
		o.loadMasterList = in.CertFile
	case "listvs":
		out["VS"] = []map[string]any{{"Index": 1, "NickName": conformanceTarget, "CertFile": o.loadMasterList}}
	case "listcert":
		certs := []map[string]string{}
		for _, name := range o.loadMasterCerts {
			certs = append(certs, map[string]string{"name": name})
		}
		out["cert"] = certs
	}
	data, _ := json.Marshal(out)
	return string(data)
}

func (o *conformanceTargetOps) Request(req *http.Request) (*http.Response, error) {
	resp, err := o.MemoryOps.Request(req)
	if err != nil {
		return nil, err
	}
	var data string
	switch {
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/mgmt/tm/ltm/profile/client-ssl/"):
		data = `{"certKeyChain":[{"name":"existing","cert":"existing.crt","key":"existing.key"}]}`
		if patch := o.Requests()[http.MethodPatch+" "+req.URL.String()]; len(patch) > 0 {
			data = string(patch)
		}
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/mgmt/tm/sys/file/ssl-key/"):
		data = `{"securityType":"normal"}`
	case req.Method == http.MethodPatch && strings.HasPrefix(req.URL.Path, "/v1/projects/") && strings.Contains(req.URL.Path, "/certificates/"):
		data = `{"name":"projects/example/locations/global/operations/1","done":true,"response":{}}`
	case strings.Contains(req.URL.Path, "/hsm-local/"):
		resp.StatusCode = http.StatusNotFound
		return resp, nil
	case req.URL.Path == "/api/":
		data = `<response status="success"><result></result></response>`
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/certificates/"):
		resp.StatusCode = http.StatusNotFound
		return resp, nil
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/axapi/v3/slb/template/client-ssl/"):
		return resp, nil
	case strings.HasPrefix(req.URL.Path, "/api/v2/"):
		data = `{"status":"success"}`
	case req.Method == http.MethodPost && req.URL.Path == "/accessv2":
		data = o.loadMaster(o.Requests()[http.MethodPost+" "+req.URL.String()])
	default:
		return resp, nil
	}
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(strings.NewReader(data))
	return resp, nil
}

// deniesUngranted builds a sandbox from grant and confirms that each operation
// whose capability is not granted is refused, requiring at least one such
// refusal (so the connector is not all-powerful).
func deniesUngranted(grant pluginhost.Grant) bool {
	sb := &sandbox{grant: grant, ops: NewMemoryOps()}
	deniedAny := false
	if !grant.Has(pluginhost.CapFSRead) {
		if _, err := sb.ReadFile("/conformance/denied"); !errors.Is(err, ErrDenied) {
			return false
		}
		deniedAny = true
	}
	if !grant.Has(pluginhost.CapFSWrite) {
		if !errors.Is(sb.WriteFile("/conformance/denied", nil), ErrDenied) {
			return false
		}
		deniedAny = true
	}
	if !grant.Has(pluginhost.CapNetDial) {
		if !errors.Is(sb.Send("conformance:1", nil), ErrDenied) {
			return false
		}
		deniedAny = true
	}
	if !grant.Has(CapExec) {
		if !errors.Is(sb.Exec("denied"), ErrDenied) {
			return false
		}
		deniedAny = true
	}
	return deniedAny
}

// stateSignature is a deterministic fingerprint of a target's persistent state
// (written files and sent payloads), used to check idempotency.
func stateSignature(m *MemoryOps) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	parts := make([]string, 0, len(m.files)+len(m.sent)+len(m.requests))
	for k, v := range m.files {
		parts = append(parts, "F:"+k+"="+string(v))
	}
	for k, v := range m.sent {
		parts = append(parts, "S:"+k+"="+string(v))
	}
	for k, v := range m.requests {
		// A read changes nothing, and a redeploy may read other objects.
		if !strings.HasPrefix(k, http.MethodGet+" ") {
			parts = append(parts, "R:"+k+"="+string(StableRequestBody(v)))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

// StableRequestBody is a request body without what a secure upload draws afresh each
// time and the target does not keep: the boundary of a multipart form, the
// passphrase made for one transfer and the key block that it protects.
func StableRequestBody(body []byte) []byte {
	first, _, ok := bytes.Cut(body, []byte("\r\n"))
	if !ok || !bytes.HasPrefix(first, []byte("--")) {
		return body
	}
	form := multipart.NewReader(bytes.NewReader(body), string(first[2:]))
	var out []byte
	for {
		part, err := form.NextPart()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			return body
		}
		value, err := io.ReadAll(part)
		if err != nil {
			return body
		}
		if part.FormName() == "passphrase" {
			continue
		}
		value, _, _ = bytes.Cut(value, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
		out = append(append(append(out, part.FormName()...), '='), value...)
		out = append(out, '\n')
	}
}
