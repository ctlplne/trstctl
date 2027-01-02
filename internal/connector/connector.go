// SPDX-License-Identifier: BUSL-1.1

// Package connector is the deployment-connector SDK (F7, F20). It extracts the
// shape shared by every deployment target — write the renewed credential out and
// activate it — so each connector (NGINX, Apache, IIS, HAProxy, F5, the cloud
// certificate stores) is a small, near-identical change: implement one seam and
// declare the capabilities it needs.
//
// A connector deploys through a capability-gated Sandbox: every privileged
// operation is checked against the connector's grant (the same
// pluginhost.Grant model that governs WASM plugins), so a connector can only
// ever do what it was granted — the rest is denied. Delivery is outbox-driven
// (AN-6): a deploy intent is enqueued with the state change and a worker hands
// it to the connector via the Registry, idempotently. Credentials are carried
// as []byte (AN-8); the package treats PEM as opaque (no crypto/*), computing
// fingerprints through the crypto boundary (AN-3).
package connector

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/pluginhost"
)

// CapExec is the capability to run a local activation command (for example
// "nginx -s reload"). It extends the shared pluginhost capability vocabulary
// (fs.read/fs.write/net.dial) for deployment.
const CapExec pluginhost.Capability = "process.exec"

// ErrDenied is returned by the Sandbox when a connector attempts an operation
// its grant does not permit.
var ErrDenied = errors.New("connector: operation not permitted by the connector's capability grant")

// Deployment is the credential to deploy to a target.
type Deployment struct {
	// Target is the connector-specific destination (an address, an instance id,
	// a path root) the connector knows how to interpret.
	Target string
	// CertPEM and KeyPEM are the renewed credential (opaque PEM; AN-8).
	CertPEM []byte
	KeyPEM  []byte
	// Fingerprint is the SHA-256 of the certificate, used for idempotency and
	// audit. NewDeployment fills it via the crypto boundary.
	Fingerprint string
	// Redelivery says an earlier attempt of this same delivery may have reached
	// the target, so a connector whose import creates a new object looks for
	// that attempt's object before it creates another.
	Redelivery bool `json:",omitempty"`
	// SoftwareKeyAllowed is an administrator's permission to replace a key whose
	// place the device does not tell (see KeyStorage).
	SoftwareKeyAllowed bool `json:",omitempty"`
}

// CertificateFingerprint returns the canonical certificate fingerprint used by
// the shipped issuance path: SHA-256 over the parsed certificate DER. The raw
// byte hash fallback keeps opaque connector SDK fixtures deterministic; served
// deployments always carry a parseable certificate and therefore take the DER
// path.
func CertificateFingerprint(certPEM []byte) string {
	if info, err := certinfo.Inspect(certPEM); err == nil {
		return info.SHA256Fingerprint
	}
	return crypto.SHA256Hex(certPEM)
}

// NewDeployment builds a Deployment, computing the canonical certificate
// fingerprint via the crypto boundary (AN-3).
func NewDeployment(target string, certPEM, keyPEM []byte) Deployment {
	return Deployment{
		Target:      target,
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		Fingerprint: CertificateFingerprint(certPEM),
	}
}

// Sandbox is the capability-gated environment a connector deploys through. Each
// method performs the operation only if the connector's grant permits it,
// returning ErrDenied otherwise.
type Sandbox interface {
	// Send delivers payload to a network target (requires net.dial for target).
	Send(target string, payload []byte) error
	// ReadFile reads data at path (requires fs.read covering path).
	ReadFile(path string) ([]byte, error)
	// WriteFile writes data at path (requires fs.write covering path).
	WriteFile(path string, data []byte) error
	// Exec runs an activation command (requires process.exec).
	Exec(name string, args ...string) error
	// Request performs an HTTP request to an API target (requires net.dial for
	// the request host). It is the primitive for API-based connectors (F5, the
	// cloud certificate stores). Request closes req.Body on every outcome,
	// possibly asynchronously after return when delegated to an HTTP transport.
	// The caller closes the response body.
	Request(req *http.Request) (*http.Response, error)
}

// FileWrite is one file of a set that is only valid together.
type FileWrite struct {
	Path string `json:"path"`
	Data []byte `json:"data"`
}

// FileSetWriter is the optional capability of a Sandbox or an Ops to replace a
// set of files at nearly the same moment.
type FileSetWriter interface {
	WriteFiles(files []FileWrite) error
}

// WriteFiles writes files that are only valid together, such as a certificate
// and its key. On a host every file is prepared before the first one changes: a
// file that cannot be written leaves the others as they were, and a service that
// starts a process between two of them does not find a pair that does not match.
func WriteFiles(sb Sandbox, files []FileWrite) error {
	if set, ok := sb.(FileSetWriter); ok {
		return set.WriteFiles(files)
	}
	for _, f := range files {
		if err := sb.WriteFile(f.Path, f.Data); err != nil {
			return err
		}
	}
	return nil
}

// Ops performs the raw deployment operations a Sandbox gates. Production wires
// real network/filesystem/exec; tests and conformance wire MemoryOps.
type Ops interface {
	Send(target string, payload []byte) error
	WriteFile(path string, data []byte) error
	Exec(name string, args []string) error
}

// FileReader is the optional filesystem read capability of an Ops. File-mode
// connectors use it for idempotency and rollback decisions; Ops that cannot read
// report that explicitly through the sandbox.
type FileReader interface {
	ReadFile(path string) ([]byte, error)
}

// Requester is the optional HTTP capability of an Ops, implemented by API
// connectors' Ops (real HTTP via NewHTTPOps, the in-memory double, a connector's
// test server). An Ops that does not implement it cannot perform HTTP requests —
// the sandbox reports that rather than silently succeeding. Request closes the
// request body on every outcome, including refusal; an HTTP transport may close
// asynchronously after returning. The caller closes the response body.
type Requester interface {
	Request(req *http.Request) (*http.Response, error)
}

// Connector is the target-specific seam a connector author fills in: name
// itself, declare the capabilities it needs, and deploy a credential using only
// Sandbox operations its grant permits. It must be idempotent on
// Deployment.Fingerprint. It is the only code a new connector writes.
type Connector interface {
	Name() string
	Capabilities() pluginhost.Grant
	Deploy(ctx context.Context, sb Sandbox, dep Deployment) error
}

// Stats records what a deployment did.
type Stats struct {
	// Denied counts operations refused because they exceeded the grant.
	Denied int
}

// sandbox enforces a grant over an Ops: each call is capability-checked first.
type sandbox struct {
	ctx    context.Context
	grant  pluginhost.Grant
	ops    Ops
	denied int
	// Keep the first failed host action in this deployment. The optional
	// WASM round trip retains only text and a short list of sentinels.
	activation *activationFailure
	// refused keeps the first path refusal, which the module round trip would
	// otherwise reduce to text.
	refused error
}

func (s *sandbox) keepRefusal(err error) error {
	if s.refused == nil && LocalPathDetail(err) != "" {
		s.refused = err
	}
	return err
}

func (s *sandbox) Send(target string, payload []byte) error {
	if !s.grant.Allows(pluginhost.CapNetDial, target) {
		s.denied++
		return ErrDenied
	}
	return s.ops.Send(target, payload)
}

func (s *sandbox) ReadFile(path string) ([]byte, error) {
	if !s.grant.Allows(pluginhost.CapFSRead, path) {
		s.denied++
		return nil, ErrDenied
	}
	r, ok := s.ops.(FileReader)
	if !ok {
		return nil, fmt.Errorf("connector: this target does not support file reads")
	}
	data, err := r.ReadFile(path)
	return data, s.keepRefusal(err)
}

func (s *sandbox) WriteFile(path string, data []byte) error {
	if !s.grant.Allows(pluginhost.CapFSWrite, path) {
		s.denied++
		return ErrDenied
	}
	return s.keepRefusal(s.ops.WriteFile(path, data))
}

func (s *sandbox) WriteFiles(files []FileWrite) error {
	for _, f := range files {
		if !s.grant.Allows(pluginhost.CapFSWrite, f.Path) {
			s.denied++
			return ErrDenied
		}
	}
	if set, ok := s.ops.(FileSetWriter); ok {
		return s.keepRefusal(set.WriteFiles(files))
	}
	for _, f := range files {
		if err := s.ops.WriteFile(f.Path, f.Data); err != nil {
			return s.keepRefusal(err)
		}
	}
	return nil
}

func (s *sandbox) Exec(name string, args ...string) error {
	// The RabbitMQ CLI can evaluate arbitrary Erlang. The host authorizes
	// exactly the cache operation even when a guest supplies the arguments.
	if !s.grant.Has(CapExec) || name == "rabbitmqctl" && (len(args) != 2 || args[0] != "eval" || args[1] != "ssl:clear_pem_cache().") {
		s.denied++
		return ErrDenied
	}
	if executor, ok := s.ops.(ContextExecutor); ok {
		err := executor.ExecContext(s.ctx, name, args)
		if s.activation == nil && err != nil {
			var failure *activationFailure
			if errors.As(err, &failure) {
				s.activation = failure
			}
		}
		return s.keepRefusal(err)
	}
	return s.ops.Exec(name, args)
}

func (s *sandbox) Request(req *http.Request) (*http.Response, error) {
	host := req.URL.Host
	if !s.grant.Allows(pluginhost.CapNetDial, host) {
		s.denied++
		closeRequestBody(req)
		return nil, ErrDenied
	}
	r, ok := s.ops.(Requester)
	if !ok {
		closeRequestBody(req)
		return nil, fmt.Errorf("connector: this target does not support HTTP requests")
	}
	return r.Request(req)
}

// closeRequestBody is only used where no asynchronous transport took ownership.
func closeRequestBody(req *http.Request) {
	if req != nil && req.Body != nil {
		_ = req.Body.Close()
	}
}

// Run deploys dep through connector c, enforcing c's declared capabilities over
// ops. Operations outside the grant are refused (ErrDenied), so a connector can
// never exceed its grant — the same discipline the plugin host enforces for
// WASM connectors. It returns the deployment's stats.
func Run(ctx context.Context, c Connector, ops Ops, dep Deployment) (Stats, error) {
	sb := &sandbox{ctx: ctx, grant: c.Capabilities(), ops: ops}
	if local, ok := ops.(*localOps); ok {
		switch c.Name() {
		case "apache", "nginx", "haproxy", "elasticsearch", "files":
			// These connectors write a complete set, validate it at its
			// configured paths, then activate it. Keep recovery in the host
			// so even a failed guest can be unwound without granting reads.
			err := local.activate(ctx, c, sb, dep)
			return Stats{Denied: sb.denied}, sb.withLocalDiagnostic(err)
		}
	}
	err := c.Deploy(ctx, sb, dep)
	return Stats{Denied: sb.denied}, sb.withLocalDiagnostic(err)
}

// NewSandbox binds ops to what c declares it needs, for code that asks a device
// something outside Run and RunRollback.
func NewSandbox(ctx context.Context, c Connector, ops Ops) Sandbox {
	return &sandbox{ctx: ctx, grant: c.Capabilities(), ops: ops}
}
