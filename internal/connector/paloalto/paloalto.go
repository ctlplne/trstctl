// SPDX-License-Identifier: BUSL-1.1

// Package paloalto is the Palo Alto Networks (PAN-OS) deployment connector
// (S10.10), built from the connector SDK (S5.5). A PAN-OS firewall
// is driven over the XML API, so — like the F5 BIG-IP, Citrix ADC, FortiGate, and
// AWS ACM connectors — it routes every privileged operation through the
// capability-gated Sandbox (sb.Request) and is conformance-tested and
// outbox-delivered.
//
// Renewal is the PAN-OS certificate import (import.go): one multipart form with
// the field "file". A certificate that comes with its private key is imported as
// one key pair, category=keypair, with the key protected in the file by a
// passphrase that is made for that one import; a certificate alone (the key is
// already on the firewall) is category=certificate. The parameters travel as form
// fields, so nothing secret stands in the address. Only a configured shared
// SSL/TLS service profile is re-pointed and committed, as a partial commit of one
// administrator's changes. Importing under the same name replaces the object, so a
// redeploy converges to the same firewall state.
//
// Authentication is the PAN-OS API key in the X-PAN-KEY header. It crosses the
// wire on every call and is never logged and never placed in an error. The XML
// API also reports failure inside a 200 response (<response status="error">), so
// a 2xx is necessary and not sufficient. Least privilege is net.dial to the
// appliance host alone; no filesystem, no exec. Key material is carried as
// []byte (AN-8), and every cryptographic step goes through internal/crypto (AN-3).
package paloalto

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/secrettext"
)

// defaultName is the certificate object name used when the deployment target does
// not name one.
const defaultName = "trstctl"

// Connector deploys certificates directly to a PAN-OS firewall over its XML API.
type Connector struct {
	baseURL string // PAN-OS management base, e.g. https://fw.example (no trailing slash)
	host    string // host of baseURL, for the net.dial grant
	apiKey  []byte // PAN-OS API key (AN-8-adjacent: never logged)
	// sslTLSProfile is the shared SSL/TLS service profile a deploy points at
	// the imported certificate (A44); empty keeps the legacy in-place import.
	sslTLSProfile string
	// commitAdmin scopes the commit to that administrator's own candidate
	// changes (a PAN-OS partial commit), so a deploy or rollback never pushes
	// unrelated changes another admin staged. Required with sslTLSProfile.
	commitAdmin string
	// target is the serial number of a firewall that a Panorama passes requests on to.
	target string
}

// WithSSLTLSProfile makes imports fingerprint-named and bound to the named
// shared SSL/TLS service profile, committed on the firewall as a partial
// commit of commitAdmin's changes, which is what makes the target
// rollback-capable.
func WithSSLTLSProfile(profile, commitAdmin string) Option {
	return func(c *Connector) {
		c.sslTLSProfile = strings.TrimSpace(profile)
		c.commitAdmin = strings.TrimSpace(commitAdmin)
	}
}

func (c *Connector) bindingConfigured() error {
	if c.sslTLSProfile != "" && c.commitAdmin == "" {
		return errors.New("paloalto: ssl_tls_profile requires commit_admin, the administrator whose candidate changes the partial commit pushes")
	}
	// N0141: these values are placed inside an XPath predicate and an XML
	// command, so a quote or angle bracket would redirect the config set or
	// widen the partial commit. Hold them to the PAN-OS object-name alphabet.
	if c.sslTLSProfile != "" {
		if !panObjectName.MatchString(c.sslTLSProfile) {
			return errors.New("paloalto: ssl_tls_profile must be 1-63 letters, digits, spaces, '.', '_' or '-'")
		}
		if !panObjectName.MatchString(c.commitAdmin) {
			return errors.New("paloalto: commit_admin must be 1-63 letters, digits, spaces, '.', '_' or '-'")
		}
	}
	return nil
}

// panObjectName is the PAN-OS object-name alphabet.
var panObjectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$`)

var _ connector.Connector = (*Connector)(nil)

// Option configures a Connector. (None are required today — baseURL is the
// endpoint and the host is derived from it — but the variadic keeps the
// constructor forward-compatible with the other connectors.)
type Option func(*Connector)

// New returns a PAN-OS connector for the appliance at baseURL, authenticating
// with the PAN-OS API key. baseURL is the endpoint; the net.dial grant host is
// derived from it.
func New(baseURL string, apiKey []byte, opts ...Option) *Connector {
	c := &Connector{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  secrettext.Clone(apiKey),
	}
	if u, err := url.Parse(baseURL); err == nil {
		c.host = u.Host
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// via is c as it reaches the firewall with this serial number through the
// Panorama that c is configured for. It shares c's key.
func (c *Connector) via(serial string) *Connector {
	through := *c
	through.target = serial
	return &through
}

// Close destroys the API key copy owned by this one-shot connector.
func (c *Connector) Close() {
	secret.Wipe(c.apiKey)
	c.apiKey = nil
}

// Name identifies the connector.
func (c *Connector) Name() string { return "paloalto" }

// Capabilities declares the least privilege the connector needs: reach the
// appliance host over the network. No filesystem, no exec.
func (c *Connector) Capabilities() pluginhost.Grant {
	return pluginhost.NewGrant(pluginhost.CapNetDial).
		WithPathPrefix(pluginhost.CapNetDial, c.host)
}

// Deploy imports the renewed certificate, with its private key when the
// deployment carries one, into the PAN-OS certificate object named by dep.Target
// (default "trstctl"). Without a key (it already lives on the appliance, such as
// in an HSM) only the certificate is imported.
func (c *Connector) Deploy(ctx context.Context, sb connector.Sandbox, dep connector.Deployment) error {
	name := certName(dep.Target)
	if err := c.bindingConfigured(); err != nil {
		return err
	}
	if c.sslTLSProfile != "" {
		// Fingerprint-named so the predecessor survives the next deploy (A44).
		name = connector.DeployedObjectName(name, dep.Fingerprint)
		if !panObjectName.MatchString(name) {
			return errors.New("paloalto: certificate object name must be 1-63 letters, digits, spaces, '.', '_' or '-'")
		}
	}
	// Material that cannot be imported is refused before the firewall is asked
	// anything. Without a key only the certificate is imported, beside the key
	// that the firewall or its HSM already holds.
	if err := checkMaterial(dep.CertPEM, dep.KeyPEM); err != nil {
		return fmt.Errorf("paloalto: import certificate %q: %w", name, err)
	}
	if len(dep.KeyPEM) != 0 {
		if err := c.refuseKeyChange(ctx, sb, dep.Target, dep.SoftwareKeyAllowed); err != nil {
			return err
		}
	}

	if err := c.importCertificate(ctx, sb, importTarget{Name: name}, dep.CertPEM, dep.KeyPEM); err != nil {
		return fmt.Errorf("paloalto: import certificate %q: %w", name, err)
	}
	if c.sslTLSProfile == "" {
		return nil
	}
	if err := c.bindAndCommit(ctx, sb, name, dep.SoftwareKeyAllowed); err != nil {
		return fmt.Errorf("paloalto: bind SSL/TLS service profile %q to %q: %w", c.sslTLSProfile, name, err)
	}
	return nil
}

// Rollback points the configured SSL/TLS service profile back at the
// predecessor's fingerprint-named certificate and commits (A44). The object
// must still be in the candidate configuration; nothing is imported.
func (c *Connector) Rollback(ctx context.Context, sb connector.Sandbox, rb connector.Rollback) error {
	if c.sslTLSProfile == "" {
		return connector.ErrRollbackNotConfigured
	}
	if err := c.bindingConfigured(); err != nil {
		return err
	}
	if strings.TrimSpace(rb.PredecessorFingerprint) == "" {
		return connector.ErrNoPredecessorInstalled
	}
	if err := c.refuseKeyChange(ctx, sb, rb.Target, rb.SoftwareKeyAllowed); err != nil {
		return err
	}
	if object := strings.TrimSpace(rb.PredecessorKeyObject); object != "" {
		return c.rollbackToApplianceKey(ctx, sb, object, rb.PredecessorFingerprint, rb.SoftwareKeyAllowed)
	}
	name := connector.RollbackObjectName(certName(rb.Target), rb.PredecessorFingerprint)
	if !panObjectName.MatchString(name) {
		return errors.New("paloalto: certificate object name must be 1-63 letters, digits, spaces, '.', '_' or '-'")
	}
	present, err := c.certificateEntryExists(ctx, sb, name)
	if err != nil {
		return fmt.Errorf("paloalto: predecessor certificate %q: %w", name, err)
	}
	if !present {
		return fmt.Errorf("paloalto: predecessor certificate %q: %w", name, connector.ErrNoPredecessorInstalled)
	}
	if err := c.bindAndCommit(ctx, sb, name, rb.SoftwareKeyAllowed); err != nil {
		return fmt.Errorf("paloalto: re-bind SSL/TLS service profile %q to predecessor %q: %w", c.sslTLSProfile, name, err)
	}
	return nil
}

// Readback reports the certificate the profile names and where its key lives.
func (c *Connector) Readback(ctx context.Context, sb connector.Sandbox, _ string) (connector.Installed, error) {
	installed, err := c.boundCertificate(ctx, sb)
	if err != nil || installed.ObjectName == "" {
		return installed, err
	}
	// A read of the HSM mark that fails must not hide what the profile names.
	key, err := c.objectStorage(ctx, sb, connector.KeyReading{Storage: connector.KeyNone, Device: connector.PlainKeyName(c.host),
		Binding: connector.PlainKeyName("the SSL/TLS service profile " + c.sslTLSProfile)}, installed.ObjectName)
	if err != nil {
		key.Storage, key.Why = connector.KeyUnknown, connector.KeyReadFailed
	}
	installed.Key = &key
	return installed, nil
}

// boundCertificate is the certificate the configured SSL/TLS service profile is
// set to, as the firewall's configuration states it (A44).
func (c *Connector) boundCertificate(ctx context.Context, sb connector.Sandbox) (connector.Installed, error) {
	if c.sslTLSProfile == "" {
		return connector.Installed{}, connector.ErrReadbackNotConfigured
	}
	if err := c.bindingConfigured(); err != nil {
		return connector.Installed{}, err
	}
	name, err := c.profileCertificate(ctx, sb)
	if err != nil {
		return connector.Installed{}, err
	}
	if name == "" {
		return connector.Installed{}, nil
	}
	if connector.IsApplianceKeyObjectName(name) {
		// A122: an object the firewall generated the key into is named for its
		// job, not its certificate, so the bound certificate itself is exported
		// and fingerprinted.
		certPEM, blockType, err := c.exportPublic(ctx, sb, name)
		if err != nil {
			return connector.Installed{}, fmt.Errorf("paloalto: read back certificate object %q: %w", name, err)
		}
		if blockType != pemCertificate {
			return connector.Installed{ObjectName: name, Bound: true}, nil
		}
		return connector.Installed{Fingerprint: connector.CertificateFingerprint(certPEM), ObjectName: name, Bound: true}, nil
	}
	return connector.Installed{Fingerprint: connector.FingerprintFromObjectName(name), ObjectName: name, Bound: true}, nil
}

// certificateEntryExists reports whether the candidate configuration holds a
// certificate object of that name.
func (c *Connector) certificateEntryExists(ctx context.Context, sb connector.Sandbox, name string) (bool, error) {
	if !panObjectName.MatchString(name) {
		return false, errors.New("paloalto: certificate object name must be 1-63 letters, digits, spaces, '.', '_' or '-'")
	}
	// Names only: the entry itself holds the sealed private key.
	names, err := c.entryNames(ctx, sb, "get", "/config/shared/certificate")
	if err != nil {
		return false, err
	}
	return slices.Contains(names, name), nil
}

// bindAndCommit sets the shared SSL/TLS service profile's certificate and
// checks the administrator-scoped job and then the active profile. The
// listener still requires independent verification.
func (c *Connector) bindAndCommit(ctx context.Context, sb connector.Sandbox, name string, softwareAllowed bool) error {
	if err := c.bindingConfigured(); err != nil {
		return err
	}
	// Asked again directly before the profile changes.
	if err := c.refuseKeyChange(ctx, sb, "", softwareAllowed); err != nil {
		return err
	}
	if !panObjectName.MatchString(name) {
		return errors.New("paloalto: certificate object name must be 1-63 letters, digits, spaces, '.', '_' or '-'")
	}
	set := url.Values{}
	set.Set("type", "config")
	set.Set("action", "set")
	set.Set("xpath", "/config/shared/ssl-tls-service-profile/entry[@name='"+c.sslTLSProfile+"']")
	set.Set("element", "<certificate>"+name+"</certificate>")
	body, err := c.api(ctx, sb, set)
	if err != nil {
		return err
	}
	secret.Wipe(body)
	commit := url.Values{}
	commit.Set("type", "commit")
	commit.Set("action", "partial")
	commit.Set("cmd", "<commit><partial><admin><member>"+c.commitAdmin+"</member></admin></partial></commit>")
	body, err = c.api(ctx, sb, commit)
	if err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	job, err := commitJobID(body)
	secret.Wipe(body)
	if err != nil {
		return err
	}
	if job != "" {
		if err := c.awaitCommit(ctx, sb, job); err != nil {
			return err
		}
	}
	// Even the "no changes" response to a retry must match the active profile.
	installed, err := c.boundCertificate(ctx, sb)
	if err != nil {
		return fmt.Errorf("verify active profile: %w", err)
	}
	if !installed.Bound || installed.ObjectName != name {
		return errors.New("active profile does not reference the requested certificate")
	}
	return nil
}

// api performs one PAN-OS XML API call and returns its bounded body; a
// transport failure, non-2xx status or status="error" envelope is an error.
func (c *Connector) api(ctx context.Context, sb connector.Sandbox, q url.Values) ([]byte, error) {
	return c.apiLimit(ctx, sb, q, 1<<20)
}

func (c *Connector) apiLimit(ctx context.Context, sb connector.Sandbox, q url.Values, limit int) ([]byte, error) {
	if c.target != "" {
		q.Set("target", c.target)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-PAN-KEY", secrettext.String(c.apiKey))
	return c.send(sb, req, limit)
}

// send performs one request and returns the bounded body of a success.
func (c *Connector) send(sb connector.Sandbox, req *http.Request, limit int) ([]byte, error) {
	resp, err := sb.Request(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		return nil, fmt.Errorf("status %d (response body redacted)", resp.StatusCode)
	}
	body, err := secret.ReadBounded(resp.Body, limit)
	if err != nil {
		return nil, fmt.Errorf("read response (details redacted)")
	}
	if panFailed(body) {
		secret.Wipe(body)
		return nil, fmt.Errorf("PAN-OS reported failure (response body redacted)")
	}
	return body, nil
}

// panFailed identifies PAN-OS's failure-in-200 envelope without decoding attacker-
// controlled XML text into immutable strings (AN-8).
func panFailed(body []byte) bool {
	return containsASCIIFold(body, []byte(`status="error"`)) ||
		containsASCIIFold(body, []byte(`status='error'`))
}

func containsASCIIFold(haystack, needle []byte) bool {
	if len(needle) == 0 {
		return true
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j, want := range needle {
			got := haystack[i+j]
			if got >= 'A' && got <= 'Z' {
				got += 'a' - 'A'
			}
			if want >= 'A' && want <= 'Z' {
				want += 'a' - 'A'
			}
			if got != want {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// certName derives the certificate object name from the deployment target,
// falling back to the default when the target is empty.
func certName(target string) string {
	if target == "" {
		return defaultName
	}
	return target
}

var (
	ruleName             = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$`)
	vsysName             = regexp.MustCompile(`^vsys[1-9][0-9]{0,2}$`)
	inspectionObjectBase = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,49}$`)
)
