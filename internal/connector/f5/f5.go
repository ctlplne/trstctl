// SPDX-License-Identifier: BUSL-1.1

// Package f5 is the F5 BIG-IP deployment connector (S5.10), built from the
// connector SDK (S5.5). Unlike the file-plus-reload connectors, BIG-IP is an
// appliance reached over the iControl REST API (HTTPS). The connector uploads
// the certificate and key, installs them as crypto objects, and points the
// Client SSL profile at them. It runs only HTTP requests — least-privilege grant
// is net.dial to the BIG-IP host alone; no filesystem, no exec.
package f5

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/secrettext"
)

// Connector deploys certificates to an F5 BIG-IP over iControl REST.
type Connector struct {
	saveDevice bool
	baseURL    string // the management base, e.g. "https://bigip.example"
	host       string // host[:port] of baseURL, for the net.dial grant
	profile    string // the Client SSL profile to bind
	slot       string // selected existing certKeyChain entry
	name       string // the crypto object base name (default: the profile)
	user       string
	pass       []byte
}

var _ connector.Connector = (*Connector)(nil)

// Option configures a Connector.
type Option func(*Connector)

// WithBasicAuthBytes keeps the authority-bearing password zeroizable until the
// final net/http authorization-header edge.
func WithBasicAuthBytes(user string, pass []byte) Option {
	return func(c *Connector) {
		c.user = user
		c.pass = append(c.pass[:0], pass...)
	}
}

// WithName sets the crypto object base name (default: the profile name).
func WithName(name string) Option { return func(c *Connector) { c.name = name } }

// New returns a connector that installs the certificate on the BIG-IP at baseURL
// and binds it to the Client SSL profile.
func New(baseURL, profile string, opts ...Option) *Connector {
	c := &Connector{baseURL: strings.TrimRight(baseURL, "/"), profile: profile, name: profile}
	if u, err := url.Parse(baseURL); err == nil {
		c.host = u.Host
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

func (c *Connector) Close() {
	secret.Wipe(c.pass)
	c.pass = nil
}

// Name identifies the connector.
func (c *Connector) Name() string { return "f5" }

// Capabilities declares the least privilege the connector needs: reach the
// BIG-IP host over the network. It never touches the filesystem or runs
// commands.
func (c *Connector) Capabilities() pluginhost.Grant {
	return pluginhost.NewGrant(pluginhost.CapNetDial).
		WithPathPrefix(pluginhost.CapNetDial, c.host)
}

// Deploy uploads the certificate and key, installs them, and binds them to the
// Client SSL profile.
func (c *Connector) Deploy(ctx context.Context, sb connector.Sandbox, dep connector.Deployment) (err error) {
	// The object name carries the certificate's fingerprint (epic D4), so a
	// second deployment installs a SECOND crypto object rather than overwriting
	// the first. That is what leaves a predecessor on the appliance for
	// Rollback to bind back to; before this, every deploy destroyed the only
	// thing a rollback could have used.
	//
	// Idempotency is unchanged and comes for free: the same certificate hashes
	// to the same name, so a retried deploy installs over itself.
	base := connector.DeployedObjectName(c.name, dep.Fingerprint)
	certName := base + ".crt"
	keyName := base + ".key"
	leaf, issuers := connector.SplitChain(dep.CertPEM)
	chainName := ""
	if issuers != nil {
		chainName = base + chainSuffix
	}
	before, err := c.readProfile(ctx, sb, c.profile)
	if errors.Is(err, errProfileMissing) && c.slot == "" {
		err = connector.CheckKeyStorage(connector.KeyReading{Storage: connector.KeyUnknown, Why: connector.KeyReadNotFound,
			Device: c.host, Binding: "the client SSL profile " + c.profile}, dep.SoftwareKeyAllowed)
		if err == nil {
			err = errProfileMissing
		}
	}
	if err != nil {
		return fmt.Errorf("f5: inspect profile before upload: %w", err)
	}
	if err := before.checkSiblingObjects(certName, keyName); err != nil {
		return err
	}
	if err := c.refuseKeyChange(ctx, sb, before, dep.SoftwareKeyAllowed); err != nil {
		return err
	}

	// What is uploaded stays in the BIG-IP's download folder, the key in the
	// clear, until it is removed. It is removed however the deployment ends.
	var uploaded []string
	defer func() { err = errors.Join(err, c.removeUploads(ctx, sb, uploaded)) }()
	files := []struct {
		kind, name string
		data       []byte
	}{{"cert", certName, leaf}, {"key", keyName, dep.KeyPEM}, {"cert", chainName, issuers}}
	for _, file := range files {
		if file.name == "" {
			continue
		}
		uploaded = append(uploaded, file.name)
		if err := c.upload(ctx, sb, file.name, file.data); err != nil {
			return fmt.Errorf("f5: upload %q: %w", file.name, err)
		}
	}
	for _, file := range files {
		if file.name == "" {
			continue
		}
		if err := c.install(ctx, sb, file.kind, file.name); err != nil {
			return fmt.Errorf("f5: install %q: %w", file.name, err)
		}
	}
	if err := c.bindProfile(ctx, sb, &before, dep.SoftwareKeyAllowed, base, certName, keyName, chainName); err != nil {
		return fmt.Errorf("f5: bind to profile %q: %w", c.profile, err)
	}
	return nil
}

// chainSuffix ends the name of the object that holds a certificate's issuers.
const chainSuffix = ".chain.crt"

// install makes a crypto object out of an uploaded file.
func (c *Connector) install(ctx context.Context, sb connector.Sandbox, kind, name string) error {
	return c.callJSON(ctx, sb, http.MethodPost, "/mgmt/tm/sys/crypto/"+kind, map[string]string{
		"command": "install", "name": name, "from-local-file": downloadDir + name,
	})
}

// downloadDir is where the upload worker leaves a file.
const downloadDir = "/var/config/rest/downloads/"

var plainFileName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// removeUploads deletes what was uploaded. Deleting runs a command on the
// BIG-IP, which not every account may do; such an account overwrites the file,
// so that no key is left in it either way.
func (c *Connector) removeUploads(ctx context.Context, sb connector.Sandbox, names []string) error {
	ctx = context.WithoutCancel(ctx)
	var left []string
	for _, name := range names {
		if plainFileName.MatchString(name) && c.unixRemove(ctx, sb, downloadDir+name) == nil {
			continue
		}
		if c.upload(ctx, sb, name, []byte("\n")) != nil {
			left = append(left, downloadDir+name)
		}
	}
	if len(left) == 0 {
		return nil
	}
	return fmt.Errorf("f5: uploaded files could not be removed, among them perhaps a private key; "+
		"run this on the BIG-IP: rm -f %s", strings.Join(left, " "))
}

// unixRemove runs rm on one file.
func (c *Connector) unixRemove(ctx context.Context, sb connector.Sandbox, file string) error {
	return c.unixRun(ctx, sb, "unix-rm", file)
}

// unixRun runs one of the file commands. The answer is 200 also when the
// command failed, with what it said in commandResult.
func (c *Connector) unixRun(ctx context.Context, sb connector.Sandbox, command, args string) error {
	body, err := json.Marshal(map[string]string{"command": "run", "utilCmdArgs": args})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/mgmt/tm/util/"+command, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", c.basicAuth())
	resp, err := sb.Request(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, 64<<10)
	if err != nil {
		return err
	}
	defer secret.Wipe(data)
	var answer struct {
		Result string `json:"commandResult"`
	}
	if resp.StatusCode != http.StatusOK || (len(data) > 0 && json.Unmarshal(data, &answer) != nil) || answer.Result != "" {
		return fmt.Errorf("f5: %s was refused", command)
	}
	return nil
}

// Rollback re-points the Client SSL profile at an already-installed
// predecessor (epic D4).
//
// Nothing is uploaded and no key moves. That is not a limitation of this
// implementation, it is the reason the operation exists at all: the control
// plane holds no subject key after B1, so the only rollback it can perform is
// one that needs nothing from it.
//
// The predecessor's presence is CHECKED before the bind. A PATCH naming a
// missing crypto object can be accepted by the appliance and leave the profile
// in a state nobody intended; worse, reporting success when the object is gone
// would tell an operator a bad certificate had stopped serving traffic when it
// had not.
func (c *Connector) Rollback(ctx context.Context, sb connector.Sandbox, rb connector.Rollback) error {
	if strings.TrimSpace(rb.PredecessorFingerprint) == "" {
		return connector.ErrNoPredecessorInstalled
	}
	base := connector.RollbackObjectName(c.name, rb.PredecessorFingerprint)
	certName := base + ".crt"
	keyName := base + ".key"
	if object := strings.TrimSpace(rb.PredecessorKeyObject); object != "" {
		// A122: the BIG-IP generated this key into a job-named object. Reading
		// a key object returns its metadata, never the key.
		keyName = object + ".key"
	}

	if err := c.mustExist(ctx, sb, "/mgmt/tm/sys/crypto/cert/"+url.PathEscape(certName)); err != nil {
		return fmt.Errorf("f5: predecessor certificate %q: %w", certName, err)
	}
	if err := c.mustExist(ctx, sb, "/mgmt/tm/sys/crypto/key/"+url.PathEscape(keyName)); err != nil {
		return fmt.Errorf("f5: predecessor key %q: %w", keyName, err)
	}
	chainName := base + chainSuffix
	switch err := c.mustExist(ctx, sb, "/mgmt/tm/sys/crypto/cert/"+url.PathEscape(chainName)); {
	case errors.Is(err, connector.ErrNoPredecessorInstalled):
		chainName = ""
	case err != nil:
		return fmt.Errorf("f5: predecessor chain %q: %w", chainName, err)
	}
	if err := c.bindProfile(ctx, sb, nil, rb.SoftwareKeyAllowed, base, certName, keyName, chainName); err != nil {
		return fmt.Errorf("f5: re-bind profile %q to predecessor: %w", c.profile, err)
	}
	return nil
}

// mustExist reports ErrNoPredecessorInstalled when the object is absent, and
// the transport error otherwise. The distinction matters to the operator: "there
// is nothing to roll back to" is final, and "the appliance did not answer" is
// worth retrying.
func (c *Connector) mustExist(ctx context.Context, sb connector.Sandbox, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	if c.user != "" || len(c.pass) > 0 {
		req.Header.Set("Authorization", c.basicAuth())
	}
	resp, err := sb.Request(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_ = secret.DrainBounded(resp.Body, 4<<10)
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return connector.ErrNoPredecessorInstalled
	case resp.StatusCode/100 != 2:
		return fmt.Errorf("status %d (response body redacted)", resp.StatusCode)
	}
	return nil
}

// maxUpload is the largest file the upload worker takes in one piece.
const maxUpload = 1 << 20

// upload sends one file to the BIG-IP's upload directory in a single piece.
// The worker takes the byte range of the piece as start-end/size.
func (c *Connector) upload(ctx context.Context, sb connector.Sandbox, name string, data []byte) error {
	if len(data) == 0 || len(data) > maxUpload {
		return fmt.Errorf("f5: %q is %d bytes; an upload is 1 to %d bytes", name, len(data), maxUpload)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/mgmt/shared/file-transfer/uploads/"+name, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Range", fmt.Sprintf("0-%d/%d", len(data)-1, len(data)))
	return c.send(sb, req)
}

func (c *Connector) callJSON(ctx context.Context, sb connector.Sandbox, method, path string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	defer secret.Wipe(body)
	return c.call(ctx, sb, method, path, "application/json", body)
}

func (c *Connector) call(ctx context.Context, sb connector.Sandbox, method, path, contentType string, body []byte) error {
	return c.callConditional(ctx, sb, method, path, contentType, body, "")
}

func (c *Connector) callConditional(ctx context.Context, sb connector.Sandbox, method, path, contentType string, body []byte, etag string) error {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if len(etag) >= 2 && etag[0] == '"' && etag[len(etag)-1] == '"' && !strings.Contains(etag[1:len(etag)-1], `"`) {
		req.Header.Set("If-Match", etag)
	}
	return c.send(sb, req)
}

// send authenticates one request and treats any non-2xx answer as a failure.
func (c *Connector) send(sb connector.Sandbox, req *http.Request) error {
	if c.user != "" || len(c.pass) > 0 {
		req.Header.Set("Authorization", c.basicAuth())
	}
	resp, err := sb.Request(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		return fmt.Errorf("status %d (response body redacted)", resp.StatusCode)
	}
	_ = secret.DrainBounded(resp.Body, 1<<20)
	return nil
}

// basicAuth keeps the cleartext password byte-backed. Only the base64 HTTP
// header value crosses into a string at net/http's forced wire boundary.
func (c *Connector) basicAuth() string {
	raw := make([]byte, 0, len(c.user)+1+len(c.pass))
	raw = append(raw, c.user...)
	raw = append(raw, ':')
	raw = append(raw, c.pass...)
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
	base64.StdEncoding.Encode(encoded, raw)
	secret.Wipe(raw)
	defer secret.Wipe(encoded)
	return secrettext.Prefixed("Basic ", encoded)
}

// Readback asks the BIG-IP what the Client SSL profile is bound to (epic E2).
//
// The question a deploy cannot answer about itself. Upload succeeds, the crypto
// object installs, and the virtual server keeps presenting the previous
// certificate because the profile patch went to a different profile than the one
// the VIP uses — every step reporting success, clients getting the old cert
// until it expires.
//
// The fingerprint comes out of the OBJECT NAME rather than from a certificate
// the device re-serves. iControl REST will not hand back the DER of an installed
// crypto object, but D4 already puts the fingerprint prefix in the name it
// installs under, so the name is the comparison key. That is a real constraint
// of the API and not a shortcut: a family whose names did not carry it would
// have to report an empty fingerprint and be classified unknown.
func (c *Connector) Readback(ctx context.Context, sb connector.Sandbox, target string) (connector.Installed, error) {
	if target == "" {
		target = c.profile
	}
	p, err := c.readProfile(ctx, sb, target)
	if err == errProfileMissing && c.slot == "" {
		return connector.Installed{}, nil
	}
	if err != nil {
		return connector.Installed{}, err
	}
	// A key read that fails must not hide what the profile serves.
	key, err := c.boundKey(ctx, sb, target, p)
	if err != nil {
		key.Storage, key.Why = connector.KeyUnknown, connector.KeyReadFailed
	}
	if p.index < 0 {
		return connector.Installed{ObjectName: target, Key: &key}, nil
	}
	object := p.Chains[p.index].Cert
	return connector.Installed{ObjectName: object, Bound: true, Fingerprint: connector.FingerprintFromObjectName(object), Key: &key}, nil
}

// Takedown removes the fingerprint-named crypto cert and key objects a deploy
// installed (A43). The profile is read back first: an object the profile is
// bound to is refused rather than deleted from under the virtual server.
func (c *Connector) Takedown(ctx context.Context, sb connector.Sandbox, td connector.Takedown) error {
	if strings.TrimSpace(td.Fingerprint) == "" {
		return connector.ErrTakedownNotInstalled
	}
	base := connector.RollbackObjectName(c.name, td.Fingerprint)
	certName := base + ".crt"
	keyName := base + ".key"
	job := strings.TrimSpace(td.KeyObject)
	if job != "" && !connector.IsApplianceKeyObjectName(job) {
		return fmt.Errorf("f5: invalid job key object")
	}
	p, err := c.readProfile(ctx, sb, c.profile)
	if err != nil {
		return fmt.Errorf("f5: read back profile before takedown: %w", err)
	}
	for _, b := range p.Chains {
		if unqualified(b.Cert) == certName || unqualified(b.Chain) == certName || unqualified(b.Chain) == base+chainSuffix || unqualified(b.Key) == keyName || (job != "" && unqualified(b.Key) == job+".key") {
			return connector.ErrTakedownObjectBound
		}
	}
	if err := c.refuseKeyRemoval(ctx, sb, keyName, job); err != nil {
		return err
	}
	certFound, err := c.deleteObject(ctx, sb, "/mgmt/tm/sys/crypto/cert/"+url.PathEscape(certName))
	if err != nil {
		return fmt.Errorf("f5: remove certificate object %q: %w", certName, err)
	}
	keyFound, err := c.deleteObject(ctx, sb, "/mgmt/tm/sys/crypto/key/"+url.PathEscape(keyName))
	if err != nil {
		return fmt.Errorf("f5: remove key object %q: %w", keyName, err)
	}
	if _, err := c.deleteObject(ctx, sb, "/mgmt/tm/sys/crypto/cert/"+url.PathEscape(base+chainSuffix)); err != nil {
		return fmt.Errorf("f5: remove chain object %q: %w", base+chainSuffix, err)
	}
	// ISE-O1: a key the BIG-IP generated lives in the job's own key object,
	// with the CSR it made; both go with the certificate.
	if object := job; object != "" {
		jobKeyFound, err := c.deleteObject(ctx, sb, "/mgmt/tm/sys/crypto/key/"+url.PathEscape(object+".key"))
		if err != nil {
			return fmt.Errorf("f5: remove the appliance key object %q: %w", object+".key", err)
		}
		csrFound, err := c.deleteObject(ctx, sb, "/mgmt/tm/sys/crypto/csr/"+url.PathEscape(object))
		if err != nil {
			return fmt.Errorf("f5: remove the appliance CSR %q: %w", object, err)
		}
		keyFound = keyFound || jobKeyFound || csrFound
	}
	if !certFound && !keyFound {
		return connector.ErrTakedownNotInstalled
	}
	return c.saveConfiguration(ctx, sb)
}

// refuseKeyRemoval reads each key object a takedown would delete. Deleting one
// that is in the FIPS card deletes the key in the card, and one whose place the
// device does not tell may be there, so only a software key, or none, goes.
func (c *Connector) refuseKeyRemoval(ctx context.Context, sb connector.Sandbox, keyName, job string) error {
	names := []string{keyName}
	if job != "" {
		names = append(names, job+".key")
	}
	for _, name := range names {
		reading, err := c.boundKey(ctx, sb, c.profile, profileState{Chains: []binding{{Key: name}}})
		if err != nil {
			return err
		}
		reading.Binding = ""
		if reading.Why == connector.KeyReadNotFound {
			continue
		}
		if err := connector.CheckKeyStorage(reading, false); err != nil {
			return fmt.Errorf("f5: the key object was not deleted: %w", err)
		}
	}
	return nil
}

// deleteObject issues one DELETE. It reports whether the object existed and
// maps the appliance's in-use refusal to ErrTakedownObjectBound.
func (c *Connector) deleteObject(ctx context.Context, sb connector.Sandbox, path string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.baseURL+path, nil)
	if err != nil {
		return false, err
	}
	if c.user != "" || len(c.pass) > 0 {
		req.Header.Set("Authorization", c.basicAuth())
	}
	resp, err := sb.Request(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	_ = secret.DrainBounded(resp.Body, 4<<10)
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return false, nil
	case resp.StatusCode == http.StatusConflict:
		return true, connector.ErrTakedownObjectBound
	case resp.StatusCode/100 != 2:
		return false, fmt.Errorf("status %d (response body redacted)", resp.StatusCode)
	}
	return true, nil
}

// RollbackLegacy re-binds the profile to the objects a pre-fingerprint deploy
// installed under the target-derived name (A45).
func (c *Connector) RollbackLegacy(ctx context.Context, sb connector.Sandbox, rb connector.Rollback) error {
	base := connector.LegacyObjectName(c.name)
	certName := base + ".crt"
	keyName := base + ".key"
	if err := c.mustExist(ctx, sb, "/mgmt/tm/sys/crypto/cert/"+url.PathEscape(certName)); err != nil {
		return fmt.Errorf("f5: legacy certificate %q: %w", certName, err)
	}
	if err := c.mustExist(ctx, sb, "/mgmt/tm/sys/crypto/key/"+url.PathEscape(keyName)); err != nil {
		return fmt.Errorf("f5: legacy key %q: %w", keyName, err)
	}
	if err := c.bindProfile(ctx, sb, nil, rb.SoftwareKeyAllowed, base, certName, keyName, ""); err != nil {
		return fmt.Errorf("f5: re-bind profile %q to legacy object: %w", c.profile, err)
	}
	return nil
}
