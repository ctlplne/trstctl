// SPDX-License-Identifier: BUSL-1.1

// Package a10 is the A10 Thunder load-balancer deployment connector. It drives
// the appliance over aXAPI v3: log on, import the certificate and key files,
// replace this destination's entry in the certificate list of a client-SSL
// template, log off. The connector has only net.dial capability for the
// management host; no filesystem or process execution.
//
// The change is made in the running configuration, which a restart loses. With
// configuration_save set to exclusive_device the connector writes memory after
// the change; that saves whatever else is unsaved too, so it is not the default.
package a10

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/secretjson"
	"trstctl.com/trstctl/internal/secrettext"
)

const (
	certKind     = "ssl-cert"
	keyKind      = "ssl-key"
	templatePath = "/axapi/v3/slb/template/client-ssl"
	// maxFileName is the longest certificate or key name aXAPI takes.
	maxFileName = 245
)

// Connector deploys certificates to an A10 load balancer over HTTPS.
type Connector struct {
	baseURL string
	host    string
	user    string
	pass    []byte
	save    bool
}

// Option configures a Connector.
type Option func(*Connector)

// WithExclusiveDeviceSave writes memory after a change. Use it only when other
// administrators are kept from changing the appliance meanwhile.
func WithExclusiveDeviceSave() Option { return func(c *Connector) { c.save = true } }

var _ connector.Connector = (*Connector)(nil)

// New returns an A10 connector for baseURL using the given aXAPI credentials.
// pass is copied as []byte so callers may wipe their buffer.
func New(baseURL, user string, pass []byte, opts ...Option) *Connector {
	c := &Connector{baseURL: strings.TrimRight(baseURL, "/"), user: user, pass: append([]byte(nil), pass...)}
	if u, err := url.Parse(baseURL); err == nil {
		c.host = u.Host
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Close zeroizes the stored aXAPI password.
func (c *Connector) Close() {
	secret.Wipe(c.pass)
	c.pass = nil
}

// Name identifies the connector.
func (c *Connector) Name() string { return "a10" }

// Capabilities grants network access to the A10 management host only.
func (c *Connector) Capabilities() pluginhost.Grant {
	return pluginhost.NewGrant(pluginhost.CapNetDial).
		WithPathPrefix(pluginhost.CapNetDial, c.host)
}

// session is one aXAPI log-on.
type session struct {
	c     *Connector
	ctx   context.Context
	sb    connector.Sandbox
	token []byte
}

// open logs on and returns the session with the function that logs it off. A
// log-off that fails does not fail the work: the session expires by itself.
func (c *Connector) open(ctx context.Context, sb connector.Sandbox) (*session, func(), error) {
	s := &session{c: c, ctx: ctx, sb: sb}
	data, err := s.json(http.MethodPost, "/axapi/v3/auth", authRequest{
		Credentials: credentials{Username: c.user, Password: secretjson.StringBytes(c.pass)},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("a10: login: %w", err)
	}
	defer secret.Wipe(data)
	var out struct {
		AuthResponse struct {
			Signature secretjson.StringBytes `json:"signature"`
		} `json:"authresponse"`
	}
	err = json.Unmarshal(data, &out)
	if err != nil || len(bytes.TrimSpace(out.AuthResponse.Signature)) == 0 {
		secret.Wipe(out.AuthResponse.Signature)
		return nil, nil, errors.New("a10: login: the answer carried no authresponse.signature (details redacted)")
	}
	s.token = out.AuthResponse.Signature
	return s, func() {
		answer, _ := s.json(http.MethodPost, "/axapi/v3/logoff", nil)
		secret.Wipe(answer)
		secret.Wipe(s.token)
	}, nil
}

// files is the names of one kind of file on the appliance.
func (s *session) files(kind string) (map[string]bool, error) {
	data, err := s.json(http.MethodGet, "/axapi/v3/file/"+kind+"/oper", nil)
	if err != nil {
		return nil, fmt.Errorf("list %s files: %w", kind, err)
	}
	var out map[string]struct {
		Oper struct {
			FileList []struct {
				File string `json:"file"`
			} `json:"file-list"`
		} `json:"oper"`
	}
	if json.Unmarshal(data, &out) != nil {
		return nil, fmt.Errorf("list %s files: decode failed (details redacted)", kind)
	}
	names := map[string]bool{}
	for _, f := range out[kind].Oper.FileList {
		names[f.File] = true
	}
	return names, nil
}

// importFile uploads one certificate or key file. aXAPI takes it as two parts:
// the JSON that names the file, then the file itself under the name the JSON
// gives as its file-handle. A name the appliance already holds carries the same
// fingerprint, so it is this file from an earlier attempt.
func (s *session) importFile(kind, name string, content []byte) error {
	held, err := s.files(kind)
	if err != nil {
		return err
	}
	if held[name] {
		return nil
	}
	spec := map[string]string{"action": "import", "file": name, "file-handle": name}
	if kind == certKind {
		spec["certificate-type"] = "pem"
	}
	encoded, err := json.Marshal(map[string]any{kind: spec})
	if err != nil {
		return err
	}
	var body bytes.Buffer
	// One allocation, so that no copy of a key is left behind by growth.
	body.Grow(len(content) + len(encoded) + 1024)
	form := multipart.NewWriter(&body)
	defer func() { secret.Wipe(body.Bytes()) }()
	for _, part := range []struct {
		field, file string
		data        []byte
	}{{"json", "blob", encoded}, {"file", name, content}} {
		w, err := form.CreateFormFile(part.field, part.file)
		if err != nil {
			return err
		}
		if _, err := w.Write(part.data); err != nil {
			return err
		}
	}
	if err := form.Close(); err != nil {
		return err
	}
	data, err := s.do(http.MethodPost, "/axapi/v3/file/"+kind, form.FormDataContentType(), body.Bytes())
	secret.Wipe(data)
	return err
}

// entry is one member of a client-SSL template's certificate list. Fields other
// than the three this connector writes travel back as the appliance sent them.
type entry map[string]json.RawMessage

func (e entry) text(field string) string {
	var v string
	_ = json.Unmarshal(e[field], &v)
	return v
}

// certificates reads a template's certificate list. found is false when the
// template does not exist.
func (s *session) certificates(template string) ([]entry, bool, error) {
	data, err := s.json(http.MethodGet, templatePath+"/"+url.PathEscape(template), nil)
	if isStatus(err, http.StatusNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var out struct {
		ClientSSL *struct {
			List []entry `json:"certificate-list"`
		} `json:"client-ssl"`
	}
	if json.Unmarshal(data, &out) != nil || out.ClientSSL == nil {
		return nil, false, errors.New("decode client-ssl template failed (details redacted)")
	}
	return out.ClientSSL.List, true, nil
}

var ownSuffix = regexp.MustCompile(`^(-[0-9a-f]{12})?\.crt$`)

func ownCert(cert, template string) bool {
	rest, ok := strings.CutPrefix(cert, template)
	return ok && ownSuffix.MatchString(rest)
}

// ours is the index of the entry this destination renews: the one it installed,
// or the only one there is. -1 means the list is empty.
func ours(list []entry, template string) (int, error) {
	for i, e := range list {
		if ownCert(e.text("cert"), template) {
			return i, nil
		}
	}
	switch len(list) {
	case 0:
		return -1, nil
	case 1:
		return 0, nil
	}
	return -1, fmt.Errorf("client-ssl template %q holds several certificates and none came from this destination; "+
		"leave the one to renew on it", template)
}

// bind replaces this destination's entry in the template's certificate list and
// reads the list back. The template's other settings are not written at all.
func (s *session) bind(template, certFile, keyFile, chainFile string, softwareAllowed bool) error {
	// Asked again directly before the change.
	if err := s.refuseKeyChange(template, softwareAllowed); err != nil {
		return err
	}
	list, found, err := s.certificates(template)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("client-ssl template %q does not exist; create it and attach it to the virtual port first", template)
	}
	at, err := ours(list, template)
	if err != nil {
		return err
	}
	next := entry{"cert": quoted(certFile), "key": quoted(keyFile)}
	if chainFile != "" {
		next["chain-cert"] = quoted(chainFile)
	}
	for i, e := range list {
		delete(e, "uuid")
		delete(e, "a10-url")
		// The appliance's own form of a passphrase is not to be written back.
		if i != at && (len(e["passphrase"]) > 0 || len(e["key-encrypted"]) > 0) {
			return fmt.Errorf("client-ssl template %q has another certificate with a passphrase, which cannot be written back", template)
		}
	}
	if at < 0 {
		list = append(list, next)
	} else {
		if e := list[at]; e["shared"] != nil {
			next["shared"] = e["shared"]
		}
		list[at] = next
	}
	answer, err := s.json(http.MethodPut, templatePath+"/"+url.PathEscape(template)+"/certificate",
		map[string]any{"certificate-list": list})
	secret.Wipe(answer)
	if err != nil {
		return err
	}
	after, _, err := s.certificates(template)
	if err != nil {
		return err
	}
	for _, e := range after {
		if e.text("cert") == certFile && e.text("key") == keyFile {
			return s.writeMemory()
		}
	}
	return errors.New("the template does not hold the requested certificate")
}

// writeMemory saves the running configuration, if this destination does that.
func (s *session) writeMemory() error {
	if !s.c.save {
		return nil
	}
	data, err := s.json(http.MethodPost, "/axapi/v3/write/memory", map[string]any{"memory": map[string]string{}})
	secret.Wipe(data)
	if err != nil {
		return fmt.Errorf("%w: a10: the template was changed and memory was not written: %w", connector.ErrSaveUnconfirmed, err)
	}
	return nil
}

func quoted(v string) json.RawMessage {
	out, _ := json.Marshal(v)
	return out
}

// Deploy imports the renewed certificate, chain and key and puts them in the
// client-SSL template named by dep.Target. The file names carry the
// certificate's fingerprint, so the predecessor stays for a rollback.
func (c *Connector) Deploy(ctx context.Context, sb connector.Sandbox, dep connector.Deployment) error {
	base := connector.DeployedObjectName(dep.Target, dep.Fingerprint)
	if len(base)+len(".chain") > maxFileName {
		return fmt.Errorf("a10: the template name %q is too long for the file names made from it", dep.Target)
	}
	s, done, err := c.open(ctx, sb)
	if err != nil {
		return err
	}
	defer done()
	if err := s.refuseKeyChange(dep.Target, dep.SoftwareKeyAllowed); err != nil {
		return err
	}
	leaf, chain := connector.SplitChain(dep.CertPEM)
	chainFile := ""
	if chain != nil {
		chainFile = base + ".chain"
		if err := s.importFile(certKind, chainFile, chain); err != nil {
			return fmt.Errorf("a10: upload chain: %w", err)
		}
	}
	if err := s.importFile(certKind, base+".crt", leaf); err != nil {
		return fmt.Errorf("a10: upload certificate: %w", err)
	}
	if err := s.importFile(keyKind, base+".key", dep.KeyPEM); err != nil {
		return fmt.Errorf("a10: upload key: %w", err)
	}
	if err := s.bind(dep.Target, base+".crt", base+".key", chainFile, dep.SoftwareKeyAllowed); err != nil {
		return fmt.Errorf("a10: bind client-ssl template %q: %w", dep.Target, err)
	}
	return nil
}

// Rollback puts an already uploaded predecessor back in the client-SSL template
// (epic D4). Nothing is uploaded.
func (c *Connector) Rollback(ctx context.Context, sb connector.Sandbox, rb connector.Rollback) error {
	if strings.TrimSpace(rb.PredecessorFingerprint) == "" || strings.TrimSpace(rb.Target) == "" {
		return connector.ErrNoPredecessorInstalled
	}
	return c.rebind(ctx, sb, rb.Target, connector.RollbackObjectName(rb.Target, rb.PredecessorFingerprint), rb.SoftwareKeyAllowed)
}

// RollbackLegacy puts back the files a pre-fingerprint deploy uploaded under
// the target-derived name (A45).
func (c *Connector) RollbackLegacy(ctx context.Context, sb connector.Sandbox, rb connector.Rollback) error {
	if strings.TrimSpace(rb.Target) == "" {
		return connector.ErrNoPredecessorInstalled
	}
	return c.rebind(ctx, sb, rb.Target, connector.LegacyObjectName(rb.Target), rb.SoftwareKeyAllowed)
}

func (c *Connector) rebind(ctx context.Context, sb connector.Sandbox, template, base string, softwareAllowed bool) error {
	s, done, err := c.open(ctx, sb)
	if err != nil {
		return err
	}
	defer done()
	if err := s.refuseKeyChange(template, softwareAllowed); err != nil {
		return err
	}
	certs, err := s.files(certKind)
	if err != nil {
		return fmt.Errorf("a10: %w", err)
	}
	keys, err := s.files(keyKind)
	if err != nil {
		return fmt.Errorf("a10: %w", err)
	}
	// A template that names a missing file takes the virtual port down.
	if !certs[base+".crt"] || !keys[base+".key"] {
		return fmt.Errorf("a10: predecessor %q: %w", base, connector.ErrNoPredecessorInstalled)
	}
	chainFile := ""
	if certs[base+".chain"] {
		chainFile = base + ".chain"
	}
	if err := s.bind(template, base+".crt", base+".key", chainFile, softwareAllowed); err != nil {
		return fmt.Errorf("a10: re-bind client-ssl template %q to predecessor: %w", template, err)
	}
	return nil
}

// Readback reports the certificate file the client-SSL template names for this
// destination (epic E2); the fingerprint is in the file name.
func (c *Connector) Readback(ctx context.Context, sb connector.Sandbox, target string) (connector.Installed, error) {
	s, done, err := c.open(ctx, sb)
	if err != nil {
		return connector.Installed{}, err
	}
	defer done()
	list, found, err := s.certificates(target)
	if err != nil {
		return connector.Installed{}, fmt.Errorf("a10: read back client-ssl template %q: %w", target, err)
	}
	if !found {
		return connector.Installed{}, nil
	}
	// A read of the HSM settings that fails must not hide what is served.
	key, err := s.keyStorage(target)
	if err != nil {
		key.Storage, key.Why = connector.KeyUnknown, connector.KeyReadFailed
	}
	if len(list) == 0 {
		return connector.Installed{ObjectName: target, Key: &key}, nil
	}
	at, err := ours(list, target)
	if err != nil {
		at = 0
	}
	name := list[at].text("cert")
	return connector.Installed{Fingerprint: connector.FingerprintFromObjectName(name), ObjectName: name, Bound: true, Key: &key}, nil
}

// bound reports whether any client-SSL template names one of the files.
func (s *session) bound(names map[string]bool) (bool, error) {
	data, err := s.json(http.MethodGet, templatePath, nil)
	if err != nil {
		return false, fmt.Errorf("list client-ssl templates: %w", err)
	}
	var out struct {
		List []struct {
			Certificates []entry `json:"certificate-list"`
		} `json:"client-ssl-list"`
	}
	if json.Unmarshal(data, &out) != nil {
		return false, errors.New("list client-ssl templates: decode failed (details redacted)")
	}
	for _, template := range out.List {
		for _, e := range template.Certificates {
			for _, field := range []string{"cert", "key", "chain-cert"} {
				if names[e.text(field)] {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// Takedown deletes the fingerprint-named files a deploy uploaded (A43), unless
// a client-SSL template still names one of them.
func (c *Connector) Takedown(ctx context.Context, sb connector.Sandbox, td connector.Takedown) error {
	if strings.TrimSpace(td.Fingerprint) == "" || strings.TrimSpace(td.Target) == "" {
		return connector.ErrTakedownNotInstalled
	}
	s, done, err := c.open(ctx, sb)
	if err != nil {
		return err
	}
	defer done()
	base := connector.RollbackObjectName(td.Target, td.Fingerprint)
	certs, err := s.files(certKind)
	if err != nil {
		return fmt.Errorf("a10: %w", err)
	}
	keys, err := s.files(keyKind)
	if err != nil {
		return fmt.Errorf("a10: %w", err)
	}
	var remove []map[string]string
	if keys[base+".key"] {
		remove = append(remove, map[string]string{"private-key": base + ".key"})
	}
	for _, name := range []string{base + ".crt", base + ".chain"} {
		if certs[name] {
			remove = append(remove, map[string]string{"cert-name": name})
		}
	}
	if len(remove) == 0 {
		return connector.ErrTakedownNotInstalled
	}
	used, err := s.bound(map[string]bool{base + ".crt": true, base + ".key": true, base + ".chain": true})
	if err != nil {
		return fmt.Errorf("a10: %w", err)
	}
	if used {
		return connector.ErrTakedownObjectBound
	}
	for _, spec := range remove {
		data, err := s.json(http.MethodPost, "/axapi/v3/pki/delete", map[string]any{"delete": spec})
		secret.Wipe(data)
		if err != nil {
			return fmt.Errorf("a10: remove files of %q: %w", base, err)
		}
	}
	return nil
}

// json sends one aXAPI request with a JSON body, or with none.
func (s *session) json(method, path string, payload any) ([]byte, error) {
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		defer secret.Wipe(body)
	}
	return s.do(method, path, "application/json", body)
}

func (s *session) do(method, path, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(s.ctx, method, s.c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	if len(s.token) > 0 {
		req.Header.Set("Authorization", secrettext.Prefixed("A10 ", s.token))
	}
	resp, err := s.sb.Request(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		return nil, &statusError{code: resp.StatusCode}
	}
	data, err := secret.ReadBounded(resp.Body, 1<<20)
	if err != nil {
		return nil, errors.New("read response (details redacted)")
	}
	return data, nil
}

type authRequest struct {
	Credentials credentials `json:"credentials"`
}

type credentials struct {
	Username string                 `json:"username"`
	Password secretjson.StringBytes `json:"password"`
}

// statusError carries the HTTP status a call failed with, so a caller can
// classify on the code. The text of a transport error carries the request
// address, whose object names are hexadecimal and can contain "404".
type statusError struct{ code int }

func (e *statusError) Error() string {
	return fmt.Sprintf("status %d (response body redacted)", e.code)
}

func isStatus(err error, code int) bool {
	var se *statusError
	return errors.As(err, &se) && se.code == code
}
