// SPDX-License-Identifier: BUSL-1.1

// Package paloaltotest stands in for a Palo Alto Networks firewall: the PAN-OS
// XML API with a candidate and an active configuration, administrators, locks,
// commit jobs, certificate imports and decryption logs, and a traffic path that
// inspects TLS with what was imported (traffic.go).
//
// It is built from the vendor's published documentation and is strict: what the
// documentation does not show is refused. Where the documentation is silent, the
// choice made here is a numbered line in ASSUMPTIONS.md. No firewall has
// confirmed those lines; a passing test proves the behavior against this
// stand-in only.
package paloaltotest

import (
	"bytes"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

const (
	// Administrator is the administrator whose API key New takes.
	Administrator = "trstctl"

	deviceEntry = "/config/devices/entry[@name='localhost.localdomain']"
	sharedPath  = "/config/shared"

	maxImportBody = 1 << 20
	maxRule       = 12
)

// objectName is what the certificate import page of the administrator guide
// allows: letters, numbers, hyphens and underscores, at most 63.
var objectName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)

// Object is a certificate object: a name, the certificates imported under it,
// and the private key attached to it.
type Object struct {
	Name    string
	CertPEM []byte
	KeyPEM  []byte
}

// Import is one accepted import.
type Import struct {
	Name     string
	Category string
	Vsys     string
	// Passphrase is what protected the key on its way, so that a test can show
	// that it appears nowhere else.
	Passphrase []byte
	// File is the uploaded file as it arrived.
	File []byte
}

// change is one configuration change that is not committed yet.
type change struct {
	admin    string
	action   string
	xpath    string
	path     []step
	elements []*node
}

// privateKeyMark stands where a device keeps the sealed private key of an entry.
const privateKeyMark = "-AQ==SEALED-BY-THE-MASTER-KEY-OF-THIS-STAND-IN"

type configEntry struct {
	seq              int
	admin, cmd, path string
	at               time.Time
}

type cannedAnswer struct {
	match func(url.Values) bool
	body  []byte
}

type job struct {
	id          int
	kind        string
	admin       string
	description string
	changes     []change
	readyAt     time.Time
	// push is set for a commit-all of a Panorama.
	push     *pushOrder
	results  []pushResult
	finished time.Time
	done     bool
	failed   string
	fail     bool
}

// Server is a stand-in firewall.
type Server struct {
	srv *httptest.Server

	// The stand-in applies a rule change between TLS negotiations. Add
	// and Wait both run under mu. Established streams keep flowing.
	selecting sync.WaitGroup

	mu      sync.Mutex
	admins  map[string][]byte
	serial  string
	host    string
	version string
	vsys    []string
	active  *node
	pending []change
	// keys holds the private key of a certificate object, by the object's xpath.
	// A device keeps it out of every configuration it shows.
	keys    map[string][]byte
	imports []Import
	queries [][]byte
	calls   int
	clock   func() time.Time

	commits      int
	commitAdmins []string
	jobs         []*job
	jobDelay     time.Duration
	failJobs     int
	commitLocks  map[string]bool
	configLocks  map[string]bool

	logs    []LogEntry
	logJobs map[int]string

	failStatus       int
	failBody         []byte
	partFailCategory string
	partFailStatus   int
	partFailBody     []byte
	// commitFailures is how many of the next commit requests are refused.
	commitFailures int
	offline        bool
	// panorama is set when this is a Panorama; history holds every committed
	// change in order.
	panorama *panoramaState
	history  []change
	// ha is set for a member of a high-availability pair.
	ha *haMember
	// configLog holds each configuration change with who made it.
	configLog []configEntry
	before    func(url.Values) bool
	keyReads  []string
	onKeyRead func(xpath string)
	answers   []cannedAnswer
	skew      time.Duration
	zone      *time.Location

	// Keys that the firewall generated itself, the pending request each such
	// object holds until a certificate is imported for it, and how often a
	// client asked to export one of those keys.
	deviceKeys map[string]*crypto.LockedSigner
	csrs       map[string][]byte
	keyExports int
}

// Options shape a stand-in firewall. The zero value is a PAN-OS 11.1 firewall
// with one virtual system.
type Options struct {
	Serial   string
	Hostname string
	Version  string
	Vsys     []string
	// ClockSkew is how far the firewall's clock is from this machine's, and
	// Zone the time zone in which it writes times.
	ClockSkew time.Duration
	Zone      *time.Location
}

// NewDevice returns a stand-in firewall without a listener; Handler serves it.
// apiKey is the key of the administrator named Administrator.
func NewDevice(apiKey []byte, options Options) *Server {
	s := &Server{
		admins: map[string][]byte{Administrator: append([]byte(nil), apiKey...)},
		serial: options.Serial, host: options.Hostname, version: options.Version,
		vsys: slices.Clone(options.Vsys), skew: options.ClockSkew, zone: options.Zone, keys: map[string][]byte{}, clock: time.Now,
		commitLocks: map[string]bool{}, configLocks: map[string]bool{},
		logJobs: map[int]string{}, deviceKeys: map[string]*crypto.LockedSigner{}, csrs: map[string][]byte{},
	}
	if s.serial == "" {
		s.serial = "007000000000001"
	}
	if s.host == "" {
		s.host = "fw-standin"
	}
	if s.version == "" {
		s.version = "11.1.4"
	}
	if len(s.vsys) == 0 {
		s.vsys = []string{"vsys1"}
	}
	if s.zone == nil {
		s.zone = time.Local
	}
	s.active = &node{tag: "config"}
	root := []step{{tag: "config"}}
	s.active.ensure(append(root, step{tag: "shared"}))
	device := []step{{tag: "config"}, {tag: "devices"}, {tag: "entry", name: "localhost.localdomain"}, {tag: "vsys"}}
	for _, v := range s.vsys {
		s.active.ensure(append(slices.Clone(device), step{tag: "entry", name: v}))
	}
	return s
}

// New starts a stand-in firewall requiring apiKey in the X-PAN-KEY header. The
// key is []byte because that is how the connector holds it (AN-8).
func New(apiKey []byte) *Server { return NewWith(apiKey, Options{}) }

// NewWith is New for a firewall of another shape.
func NewWith(apiKey []byte, options Options) *Server {
	s := NewDevice(apiKey, options)
	s.srv = httptest.NewServer(s.Handler())
	return s
}

// Handler serves the XML API.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.handle) }

// URL is the management base URL of the stand-in.
func (s *Server) URL() string { return s.srv.URL }

// Client returns an HTTP client for the stand-in.
func (s *Server) Client() *http.Client { return s.srv.Client() }

// Close shuts the server down and destroys the keys it holds.
func (s *Server) Close() {
	if s.srv != nil {
		s.srv.Close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, key := range s.deviceKeys {
		key.Destroy()
		delete(s.deviceKeys, name)
	}
	for name, key := range s.keys {
		secret.Wipe(key)
		delete(s.keys, name)
	}
}

// candidate is the active configuration with every uncommitted change.
func (s *Server) candidate() *node {
	out := s.active.clone()
	for _, c := range s.pending {
		applyChange(out, c)
	}
	return out
}

func applyChange(config *node, c change) {
	switch c.action {
	case "set":
		config.ensure(c.path).merge(c.elements)
	case "edit":
		at := config.ensure(c.path)
		if len(c.elements) == 1 {
			*at = *c.elements[0].clone()
		}
	case "delete":
		config.remove(c.path)
	}
}

// DeviceKey reports whether the firewall generated the named object's key.
func (s *Server) DeviceKey(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.deviceKeys[name]
	return ok
}

// Pending reports whether the named object still holds only its CSR.
func (s *Server) Pending(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.csrs[name]
	return ok
}

// KeyExports counts requests to export a key the firewall generated. A client
// that keeps keys on the firewall never makes one.
func (s *Server) KeyExports() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyExports
}

// certificateEntries lists the certificate objects of a configuration with
// their xpaths.
func (s *Server) certificateEntries(config *node) map[string]*node {
	out := map[string]*node{}
	add := func(prefix string, holder *node) {
		if holder == nil {
			return
		}
		for _, e := range holder.children {
			out[prefix+"/certificate/entry[@name='"+e.name+"']"] = e
		}
	}
	add(sharedPath, config.at("shared", "certificate"))
	for _, v := range s.vsys {
		path, err := parseXPath(deviceEntry + "/vsys/entry[@name='" + v + "']")
		if err != nil {
			continue
		}
		if at := config.find(path); at != nil {
			add(deviceEntry+"/vsys/entry[@name='"+v+"']", at.child("certificate"))
		}
	}
	return out
}

// Remove deletes a certificate object so a test can model one that is gone.
func (s *Server) Remove(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for xpath := range s.certificateEntries(s.candidate()) {
		if strings.HasSuffix(xpath, "/entry[@name='"+name+"']") {
			path, _ := parseXPath(xpath)
			s.active.remove(path)
			s.pending = append(s.pending, change{admin: Administrator, action: "delete", xpath: xpath, path: path})
			secret.Wipe(s.keys[xpath])
			delete(s.keys, xpath)
		}
	}
	delete(s.csrs, name)
	if key, ok := s.deviceKeys[name]; ok {
		key.Destroy()
		delete(s.deviceKeys, name)
	}
}

// Object returns the certificate object stored under name, in shared or in any
// virtual system, as the candidate configuration holds it.
func (s *Server) Object(name string) (Object, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for xpath, entry := range s.certificateEntries(s.candidate()) {
		if entry.name == name {
			return Object{Name: name, CertPEM: []byte(entry.value("public-key")), KeyPEM: append([]byte(nil), s.keys[xpath]...)}, true
		}
	}
	return Object{}, false
}

// ObjectCount is the number of certificate objects. A redeploy of the same
// credential must leave it unchanged.
func (s *Server) ObjectCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.certificateEntries(s.candidate()))
}

// ProfileCertificate reports the certificate a shared SSL/TLS service profile
// is set to, as committed.
func (s *Server) ProfileCertificate(profile string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	for _, e := range childrenOf(s.active.at("shared", "ssl-tls-service-profile")) {
		if e.name == profile {
			return e.value("certificate")
		}
	}
	return ""
}

func childrenOf(n *node) []*node {
	if n == nil {
		return nil
	}
	return n.children
}

// Commits counts the commit jobs the firewall started.
func (s *Server) Commits() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commits
}

// CommitAdmins lists whose changes each commit was limited to; "*" is a commit
// of everybody's changes.
func (s *Server) CommitAdmins() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commitAdmins...)
}

// Imports returns the accepted imports in the order they were served.
func (s *Server) Imports() []Import {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Import(nil), s.imports...)
}

// Calls is the number of accepted imports.
func (s *Server) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// Queries returns the raw query string of every request, rejected ones too. A
// device logs the address of a request, so nothing secret may stand in one.
func (s *Server) Queries() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, 0, len(s.queries))
	for _, q := range s.queries {
		out = append(out, append([]byte(nil), q...))
	}
	return out
}

// InjectFailure makes every later authenticated request answer with status and
// body until ClearFailure.
func (s *Server) InjectFailure(status int, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus = status
	s.failBody = append([]byte(nil), body...)
}

// InjectFailureFor fails only imports of the named category.
func (s *Server) InjectFailureFor(category string, status int, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.partFailCategory = category
	s.partFailStatus = status
	s.partFailBody = append([]byte(nil), body...)
}

// ClearFailure removes every injected failure.
func (s *Server) ClearFailure() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus, s.failBody = 0, nil
	s.partFailCategory, s.partFailStatus, s.partFailBody = "", 0, nil
}

// FailCommits makes the next n commit requests answer with an error inside a
// 200, as a firewall does when it refuses a commit.
func (s *Server) FailCommits(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commitFailures = n
}

// FailCommitJobs makes the next n commit jobs end in failure.
func (s *Server) FailCommitJobs(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failJobs = n
}

// SetCommitTime sets how long a commit job runs.
func (s *Server) SetCommitTime(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobDelay = d
}

// SetOffline makes the firewall unreachable: every connection is dropped.
func (s *Server) SetOffline(offline bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.offline = offline
}

// AddAdministrator gives another administrator an API key.
func (s *Server) AddAdministrator(name string, apiKey []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admins[name] = append([]byte(nil), apiKey...)
}

// LockCommit and LockConfig take and release the locks of an administrator.
func (s *Server) LockCommit(admin string, locked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	setLock(s.commitLocks, admin, locked)
}

func (s *Server) LockConfig(admin string, locked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	setLock(s.configLocks, admin, locked)
}

func setLock(locks map[string]bool, admin string, locked bool) {
	if locked {
		locks[admin] = true
	} else {
		delete(locks, admin)
	}
}

// Change applies one configuration change as admin, as that administrator would
// in the web interface: action is set, edit or delete.
func (s *Server) Change(admin, action, xpath, element string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(admin, action, xpath, element)
}

// Commit commits the changes of admin, or of everybody for "".
func (s *Server) Commit(admin string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	j := s.startJob("Commit", admin, "")
	if j == nil {
		return nil
	}
	j.readyAt = s.clock()
	s.settle()
	if j.failed != "" {
		return errors.New(j.failed)
	}
	return nil
}

// Active returns the XML of the active or the candidate configuration at xpath.
func (s *Server) Active(xpath string) string    { return s.read(xpath, false) }
func (s *Server) Candidate(xpath string) string { return s.read(xpath, true) }

func (s *Server) read(xpath string, candidate bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	config := s.active
	if candidate {
		config = s.candidate()
	}
	path, err := parseXPath(xpath)
	if err != nil {
		return ""
	}
	found := config.find(path)
	if found == nil {
		return ""
	}
	var b strings.Builder
	found.write(&b)
	return b.String()
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	// Recorded before the check of the key, so that a request with a secret in
	// its address is seen even when it is refused.
	s.queries = append(s.queries, []byte(r.URL.RawQuery))
	offline := s.offline
	s.mu.Unlock()
	if offline {
		drop(w)
		return
	}
	admin, ok := s.authorized(r)
	if !ok {
		writeEnvelope(w, http.StatusForbidden,
			`<response status="error" code="403"><result><msg>Invalid Credential</msg></result></response>`)
		return
	}
	if status, body, ok := s.injected(); ok {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}
	if r.URL.Path != "/api/" && r.URL.Path != "/api" {
		writeError(w, http.StatusNotFound, 404, "Not Found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
		return
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	q := r.URL.Query()
	form := url.Values{}
	var file []byte
	if mediaType == "multipart/form-data" {
		r.Body = http.MaxBytesReader(w, r.Body, maxImportBody)
		if err := r.ParseMultipartForm(maxImportBody); err != nil { // #nosec G120 -- limited in the line above (CWE-400)
			writeError(w, http.StatusBadRequest, 400, "invalid multipart form")
			return
		}
		form = url.Values(r.MultipartForm.Value)
		if parts := r.MultipartForm.File["file"]; len(parts) == 1 && len(r.MultipartForm.File) == 1 {
			opened, err := parts[0].Open()
			if err == nil {
				file, _ = io.ReadAll(opened)
				_ = opened.Close()
			}
		}
	}
	for key, values := range form {
		q[key] = append(q[key], values...)
	}
	s.serve(w, admin, q, file, mediaType == "multipart/form-data")
}

// serve answers one authenticated request, also one that a Panorama passed on.
func (s *Server) serve(w http.ResponseWriter, admin string, q url.Values, file []byte, multipart bool) {
	s.mu.Lock()
	before, answers := s.before, s.answers
	s.mu.Unlock()
	if before != nil && before(q) {
		drop(w)
		return
	}
	for _, canned := range answers {
		if canned.match(q) {
			writeEnvelope(w, http.StatusOK, string(canned.body))
			return
		}
	}
	if s.panorama != nil && s.servePanorama(w, admin, q, file, multipart) {
		return
	}
	switch q.Get("type") {
	case "config":
		s.handleConfig(w, admin, q)
	case "commit":
		s.handleCommit(w, admin, q)
	case "op":
		s.handleOp(w, admin, q.Get("cmd"))
	case "export":
		s.export(w, q)
	case "log":
		s.handleLog(w, q)
	case "import":
		if !multipart {
			writeError(w, http.StatusBadRequest, 400, "an import is a multipart form with the field file")
			return
		}
		s.handleImport(w, admin, q, file)
	default:
		writeError(w, http.StatusBadRequest, 400, "Missing or invalid type")
	}
}

func (s *Server) handleImport(w http.ResponseWriter, admin string, q url.Values, file []byte) {
	for key := range q {
		switch key {
		case "type", "category", "certificate-name", "format", "passphrase", "vsys":
		case "target-tpl", "target-tpl-vsys":
			if s.panorama == nil {
				writeError(w, http.StatusBadRequest, 400, "unknown parameter "+key)
				return
			}
		default:
			writeError(w, http.StatusBadRequest, 400, "unknown parameter "+key)
			return
		}
	}
	category, name, vsys := q.Get("category"), q.Get("certificate-name"), q.Get("vsys")
	switch {
	case category != "certificate" && category != "keypair":
		writeError(w, http.StatusBadRequest, 400, "Invalid category")
		return
	case q.Get("format") != "pem":
		writeError(w, http.StatusBadRequest, 400, "Unsupported format")
		return
	case !objectName.MatchString(name):
		writeError(w, http.StatusOK, 12, "certificate-name may hold letters, numbers, hyphens and underscores, at most 63")
		return
	case len(file) == 0:
		writeError(w, http.StatusBadRequest, 400, "the field file is required")
		return
	}
	if status, body, ok := s.injectedFor(category); ok {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}
	certPEM, keyPEM, err := readKeyFile(category, file, []byte(q.Get("passphrase")))
	if err != nil {
		writeError(w, http.StatusOK, 12, err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.configLocks) > 0 && !s.configLocks[admin] {
		writeError(w, http.StatusOK, 13, "Configuration is locked by "+firstKey(s.configLocks))
		return
	}
	holder := sharedPath
	if vsys != "" {
		if !slices.Contains(s.vsys, vsys) {
			writeError(w, http.StatusOK, 12, "unknown vsys")
			return
		}
		holder = deviceEntry + "/vsys/entry[@name='" + vsys + "']"
	}
	if s.panorama != nil {
		template := q.Get("target-tpl")
		at, err := parseXPath(templatePath(template) + "/config/shared")
		if err != nil || s.candidate().find(at) == nil {
			writeError(w, http.StatusOK, 12, "an import on Panorama names a template with target-tpl")
			return
		}
		holder = templatePath(template) + "/config/shared"
		if v := q.Get("target-tpl-vsys"); v != "" {
			holder = templatePath(template) + "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='" + v + "']"
		}
	}
	xpath := holder + "/certificate/entry[@name='" + name + "']"
	if deviceKey, device := s.deviceKeys[name]; device {
		info, err := certinfo.Inspect(certPEM)
		if category == "keypair" || err != nil || info.SPKISHA256 != crypto.SHA256Hex(deviceKey.Public().DER) {
			writeError(w, http.StatusOK, 12, "certificate does not match the private key")
			return
		}
		delete(s.csrs, name)
	}
	path, err := parseXPath(xpath)
	if err != nil {
		writeError(w, http.StatusOK, 12, "invalid name")
		return
	}
	entry := &node{tag: "entry", name: name, children: []*node{{tag: "public-key", text: strings.TrimSpace(string(certPEM))}}}
	if keyPEM != nil {
		secret.Wipe(s.keys[xpath])
		s.keys[xpath] = keyPEM
	}
	if len(s.keys[xpath]) > 0 {
		entry.children = append(entry.children, &node{tag: "private-key", text: privateKeyMark})
	}
	s.pending = append(s.pending, change{admin: admin, action: "edit", xpath: xpath, path: path, elements: []*node{entry}})
	s.imports = append(s.imports, Import{Name: name, Category: category, Vsys: vsys,
		Passphrase: []byte(q.Get("passphrase")), File: append([]byte(nil), file...)})
	s.calls++
	writeEnvelope(w, http.StatusOK, `<response status="success"><result>Successfully imported</result></response>`)
}

// readKeyFile reads an uploaded PEM file the way the import dialog describes:
// the certificate first and its issuers in order, and for a key pair one private
// key that the passphrase opens.
func readKeyFile(category string, file, passphrase []byte) (certPEM, keyPEM []byte, err error) {
	var ders [][]byte
	var protected []byte
	for rest := file; len(bytes.TrimSpace(rest)) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		switch {
		case block == nil:
			return nil, nil, errors.New("Failed to parse PEM") //nolint:staticcheck // the words of the device
		case block.Type == "CERTIFICATE" && protected == nil:
			ders = append(ders, block.Bytes)
			certPEM = append(certPEM, pem.EncodeToMemory(block)...)
		case block.Type == "ENCRYPTED PRIVATE KEY" && category == "keypair" && protected == nil:
			protected = pem.EncodeToMemory(block)
		default:
			return nil, nil, errors.New("PEM does not match category")
		}
	}
	if err := crypto.VerifyCertificateChainLinks(ders, time.Now()); err != nil {
		return nil, nil, errors.New("the certificate file is not a chain in issuing order")
	}
	if category != "keypair" {
		return certPEM, nil, nil
	}
	if protected == nil || len(passphrase) == 0 {
		return nil, nil, errors.New("a key pair import needs the private key and its passphrase")
	}
	keyPEM, err = crypto.DecryptPrivateKeyPEM(protected, passphrase)
	if err != nil {
		return nil, nil, errors.New("the passphrase does not open the private key")
	}
	if err := crypto.PrivateKeyMatchesCertificate(keyPEM, certPEM); err != nil {
		return nil, nil, errors.New("certificate does not match the private key")
	}
	return certPEM, keyPEM, nil
}

func firstKey(m map[string]bool) string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func (s *Server) handleConfig(w http.ResponseWriter, admin string, q url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	action, xpath := q.Get("action"), q.Get("xpath")
	switch action {
	case "get", "show":
		names := strings.HasSuffix(xpath, "/entry/@name")
		path, err := parseXPath(strings.TrimSuffix(xpath, "/entry/@name"))
		if err != nil {
			writeError(w, http.StatusOK, 12, err.Error())
			return
		}
		config := s.active
		if action == "get" {
			config = s.candidate()
		}
		found := config.find(path)
		if found == nil || names && len(found.children) == 0 {
			writeEnvelope(w, http.StatusOK, `<response status="success" code="7"><result/></response>`)
			return
		}
		var b strings.Builder
		if names {
			for _, c := range found.children {
				if c.tag == "entry" {
					(&node{tag: "entry", name: c.name}).write(&b)
				}
			}
		} else {
			found.write(&b)
		}
		if strings.Contains(b.String(), privateKeyMark) {
			s.keyReads = append(s.keyReads, xpath)
			if s.onKeyRead != nil {
				s.onKeyRead(xpath)
			}
		}
		writeEnvelope(w, http.StatusOK, `<response status="success" code="19"><result total-count="1" count="1">`+b.String()+`</result></response>`)
	case "set", "edit", "delete":
		if err := s.change(admin, action, xpath, q.Get("element")); err != nil {
			writeError(w, http.StatusOK, 12, err.Error())
			return
		}
		writeEnvelope(w, http.StatusOK, `<response status="success" code="20"><msg>command succeeded</msg></response>`)
	default:
		writeError(w, http.StatusBadRequest, 400, "Unsupported action")
	}
}

// change adds one uncommitted change after checking it as the device would.
func (s *Server) change(admin, action, xpath, element string) error {
	if len(s.configLocks) > 0 && !s.configLocks[admin] {
		return errors.New("Configuration is locked by " + firstKey(s.configLocks))
	}
	path, err := parseXPath(xpath)
	if err != nil {
		return err
	}
	c := change{admin: admin, action: action, xpath: xpath, path: path}
	if action != "delete" {
		if c.elements, err = parseElements(element); err != nil {
			return err
		}
	}
	next := s.candidate()
	if action == "delete" && next.find(path) == nil {
		return errors.New("No such node") //nolint:staticcheck // the words of the device
	}
	applyChange(next, c)
	if err := s.validate(next); err != nil {
		return err
	}
	s.pending = append(s.pending, c)
	s.logChange(c)
	return nil
}

// validate holds the references of a configuration: a rule or a profile names
// certificates that exist, in the form this version of PAN-OS takes.
func (s *Server) validate(config *node) error {
	// A rule of a device group names certificates that templates hold.
	if s.panorama != nil {
		return nil
	}
	exists := map[string]bool{}
	for _, entry := range s.certificateEntries(config) {
		if entry.value("public-key") != "" {
			exists[entry.name] = true
		}
	}
	var refs []string
	var invalid error
	config.walk(func(n *node) {
		switch n.tag {
		case "ssl-inbound-inspection":
			list := n.members("certificates")
			switch {
			case s.holdsSeveral() && n.text != "":
				invalid = errors.New("ssl-inbound-inspection takes certificates as members")
			case !s.holdsSeveral() && len(n.children) > 0:
				invalid = errors.New("ssl-inbound-inspection takes one certificate name")
			case len(list) > maxRule:
				invalid = errors.New("a rule holds at most 12 certificates")
			}
			if n.text != "" {
				refs = append(refs, n.text)
			}
			refs = append(refs, list...)
		case "ssl-tls-service-profile":
			for _, e := range n.children {
				if cert := e.value("certificate"); cert != "" {
					refs = append(refs, cert)
				}
			}
		}
	})
	if invalid != nil {
		return invalid
	}
	for _, ref := range refs {
		if !exists[ref] {
			return errors.New("certificate is invalid: " + ref + " is not a certificate, or is still referenced")
		}
	}
	return nil
}

// holdsSeveral reports whether this version takes several certificates in one
// rule, which began with PAN-OS 10.2.
func (s *Server) holdsSeveral() bool {
	parts := strings.SplitN(s.version, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(parts[1])
	return major > 10 || major == 10 && minor >= 2
}

type commitCommand struct {
	XMLName     xml.Name `xml:"commit"`
	Description string   `xml:"description"`
	Partial     *struct {
		Admins []string `xml:"admin>member"`
	} `xml:"partial"`
}

func (s *Server) handleCommit(w http.ResponseWriter, admin string, q url.Values) {
	var cmd commitCommand
	if xml.Unmarshal([]byte(q.Get("cmd")), &cmd) != nil || // #nosec G709 -- a fixed structure, in a stand-in for tests (CWE-502)
		q.Get("action") != "" && q.Get("action") != "partial" ||
		(q.Get("action") == "partial") != (cmd.Partial != nil && len(cmd.Partial.Admins) > 0) {
		writeError(w, http.StatusBadRequest, 17, "invalid commit command")
		return
	}
	only := ""
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	if q.Get("action") == "partial" {
		if len(cmd.Partial.Admins) != 1 || s.admins[cmd.Partial.Admins[0]] == nil {
			writeError(w, http.StatusOK, 17, "unknown administrator")
			return
		}
		only = cmd.Partial.Admins[0]
	}
	if s.commitFailures > 0 {
		s.commitFailures--
		writeEnvelope(w, http.StatusOK, `<response status="error" code="13"><result><msg><line>Commit failed</line></msg></result></response>`)
		return
	}
	for holder := range s.commitLocks {
		if holder != admin {
			writeError(w, http.StatusOK, 13, "A commit lock is held by "+holder)
			return
		}
	}
	j := s.startJob("Commit", only, cmd.Description)
	if j == nil {
		writeEnvelope(w, http.StatusOK, `<response status="success" code="19"><msg>There are no changes to commit.</msg></response>`)
		return
	}
	j.admin = admin
	id := strconv.Itoa(j.id)
	writeEnvelope(w, http.StatusOK, `<response status="success" code="19"><result><msg><line>Commit job enqueued with jobid `+id+`</line></msg><job>`+id+`</job></result></response>`)
}

// startJob takes the changes of only (or of everybody) into a new commit job, or
// returns nil when there is nothing to commit.
func (s *Server) startJob(kind, only, description string) *job {
	var taken []change
	for _, c := range s.pending {
		if only == "" || c.admin == only {
			taken = append(taken, c)
		}
	}
	if len(taken) == 0 {
		return nil
	}
	s.commits++
	whose := only
	if whose == "" {
		whose = "*"
	}
	s.commitAdmins = append(s.commitAdmins, whose)
	j := &job{id: len(s.jobs) + 1, kind: kind, admin: only, description: description, changes: taken, readyAt: s.clock().Add(s.jobDelay)}
	if s.failJobs > 0 {
		s.failJobs--
		j.fail = true
	}
	s.jobs = append(s.jobs, j)
	return j
}

// settle finishes the jobs whose time has come: a commit puts its changes into
// the active configuration, or fails and leaves them uncommitted.
func (s *Server) settle() {
	s.receiveSync()
	for _, j := range s.jobs {
		if j.done || s.clock().Before(j.readyAt) {
			continue
		}
		s.finishJob(j)
		j.done, j.finished = true, s.now()
	}
}

func (s *Server) finishJob(j *job) {
	if j.push != nil {
		s.runPush(j)
		return
	}
	next := s.active.clone()
	for _, c := range j.changes {
		applyChange(next, c)
	}
	if err := s.validate(next); err != nil {
		j.failed = err.Error()
	}
	if j.fail {
		j.failed = "Commit failed: simulated failure"
	}
	if j.failed != "" {
		return
	}
	s.selecting.Wait()
	s.active = next
	s.history = append(s.history, j.changes...)
	s.syncToPeer(j.changes)
	s.pending = slices.DeleteFunc(s.pending, func(c change) bool {
		return slices.ContainsFunc(j.changes, func(taken change) bool { return &taken.path[0] == &c.path[0] })
	})
}

// generateCommand is the op command request certificate generate, as far as
// the connector uses it.
type generateCommand struct {
	XMLName  xml.Name `xml:"request"`
	Generate *struct {
		CertificateName string   `xml:"certificate-name"`
		Name            string   `xml:"name"`
		ECDSABits       string   `xml:"algorithm>ECDSA>ecdsa-nbits"`
		Digest          string   `xml:"digest"`
		SignedBy        string   `xml:"signed-by"`
		Hostnames       []string `xml:"hostname>member"`
		IPs             []string `xml:"ip>member"`
	} `xml:"certificate>generate"`
}

func (s *Server) handleOp(w http.ResponseWriter, admin, cmd string) {
	parsed, err := parseElements(cmd)
	if err != nil || len(parsed) != 1 {
		writeError(w, http.StatusBadRequest, 17, "invalid op command")
		return
	}
	command := &node{tag: "root", children: parsed}
	switch {
	case command.at("request", "certificate", "generate") != nil:
		s.generate(w, admin, cmd)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	switch {
	case command.at("show", "high-availability", "state") != nil:
		writeResult(w, s.haState())
	case command.at("show", "clock") != nil:
		writeResult(w, escape(s.now().Format("Mon Jan 2 15:04:05 MST 2006"))+"\n")
	case command.at("show", "system", "info") != nil:
		multi := "off"
		if len(s.vsys) > 1 {
			multi = "on"
		}
		writeResult(w, "<system><hostname>"+escape(s.host)+"</hostname><serial>"+escape(s.serial)+"</serial><sw-version>"+
			escape(s.version)+"</sw-version><multi-vsys>"+multi+"</multi-vsys></system>")
	case command.at("show", "commit-locks") != nil:
		writeResult(w, locksXML("commit-locks", s.commitLocks))
	case command.at("show", "config-locks") != nil:
		writeResult(w, locksXML("config-locks", s.configLocks))
	case command.at("show", "config", "list", "changes") != nil:
		var b strings.Builder
		b.WriteString("<journal>")
		for _, c := range s.pending {
			b.WriteString("<entry><xpath>" + escape(c.xpath) + "</xpath><owner>" + escape(c.admin) + "</owner><action>" +
				strings.ToUpper(c.action) + "</action></entry>")
		}
		b.WriteString("</journal>")
		writeResult(w, b.String())
	case command.at("show", "jobs", "all") != nil:
		var b strings.Builder
		for _, j := range s.jobs {
			b.WriteString(s.jobXML(j))
		}
		writeResult(w, b.String())
	case command.at("show", "jobs", "id") != nil:
		id, _ := strconv.Atoi(command.value("show", "jobs", "id"))
		if id < 1 || id > len(s.jobs) {
			writeError(w, http.StatusOK, 7, "job not found")
			return
		}
		writeResult(w, s.jobXML(s.jobs[id-1]))
	default:
		writeError(w, http.StatusBadRequest, 17, "unknown op command")
	}
}

func (s *Server) jobXML(j *job) string {
	status, result := "ACT", "PEND"
	if j.done {
		status, result = "FIN", "OK"
		if j.failed != "" {
			result = "FAIL"
		}
	}
	tfin := ""
	if j.done {
		tfin = j.finished.Format(logTime)
	}
	results := ""
	if j.push != nil {
		var b strings.Builder
		b.WriteString("<devices>")
		for _, r := range j.results {
			b.WriteString("<entry><serial-no>" + escape(r.serial) + "</serial-no><result>" + r.result + "</result><details><line>" + escape(r.detail) + "</line></details></entry>")
		}
		b.WriteString("</devices>")
		results = b.String()
	}
	return "<job>" + results + "<id>" + strconv.Itoa(j.id) + "</id><type>" + j.kind + "</type><user>" + escape(j.admin) + "</user><status>" + status +
		"</status><result>" + result + "</result><description>" + escape(j.description) + "</description><tfin>" + tfin + "</tfin><details><line>" +
		escape(j.failed) + "</line></details></job>"
}

func locksXML(tag string, locks map[string]bool) string {
	var names []string
	for name := range locks {
		names = append(names, name)
	}
	slices.Sort(names)
	var b strings.Builder
	b.WriteString("<" + tag + ">")
	for _, name := range names {
		b.WriteString(`<entry name="` + escape(name) + `"/>`)
	}
	b.WriteString("</" + tag + ">")
	return b.String()
}

// generate models request certificate generate for an external authority: the
// firewall makes an ECDSA P-256 key and a CSR under a new object name (A122).
func (s *Server) generate(w http.ResponseWriter, admin, cmd string) {
	var in generateCommand
	if err := xml.Unmarshal([]byte(cmd), &in); err != nil || in.Generate == nil { // #nosec G709 -- test double: the op command decodes into a fixed struct, and encoding/xml resolves no external entities (CWE-502)
		writeError(w, http.StatusBadRequest, 17, "invalid op command")
		return
	}
	gen := in.Generate
	if !objectName.MatchString(gen.CertificateName) || gen.Name == "" || gen.ECDSABits != "256" || gen.SignedBy != "external" ||
		(gen.Digest != "" && gen.Digest != "sha256") {
		writeError(w, http.StatusOK, 17, "certificate-name, name, ECDSA 256 and signed-by external are required")
		return
	}
	tmpl := crypto.CertificateRequestTemplate{CommonName: gen.Name, DNSNames: gen.Hostnames}
	for _, raw := range gen.IPs {
		ip := net.ParseIP(raw)
		if ip == nil {
			writeError(w, http.StatusOK, 17, "invalid ip")
			return
		}
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.certificateEntries(s.candidate()) {
		if entry.name == gen.CertificateName {
			writeError(w, http.StatusOK, 12, "certificate already exists")
			return
		}
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		writeError(w, http.StatusOK, 12, "key generation failed")
		return
	}
	csrDER, err := crypto.CreateCertificateRequest(tmpl, key)
	if err != nil {
		key.Destroy()
		writeError(w, http.StatusOK, 12, "CSR could not be created")
		return
	}
	xpath := sharedPath + "/certificate/entry[@name='" + gen.CertificateName + "']"
	path, _ := parseXPath(xpath)
	s.pending = append(s.pending, change{admin: admin, action: "edit", xpath: xpath, path: path,
		elements: []*node{{tag: "entry", name: gen.CertificateName,
			children: []*node{{tag: "private-key", text: privateKeyMark}}}}})
	s.deviceKeys[gen.CertificateName] = key
	s.csrs[gen.CertificateName] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	writeEnvelope(w, http.StatusOK, `<response status="success"><result>Successfully generated</result></response>`)
}

// export returns a certificate object's public half as PEM: the pending CSR,
// or the certificate once one is imported.
func (s *Server) export(w http.ResponseWriter, q url.Values) {
	name := q.Get("certificate-name")
	if q.Get("category") != "certificate" || q.Get("format") != "pem" || name == "" || !strings.EqualFold(q.Get("include-key"), "no") {
		s.mu.Lock()
		if _, device := s.deviceKeys[name]; device && strings.EqualFold(q.Get("include-key"), "yes") {
			s.keyExports++
		}
		s.mu.Unlock()
		writeError(w, http.StatusOK, 12, "Invalid export")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	body := s.csrs[name]
	for _, entry := range s.certificateEntries(s.candidate()) {
		if entry.name == name && entry.value("public-key") != "" {
			body = []byte(entry.value("public-key") + "\n")
		}
	}
	if len(body) == 0 {
		writeError(w, http.StatusOK, 7, "certificate not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) authorized(r *http.Request) (string, bool) {
	presented := []byte(r.Header.Get("X-PAN-KEY"))
	s.mu.Lock()
	defer s.mu.Unlock()
	for admin, key := range s.admins {
		if len(presented) > 0 && bytes.Equal(presented, key) {
			return admin, true
		}
	}
	return "", false
}

func (s *Server) injected() (int, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failStatus == 0 {
		return 0, nil, false
	}
	return s.failStatus, append([]byte(nil), s.failBody...), true
}

func (s *Server) injectedFor(category string) (int, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.partFailStatus == 0 || s.partFailCategory != category {
		return 0, nil, false
	}
	return s.partFailStatus, append([]byte(nil), s.partFailBody...), true
}

func escape(v string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(v))
	return b.String()
}

func writeResult(w http.ResponseWriter, result string) {
	writeEnvelope(w, http.StatusOK, `<response status="success"><result>`+result+`</result></response>`)
}

func writeError(w http.ResponseWriter, status, code int, message string) {
	writeEnvelope(w, status, `<response status="error" code="`+strconv.Itoa(code)+`"><msg><line>`+escape(message)+`</line></msg></response>`)
}

func writeEnvelope(w http.ResponseWriter, status int, doc string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, doc) // #nosec G705 -- XML for a program, in a stand-in for tests (CWE-79)
}

func drop(w http.ResponseWriter) {
	if hijacker, ok := w.(http.Hijacker); ok {
		if conn, _, err := hijacker.Hijack(); err == nil {
			_ = conn.Close()
			return
		}
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

// now is the firewall's own time.
func (s *Server) now() time.Time { return s.clock().Add(s.skew).In(s.zone) }

// Before calls hook before each request that carries a known key, with its
// parameters and without any lock, so that a test can act at that moment. When
// hook returns true the connection is dropped, as when the caller stops.
func (s *Server) Before(hook func(url.Values) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.before = hook
}

// Answer replaces the answer to the requests that match with body, as a broken
// proxy or changed firmware would; Answer(nil, nil) ends it.
func (s *Server) Answer(match func(url.Values) bool, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if match == nil {
		s.answers = nil
		return
	}
	s.answers = append(s.answers, cannedAnswer{match: match, body: body})
}

// OnKeyRead calls report when a configuration request gets the sealed private
// key of a certificate entry in its answer. A client never needs it.
func (s *Server) OnKeyRead(report func(xpath string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onKeyRead = report
}

// MarkKeyInHSM makes the named shared certificate one whose key lies in a
// hardware security module, and commits that.
func (s *Server) MarkKeyInHSM(name string) error {
	if err := s.Change(Administrator, "set", sharedPath+"/certificate/entry[@name='"+name+"']", "<private-key-on-hsm>yes</private-key-on-hsm>"); err != nil {
		return err
	}
	return s.Commit(Administrator)
}

// logChange records a change in the configuration log, whose path names the
// parts of the xpath.
func (s *Server) logChange(c change) {
	var path []string
	for _, part := range c.path[1:] {
		for _, v := range []string{part.tag, part.name, part.text} {
			if v != "" && v != "entry" {
				path = append(path, v)
			}
		}
	}
	s.configLog = append(s.configLog, configEntry{seq: len(s.configLog) + 1, admin: c.admin, cmd: c.action,
		path: strings.Join(path, " "), at: s.now()})
}
