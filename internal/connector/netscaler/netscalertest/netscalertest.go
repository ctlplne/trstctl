// SPDX-License-Identifier: BUSL-1.1

// Package netscalertest is a faithful in-process double of the Citrix ADC
// (NetScaler) NITRO REST API, for testing the netscaler connector without a real
// appliance. It models the session-token auth flow (login mints a token that
// later calls must present, logout invalidates it), the systemfile upload, and
// the sslcertkey rebind — recording the uploaded files and the certkey binding
// so a test can assert the renewed certificate landed and went live. No crypto/*
// (AN-3): file contents are base64 PEM, decoded as plain bytes. Keys the
// appliance generates itself (A122) are made through internal/crypto, held
// only here, and never written to a readable file.
package netscalertest

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// Binding is the cert/key file pair an SSL certkey points at.
type Binding struct {
	Cert string
	Key  string
}

// Server is a fake NetScaler NITRO endpoint.
type Server struct {
	srv  *httptest.Server
	user string
	pass string

	mu       sync.Mutex
	tokens   map[string]bool   // valid session tokens
	files    map[string][]byte // filename -> decoded content
	bindings map[string]Binding
	links    map[string]string // certkey -> the certkey it is linked to
	// hardware is where a certkey says its key is: fipskey and hsmkey.
	hardware map[string][2]string
	changes  []string            // requests that change something, as "METHOD path"
	vservers map[string][]string // certkey -> SSL vservers bound to it
	// deviceKeys are keys the appliance generated (A122): key file -> key.
	deviceKeys     map[string]*crypto.LockedSigner
	deviceKeyReads int
	logins         int
	logouts        int
	nextTok        int
}

// New starts a fake NetScaler that accepts the given NITRO credentials and has
// the named SSL certkeys, which an operator creates before the first deploy.
func New(user, pass string, certkeys ...string) *Server {
	s := &Server{
		user: user, pass: pass,
		tokens:   map[string]bool{},
		files:    map[string][]byte{},
		bindings: map[string]Binding{},
		vservers: map[string][]string{},

		links:      map[string]string{},
		hardware:   map[string][2]string{},
		deviceKeys: map[string]*crypto.LockedSigner{},
	}
	for _, name := range certkeys {
		s.bindings[name] = Binding{}
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// URL is the NSIP management base URL.
func (s *Server) URL() string { return s.srv.URL }

// Client returns an HTTP client for the fake appliance.
func (s *Server) Client() *http.Client { return s.srv.Client() }

// Close shuts the server down and destroys the keys the appliance generated.
func (s *Server) Close() {
	s.srv.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, key := range s.deviceKeys {
		key.Destroy()
		delete(s.deviceKeys, name)
	}
}

// DeviceKey reports whether the appliance generated a key into keyFile.
func (s *Server) DeviceKey(keyFile string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.deviceKeys[keyFile]
	return ok
}

// DeviceKeyReads counts reads of a key file the appliance generated. A client
// that keeps keys on the appliance never makes one.
func (s *Server) DeviceKeyReads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deviceKeyReads
}

// File returns the content uploaded under filename.
func (s *Server) File(name string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.files[name]
	return v, ok
}

// Binding returns the cert/key files an SSL certkey is bound to.
func (s *Server) Binding(certkey string) (Binding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.bindings[certkey]
	return b, ok && b.Cert != ""
}

// Chain returns the certkeys certkey is linked to, nearest first.
func (s *Server) Chain(certkey string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for name := s.links[certkey]; name != "" && len(out) < 10; name = s.links[name] {
		out = append(out, name)
	}
	return out
}

// AddIssuer installs an issuer certkey with its certificate file, as an
// administrator would.
func (s *Server) AddIssuer(certkey string, certPEM []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[certkey+".crt"] = append([]byte(nil), certPEM...)
	s.bindings[certkey] = Binding{Cert: certkey + ".crt"}
}

// Logins and Logouts report how many sessions were opened and closed.
func (s *Server) Logins() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.logins }
func (s *Server) Logouts() int { s.mu.Lock(); defer s.mu.Unlock(); return s.logouts }

// OpenSessions is the number of still-valid session tokens.
func (s *Server) OpenSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tokens)
}

// fileNameFromArgs pulls filename out of NITRO's args=filename:x,filelocation:y
// query form, which is not a normal query string.
func fileNameFromArgs(rawQuery string) string {
	q, err := url.PathUnescape(rawQuery)
	if err != nil {
		q = rawQuery
	}
	q = strings.TrimPrefix(q, "args=")
	for _, part := range strings.Split(q, ",") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(part), "filename:"); ok {
			return name
		}
	}
	return ""
}

// BindVServer binds an SSL virtual server to a certkey, the operator's
// one-time configuration a deploy then relies on.
func (s *Server) BindVServer(certkey, vserver string) {
	s.mu.Lock()
	s.vservers[certkey] = append(s.vservers[certkey], vserver)
	s.mu.Unlock()
}

// RemoveFile deletes an uploaded system file so a test can model the
// "predecessor is gone" case.
func (s *Server) RemoveFile(name string) {
	s.mu.Lock()
	delete(s.files, name)
	s.mu.Unlock()
}

// SeedCertkey puts files on a certkey as an operator does, with its key in the
// FIPS card (fipskey) or an external HSM (hsmkey) when one of them is named.
func (s *Server) SeedCertkey(certkey, cert, key, fipskey, hsmkey string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[cert], s.files[key] = []byte(cert), []byte(key)
	s.bindings[certkey] = Binding{Cert: cert, Key: key}
	s.hardware[certkey] = [2]string{fipskey, hsmkey}
}

// Changes lists the requests that change something, without sign-in and
// sign-out.
func (s *Server) Changes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.changes...)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if r.Method != http.MethodGet && !strings.HasSuffix(r.URL.Path, "/login") && !strings.HasSuffix(r.URL.Path, "/logout") {
		s.mu.Lock()
		s.changes = append(s.changes, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
	}
	switch {
	case r.URL.Path == "/nitro/v1/config/login" && r.Method == http.MethodPost:
		s.login(w, body)
	case r.URL.Path == "/nitro/v1/config/logout" && r.Method == http.MethodPost:
		s.requireSession(w, r, func() { s.logout(w, r) })
	case r.URL.Path == "/nitro/v1/config/systemfile" && r.Method == http.MethodPost:
		s.requireSession(w, r, func() { s.systemfile(w, body) })
	// D4: reading a system file. Rollback confirms the predecessor file is
	// present before re-pointing the certkey at it — a NITRO PUT naming a
	// missing file can be accepted and leave the certkey unusable, which takes
	// the listener down instead of restoring it.
	case r.URL.Path == "/nitro/v1/config/systemfile" && r.Method == http.MethodGet:
		name := fileNameFromArgs(r.URL.RawQuery)
		s.mu.Lock()
		content, exists := s.files[name]
		if _, device := s.deviceKeys[name]; device {
			s.deviceKeyReads++
		}
		s.mu.Unlock()
		if !exists {
			http.Error(w, `{"message":"file not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"errorcode": 0, "message": "Done", "systemfile": []map[string]string{{
			"filename": name, "filecontent": base64.StdEncoding.EncodeToString(content), "fileencoding": "BASE64",
		}}})
	// A122: the appliance generates a key into a file, then a CSR from it.
	case r.URL.Path == "/nitro/v1/config/sslecdsakey" && r.Method == http.MethodPost && r.URL.RawQuery == "action=create":
		s.requireSession(w, r, func() { s.createKey(w, body) })
	case r.URL.Path == "/nitro/v1/config/sslcertreq" && r.Method == http.MethodPost && r.URL.RawQuery == "action=create":
		s.requireSession(w, r, func() { s.createCertReq(w, body) })
	// A43: deleting a system file. NITRO refuses while a certkey references it.
	case r.URL.Path == "/nitro/v1/config/systemfile" && r.Method == http.MethodDelete:
		s.requireSession(w, r, func() {
			name := fileNameFromArgs(r.URL.RawQuery)
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, b := range s.bindings {
				if b.Cert == name || b.Key == name {
					s.fail(w, http.StatusConflict, 1540, "file is in use by an SSL certkey")
					return
				}
			}
			if _, exists := s.files[name]; !exists {
				s.fail(w, http.StatusNotFound, 258, "no such file")
				return
			}
			delete(s.files, name)
			if key, ok := s.deviceKeys[name]; ok {
				key.Destroy()
				delete(s.deviceKeys, name)
			}
			s.ok(w)
		})
	// E2: what a certkey resolves to and which SSL vservers use it, the
	// readback a relay asks after a deploy.
	case strings.HasPrefix(r.URL.Path, "/nitro/v1/config/sslcertkey/") && r.Method == http.MethodGet:
		s.requireSession(w, r, func() {
			name, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/nitro/v1/config/sslcertkey/"))
			s.listCertkeys(w, name)
		})
	case strings.HasPrefix(r.URL.Path, "/nitro/v1/config/sslcertkey_sslvserver_binding/") && r.Method == http.MethodGet:
		s.requireSession(w, r, func() {
			name, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/nitro/v1/config/sslcertkey_sslvserver_binding/"))
			s.mu.Lock()
			bound := append([]string(nil), s.vservers[name]...)
			s.mu.Unlock()
			out := map[string]any{"errorcode": 0, "message": "Done"}
			if len(bound) > 0 {
				rows := make([]map[string]string, 0, len(bound))
				for _, vs := range bound {
					rows = append(rows, map[string]string{"certkey": name, "servername": vs})
				}
				out["sslcertkey_sslvserver_binding"] = rows
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		})
	// Changing a certkey's files is the "change" operation; a PUT takes only
	// the expiry monitor settings.
	case r.URL.Path == "/nitro/v1/config/sslcertkey" && r.Method == http.MethodPost && r.URL.RawQuery == "action=update":
		s.requireSession(w, r, func() { s.sslcertkey(w, body) })
	case r.URL.Path == "/nitro/v1/config/sslcertkey" && r.Method == http.MethodPost && r.URL.RawQuery == "":
		s.requireSession(w, r, func() { s.addCertkey(w, body) })
	case r.URL.Path == "/nitro/v1/config/sslcertkey" && r.Method == http.MethodPost && r.URL.RawQuery == "action=link":
		s.requireSession(w, r, func() { s.link(w, body, true) })
	case r.URL.Path == "/nitro/v1/config/sslcertkey" && r.Method == http.MethodPost && r.URL.RawQuery == "action=unlink":
		s.requireSession(w, r, func() { s.link(w, body, false) })
	case r.URL.Path == "/nitro/v1/config/sslcertkey" && r.Method == http.MethodGet:
		s.requireSession(w, r, func() { s.listCertkeys(w, "") })
	case strings.HasPrefix(r.URL.Path, "/nitro/v1/config/sslcertkey/") && r.Method == http.MethodDelete:
		s.requireSession(w, r, func() { s.deleteCertkey(w, strings.TrimPrefix(r.URL.Path, "/nitro/v1/config/sslcertkey/")) })
	case r.URL.Path == "/nitro/v1/config/sslcertkey" && r.Method == http.MethodPut:
		s.requireSession(w, r, func() { s.fail(w, http.StatusBadRequest, 1092, "invalid argument for update") })
	default:
		s.fail(w, http.StatusNotFound, 258, "no such resource")
	}
}

func (s *Server) login(w http.ResponseWriter, body []byte) {
	var in struct {
		Login struct{ Username, Password string } `json:"login"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in.Login.Username != s.user || in.Login.Password != s.pass {
		s.fail(w, http.StatusUnauthorized, 354, "Invalid username or password")
		return
	}
	s.mu.Lock()
	s.nextTok++
	s.logins++
	tok := fmt.Sprintf("NSSESSION-%d", s.nextTok)
	s.tokens[tok] = true
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"errorcode": 0, "message": "Done", "sessionid": tok})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("NITRO_AUTH_TOKEN"); err == nil {
		s.mu.Lock()
		delete(s.tokens, c.Value)
		s.logouts++
		s.mu.Unlock()
	}
	s.ok(w)
}

func (s *Server) systemfile(w http.ResponseWriter, body []byte) {
	var in struct {
		Systemfile struct {
			Filename     string `json:"filename"`
			Filecontent  string `json:"filecontent"`
			Fileencoding string `json:"fileencoding"`
		} `json:"systemfile"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in.Systemfile.Filename == "" {
		s.fail(w, http.StatusBadRequest, 1096, "filename is required")
		return
	}
	content, err := base64.StdEncoding.DecodeString(in.Systemfile.Filecontent)
	if err != nil {
		s.fail(w, http.StatusBadRequest, 1096, "filecontent must be base64")
		return
	}
	s.mu.Lock()
	if _, exists := s.files[in.Systemfile.Filename]; exists {
		s.mu.Unlock()
		s.fail(w, http.StatusConflict, 273, "resource already exists")
		return
	}
	s.files[in.Systemfile.Filename] = content
	s.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"errorcode": 0, "message": "Done"})
}

func (s *Server) sslcertkey(w http.ResponseWriter, body []byte) {
	var in struct {
		Sslcertkey struct {
			Certkey string `json:"certkey"`
			Cert    string `json:"cert"`
			Key     string `json:"key"`
		} `json:"sslcertkey"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in.Sslcertkey.Certkey == "" || in.Sslcertkey.Cert == "" {
		s.fail(w, http.StatusBadRequest, 1096, "certkey and cert are required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.bindings[in.Sslcertkey.Certkey]; !exists {
		s.fail(w, http.StatusNotFound, 258, "no such resource")
		return
	}
	if key, device := s.deviceKeys[in.Sslcertkey.Key]; device {
		// The appliance refuses a certificate whose public key is not the
		// key file's.
		info, err := certinfo.Inspect(s.files[in.Sslcertkey.Cert])
		if err != nil || info.SPKISHA256 != crypto.SHA256Hex(key.Public().DER) {
			s.fail(w, http.StatusBadRequest, 1814, "certificate does not match the private key")
			return
		}
	}
	s.bindings[in.Sslcertkey.Certkey] = Binding{Cert: in.Sslcertkey.Cert, Key: in.Sslcertkey.Key}
	s.ok(w)
}

func (s *Server) createKey(w http.ResponseWriter, body []byte) {
	var in struct {
		Sslecdsakey struct {
			Keyfile string `json:"keyfile"`
			Curve   string `json:"curve"`
		} `json:"sslecdsakey"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in.Sslecdsakey.Keyfile == "" || in.Sslecdsakey.Curve != "P_256" {
		s.fail(w, http.StatusBadRequest, 1096, "keyfile and curve P_256 are required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.files[in.Sslecdsakey.Keyfile]; exists {
		s.fail(w, http.StatusConflict, 1642, "file already exists")
		return
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, 1, "key generation failed")
		return
	}
	s.deviceKeys[in.Sslecdsakey.Keyfile] = key
	// The file exists on the appliance; this double never hands out its bytes.
	s.files[in.Sslecdsakey.Keyfile] = []byte("appliance-held ECDSA P-256 key")
	s.ok(w)
}

func (s *Server) createCertReq(w http.ResponseWriter, body []byte) {
	var in struct {
		Sslcertreq struct {
			Reqfile          string `json:"reqfile"`
			Keyfile          string `json:"keyfile"`
			Countryname      string `json:"countryname"`
			Statename        string `json:"statename"`
			Organizationname string `json:"organizationname"`
			Commonname       string `json:"commonname"`
			Subjectaltname   string `json:"subjectaltname"`
		} `json:"sslcertreq"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in.Sslcertreq.Reqfile == "" || in.Sslcertreq.Keyfile == "" ||
		len(in.Sslcertreq.Countryname) != 2 || in.Sslcertreq.Statename == "" || in.Sslcertreq.Organizationname == "" {
		s.fail(w, http.StatusBadRequest, 1096, "reqfile, keyfile, countryname, statename and organizationname are required")
		return
	}
	tmpl := crypto.CertificateRequestTemplate{CommonName: in.Sslcertreq.Commonname}
	for _, name := range strings.Fields(in.Sslcertreq.Subjectaltname) {
		switch {
		case strings.HasPrefix(name, "DNS:"):
			tmpl.DNSNames = append(tmpl.DNSNames, strings.TrimPrefix(name, "DNS:"))
		case strings.HasPrefix(name, "IP:"):
			ip := net.ParseIP(strings.TrimPrefix(name, "IP:"))
			if ip == nil {
				s.fail(w, http.StatusBadRequest, 1096, "subjectaltname IP is invalid")
				return
			}
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		default:
			s.fail(w, http.StatusBadRequest, 1096, "subjectaltname entries are DNS: or IP:")
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.deviceKeys[in.Sslcertreq.Keyfile]
	if !ok {
		s.fail(w, http.StatusBadRequest, 1540, "key file not found")
		return
	}
	csrDER, err := crypto.CreateCertificateRequest(tmpl, key)
	if err != nil {
		s.fail(w, http.StatusBadRequest, 1096, "CSR could not be created")
		return
	}
	s.files[in.Sslcertreq.Reqfile] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	s.ok(w)
}

// requireSession runs next only if the request carries a valid session token.
func (s *Server) requireSession(w http.ResponseWriter, r *http.Request, next func()) {
	c, err := r.Cookie("NITRO_AUTH_TOKEN")
	if err != nil {
		s.fail(w, http.StatusUnauthorized, 444, "session required")
		return
	}
	s.mu.Lock()
	ok := s.tokens[c.Value]
	s.mu.Unlock()
	if !ok {
		s.fail(w, http.StatusUnauthorized, 444, "invalid or expired session")
		return
	}
	next()
}

func (s *Server) ok(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"errorcode": 0, "message": "Done"})
}

func (s *Server) fail(w http.ResponseWriter, status, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errorcode": code, "message": msg, "severity": "ERROR"})
}

// addCertkey adds a certkey for a certificate file, once per certificate.
func (s *Server) addCertkey(w http.ResponseWriter, body []byte) {
	var in struct {
		Sslcertkey struct {
			Certkey string `json:"certkey"`
			Cert    string `json:"cert"`
		} `json:"sslcertkey"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in.Sslcertkey.Certkey == "" || len(in.Sslcertkey.Certkey) > 31 {
		s.fail(w, http.StatusBadRequest, 1096, "certkey and cert are required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := certinfo.Inspect(s.files[in.Sslcertkey.Cert])
	if err != nil {
		s.fail(w, http.StatusBadRequest, 1540, "certificate file not found")
		return
	}
	for name, b := range s.bindings {
		other, err := certinfo.Inspect(s.files[b.Cert])
		if name == in.Sslcertkey.Certkey || (err == nil && other.SHA256Fingerprint == info.SHA256Fingerprint) {
			s.fail(w, http.StatusConflict, 273, "resource already exists")
			return
		}
	}
	s.bindings[in.Sslcertkey.Certkey] = Binding{Cert: in.Sslcertkey.Cert}
	s.ok(w)
}

// link joins a certkey to the certkey of its issuer, or takes the link away.
func (s *Server) link(w http.ResponseWriter, body []byte, join bool) {
	var in struct {
		Sslcertkey struct {
			Certkey string `json:"certkey"`
			Link    string `json:"linkcertkeyname"`
		} `json:"sslcertkey"`
	}
	_ = json.Unmarshal(body, &in)
	s.mu.Lock()
	defer s.mu.Unlock()
	from, exists := s.bindings[in.Sslcertkey.Certkey]
	if !exists {
		s.fail(w, http.StatusNotFound, 258, "no such resource")
		return
	}
	if !join {
		if s.links[in.Sslcertkey.Certkey] == "" {
			s.fail(w, http.StatusBadRequest, 1800, "the certkey is not linked")
			return
		}
		delete(s.links, in.Sslcertkey.Certkey)
		s.ok(w)
		return
	}
	to, exists := s.bindings[in.Sslcertkey.Link]
	if !exists || s.links[in.Sslcertkey.Certkey] != "" {
		s.fail(w, http.StatusBadRequest, 1800, "no such issuer, or the certkey is linked already")
		return
	}
	leaf, leafErr := certinfo.Inspect(s.files[from.Cert])
	issuer, issuerErr := certinfo.Inspect(s.files[to.Cert])
	if leafErr == nil && issuerErr == nil && leaf.Issuer != issuer.Subject {
		s.fail(w, http.StatusBadRequest, 1800, "the certificate was not issued by that certificate")
		return
	}
	s.links[in.Sslcertkey.Certkey] = in.Sslcertkey.Link
	s.ok(w)
}

func (s *Server) listCertkeys(w http.ResponseWriter, only string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]string
	for name, b := range s.bindings {
		// A certkey with no files yet is shown when it is asked for, and is not
		// in the list.
		if (only != "" && name != only) || (only == "" && b.Cert == "") {
			continue
		}
		entry := map[string]string{"certkey": name, "cert": b.Cert, "key": b.Key, "linkcertkeyname": s.links[name]}
		// The NITRO sslcertkey resource returns fipskey and hsmkey.
		if held := s.hardware[name]; held[0] != "" {
			entry["fipskey"] = held[0]
		} else if held[1] != "" {
			entry["hsmkey"] = held[1]
		}
		if info, err := certinfo.Inspect(s.files[b.Cert]); err == nil {
			entry["serial"] = strings.ToUpper(info.SerialNumber)
		}
		out = append(out, entry)
	}
	if only != "" && len(out) == 0 {
		s.fail(w, http.StatusNotFound, 258, "no such resource")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"errorcode": 0, "message": "Done", "sslcertkey": out})
}

func (s *Server) deleteCertkey(w http.ResponseWriter, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, to := range s.links {
		if to == name {
			s.fail(w, http.StatusConflict, 1540, "the certkey is linked")
			return
		}
	}
	if _, exists := s.bindings[name]; !exists {
		s.fail(w, http.StatusNotFound, 258, "no such resource")
		return
	}
	delete(s.bindings, name)
	delete(s.links, name)
	s.ok(w)
}
