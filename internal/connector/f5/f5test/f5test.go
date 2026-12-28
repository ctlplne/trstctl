// SPDX-License-Identifier: BUSL-1.1

// Package f5test is a faithful in-process double of the F5 BIG-IP iControl REST
// API, for testing the f5 connector without a real appliance. It is an
// httptest.Server that accepts the upload, crypto-install, and Client SSL
// profile calls the connector makes, requires authentication, and records the
// resulting state so a test can assert the certificate was installed and bound.
package f5test

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// Chain is the cert/key pair a Client SSL profile references.
type Chain struct {
	Name  string
	Cert  string
	Key   string
	Chain string
}

// Server is a fake BIG-IP iControl REST endpoint.
type Server struct {
	srv  *httptest.Server
	user string
	pass string

	mu       sync.Mutex
	uploads  map[string][]byte // filename -> the bytes last sent for an install
	download map[string][]byte // what the download folder holds now
	denyRm   bool
	certs    map[string]bool       // installed crypto cert names
	keys     map[string]*keyObject // installed crypto key names
	profiles map[string][]Chain    // client-ssl profile -> its cert-key-chain
	calls    int
	changes  []string // every request that is not a read: method and path
	keyRead  int      // the status that answers a read of a key object, 0 for normal
	failNext string   // "METHOD path-prefix" of a request that is dropped once
	// A122: keys the BIG-IP generated itself (key object -> key) and the CSRs
	// it made with them (CSR object -> PEM). Only the CSR is ever readable.
	deviceKeys map[string]*crypto.LockedSigner
	csrs       map[string]csrObject
	// files are the device's own files by path: a CSR's text, and what was
	// moved out to be downloaded.
	files map[string][]byte
	// hsm is what keys in an HSM and device pairs need (hsm.go).
	hsm      hsmState
	monitors map[string]string // HTTPS monitor -> key object
}

// keyObject is one private key object. securityType is the word F5 documents
// (normal, password, fips, nethsm); empty leaves the field out of an answer.
type keyObject struct {
	securityType string
	partition    string // the partition of a network HSM
	keyType      string
	curve        string
	size         int
	keyID        string
}

type csrObject struct{ commonName, key string }

func softwareKey() *keyObject {
	return &keyObject{securityType: "normal", keyType: "rsa-private", size: 2048}
}

// New starts a fake BIG-IP with the specified existing, unbound profiles.
// A request for any other unconfigured profile returns 404.
func New(user, pass string, profiles ...string) *Server {
	s := &Server{
		user: user, pass: pass,
		uploads:  map[string][]byte{},
		download: map[string][]byte{},
		certs:    map[string]bool{},
		keys:     map[string]*keyObject{},
		profiles: map[string][]Chain{},

		deviceKeys: map[string]*crypto.LockedSigner{},
		csrs:       map[string]csrObject{},
		files:      map[string][]byte{},
	}
	for _, name := range profiles {
		s.profiles[name] = nil
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// URL is the management base URL of the fake appliance.
func (s *Server) URL() string { return s.srv.URL }

// Client returns an HTTP client trusting the fake appliance's TLS (it is plain
// HTTP here, so the default client also works; this mirrors real usage).
func (s *Server) Client() *http.Client { return s.srv.Client() }

// Close shuts the server down.
func (s *Server) Close() {
	s.srv.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, key := range s.deviceKeys {
		key.Destroy()
		delete(s.deviceKeys, name)
	}
}

// CSR reports whether the BIG-IP holds a CSR object of that name (ISE-O1).
func (s *Server) CSR(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.csrs[name]
	return ok
}

// DeviceKey reports whether the BIG-IP generated the key object name itself.
func (s *Server) DeviceKey(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.deviceKeys[name]
	return ok
}

// Uploaded returns the bytes uploaded under filename.
func (s *Server) Uploaded(filename string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.uploads[filename]
	return v, ok
}

// Left returns the files still in the download folder and what they hold.
func (s *Server) Left() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]byte{}
	for name, data := range s.download {
		out[name] = append([]byte(nil), data...)
	}
	return out
}

// DenyRemove makes the account one that may not run commands.
func (s *Server) DenyRemove() {
	s.mu.Lock()
	s.denyRm = true
	s.mu.Unlock()
}

// Profile returns the first chain bound to a Client SSL profile.
func (s *Server) Profile(name string) (Chain, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	chains := s.profiles[name]
	if len(chains) == 0 {
		return Chain{}, false
	}
	return chains[0], chains[0].Cert != ""
}

// Chains returns every chain of a Client SSL profile.
func (s *Server) Chains(name string) []Chain {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Chain(nil), s.profiles[name]...)
}

// BindProfile sets what a Client SSL profile is bound to, without a deploy.
//
// It exists so a test can construct the state that matters for E2: an object
// installed on the device while the profile the VIP uses still points at the
// predecessor. Reaching that state through the deploy path would require
// simulating the misconfiguration that causes it, which is a property of the
// operator's BIG-IP rather than of this connector. The key it names is a
// software key.
func (s *Server) BindProfile(profile, cert string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles[profile] = []Chain{{Name: cert, Cert: cert, Key: cert}}
	s.keys[cert] = softwareKey()
}

// SeedSlot adds a chain to a profile with a key that was made outside trstctl,
// as an operator does on the device. securityType is the documented word of
// that key object ("" for an answer without the field); partition names the
// partition of a network HSM.
func (s *Server) SeedSlot(profile, slot, cert, key, securityType, partition string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles[profile] = append(s.profiles[profile], Chain{Name: slot, Cert: cert, Key: key})
	s.certs[cert] = true
	object := &keyObject{securityType: securityType, partition: partition, keyType: "rsa-private", size: 2048}
	switch {
	case securityType == "fips" && s.hsm.card != nil:
		object.keyID = s.newKeyID()
		s.hsm.card[object.keyID] = key
	case securityType == "nethsm" && s.hsm.net != nil:
		object.keyID = s.newKeyID()
		s.hsm.net.keys[object.keyID] = hsmKey{label: strings.TrimSuffix(key, ".key"), partition: partition}
	}
	s.keys[key] = object
}

// SetKeyStorage changes where a key object says its key is held.
func (s *Server) SetKeyStorage(key, securityType, partition string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[key] = &keyObject{securityType: securityType, partition: partition}
}

// ForgetKey removes a key object while a profile still names it.
func (s *Server) ForgetKey(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, key)
}

// RefuseKeyReads answers every read of a key object with status, as for an
// account that may not read them (401 or 403). Zero answers again.
func (s *Server) RefuseKeyReads(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyRead = status
}

// FailNext answers the next request of that method and path prefix with a
// server error and does nothing, as a device does that is interrupted.
func (s *Server) FailNext(method, prefix string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failNext = method + " " + prefix
}

// Changes lists the requests made that are not reads, as "METHOD path".
func (s *Server) Changes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.changes...)
}

// RemoveCert deletes an installed crypto cert object, so a test can model the
// case that matters most: the predecessor is gone and a rollback must refuse
// rather than report success.
func (s *Server) RemoveCert(name string) {
	s.mu.Lock()
	delete(s.certs, name)
	s.mu.Unlock()
}

// InstalledCert reports whether a crypto cert object of that name exists.
func (s *Server) InstalledCert(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.certs[name]
}

// InstalledKey reports whether a crypto key object of that name exists.
func (s *Server) InstalledKey(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys[name] != nil
}

// Calls is the number of authenticated REST calls served.
func (s *Server) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	user, pass, ok := r.BasicAuth()
	if !ok || user != s.user || pass != s.pass {
		http.Error(w, `{"message":"authentication required"}`, http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(r.Body)

	s.mu.Lock()
	s.calls++
	if r.Method != http.MethodGet {
		s.changes = append(s.changes, r.Method+" "+r.URL.Path)
	}
	before := s.hsm.onRequest
	dropped := s.failNext != "" && strings.HasPrefix(r.Method+" "+r.URL.Path, s.failNext)
	if dropped {
		s.failNext = ""
	}
	s.mu.Unlock()
	if before != nil {
		before(r.Method, r.URL.Path, string(body))
	}
	if dropped {
		http.Error(w, `{"message":"interrupted"}`, http.StatusServiceUnavailable)
		return
	}

	s.mu.Lock()
	handled := s.hsmRoute(w, r, body)
	s.mu.Unlock()
	if handled {
		return
	}

	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/mgmt/shared/file-transfer/uploads/"):
		name := strings.TrimPrefix(r.URL.Path, "/mgmt/shared/file-transfer/uploads/")
		// The upload worker takes octet streams with the byte range of the
		// piece as start-end/size; this double takes a whole file in one.
		if r.Header.Get("Content-Type") != "application/octet-stream" || len(body) == 0 ||
			r.Header.Get("Content-Range") != fmt.Sprintf("0-%d/%d", len(body)-1, len(body)) {
			http.Error(w, `{"message":"Content-Range and an octet stream are required"}`, http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		// A one-byte overwrite is a removal, not a file to install.
		if len(body) > 1 {
			s.uploads[name] = body
		}
		s.download[name] = body
		s.mu.Unlock()
		s.ok(w, map[string]any{"remainingByteCount": 0})

	case r.Method == http.MethodPost && r.URL.Path == "/mgmt/tm/sys/crypto/cert":
		var cmd struct{ Name string }
		_ = json.Unmarshal(body, &cmd)
		s.mu.Lock()
		if _, ok := s.download[cmd.Name]; !ok {
			s.mu.Unlock()
			http.Error(w, `{"message":"no such local file"}`, http.StatusBadRequest)
			return
		}
		s.certs[cmd.Name] = true
		s.changed()
		s.mu.Unlock()
		s.ok(w, map[string]any{"name": cmd.Name})

	case r.Method == http.MethodPost && r.URL.Path == "/mgmt/tm/sys/crypto/key":
		var cmd struct {
			Name                   string              `json:"name"`
			KeyType                string              `json:"keyType"`
			CurveName              string              `json:"curveName"`
			CommonName             string              `json:"commonName"`
			SubjectAlternativeName string              `json:"subjectAlternativeName"`
			Options                []map[string]string `json:"options"`
			SecurityType           string              `json:"securityType"`
			KeySize                string              `json:"keySize"`
		}
		_ = json.Unmarshal(body, &cmd)
		// The documented key create names no CSR; a CSR is made with
		// sys/crypto/csr from an existing key.
		if len(cmd.Options) != 0 {
			http.Error(w, `{"message":"unknown property options"}`, http.StatusBadRequest)
			return
		}
		if cmd.SecurityType != "" {
			s.mu.Lock()
			defer s.mu.Unlock()
			status, why := s.createKey(cmd.Name, cmd.SecurityType, cmd.KeyType, cmd.KeySize, cmd.CurveName, "")
			switch {
			case status != http.StatusOK:
				http.Error(w, fmt.Sprintf(`{"message":%q}`, why), status)
			case s.hsm.loseAnswer:
				s.hsm.loseAnswer = false
				http.Error(w, `{"message":"timeout"}`, http.StatusGatewayTimeout)
			default:
				s.ok(w, map[string]any{"name": cmd.Name})
			}
			return
		}
		if cmd.KeyType != "" {
			s.generateKey(w, cmd.Name, cmd.KeyType, cmd.CurveName)
			return
		}
		s.mu.Lock()
		if _, ok := s.download[cmd.Name]; !ok {
			s.mu.Unlock()
			http.Error(w, `{"message":"no such local file"}`, http.StatusBadRequest)
			return
		}
		s.keys[cmd.Name] = softwareKey()
		s.mu.Unlock()
		s.ok(w, map[string]any{"name": cmd.Name})

	case r.Method == http.MethodPost && r.URL.Path == "/mgmt/tm/util/unix-rm":
		var cmd struct {
			Command string `json:"command"`
			Args    string `json:"utilCmdArgs"`
		}
		_ = json.Unmarshal(body, &cmd)
		name, inFolder := strings.CutPrefix(cmd.Args, "/var/config/rest/downloads/")
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case s.denyRm:
			http.Error(w, `{"message":"user is not authorized"}`, http.StatusUnauthorized)
		case cmd.Command == "run" && s.files[cmd.Args] != nil:
			delete(s.files, cmd.Args)
			s.ok(w, map[string]any{})
		case cmd.Command != "run" || !inFolder || s.download[name] == nil:
			s.ok(w, map[string]any{"commandResult": "rm: cannot remove: No such file or directory"})
		default:
			delete(s.download, name)
			s.ok(w, map[string]any{})
		}

	case r.Method == http.MethodPost && r.URL.Path == "/mgmt/tm/util/unix-mv":
		var cmd struct {
			Command string `json:"command"`
			Args    string `json:"utilCmdArgs"`
		}
		_ = json.Unmarshal(body, &cmd)
		from, to, _ := strings.Cut(cmd.Args, " ")
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case s.denyRm:
			http.Error(w, `{"message":"user is not authorized"}`, http.StatusUnauthorized)
		case cmd.Command != "run" || s.files[from] == nil:
			s.ok(w, map[string]any{"commandResult": "mv: cannot stat: No such file or directory"})
		default:
			s.files[to] = s.files[from]
			delete(s.files, from)
			s.ok(w, map[string]any{})
		}

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/shared/file-transfer/bulk/"):
		name := strings.TrimPrefix(r.URL.Path, "/mgmt/shared/file-transfer/bulk/")
		s.mu.Lock()
		data := s.files[bulkDir+name]
		s.mu.Unlock()
		var start, end, size int
		if data == nil {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		if _, err := fmt.Sscanf(r.Header.Get("Content-Range"), "%d-%d/%d", &start, &end, &size); err != nil || start < 0 || start >= len(data) || end < start {
			http.Error(w, `{"message":"Content-Range is required"}`, http.StatusBadRequest)
			return
		}
		end = min(end, len(data)-1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Range", fmt.Sprintf("%d-%d/%d", start, end, len(data)))
		_, _ = w.Write(data[start : end+1])

	// A CSR object. Its answer names the request, not its text: the text is a
	// file, which F5's own tools move out and download.
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/csr/"):
		name := strings.TrimPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/csr/")
		s.mu.Lock()
		csr, exists := s.csrs[name]
		s.mu.Unlock()
		if !exists {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		s.ok(w, map[string]any{"name": name, "commonName": csr.commonName, "key": csr.key})

	case r.Method == http.MethodPost && strings.TrimSuffix(r.URL.Path, "/") == "/mgmt/tm/sys/crypto/csr":
		s.createCSR(w, body)

	// A key object, in either collection F5 documents it in.
	case r.Method == http.MethodGet && (strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/file/ssl-key/") || strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/key/")):
		name := objectName(strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/mgmt/tm/sys/file/ssl-key/"), "/mgmt/tm/sys/crypto/key/"))
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.keyRead != 0 {
			http.Error(w, `{"message":"user is not authorized"}`, s.keyRead)
			return
		}
		key := s.keys[name]
		if key == nil {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		answer := map[string]any{"name": name}
		if key.securityType != "" {
			answer["securityType"] = key.securityType
		}
		if key.keyType != "" {
			answer["keyType"] = key.keyType
			answer["keySize"] = key.size
		}
		if key.curve != "" {
			answer["curveName"] = key.curve
		}
		// nethsm-partition-name and key-id are what tmsh lists; no F5 page
		// names them in a REST answer, so they are extra here.
		if key.partition != "" {
			answer["nethsmPartitionName"] = key.partition
		}
		s.ok(w, answer)

	// D4: reading a crypto object. Rollback checks the predecessor is present
	// before re-binding to it, and a double that answered 200 to everything
	// would let the "predecessor is gone" test pass for the wrong reason.
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/cert/"):
		name := strings.TrimPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/cert/")
		s.mu.Lock()
		exists := s.certs[name]
		s.mu.Unlock()
		if !exists {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		s.ok(w, map[string]any{"name": name})

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/tm/ltm/profile/client-ssl/"):
		// E2: what the profile is ACTUALLY bound to, which is the question a
		// deploy's own return value cannot answer. A BIG-IP will happily hold a
		// freshly installed crypto object while the virtual server keeps
		// presenting the previous one.
		profile := strings.TrimPrefix(r.URL.Path, "/mgmt/tm/ltm/profile/client-ssl/")
		s.mu.Lock()
		chains, exists := s.profiles[profile]
		chains = append([]Chain(nil), chains...)
		s.mu.Unlock()
		if !exists {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		entries := []map[string]string{}
		for _, chain := range chains {
			entries = append(entries, map[string]string{"name": chain.Name, "cert": chain.Cert, "key": chain.Key, "chain": chain.Chain})
		}
		s.ok(w, map[string]any{"name": profile, "certKeyChain": entries})

	// A43: deleting an installed crypto object by name. A BIG-IP refuses to
	// delete an object a profile still references; the double does the same so
	// a takedown that would pull the rug from under a virtual server is refused
	// rather than modeled as success.
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/csr/"):
		// ISE-O1: a CSR object the BIG-IP generated with a key.
		name := strings.TrimPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/csr/")
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.csrs[name]; !ok {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		delete(s.csrs, name)
		delete(s.files, csrDir+name)
		s.changed()
		s.ok(w, map[string]any{"name": name})

	case r.Method == http.MethodDelete && (strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/cert/") || strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/key/")):
		isKey := strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/key/")
		name := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/cert/"), "/mgmt/tm/sys/crypto/key/")
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, chains := range s.profiles {
			for _, chain := range chains {
				if (!isKey && (chain.Cert == name || chain.Chain == name)) || (isKey && chain.Key == name) {
					http.Error(w, `{"message":"object is in use by a profile"}`, http.StatusConflict)
					return
				}
			}
		}
		if (isKey && s.keys[name] == nil) || (!isKey && !s.certs[name]) {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		if isKey {
			if key, ok := s.deviceKeys[name]; ok {
				if s.hsm.peer == nil {
					key.Destroy()
				}
				delete(s.deviceKeys, name)
			}
			s.deleteKey(name)
		} else {
			delete(s.certs, name)
			s.changed()
		}
		delete(s.uploads, name)
		s.ok(w, map[string]any{"name": name})

	case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/mgmt/tm/ltm/profile/client-ssl/"):
		profile := strings.TrimPrefix(r.URL.Path, "/mgmt/tm/ltm/profile/client-ssl/")
		var patch struct {
			CertKeyChain []struct {
				Name  string `json:"name"`
				Cert  string `json:"cert"`
				Key   string `json:"key"`
				Chain string `json:"chain"`
			} `json:"certKeyChain"`
		}
		if err := json.Unmarshal(body, &patch); err != nil || len(patch.CertKeyChain) == 0 {
			http.Error(w, `{"message":"malformed certKeyChain"}`, http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, exists := s.profiles[profile]; !exists {
			http.Error(w, "missing Client SSL profile", http.StatusNotFound)
			return
		}
		var chains []Chain
		for _, entry := range patch.CertKeyChain {
			chain := Chain{Name: entry.Name, Cert: entry.Cert, Key: entry.Key, Chain: entry.Chain}
			if chain.Chain != "" && chain.Chain != "none" && !s.certs[chain.Chain] {
				http.Error(w, `{"message":"the chain certificate object does not exist"}`, http.StatusBadRequest)
				return
			}
			if key, device := s.deviceKeys[chain.Key]; device {
				// The BIG-IP refuses a chain whose certificate is not the key's.
				info, err := certinfo.Inspect(s.uploads[chain.Cert])
				if err != nil || info.SPKISHA256 != crypto.SHA256Hex(key.Public().DER) {
					http.Error(w, `{"message":"certificate and key do not match"}`, http.StatusBadRequest)
					return
				}
			}
			chains = append(chains, chain)
		}
		s.profiles[profile] = chains
		s.changed()
		s.ok(w, map[string]any{"name": profile})

	default:
		http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
	}
}

// generateKey creates a key object the BIG-IP holds (A122). An existing key
// object is a conflict, as on the device.
func (s *Server) generateKey(w http.ResponseWriter, keyName, keyType, curve string) {
	if keyName == "" || keyType != "ec-private" || curve != "prime256v1" {
		http.Error(w, `{"message":"an ec-private prime256v1 key name is required"}`, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys[keyName] != nil {
		http.Error(w, `{"message":"key already exists"}`, http.StatusConflict)
		return
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		http.Error(w, `{"message":"key generation failed"}`, http.StatusInternalServerError)
		return
	}
	s.keys[keyName] = softwareKey()
	s.deviceKeys[keyName] = key
	s.ok(w, map[string]any{"name": keyName})
}

// createCSR makes a CSR object and its file for an existing key.
func (s *Server) createCSR(w http.ResponseWriter, body []byte) {
	var cmd struct {
		Name                   string `json:"name"`
		CommonName             string `json:"commonName"`
		Key                    string `json:"key"`
		SubjectAlternativeName string `json:"subjectAlternativeName"`
	}
	if json.Unmarshal(body, &cmd) != nil || cmd.Name == "" || cmd.CommonName == "" || cmd.Key == "" {
		http.Error(w, `{"message":"name, commonName and key are required"}`, http.StatusBadRequest)
		return
	}
	tmpl := crypto.CertificateRequestTemplate{CommonName: cmd.CommonName}
	for _, entry := range strings.Split(cmd.SubjectAlternativeName, ",") {
		entry = strings.TrimSpace(entry)
		switch {
		case entry == "":
		case strings.HasPrefix(entry, "DNS:"):
			tmpl.DNSNames = append(tmpl.DNSNames, strings.TrimPrefix(entry, "DNS:"))
		case strings.HasPrefix(entry, "IP Address:"):
			ip := net.ParseIP(strings.TrimPrefix(entry, "IP Address:"))
			if ip == nil {
				http.Error(w, `{"message":"invalid IP address"}`, http.StatusBadRequest)
				return
			}
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		default:
			http.Error(w, `{"message":"unsupported subject alternative name"}`, http.StatusBadRequest)
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.deviceKeys[cmd.Key]
	if key == nil {
		http.Error(w, `{"message":"no such key"}`, http.StatusBadRequest)
		return
	}
	if _, exists := s.csrs[cmd.Name]; exists {
		http.Error(w, `{"message":"already exists"}`, http.StatusConflict)
		return
	}
	csrDER, err := crypto.CreateCertificateRequest(tmpl, key)
	if err != nil {
		http.Error(w, `{"message":"CSR could not be created"}`, http.StatusBadRequest)
		return
	}
	s.csrs[cmd.Name] = csrObject{commonName: cmd.CommonName, key: cmd.Key}
	s.files[csrDir+cmd.Name] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	s.changed()
	s.ok(w, map[string]any{"name": cmd.Name})
}

// csrDir and bulkDir are where F5's own tool finds a CSR's file and puts it to
// be downloaded.
const (
	csrDir  = "/config/ssl/ssl.csr/"
	bulkDir = "/var/config/rest/bulk/"
)

// objectName reads the ~partition~name form of a resource URL; an object in
// Common is kept by its plain name.
func objectName(resource string) string {
	name := strings.ReplaceAll(resource, "~", "/")
	return strings.TrimPrefix(name, "/Common/")
}

func (s *Server) ok(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(body)
}
