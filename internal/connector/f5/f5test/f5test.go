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
	certs    map[string]bool  // installed crypto cert names
	keys     map[string]bool  // installed crypto key names
	profiles map[string]Chain // client-ssl profile -> bound chain
	calls    int
	// A122: keys the BIG-IP generated itself (key object -> key) and the CSRs
	// it made with them (CSR object -> PEM). Only the CSR is ever readable.
	deviceKeys map[string]*crypto.LockedSigner
	csrs       map[string][]byte
}

// New starts a fake BIG-IP with the specified existing, unbound profiles.
// A request for any other unconfigured profile returns 404.
func New(user, pass string, profiles ...string) *Server {
	s := &Server{
		user: user, pass: pass,
		uploads:  map[string][]byte{},
		download: map[string][]byte{},
		certs:    map[string]bool{},
		keys:     map[string]bool{},
		profiles: map[string]Chain{},

		deviceKeys: map[string]*crypto.LockedSigner{},
		csrs:       map[string][]byte{},
	}
	for _, name := range profiles {
		s.profiles[name] = Chain{}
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

// Profile returns the chain bound to a Client SSL profile.
func (s *Server) Profile(name string) (Chain, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.profiles[name]
	return c, ok && c.Cert != ""
}

// BindProfile sets what a Client SSL profile is bound to, without a deploy.
//
// It exists so a test can construct the state that matters for E2: an object
// installed on the device while the profile the VIP uses still points at the
// predecessor. Reaching that state through the deploy path would require
// simulating the misconfiguration that causes it, which is a property of the
// operator's BIG-IP rather than of this connector.
func (s *Server) BindProfile(profile, cert string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles[profile] = Chain{Name: cert, Cert: cert, Key: cert}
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
	return s.keys[name]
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
	s.mu.Unlock()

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
		}
		_ = json.Unmarshal(body, &cmd)
		csrName := ""
		for _, option := range cmd.Options {
			if v, ok := option["gen-csr"]; ok {
				csrName = v
			}
		}
		if csrName != "" {
			s.generateKey(w, cmd.Name, csrName, cmd.KeyType, cmd.CurveName, cmd.CommonName, cmd.SubjectAlternativeName)
			return
		}
		s.mu.Lock()
		if _, ok := s.download[cmd.Name]; !ok {
			s.mu.Unlock()
			http.Error(w, `{"message":"no such local file"}`, http.StatusBadRequest)
			return
		}
		s.keys[cmd.Name] = true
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
		case cmd.Command != "run" || !inFolder || s.download[name] == nil:
			s.ok(w, map[string]any{"commandResult": "rm: cannot remove: No such file or directory"})
		default:
			delete(s.download, name)
			s.ok(w, map[string]any{})
		}

	// A122: the CSR the BIG-IP generated with a key.
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/csr/"):
		name := strings.TrimPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/csr/")
		s.mu.Lock()
		csr, exists := s.csrs[name]
		s.mu.Unlock()
		if !exists {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		s.ok(w, map[string]any{"name": name, "csrPem": string(csr)})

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

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/key/"):
		name := strings.TrimPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/key/")
		s.mu.Lock()
		exists := s.keys[name]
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
		chain, bound := s.profiles[profile]
		s.mu.Unlock()
		if !bound {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		if chain.Cert == "" {
			s.ok(w, map[string]any{"name": profile, "certKeyChain": []Chain{}})
			return
		}
		s.ok(w, map[string]any{
			"name": profile,
			"certKeyChain": []map[string]string{
				{"name": chain.Name, "cert": chain.Cert, "key": chain.Key, "chain": chain.Chain},
			},
		})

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
		s.ok(w, map[string]any{"name": name})

	case r.Method == http.MethodDelete && (strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/cert/") || strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/key/")):
		isKey := strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/key/")
		name := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/cert/"), "/mgmt/tm/sys/crypto/key/")
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, chain := range s.profiles {
			if (!isKey && (chain.Cert == name || chain.Chain == name)) || (isKey && chain.Key == name) {
				http.Error(w, `{"message":"object is in use by a profile"}`, http.StatusConflict)
				return
			}
		}
		objects := s.certs
		if isKey {
			objects = s.keys
		}
		if !objects[name] {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		delete(objects, name)
		delete(s.uploads, name)
		if key, ok := s.deviceKeys[name]; ok && isKey {
			key.Destroy()
			delete(s.deviceKeys, name)
		}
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
		chain := Chain{Name: patch.CertKeyChain[0].Name, Cert: patch.CertKeyChain[0].Cert, Key: patch.CertKeyChain[0].Key, Chain: patch.CertKeyChain[0].Chain}
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, exists := s.profiles[profile]; !exists {
			http.Error(w, "missing Client SSL profile", http.StatusNotFound)
			return
		}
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
		s.profiles[profile] = chain
		s.ok(w, map[string]any{"name": profile})

	default:
		http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
	}
}

// generateKey creates a key object the BIG-IP holds and a CSR for it (A122).
// An existing key object is a conflict, as on the device.
func (s *Server) generateKey(w http.ResponseWriter, keyName, csrName, keyType, curve, commonName, sans string) {
	if keyName == "" || keyType != "ec-private" || curve != "prime256v1" {
		http.Error(w, `{"message":"an ec-private prime256v1 key name is required"}`, http.StatusBadRequest)
		return
	}
	tmpl := crypto.CertificateRequestTemplate{CommonName: commonName}
	for _, entry := range strings.Split(sans, ",") {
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
	if s.keys[keyName] {
		http.Error(w, `{"message":"key already exists"}`, http.StatusConflict)
		return
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		http.Error(w, `{"message":"key generation failed"}`, http.StatusInternalServerError)
		return
	}
	csrDER, err := crypto.CreateCertificateRequest(tmpl, key)
	if err != nil {
		key.Destroy()
		http.Error(w, `{"message":"CSR could not be created"}`, http.StatusBadRequest)
		return
	}
	s.keys[keyName] = true
	s.deviceKeys[keyName] = key
	s.csrs[csrName] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	s.ok(w, map[string]any{"name": keyName})
}

func (s *Server) ok(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(body)
}
