// SPDX-License-Identifier: BUSL-1.1

// Package kemptest is an in-process double of the LoadMaster JSON API
// (POST /accessv2), built from the vendor's API reference; ASSUMPTIONS.md says
// what the reference does not state.
package kemptest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Binding is the certificate/key material on a virtual service.
type Binding struct {
	Certificate []byte
	PrivateKey  []byte
	CertName    string
}

type virtualService struct {
	nickname string
	certs    []string
}

// Server is a fake LoadMaster.
type Server struct {
	srv    *httptest.Server
	apiKey []byte

	mu            sync.Mutex
	certs         map[string]Binding
	intermediates map[string][]byte
	services      []*virtualService
}

// New starts a fake LoadMaster that takes apiKey and has one TCP virtual
// service on port 443 for each nickname.
func New(apiKey []byte, nicknames ...string) *Server {
	s := &Server{apiKey: apiKey, certs: map[string]Binding{}, intermediates: map[string][]byte{}}
	for _, name := range nicknames {
		s.services = append(s.services, &virtualService{nickname: name})
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// URL is the fake management base URL.
func (s *Server) URL() string { return s.srv.URL }

// Client returns an HTTP client for the fake appliance.
func (s *Server) Client() *http.Client { return s.srv.Client() }

// Close shuts the server down.
func (s *Server) Close() { s.srv.Close() }

// Binding returns the first certificate on the virtual service.
func (s *Server) Binding(nickname string) (Binding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, vs := range s.services {
		if vs.nickname == nickname && len(vs.certs) > 0 {
			return s.certs[vs.certs[0]], true
		}
	}
	return Binding{}, false
}

// Assigned returns the certificate list of the virtual service.
func (s *Server) Assigned(nickname string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, vs := range s.services {
		if vs.nickname == nickname {
			return slices.Clone(vs.certs)
		}
	}
	return nil
}

// Assign sets a virtual service's certificate list, as an administrator would,
// installing names the LoadMaster does not hold.
func (s *Server) Assign(nickname string, names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range names {
		if _, ok := s.certs[name]; !ok {
			s.certs[name] = Binding{CertName: name}
		}
	}
	for _, vs := range s.services {
		if vs.nickname == nickname {
			vs.certs = slices.Clone(names)
		}
	}
}

// ObjectCounts reports the number of certificates and of virtual services that
// hold one.
func (s *Server) ObjectCounts() (certificates, bindings int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, vs := range s.services {
		if len(vs.certs) > 0 {
			bindings++
		}
	}
	return len(s.certs), bindings
}

// Intermediates is the number of intermediate certificates installed.
func (s *Server) Intermediates() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.intermediates)
}

// RemoveCert deletes a certificate so a test can model a predecessor that is
// gone.
func (s *Server) RemoveCert(name string) {
	s.mu.Lock()
	delete(s.certs, name)
	s.mu.Unlock()
}

// HasCert reports whether a certificate of that name exists.
func (s *Server) HasCert(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.certs[name]
	return ok
}

// BoundCertName reports the first certificate on a virtual service.
func (s *Server) BoundCertName(nickname string) (string, bool) {
	b, ok := s.Binding(nickname)
	return b.CertName, ok
}

type request struct {
	Cmd      string          `json:"cmd"`
	APIKey   json.RawMessage `json:"apikey"`
	Cert     string          `json:"cert"`
	Data     string          `json:"data"`
	VS       string          `json:"vs"`
	CertFile string          `json:"CertFile"`
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/accessv2" || r.URL.RawQuery != "" {
		answer(w, http.StatusNotFound, "no such command", nil)
		return
	}
	var in request
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		answer(w, 422, "bad request", nil)
		return
	}
	if !bytes.Equal(bytes.Trim(in.APIKey, `"`), s.apiKey) {
		answer(w, http.StatusUnauthorized, "unauthorized", nil)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch in.Cmd {
	case "listvs":
		list := []map[string]any{}
		for i, vs := range s.services {
			list = append(list, map[string]any{
				"Index": i + 1, "VSAddress": "10.0.0." + strconv.Itoa(i+1), "VSPort": "443", "Protocol": "tcp",
				"NickName": vs.nickname, "CertFile": strings.Join(vs.certs, " "),
			})
		}
		answer(w, http.StatusOK, "", map[string]any{"VS": list})
	case "listcert", "listintermediate":
		list := []map[string]string{}
		if in.Cmd == "listcert" {
			for name := range s.certs {
				list = append(list, map[string]string{"name": name})
			}
		} else {
			for name := range s.intermediates {
				list = append(list, map[string]string{"name": name})
			}
		}
		answer(w, http.StatusOK, "", map[string]any{"cert": list})
	case "addcert":
		s.addCert(w, in)
	case "addintermediate":
		data, err := base64.StdEncoding.DecodeString(in.Data)
		if err != nil || in.Cert == "" || !bytes.Contains(data, []byte("BEGIN CERTIFICATE")) || s.intermediates[in.Cert] != nil {
			answer(w, 422, "bad intermediate", nil)
			return
		}
		s.intermediates[in.Cert] = data
		answer(w, http.StatusOK, "", nil)
	case "modvs":
		s.modVS(w, in)
	case "delcert":
		for _, vs := range s.services {
			if slices.Contains(vs.certs, in.Cert) {
				answer(w, 422, "certificate is assigned to a virtual service", nil)
				return
			}
		}
		if _, ok := s.certs[in.Cert]; !ok {
			answer(w, 422, "no such certificate", nil)
			return
		}
		delete(s.certs, in.Cert)
		answer(w, http.StatusOK, "", nil)
	default:
		answer(w, 422, "unknown command", nil)
	}
}

// addCert takes a certificate and its key in one base64 file, the certificate
// first, under a name that is not in use.
func (s *Server) addCert(w http.ResponseWriter, in request) {
	data, err := base64.StdEncoding.DecodeString(in.Data)
	at := bytes.Index(data, []byte("-----BEGIN PRIVATE KEY-----"))
	if at < 0 {
		at = bytes.Index(data, []byte("PRIVATE KEY-----"))
		if at >= 0 {
			at = bytes.LastIndex(data[:at], []byte("-----BEGIN"))
		}
	}
	if err != nil || in.Cert == "" || at <= 0 || !bytes.Contains(data[:at], []byte("BEGIN CERTIFICATE")) {
		answer(w, 422, "the file needs a certificate followed by its key", nil)
		return
	}
	if _, exists := s.certs[in.Cert]; exists {
		answer(w, 422, "certificate exists", nil)
		return
	}
	s.certs[in.Cert] = Binding{Certificate: data[:at], PrivateKey: data[at:], CertName: in.Cert}
	answer(w, http.StatusOK, "", nil)
}

func (s *Server) modVS(w http.ResponseWriter, in request) {
	index, err := strconv.Atoi(in.VS)
	if err != nil || index < 1 || index > len(s.services) {
		answer(w, 422, "unknown virtual service", nil)
		return
	}
	names := strings.Fields(in.CertFile)
	for _, name := range names {
		if _, ok := s.certs[name]; !ok {
			answer(w, 422, "unknown certificate", nil)
			return
		}
	}
	s.services[index-1].certs = names
	answer(w, http.StatusOK, "", nil)
}

func answer(w http.ResponseWriter, code int, message string, extra map[string]any) {
	body := map[string]any{"code": code, "status": "ok"}
	if code != http.StatusOK {
		body["status"], body["message"] = "fail", message
	}
	for k, v := range extra {
		body[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}
