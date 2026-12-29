// SPDX-License-Identifier: BUSL-1.1

// Package a10test is an in-process double of the aXAPI v3 calls the A10
// deployment connector makes, built from the aXAPI reference; ASSUMPTIONS.md
// says what the reference does not state.
package a10test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
)

// Binding is the certificate material a client-SSL template names.
type Binding struct {
	Certificate []byte
	PrivateKey  []byte
	CertFile    string
	KeyFile     string
	ChainFile   string
}

type template struct {
	hsmType, templateHSM string
	certificates         []map[string]any
}

// Server is a fake A10 aXAPI management endpoint.
type Server struct {
	srv  *httptest.Server
	user string
	pass string

	mu        sync.Mutex
	nextTok   int
	tokens    map[string]bool
	files     map[string]map[string][]byte // kind -> name -> content
	templates map[string]*template
	saved     map[string][]any // template -> certificate list written to memory
}

// New starts a fake A10 that takes the credentials and has the named client-SSL
// templates, none with a certificate yet.
func New(user, pass string, templates ...string) *Server {
	s := &Server{
		user: user, pass: pass, tokens: map[string]bool{},
		files:     map[string]map[string][]byte{"ssl-cert": {}, "ssl-key": {}},
		templates: map[string]*template{},
	}
	for _, name := range templates {
		s.templates[name] = &template{}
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

// OpenSessions is the number of log-ons not logged off.
func (s *Server) OpenSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tokens)
}

// Restart brings back what was last written to memory, as a reboot does.
func (s *Server) Restart() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, t := range s.templates {
		t.certificates = nil
		for _, cert := range s.saved[name] {
			t.certificates = append(t.certificates, map[string]any{"cert": cert})
		}
	}
}

// HasFile reports whether an ssl-cert or ssl-key file of that name exists.
func (s *Server) HasFile(kind, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.files[kind][name]
	return ok
}

// RemoveCert deletes a certificate file so a test can model a predecessor that
// is gone.
func (s *Server) RemoveCert(name string) {
	s.mu.Lock()
	delete(s.files["ssl-cert"], name)
	s.mu.Unlock()
}

// AddCertificate puts a certificate on a template, as an administrator would.
func (s *Server) AddCertificate(templateName, cert, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files["ssl-cert"][cert] = []byte(cert)
	s.files["ssl-key"][key] = []byte(key)
	t := s.templates[templateName]
	t.certificates = append(t.certificates, map[string]any{"cert": cert, "key": key})
}

// Certificates returns the certificate file names on a template.
func (s *Server) Certificates(templateName string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	if t := s.templates[templateName]; t != nil {
		for _, c := range t.certificates {
			name, _ := c["cert"].(string)
			out = append(out, name)
		}
	}
	return out
}

// SetHSM sets a template's hsm-type and template-hsm, as an administrator does
// for keys that an HSM holds.
func (s *Server) SetHSM(templateName, hsmType, templateHSM string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.templates[templateName].hsmType, s.templates[templateName].templateHSM = hsmType, templateHSM
}

// Binding returns the first certificate of a template.
func (s *Server) Binding(templateName string) (Binding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.templates[templateName]
	if t == nil || len(t.certificates) == 0 {
		return Binding{}, false
	}
	b := Binding{}
	b.CertFile, _ = t.certificates[0]["cert"].(string)
	b.KeyFile, _ = t.certificates[0]["key"].(string)
	b.ChainFile, _ = t.certificates[0]["chain-cert"].(string)
	b.Certificate = slices.Clone(s.files["ssl-cert"][b.CertFile])
	b.PrivateKey = slices.Clone(s.files["ssl-key"][b.KeyFile])
	return b, true
}

const templatePath = "/axapi/v3/slb/template/client-ssl"

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Path == "/axapi/v3/auth" {
		s.login(w, r)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "A10 ")
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.tokens[token] {
		fail(w, http.StatusUnauthorized, "token")
		return
	}
	path := r.URL.Path
	switch {
	case r.Method == http.MethodPost && path == "/axapi/v3/write/memory":
		s.saved = map[string][]any{}
		for name, t := range s.templates {
			for _, c := range t.certificates {
				s.saved[name] = append(s.saved[name], c["cert"])
			}
		}
		ok(w, map[string]any{"response": map[string]string{"status": "OK"}})
	case r.Method == http.MethodPost && path == "/axapi/v3/logoff":
		delete(s.tokens, token)
		ok(w, map[string]any{"response": map[string]string{"status": "OK"}})
	case r.Method == http.MethodPost && (path == "/axapi/v3/file/ssl-cert" || path == "/axapi/v3/file/ssl-key"):
		s.importFile(w, r, strings.TrimPrefix(path, "/axapi/v3/file/"))
	case r.Method == http.MethodGet && (path == "/axapi/v3/file/ssl-cert/oper" || path == "/axapi/v3/file/ssl-key/oper"):
		kind := strings.TrimSuffix(strings.TrimPrefix(path, "/axapi/v3/file/"), "/oper")
		list := []map[string]string{}
		for name := range s.files[kind] {
			list = append(list, map[string]string{"file": name})
		}
		ok(w, map[string]any{kind: map[string]any{"oper": map[string]any{"file-list": list}}})
	case r.Method == http.MethodGet && path == templatePath:
		list := []map[string]any{}
		for name, t := range s.templates {
			list = append(list, map[string]any{"name": name, "certificate-list": t.certificates})
		}
		ok(w, map[string]any{"client-ssl-list": list})
	case r.Method == http.MethodGet && strings.HasPrefix(path, templatePath+"/"):
		name := strings.TrimPrefix(path, templatePath+"/")
		if t := s.templates[name]; t != nil {
			object := map[string]any{"name": name, "certificate-list": t.certificates}
			// The slb template client-ssl object names these two.
			if t.hsmType != "" {
				object["hsm-type"] = t.hsmType
			}
			if t.templateHSM != "" {
				object["template-hsm"] = t.templateHSM
			}
			ok(w, map[string]any{"client-ssl": object})
			return
		}
		fail(w, http.StatusNotFound, "not found")
	case r.Method == http.MethodPut && strings.HasPrefix(path, templatePath+"/") && strings.HasSuffix(path, "/certificate"):
		s.replaceList(w, r, strings.TrimSuffix(strings.TrimPrefix(path, templatePath+"/"), "/certificate"))
	case r.Method == http.MethodPost && path == "/axapi/v3/pki/delete":
		s.delete(w, r)
	default:
		// The reference lists no other method or address for these objects.
		fail(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Credentials struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"credentials"`
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil || in.Credentials.Username != s.user || in.Credentials.Password != s.pass {
		fail(w, http.StatusUnauthorized, "auth")
		return
	}
	s.mu.Lock()
	s.nextTok++
	tok := fmt.Sprintf("A10TOKEN-%d", s.nextTok)
	s.tokens[tok] = true
	s.mu.Unlock()
	ok(w, map[string]any{"authresponse": map[string]string{"signature": tok}})
}

// importFile takes the two-part import: the JSON naming the file, then the file
// under the name the JSON gives as its file-handle.
func (s *Server) importFile(w http.ResponseWriter, r *http.Request, kind string) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseMultipartForm(1 << 20); err != nil { // #nosec G120 -- limited in the line above (CWE-400)
		fail(w, http.StatusUnsupportedMediaType, "a multipart upload is required")
		return
	}
	read := func(field string) ([]byte, string) {
		headers := r.MultipartForm.File[field]
		if len(headers) != 1 {
			return nil, ""
		}
		f, err := headers[0].Open()
		if err != nil {
			return nil, ""
		}
		defer func() { _ = f.Close() }()
		data, _ := io.ReadAll(io.LimitReader(f, 1<<20))
		return data, headers[0].Filename
	}
	encoded, _ := read("json")
	content, filename := read("file")
	var in map[string]map[string]string
	if json.Unmarshal(encoded, &in) != nil || in[kind] == nil {
		fail(w, http.StatusBadRequest, "bad json part")
		return
	}
	spec := in[kind]
	for field := range spec {
		if field != "action" && field != "file" && field != "file-handle" && (field != "certificate-type" || kind != "ssl-cert") {
			fail(w, http.StatusBadRequest, "undefined field "+field)
			return
		}
	}
	if spec["action"] != "import" || spec["file"] == "" || len(spec["file"]) > 245 || spec["file-handle"] != filename ||
		(kind == "ssl-cert" && spec["certificate-type"] != "pem") || len(content) == 0 {
		fail(w, http.StatusBadRequest, "bad file")
		return
	}
	if _, exists := s.files[kind][spec["file"]]; exists {
		fail(w, http.StatusBadRequest, "file exists")
		return
	}
	s.files[kind][spec["file"]] = content
	w.WriteHeader(http.StatusNoContent)
}

// replaceList is the certificate collection's Replace List.
func (s *Server) replaceList(w http.ResponseWriter, r *http.Request, name string) {
	t := s.templates[name]
	if t == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	var in struct {
		List []map[string]any `json:"certificate-list"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil {
		fail(w, http.StatusBadRequest, "bad list")
		return
	}
	for _, c := range in.List {
		for field, value := range c {
			kind := map[string]string{"cert": "ssl-cert", "chain-cert": "ssl-cert", "key": "ssl-key"}[field]
			file, isText := value.(string)
			switch {
			case field == "shared" || field == "passphrase":
			case kind == "" || !isText:
				fail(w, http.StatusBadRequest, "undefined field "+field)
				return
			case s.files[kind][file] == nil:
				fail(w, http.StatusBadRequest, "no such file "+file)
				return
			}
		}
	}
	t.certificates = in.List
	ok(w, map[string]any{"response": map[string]string{"status": "OK"}})
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Delete map[string]string `json:"delete"`
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Delete) != 1 {
		fail(w, http.StatusBadRequest, "bad delete")
		return
	}
	for field, name := range in.Delete {
		kind := map[string]string{"cert-name": "ssl-cert", "private-key": "ssl-key"}[field]
		if kind == "" || s.files[kind][name] == nil {
			fail(w, http.StatusBadRequest, "no such file")
			return
		}
		delete(s.files[kind], name)
	}
	w.WriteHeader(http.StatusNoContent)
}

func fail(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]string{"status": "fail", "err": reason}})
}

func ok(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}
