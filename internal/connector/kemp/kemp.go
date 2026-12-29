// SPDX-License-Identifier: BUSL-1.1

// Package kemp is the Kemp LoadMaster deployment connector. It drives the
// LoadMaster API in its JSON form (POST /accessv2, one command per request,
// authenticated with an API key in the body), which the LoadMaster takes from
// firmware 7.2.50 with the API interface and session management enabled. The
// connector only asks for net.dial to the LoadMaster management host.
//
// A target names one virtual service: its index, its address as
// "10.0.0.5:443/tcp" ("/tcp" may be left out), or its nickname. The LoadMaster
// replaces a virtual service's certificate list as a whole, so the connector
// writes the list back with only its own entry changed.
package kemp

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/secretjson"
)

// Connector deploys certificates to a Kemp LoadMaster over HTTPS.
type Connector struct {
	baseURL string
	host    string
	apiKey  []byte
}

var _ connector.Connector = (*Connector)(nil)

// New returns a Kemp connector using an API key held as wipeable bytes.
func New(baseURL string, apiKey []byte) *Connector {
	c := &Connector{baseURL: strings.TrimRight(baseURL, "/"), apiKey: append([]byte(nil), apiKey...)}
	if u, err := url.Parse(baseURL); err == nil {
		c.host = u.Host
	}
	return c
}

// Close zeroizes the API key.
func (c *Connector) Close() {
	secret.Wipe(c.apiKey)
	c.apiKey = nil
}

// Name identifies the connector.
func (c *Connector) Name() string { return "kemp" }

// Capabilities grants network access to the LoadMaster host only.
func (c *Connector) Capabilities() pluginhost.Grant {
	return pluginhost.NewGrant(pluginhost.CapNetDial).
		WithPathPrefix(pluginhost.CapNetDial, c.host)
}

// Deploy uploads the renewed certificate and key under a fingerprint-carrying
// name, adds the intermediates the LoadMaster does not hold yet, and puts the
// certificate on the virtual service named by dep.Target. The predecessor stays
// installed, so Rollback can put it back without the control plane holding a
// key.
func (c *Connector) Deploy(ctx context.Context, sb connector.Sandbox, dep connector.Deployment) error {
	vs, err := c.findService(ctx, sb, dep.Target)
	if err != nil {
		return err
	}
	name := connector.DeployedObjectName(objectBase(dep.Target), dep.Fingerprint)
	entries, err := replaceEntry(vs.certificates(), objectBase(dep.Target), name)
	if err != nil {
		return err
	}
	held, err := c.listNames(ctx, sb, "listcert")
	if err != nil {
		return fmt.Errorf("kemp: list certificates: %w", err)
	}
	leaf, intermediates := splitChain(dep.CertPEM)
	if !held[name] {
		if err := c.addCertificate(ctx, sb, name, leaf, dep.KeyPEM); err != nil {
			return fmt.Errorf("kemp: upload certificate: %w", err)
		}
	}
	if err := c.addIntermediates(ctx, sb, intermediates); err != nil {
		return fmt.Errorf("kemp: upload intermediate certificate: %w", err)
	}
	if err := c.assign(ctx, sb, vs, dep.Target, entries); err != nil {
		return fmt.Errorf("kemp: bind virtual service %q: %w", dep.Target, err)
	}
	return nil
}

// Rollback puts an already-uploaded predecessor certificate back on the virtual
// service (epic D4). Nothing is uploaded.
func (c *Connector) Rollback(ctx context.Context, sb connector.Sandbox, rb connector.Rollback) error {
	if strings.TrimSpace(rb.PredecessorFingerprint) == "" || strings.TrimSpace(rb.Target) == "" {
		return connector.ErrNoPredecessorInstalled
	}
	return c.rebind(ctx, sb, rb.Target, connector.RollbackObjectName(objectBase(rb.Target), rb.PredecessorFingerprint))
}

// RollbackLegacy puts back the certificate a pre-fingerprint deploy uploaded
// under the target-derived name (A45).
func (c *Connector) RollbackLegacy(ctx context.Context, sb connector.Sandbox, rb connector.Rollback) error {
	if strings.TrimSpace(rb.Target) == "" {
		return connector.ErrNoPredecessorInstalled
	}
	return c.rebind(ctx, sb, rb.Target, connector.LegacyObjectName(objectBase(rb.Target)))
}

func (c *Connector) rebind(ctx context.Context, sb connector.Sandbox, target, name string) error {
	held, err := c.listNames(ctx, sb, "listcert")
	if err != nil {
		return fmt.Errorf("kemp: list certificates: %w", err)
	}
	// The list on the virtual service must never name a certificate that is
	// not there.
	if !held[name] {
		return fmt.Errorf("kemp: predecessor certificate %q: %w", name, connector.ErrNoPredecessorInstalled)
	}
	vs, err := c.findService(ctx, sb, target)
	if err != nil {
		return err
	}
	entries, err := replaceEntry(vs.certificates(), objectBase(target), name)
	if err != nil {
		return err
	}
	if err := c.assign(ctx, sb, vs, target, entries); err != nil {
		return fmt.Errorf("kemp: re-bind virtual service %q to predecessor: %w", target, err)
	}
	return nil
}

// Readback reports which certificate the virtual service holds (epic E2). The
// certificate's name carries the fingerprint prefix of the deploy that
// installed it.
func (c *Connector) Readback(ctx context.Context, sb connector.Sandbox, target string) (connector.Installed, error) {
	vs, err := c.findService(ctx, sb, target)
	if errors.Is(err, errNoService) {
		return connector.Installed{}, nil
	}
	if err != nil {
		return connector.Installed{}, err
	}
	entries := vs.certificates()
	if len(entries) == 0 {
		return connector.Installed{}, nil
	}
	name := entries[0]
	for _, entry := range entries {
		if ownEntry(entry, objectBase(target)) {
			name = entry
		}
	}
	return connector.Installed{Fingerprint: connector.FingerprintFromObjectName(name), ObjectName: name, Bound: true}, nil
}

// Takedown deletes the fingerprint-named certificate a deploy uploaded (A43),
// unless a virtual service still uses it. Intermediates stay: other services
// may send them.
func (c *Connector) Takedown(ctx context.Context, sb connector.Sandbox, td connector.Takedown) error {
	if strings.TrimSpace(td.Fingerprint) == "" || strings.TrimSpace(td.Target) == "" {
		return connector.ErrTakedownNotInstalled
	}
	name := connector.RollbackObjectName(objectBase(td.Target), td.Fingerprint)
	held, err := c.listNames(ctx, sb, "listcert")
	if err != nil {
		return fmt.Errorf("kemp: list certificates: %w", err)
	}
	if !held[name] {
		return connector.ErrTakedownNotInstalled
	}
	services, err := c.listServices(ctx, sb)
	if err != nil {
		return err
	}
	for _, vs := range services {
		if slices.Contains(vs.certificates(), name) {
			return connector.ErrTakedownObjectBound
		}
	}
	if err := c.command(ctx, sb, command{Cmd: "delcert", Cert: name}, nil); err != nil {
		return fmt.Errorf("kemp: remove certificate %q: %w", name, err)
	}
	return nil
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

// objectBase is the start of the certificate names this destination installs.
func objectBase(target string) string {
	return unsafeName.ReplaceAllString(target, "_") + "-trstctl"
}

var ownSuffix = regexp.MustCompile(`^(-[0-9a-f]{12})?$`)

func ownEntry(entry, base string) bool {
	rest, ok := strings.CutPrefix(entry, base)
	return ok && ownSuffix.MatchString(rest)
}

// replaceEntry is the virtual service's certificate list with this
// destination's entry set to name. A list with one certificate is that
// certificate's renewal. A longer list with no entry of ours is refused: which
// name to replace is not known.
func replaceEntry(current []string, base, name string) ([]string, error) {
	var out []string
	found := false
	for _, entry := range current {
		if !ownEntry(entry, base) && entry != name {
			out = append(out, entry)
			continue
		}
		if !found {
			out, found = append(out, name), true
		}
	}
	switch {
	case found:
		return out, nil
	case len(current) <= 1:
		return []string{name}, nil
	}
	return nil, errors.New("kemp: the virtual service holds several certificates and none came from this destination; " +
		"leave the one to renew on it, or assign it once under the name of this destination's certificate")
}

// splitChain separates the certificate from the intermediates after it. The
// LoadMaster takes the two in different stores.
func splitChain(certPEM []byte) (leaf []byte, intermediates [][]byte) {
	block, rest := pem.Decode(certPEM)
	if block == nil || len(bytes.TrimSpace(rest)) == 0 {
		return certPEM, nil
	}
	leaf = pem.EncodeToMemory(block)
	for {
		block, rest = pem.Decode(rest)
		if block == nil {
			return leaf, intermediates
		}
		intermediates = append(intermediates, pem.EncodeToMemory(block))
	}
}

func (c *Connector) addCertificate(ctx context.Context, sb connector.Sandbox, name string, leaf, keyPEM []byte) error {
	file := append([]byte(nil), leaf...)
	if len(file) > 0 && file[len(file)-1] != '\n' {
		file = append(file, '\n')
	}
	file = append(file, keyPEM...)
	defer secret.Wipe(file)
	return c.command(ctx, sb, command{Cmd: "addcert", Cert: name, Data: secretjson.Base64Bytes(file)}, nil)
}

func (c *Connector) addIntermediates(ctx context.Context, sb connector.Sandbox, intermediates [][]byte) error {
	if len(intermediates) == 0 {
		return nil
	}
	held, err := c.listNames(ctx, sb, "listintermediate")
	if err != nil {
		return err
	}
	for _, certPEM := range intermediates {
		name := connector.DeployedObjectName("trstctl-ic", connector.CertificateFingerprint(certPEM))
		if held[name] {
			continue
		}
		if err := c.command(ctx, sb, command{Cmd: "addintermediate", Cert: name, Data: secretjson.Base64Bytes(certPEM)}, nil); err != nil {
			return err
		}
	}
	return nil
}

var errNoService = errors.New("kemp: virtual service not found")

type service struct {
	Index    int    `json:"Index"`
	Address  string `json:"VSAddress"`
	Port     string `json:"VSPort"`
	Protocol string `json:"Protocol"`
	NickName string `json:"NickName"`
	CertFile string `json:"CertFile"`
}

func (s service) certificates() []string { return strings.Fields(s.CertFile) }

// named reports whether target names this service by index, address or
// nickname.
func (s service) named(target string) bool {
	if target == strconv.Itoa(s.Index) || (s.NickName != "" && target == s.NickName) {
		return true
	}
	address := s.Address + ":" + s.Port
	return target == address+"/"+s.Protocol || (s.Protocol == "tcp" && target == address)
}

func (c *Connector) listServices(ctx context.Context, sb connector.Sandbox) ([]service, error) {
	var out struct {
		VS []service `json:"VS"`
	}
	if err := c.command(ctx, sb, command{Cmd: "listvs"}, &out); err != nil {
		return nil, fmt.Errorf("kemp: list virtual services: %w", err)
	}
	return out.VS, nil
}

func (c *Connector) findService(ctx context.Context, sb connector.Sandbox, target string) (service, error) {
	services, err := c.listServices(ctx, sb)
	if err != nil {
		return service{}, err
	}
	var found []service
	for _, vs := range services {
		if vs.named(target) {
			found = append(found, vs)
		}
	}
	switch len(found) {
	case 0:
		return service{}, fmt.Errorf("%w: %q; name it by index, address:port or nickname", errNoService, target)
	case 1:
		return found[0], nil
	}
	return service{}, fmt.Errorf("kemp: %q names several virtual services; use the index", target)
}

// assign writes the certificate list and reads it back.
func (c *Connector) assign(ctx context.Context, sb connector.Sandbox, vs service, target string, entries []string) error {
	list := strings.Join(entries, " ")
	if list != strings.Join(vs.certificates(), " ") {
		if err := c.command(ctx, sb, command{Cmd: "modvs", VS: strconv.Itoa(vs.Index), CertFile: list}, nil); err != nil {
			return err
		}
	}
	after, err := c.findService(ctx, sb, target)
	if err != nil {
		return err
	}
	if strings.Join(after.certificates(), " ") != list {
		return errors.New("the virtual service does not hold the requested certificate list")
	}
	return nil
}

func (c *Connector) listNames(ctx context.Context, sb connector.Sandbox, cmd string) (map[string]bool, error) {
	var out struct {
		Cert []struct {
			Name string `json:"name"`
		} `json:"cert"`
	}
	if err := c.command(ctx, sb, command{Cmd: cmd}, &out); err != nil {
		return nil, err
	}
	names := make(map[string]bool, len(out.Cert))
	for _, entry := range out.Cert {
		names[entry.Name] = true
	}
	return names, nil
}

// command is one LoadMaster request. The key travels in the body, never in the
// address, where proxies and logs would keep it.
type command struct {
	Cmd      string                 `json:"cmd"`
	APIKey   secretjson.StringBytes `json:"apikey"`
	Cert     string                 `json:"cert,omitempty"`
	Data     secretjson.Base64Bytes `json:"data,omitempty"`
	VS       string                 `json:"vs,omitempty"`
	CertFile string                 `json:"CertFile,omitempty"`
}

func (c *Connector) command(ctx context.Context, sb connector.Sandbox, cmd command, out any) error {
	cmd.APIKey = secretjson.StringBytes(c.apiKey)
	body, err := json.Marshal(cmd) // #nosec G117 -- the device takes its key in the request, which goes only to it (CWE-499)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	defer secret.Wipe(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/accessv2", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := sb.Request(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	// An error answer can repeat the request, so none of it is kept.
	if resp.StatusCode/100 != 2 {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		return fmt.Errorf("status %d (response body redacted)", resp.StatusCode)
	}
	data, err := secret.ReadBounded(resp.Body, 4<<20)
	if err != nil {
		return errors.New("read response failed (details redacted)")
	}
	defer secret.Wipe(data)
	var answer struct {
		Code   int    `json:"code"`
		Status string `json:"status"`
	}
	if json.Unmarshal(data, &answer) != nil || answer.Code != http.StatusOK || answer.Status == "fail" {
		return fmt.Errorf("the LoadMaster refused %q (code %d, response redacted)", cmd.Cmd, answer.Code)
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		return errors.New("decode response failed (details redacted)")
	}
	return nil
}
