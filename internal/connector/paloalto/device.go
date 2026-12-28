// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"context"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Reading a firewall: its identity, its configuration, its locks and its jobs.

const (
	deviceEntryPath = "/config/devices/entry[@name='localhost.localdomain']"
	// A configuration answer holds certificates and can be large.
	maxConfigBytes = 8 << 20
)

// element is one node of a configuration answer.
type element struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Text    string     `xml:",chardata"`
	Nodes   []element  `xml:",any"`
}

func (e *element) name() string {
	for _, a := range e.Attrs {
		if a.Name.Local == "name" {
			return a.Value
		}
	}
	return ""
}

func (e *element) child(tag string) *element {
	if e == nil {
		return nil
	}
	for i := range e.Nodes {
		if e.Nodes[i].XMLName.Local == tag {
			return &e.Nodes[i]
		}
	}
	return nil
}

func (e *element) at(tags ...string) *element {
	for _, tag := range tags {
		e = e.child(tag)
	}
	return e
}

func (e *element) value(tags ...string) string {
	if found := e.at(tags...); found != nil {
		return strings.TrimSpace(found.Text)
	}
	return ""
}

func (e *element) members() []string {
	if e == nil {
		return nil
	}
	var out []string
	for i := range e.Nodes {
		if e.Nodes[i].XMLName.Local == "member" {
			out = append(out, strings.TrimSpace(e.Nodes[i].Text))
		}
	}
	return out
}

// call performs one API request and returns the <result> of its answer.
func (c *Connector) call(ctx context.Context, sb connector.Sandbox, limit int, params ...string) (*element, error) {
	q := url.Values{}
	for i := 0; i+1 < len(params); i += 2 {
		q.Set(params[i], params[i+1])
	}
	body, err := c.apiLimit(ctx, sb, q, limit)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(body)
	var response element
	if xml.Unmarshal(body, &response) != nil || response.XMLName.Local != "response" {
		return nil, errors.New("the firewall's answer could not be read")
	}
	result := response.child("result")
	if result == nil {
		return &element{}, nil
	}
	return result, nil
}

// configEntry reads one node: the candidate configuration (get) or the active
// one (show). nil means that there is no such node.
func (c *Connector) configEntry(ctx context.Context, sb connector.Sandbox, action, xpath string) (*element, error) {
	result, err := c.call(ctx, sb, maxConfigBytes, "type", "config", "action", action, "xpath", xpath)
	if err != nil {
		return nil, err
	}
	if len(result.Nodes) == 0 {
		return nil, nil
	}
	return &result.Nodes[0], nil
}

func (c *Connector) op(ctx context.Context, sb connector.Sandbox, cmd string) (*element, error) {
	return c.call(ctx, sb, maxConfigBytes, "type", "op", "cmd", cmd)
}

type systemInfo struct {
	serial, hostname, version string
	multiVsys                 bool
}

func (c *Connector) systemInfo(ctx context.Context, sb connector.Sandbox) (systemInfo, error) {
	result, err := c.op(ctx, sb, "<show><system><info></info></system></show>")
	if err != nil {
		return systemInfo{}, err
	}
	system := result.child("system")
	info := systemInfo{serial: system.value("serial"), hostname: system.value("hostname"),
		version: system.value("sw-version"), multiVsys: system.value("multi-vsys") == "on"}
	if info.serial == "" || info.version == "" {
		return systemInfo{}, errors.New("the firewall named no serial number or software version")
	}
	return info, nil
}

// holdsSeveral reports whether this version takes several certificates in one
// decryption rule, which began with PAN-OS 10.2.
func (i systemInfo) holdsSeveral() bool {
	parts := strings.SplitN(i.version, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, errMajor := strconv.Atoi(parts[0])
	minor, errMinor := strconv.Atoi(parts[1])
	return errMajor == nil && errMinor == nil && (major > 10 || major == 10 && minor >= 2)
}

// otherLockHolders names the administrators other than ours who hold a commit
// or a configuration lock.
func (c *Connector) otherLockHolders(ctx context.Context, sb connector.Sandbox, ours string) ([]string, error) {
	var holders []string
	for _, kind := range []string{"commit-locks", "config-locks"} {
		result, err := c.op(ctx, sb, "<show><"+kind+"></"+kind+"></show>")
		if err != nil {
			return nil, err
		}
		list := result.child(kind)
		if list == nil {
			continue
		}
		for i := range list.Nodes {
			if name := list.Nodes[i].name(); name != ours && !slices.Contains(holders, name) {
				holders = append(holders, name)
			}
		}
	}
	return holders, nil
}

// uncommitted returns the xpaths that admin changed and did not commit.
func (c *Connector) uncommitted(ctx context.Context, sb connector.Sandbox, admin string) ([]string, error) {
	result, err := c.op(ctx, sb, "<show><config><list><changes></changes></list></config></show>")
	if err != nil {
		return nil, err
	}
	var out []string
	if journal := result.child("journal"); journal != nil {
		for i := range journal.Nodes {
			if journal.Nodes[i].value("owner") == admin {
				out = append(out, journal.Nodes[i].value("xpath"))
			}
		}
	}
	return out, nil
}

type deviceJob struct {
	id                                   int
	kind, user, status, result, describe string
}

func (j deviceJob) running() bool {
	return j.status != "FIN"
}

func parseJob(e *element) deviceJob {
	id, _ := strconv.Atoi(e.value("id"))
	return deviceJob{id: id, kind: e.value("type"), user: e.value("user"), status: e.value("status"),
		result: e.value("result"), describe: e.value("description")}
}

func (c *Connector) jobs(ctx context.Context, sb connector.Sandbox, which string) ([]deviceJob, error) {
	selector := "<all></all>"
	if which != "" {
		selector = "<id>" + which + "</id>"
	}
	result, err := c.op(ctx, sb, "<show><jobs>"+selector+"</jobs></show>")
	if err != nil {
		return nil, err
	}
	var out []deviceJob
	for i := range result.Nodes {
		if result.Nodes[i].XMLName.Local == "job" {
			out = append(out, parseJob(&result.Nodes[i]))
		}
	}
	return out, nil
}

// leafOf returns the first certificate of a PEM bundle, or nil.
func leafOf(bundle string) []byte {
	block, _ := pem.Decode([]byte(bundle))
	if block == nil || block.Type != pemCertificate {
		return nil
	}
	return pem.EncodeToMemory(block)
}

// certificateObject is a certificate object of the firewall as an inspection
// rule can name it.
type certificateObject struct {
	name        string
	xpath       string
	fingerprint string
	certPEM     []byte
	onHSM       bool
}

// certificateObjects reads the certificate objects of the candidate (get) or the
// active (show) configuration, shared and of the virtual system. A name in the
// virtual system hides the same name in shared.
func (c *Connector) certificateObjects(ctx context.Context, sb connector.Sandbox, action, vsys string) (map[string]certificateObject, error) {
	out := map[string]certificateObject{}
	for _, holder := range []string{"/config/shared", deviceEntryPath + "/vsys/entry[@name='" + vsys + "']"} {
		list, err := c.configEntry(ctx, sb, action, holder+"/certificate")
		if err != nil {
			return nil, fmt.Errorf("read certificates: %w", err)
		}
		if list == nil {
			continue
		}
		for i := range list.Nodes {
			entry := &list.Nodes[i]
			object := certificateObject{name: entry.name(), onHSM: entry.value("private-key-on-hsm") == "yes"}
			object.xpath = holder + "/certificate/entry[@name='" + object.name + "']"
			if leaf := leafOf(entry.value("public-key")); leaf != nil {
				object.certPEM = leaf
				object.fingerprint = connector.CertificateFingerprint(leaf)
			}
			out[object.name] = object
		}
	}
	return out, nil
}

// commitRequest sends a commit and returns the whole answer, which says either
// which job does it or that there is nothing to commit.
func (c *Connector) commitRequest(ctx context.Context, sb connector.Sandbox, params map[string]string) ([]byte, error) {
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	return c.api(ctx, sb, q)
}
