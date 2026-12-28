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
	"time"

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

func (e *element) name() string { return e.attribute("name") }

func (e *element) attribute(name string) string {
	if e == nil {
		return ""
	}
	for _, a := range e.Attrs {
		if a.Name.Local == name {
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

// hasDecryptionLog reports whether this version keeps one, from 10.0 on.
func (i systemInfo) hasDecryptionLog() bool {
	major, err := strconv.Atoi(strings.SplitN(i.version, ".", 2)[0])
	return err == nil && major >= 10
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
	finished                             string
	// devices holds the result of a push for each firewall, by serial number.
	devices map[string]string
}

// seenEnd is when the job finished, on this machine's clock; offset is the
// device's clock against it.
func (j deviceJob) seenEnd(offset time.Duration) time.Time {
	at, err := time.Parse(firewallTime, j.finished)
	if err != nil {
		return time.Now()
	}
	return at.Add(-offset)
}

func (j deviceJob) running() bool {
	return j.status != "FIN"
}

func parseJob(e *element) deviceJob {
	id, _ := strconv.Atoi(e.value("id"))
	job := deviceJob{id: id, kind: e.value("type"), user: e.value("user"), status: e.value("status"),
		result: e.value("result"), describe: e.value("description"), finished: e.value("tfin"), devices: map[string]string{}}
	if devices := e.child("devices"); devices != nil {
		for i := range devices.Nodes {
			job.devices[devices.Nodes[i].value("serial-no")] = devices.Nodes[i].value("result")
		}
	}
	return job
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
// rule can name it. Only its public part is ever read.
type certificateObject struct {
	name        string
	xpath       string
	read        bool // the public part was asked for
	fingerprint string
	certPEM     []byte
	onHSM       bool
}

// entryNames lists the names of the entries below xpath without reading what
// they hold.
func (c *Connector) entryNames(ctx context.Context, sb connector.Sandbox, action, xpath string) ([]string, error) {
	result, err := c.call(ctx, sb, maxConfigBytes, "type", "config", "action", action, "xpath", xpath+"/entry/@name")
	if err != nil {
		return nil, err
	}
	var out []string
	for i := range result.Nodes {
		if name := result.Nodes[i].name(); name != "" && !strings.ContainsAny(name, "'[]/") {
			out = append(out, name)
		}
	}
	return out, nil
}

// firewallHolders are the places of a firewall's certificate objects that a
// rule of the virtual system can name.
func firewallHolders(vsys string) []string {
	return []string{"/config/shared", deviceEntryPath + "/vsys/entry[@name='" + vsys + "']"}
}

// certificateObjects lists the certificate objects of the candidate (get) or the
// active (show) configuration below holders, and reads the public part of those
// that want names. A name in a later holder hides the same name in an earlier one.
//
// A certificate entry holds the site's private key, sealed with the firewall's
// master key, which many firewalls never changed. So no entry is read as a
// whole, only its certificate and its hardware security module mark.
func (c *Connector) certificateObjects(ctx context.Context, sb connector.Sandbox, action string, holders []string, want func(string) bool) (map[string]certificateObject, error) {
	out := map[string]certificateObject{}
	for _, holder := range holders {
		names, err := c.entryNames(ctx, sb, action, holder+"/certificate")
		if err != nil {
			return nil, fmt.Errorf("list certificates: %w", err)
		}
		for _, name := range names {
			object := certificateObject{name: name, xpath: holder + "/certificate/entry[@name='" + name + "']"}
			if want == nil || want(name) {
				if err := c.readPublic(ctx, sb, action, &object); err != nil {
					return nil, fmt.Errorf("read certificate %q: %w", name, err)
				}
			}
			out[name] = object
		}
	}
	return out, nil
}

// readPublic reads the certificate of an object and whether its key lies in a
// hardware security module.
func (c *Connector) readPublic(ctx context.Context, sb connector.Sandbox, action string, object *certificateObject) error {
	public, err := c.configEntry(ctx, sb, action, object.xpath+"/public-key")
	if err != nil {
		return err
	}
	hsm, err := c.configEntry(ctx, sb, action, object.xpath+"/private-key-on-hsm")
	if err != nil {
		return err
	}
	object.read, object.onHSM = true, hsm.value() == "yes"
	if leaf := leafOf(public.value()); leaf != nil {
		object.certPEM = leaf
		object.fingerprint = connector.CertificateFingerprint(leaf)
	}
	return nil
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
