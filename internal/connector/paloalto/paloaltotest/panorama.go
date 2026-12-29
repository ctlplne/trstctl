// SPDX-License-Identifier: BUSL-1.1

package paloaltotest

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// A Panorama keeps device groups, templates and template stacks, commits them
// to its own configuration and pushes them to the firewalls it manages. It
// passes a request with target=SERIAL on to that firewall.

// PanoramaVersion is the version of a stand-in Panorama unless Options name one.
const PanoramaVersion = "11.1.4"

type panoramaState struct {
	parents map[string]string // device group -> parent, "" at the top
	devices map[string]*managed
	order   []string
}

// managed is a firewall as its Panorama knows it.
type managed struct {
	firewall  *Server
	connected bool
	// view is what was pushed to the firewall, in Panorama's own shape, and
	// applied says which committed changes are in it.
	view    *node
	applied map[int]bool
	// failPush makes the next push to this firewall fail.
	failPush int
}

type pushOrder struct {
	group   string
	serials []string
	// admin limits the push to one administrator's committed changes; "" pushes
	// everything.
	admin string
	// only limits the push to what the templates hold, or to the policy of the
	// device groups; "" pushes both.
	only string
}

const (
	templatesOnly = "templates"
	policyOnly    = "policy"
)

// ofTemplate reports whether a change is one of a template or template stack.
func (c change) ofTemplate() bool {
	return strings.Contains(c.xpath, "/template/") || strings.Contains(c.xpath, "/template-stack/")
}

type pushResult struct {
	serial, result, detail string
}

// NewPanorama starts a stand-in Panorama.
func NewPanorama(apiKey []byte, options Options) *Server {
	s := NewDevicePanorama(apiKey, options)
	s.srv = httptest.NewServer(s.Handler())
	return s
}

// NewDevicePanorama returns a stand-in Panorama without a listener.
func NewDevicePanorama(apiKey []byte, options Options) *Server {
	if options.Version == "" {
		options.Version = PanoramaVersion
	}
	if options.Serial == "" {
		options.Serial = "000700000009"
	}
	if options.Hostname == "" {
		options.Hostname = "panorama-standin"
	}
	s := NewDevice(apiKey, options)
	s.panorama = &panoramaState{parents: map[string]string{}, devices: map[string]*managed{}}
	return s
}

func groupPath(group string) string {
	if group == "shared" {
		return sharedPath
	}
	return deviceEntry + "/device-group/entry[@name='" + group + "']"
}

func templatePath(template string) string {
	return deviceEntry + "/template/entry[@name='" + template + "']"
}

// AddDeviceGroup, AddTemplate, AddTemplateStack and Manage set a Panorama up as
// its administrator would; each commits.
func (s *Server) AddDeviceGroup(name, parent string) error {
	s.mu.Lock()
	s.panorama.parents[name] = parent
	s.mu.Unlock()
	return s.setUp(groupPath(name), "<description>"+escape(name)+"</description>")
}

func (s *Server) AddTemplate(name string) error {
	return s.setUp(templatePath(name)+"/config/shared", "<description>"+escape(name)+"</description>")
}

// AddTemplateStack makes a stack of templates, the first with the highest
// priority, and assigns firewalls to it.
func (s *Server) AddTemplateStack(name string, templates, serials []string) error {
	var b strings.Builder
	b.WriteString("<templates>")
	for _, t := range templates {
		b.WriteString("<member>" + escape(t) + "</member>")
	}
	b.WriteString("</templates><devices>")
	for _, serial := range serials {
		b.WriteString(`<entry name="` + escape(serial) + `"/>`)
	}
	b.WriteString("</devices>")
	return s.setUp(deviceEntry+"/template-stack/entry[@name='"+name+"']", b.String())
}

// Manage connects a firewall to the Panorama and puts it in a device group.
func (s *Server) Manage(firewall *Server, group string) error {
	serial := firewall.serial
	s.mu.Lock()
	if s.panorama.devices[serial] == nil {
		s.panorama.order = append(s.panorama.order, serial)
	}
	s.mu.Unlock()
	var b strings.Builder
	b.WriteString(`<devices><entry name="` + escape(serial) + `"><vsys>`)
	for _, v := range firewall.vsys {
		b.WriteString(`<entry name="` + escape(v) + `"/>`)
	}
	b.WriteString("</vsys></entry></devices>")
	s.mu.Lock()
	s.panorama.devices[serial] = &managed{firewall: firewall, connected: true, applied: map[int]bool{}}
	s.mu.Unlock()
	if err := s.setUp(groupPath(group), b.String()); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	device := s.panorama.devices[serial]
	device.view = s.active.clone()
	for i := range s.history {
		device.applied[i] = true
	}
	return nil
}

func (s *Server) setUp(xpath, element string) error {
	if err := s.Change(Administrator, "set", xpath, element); err != nil {
		return err
	}
	return s.Commit(Administrator)
}

// AddPanoramaRule puts an inbound inspection rule into a rulebase of a device
// group ("shared" for the shared one) and commits.
func (s *Server) AddPanoramaRule(group, rulebase string, rule Rule) error {
	element, err := s.ruleElement(rule)
	if err != nil {
		return err
	}
	return s.setUp(groupPath(group)+"/"+rulebase+"/decryption/rules/entry[@name='"+rule.Name+"']", element)
}

// Push pushes everything that is committed to every connected firewall, as an
// administrator does: the job list keeps it.
func (s *Server) Push() error { return s.pushByHand("") }

// PushTemplates pushes the templates alone, and PushPolicy the policy of the
// device groups without them, as an administrator may.
func (s *Server) PushTemplates() error { return s.pushByHand(templatesOnly) }

// PushPolicy is documented at PushTemplates.
func (s *Server) PushPolicy() error { return s.pushByHand(policyOnly) }

func (s *Server) pushByHand(only string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	j := &job{id: len(s.jobs) + 1, kind: "CommitAll", admin: Administrator, push: &pushOrder{serials: slices.Clone(s.panorama.order), only: only},
		readyAt: s.clock()}
	s.jobs = append(s.jobs, j)
	s.runPush(j)
	j.done, j.finished = true, s.now()
	for _, result := range j.results {
		if result.result != "OK" {
			return errors.New(result.serial + ": " + result.detail)
		}
	}
	return nil
}

// SetConnected takes a firewall away from its Panorama, or brings it back.
func (s *Server) SetConnected(serial string, connected bool) {
	s.mu.Lock()
	device := s.panorama.devices[serial]
	device.connected = connected
	s.mu.Unlock()
}

// FailPush makes the next n pushes to the firewall fail.
func (s *Server) FailPush(serial string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.panorama.devices[serial].failPush = n
}

// PushedSerials names the firewalls of each push job.
func (s *Server) PushedSerials() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out [][]string
	for _, j := range s.jobs {
		if j.push != nil {
			out = append(out, slices.Clone(j.push.serials))
		}
	}
	return out
}

func (s *Server) servePanorama(w http.ResponseWriter, admin string, q url.Values, file []byte, multipart bool) bool {
	if target := q.Get("target"); target != "" {
		s.mu.Lock()
		s.settle()
		device := s.panorama.devices[target]
		connected := device != nil && device.connected
		s.mu.Unlock()
		if !connected {
			writeError(w, http.StatusOK, 13, target+" is not connected")
			return true
		}
		passed := url.Values{}
		for k, v := range q {
			if k != "target" {
				passed[k] = v
			}
		}
		device.firewall.serveThrough(w, admin, passed, file, multipart)
		return true
	}
	cmd, _ := parseElements(q.Get("cmd"))
	command := &node{tag: "root", children: cmd}
	switch {
	case q.Get("type") == "commit" && q.Get("action") == "all":
		s.handlePush(w, admin, command)
	case q.Get("type") == "op" && command.at("show", "devices", "all") != nil:
		s.showDevices(w)
	case q.Get("type") == "op" && command.at("show", "dg-hierarchy") != nil:
		s.showHierarchy(w)
	case q.Get("type") == "op" && command.at("show", "devicegroups") != nil:
		s.showDeviceGroups(w)
	default:
		return false
	}
	return true
}

// serveThrough is a request that the firewall's Panorama passed on: the
// Panorama has checked the key.
func (s *Server) serveThrough(w http.ResponseWriter, admin string, q url.Values, file []byte, multipart bool) {
	s.mu.Lock()
	offline := s.offline
	if s.admins[admin] == nil {
		s.admins[admin] = []byte("through-panorama:" + admin)
	}
	s.mu.Unlock()
	if offline {
		drop(w)
		return
	}
	s.serve(w, admin, q, file, multipart)
}

func (s *Server) showDevices(w http.ResponseWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	b.WriteString("<devices>")
	for _, serial := range s.panorama.order {
		device := s.panorama.devices[serial]
		connected, multi := "no", "no"
		if device.connected {
			connected = "yes"
		}
		if len(device.firewall.vsys) > 1 {
			multi = "yes"
		}
		b.WriteString(`<entry name="` + escape(serial) + `"><serial>` + escape(serial) + "</serial><hostname>" + escape(device.firewall.host) +
			"</hostname><connected>" + connected + "</connected><sw-version>" + escape(device.firewall.version) + "</sw-version><multi-vsys>" + multi + "</multi-vsys></entry>")
	}
	b.WriteString("</devices>")
	writeResult(w, b.String())
}

func (s *Server) showHierarchy(w http.ResponseWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var write func(b *strings.Builder, parent string)
	write = func(b *strings.Builder, parent string) {
		var names []string
		for name, p := range s.panorama.parents {
			if p == parent {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			b.WriteString(`<dg name="` + escape(name) + `">`)
			write(b, name)
			b.WriteString("</dg>")
		}
	}
	var b strings.Builder
	b.WriteString("<dg-hierarchy>")
	write(&b, "")
	b.WriteString("</dg-hierarchy>")
	writeResult(w, b.String())
}

// outOfSync reports whether a committed change of the policy has not reached
// the firewall: the shared policy status says nothing about templates.
func (s *Server) outOfSync(serial string) bool {
	device := s.panorama.devices[serial]
	for i := range s.history {
		if !device.applied[i] && !s.history[i].ofTemplate() {
			return true
		}
	}
	return false
}

func (s *Server) showDeviceGroups(w http.ResponseWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	var b strings.Builder
	b.WriteString("<devicegroups>")
	for name := range s.panorama.parents {
		b.WriteString(`<entry name="` + escape(name) + `"><devices>`)
		for _, serial := range s.groupMembers(s.active, name) {
			status := "In Sync"
			if s.outOfSync(serial) {
				status = "Out of Sync"
			}
			b.WriteString(`<entry name="` + escape(serial) + `"><shared-policy-status>` + status + "</shared-policy-status></entry>")
		}
		b.WriteString("</devices></entry>")
	}
	b.WriteString("</devicegroups>")
	writeResult(w, b.String())
}

func (s *Server) groupMembers(config *node, group string) []string {
	path, err := parseXPath(groupPath(group) + "/devices")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range childrenOf(config.find(path)) {
		out = append(out, e.name)
	}
	return out
}

func (s *Server) handlePush(w http.ResponseWriter, admin string, command *node) {
	policy := command.at("commit-all", "shared-policy")
	entry := policy.at("device-group", "entry")
	if entry == nil || entry.name == "" || policy.value("include-template") != "yes" {
		writeError(w, http.StatusOK, 17, "this stand-in takes a push of one device group with include-template yes")
		return
	}
	order := &pushOrder{group: entry.name}
	for _, e := range childrenOf(entry.child("devices")) {
		order.serials = append(order.serials, e.name)
	}
	if admins := policy.members("admin"); len(admins) == 1 {
		if !s.holdsSeveral() {
			writeError(w, http.StatusOK, 17, "a push of one administrator's changes starts with PAN-OS 10.2")
			return
		}
		order.admin = admins[0]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	members := s.groupMembers(s.active, order.group)
	for _, serial := range order.serials {
		if !slices.Contains(members, serial) {
			writeError(w, http.StatusOK, 12, serial+" is not in device group "+order.group)
			return
		}
	}
	if len(order.serials) == 0 {
		writeError(w, http.StatusOK, 12, "a push names its firewalls")
		return
	}
	for holder := range s.commitLocks {
		if holder != admin {
			writeError(w, http.StatusOK, 13, "A commit lock is held by "+holder)
			return
		}
	}
	j := &job{id: len(s.jobs) + 1, kind: "CommitAll", admin: admin, description: policy.value("description"),
		push: order, readyAt: s.clock().Add(s.jobDelay)}
	s.jobs = append(s.jobs, j)
	writeResult(w, "<job>"+strconv.Itoa(j.id)+"</job>")
}

// runPush pushes to each firewall of the job and records how it went.
func (s *Server) runPush(j *job) {
	for _, serial := range j.push.serials {
		j.results = append(j.results, s.pushTo(serial, j.push))
		if j.results[len(j.results)-1].result != "OK" {
			j.failed = "push failed on " + serial
		}
	}
}

// pushTo applies the committed changes that the firewall does not have yet,
// those of one administrator or all, and writes the result into the firewall.
func (s *Server) pushTo(serial string, order *pushOrder) pushResult {
	device := s.panorama.devices[serial]
	out := pushResult{serial: serial, result: "FAIL"}
	switch {
	case !device.connected:
		out.detail = "the firewall is not connected"
		return out
	case device.failPush > 0:
		device.failPush--
		out.detail = "simulated push failure"
		return out
	}
	view := device.view.clone()
	var taken []int
	for i, c := range s.history {
		wanted := order.only == "" || c.ofTemplate() == (order.only == templatesOnly)
		if !device.applied[i] && wanted && (order.admin == "" || c.admin == order.admin) {
			applyChange(view, c)
			taken = append(taken, i)
		}
	}
	if err := s.materialize(serial, device, view); err != nil {
		out.detail = err.Error()
		return out
	}
	device.view = view
	for _, i := range taken {
		device.applied[i] = true
	}
	out.result = "OK"
	return out
}

// chain is the device groups that a firewall's group inherits from, top first,
// ending with the group itself.
func (s *Server) chain(view *node, serial string) []string {
	for name := range s.panorama.parents {
		if !slices.Contains(s.groupMembers(view, name), serial) {
			continue
		}
		var out []string
		for at := name; at != ""; at = s.panorama.parents[at] {
			out = append([]string{at}, out...)
		}
		return out
	}
	return nil
}

// materialize writes what a firewall gets from a push: the rules of its device
// group chain and the certificates of its template stack. A local object of the
// same name stays and hides the pushed one. A version before 10.2 keeps only the
// alphabetically first certificate of a rule.
func (s *Server) materialize(serial string, device *managed, view *node) error {
	fw := device.firewall
	groups := s.chain(view, serial)
	find := func(config *node, xpath string) *node {
		path, err := parseXPath(xpath)
		if err != nil {
			return nil
		}
		return config.find(path)
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	next := fw.active.clone()
	next.remove([]step{{tag: "config"}, {tag: "panorama"}})
	// A push carries everything that the groups hold, not the rules alone:
	// whatever a test changes there shows on the firewall when it was pushed.
	for _, v := range fw.vsys {
		path, err := parseXPath("/config/panorama/vsys/entry[@name='" + v + "']")
		if err != nil {
			return err
		}
		at := next.ensure(path)
		chain := append([]string{"shared"}, groups...)
		for i, group := range chain {
			// What stands after the local rules comes from the innermost group
			// first.
			for tag, from := range map[string]string{"pre-rulebase": group, "post-rulebase": chain[len(chain)-1-i]} {
				if part := find(view, groupPath(from)+"/"+tag); part != nil {
					at.merge([]*node{part})
				}
			}
			for _, child := range childrenOf(find(view, groupPath(group))) {
				switch child.tag {
				case "devices", "description", "pre-rulebase", "post-rulebase":
				default:
					at.merge([]*node{child})
				}
			}
		}
		if !fw.holdsSeveral() {
			at.walk(keepFirstCertificate)
		}
	}
	certificates, err := parseXPath(sharedPath + "/certificate")
	if err != nil {
		return err
	}
	holder := next.ensure(certificates)
	holder.children = slices.DeleteFunc(holder.children, func(e *node) bool { return e.src == "tpl" })
	keys := map[string][]byte{}
	for _, stack := range childrenOf(find(view, deviceEntry+"/template-stack")) {
		if !slices.ContainsFunc(childrenOf(stack.child("devices")), func(d *node) bool { return d.name == serial }) {
			continue
		}
		for _, template := range stack.members("templates") {
			// Everything else that the template holds goes along.
			for _, child := range childrenOf(find(view, templatePath(template)+"/config/shared")) {
				if child.tag != "certificate" && child.tag != "description" {
					path, err := parseXPath("/config/panorama/template/" + template)
					if err != nil {
						return err
					}
					next.ensure(path).merge([]*node{child})
				}
			}
			part := templatePath(template) + "/config/shared/certificate"
			entries := childrenOf(find(view, part))
			for _, v := range fw.vsys {
				within := templatePath(template) + "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='" + v + "']/certificate"
				entries = append(slices.Clone(entries), childrenOf(find(view, within))...)
			}
			for _, entry := range entries {
				if slices.ContainsFunc(holder.children, func(e *node) bool { return e.name == entry.name }) {
					continue // a template higher in the stack, or a local object
				}
				copied := entry.clone()
				copied.walk(func(n *node) { n.src = "tpl" })
				holder.children = append(holder.children, copied)
				xpath := sharedPath + "/certificate/entry[@name='" + entry.name + "']"
				keys[xpath] = s.templateKey(template, fw.vsys, entry.name)
			}
		}
	}
	for xpath, key := range keys {
		secret.Wipe(fw.keys[xpath])
		fw.keys[xpath] = key
	}
	if err := fw.validatePushed(next); err != nil {
		return err
	}
	fw.selecting.Wait()
	fw.active = next
	return nil
}

// validatePushed refuses a push whose rules name a certificate that the
// firewall would not have.
func (s *Server) validatePushed(config *node) error {
	exists := map[string]bool{}
	for _, entry := range s.certificateEntries(config) {
		exists[entry.name] = true
	}
	var missing string
	if rules := config.child("panorama"); rules != nil {
		rules.walk(func(n *node) {
			if n.tag != "ssl-inbound-inspection" {
				return
			}
			for _, name := range append(n.members("certificates"), strings.TrimSpace(n.text)) {
				if name != "" && !exists[name] {
					missing = name
				}
			}
		})
	}
	if missing != "" {
		return errors.New("certificate " + missing + " is not on the firewall")
	}
	return nil
}

// AddTemplateCertificate imports a certificate and key into the shared part of
// a template, as an administrator did by hand, and commits.
func (s *Server) AddTemplateCertificate(template, name string, chain, key []byte) error {
	xpath := templatePath(template) + "/config/shared/certificate/entry[@name='" + name + "']"
	s.mu.Lock()
	s.keys[xpath] = append([]byte(nil), key...)
	s.mu.Unlock()
	return s.setUp(xpath, "<public-key>"+escape(strings.TrimSpace(string(chain)))+"</public-key><private-key>"+privateKeyMark+"</private-key>")
}

// templateKey is the private key of a template's certificate, shared or of a
// virtual system.
func (s *Server) templateKey(template string, vsys []string, name string) []byte {
	places := []string{templatePath(template) + "/config/shared"}
	for _, v := range vsys {
		places = append(places, templatePath(template)+"/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='"+v+"']")
	}
	for _, place := range places {
		if key := s.keys[place+"/certificate/entry[@name='"+name+"']"]; len(key) > 0 {
			return append([]byte(nil), key...)
		}
	}
	return nil
}

// keepFirstCertificate is what a version before 10.2 makes of a pushed rule.
func keepFirstCertificate(n *node) {
	if n.tag != "ssl-inbound-inspection" {
		return
	}
	names := n.members("certificates")
	if n.text != "" {
		names = []string{n.text}
	}
	slices.Sort(names)
	n.children = nil
	if len(names) > 0 {
		n.text = names[0]
	}
}
