// SPDX-License-Identifier: BUSL-1.1

package paloaltotest

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto/infratest"
)

// LogEntry is one decryption log entry.
type LogEntry struct {
	infratest.InspectedSession
	Vsys string
	ID   int
}

const logTime = "2006/01/02 15:04:05"

// StartTraffic puts the firewall into the path to backend: it listens on
// address and passes connections on, inspecting those that the active
// decryption rules of vsys match for destination. It returns the address.
func (s *Server) StartTraffic(address, backend, vsys, destination string) (*infratest.InspectingProxy, string, error) {
	proxy := &infratest.InspectingProxy{
		Backend: backend,
		Match: func() (string, []infratest.InspectionPair, func(infratest.InspectedSession)) {
			return s.match(vsys, destination)
		},
	}
	bound, err := proxy.Start(address)
	return proxy, bound, err
}

// match finds the first enabled inbound inspection rule of the active
// configuration that names destination, and the certificates it holds.
func (s *Server) match(vsys, destination string) (string, []infratest.InspectionPair, func(infratest.InspectedSession)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	entries := s.certificateEntries(s.active)
	for _, rule := range s.effectiveRules(vsys) {
		inbound := rule.at("type", "ssl-inbound-inspection")
		destinations := rule.members("destination")
		if inbound == nil || rule.value("disabled") == "yes" || rule.value("action") != "decrypt" ||
			!slices.Contains(destinations, "any") && !slices.Contains(destinations, destination) {
			continue
		}
		names := rule.members("type", "ssl-inbound-inspection", "certificates")
		if inbound.text != "" {
			names = []string{inbound.text}
		}
		var pairs []infratest.InspectionPair
		for xpath, entry := range entries {
			if slices.Contains(names, entry.name) {
				pairs = append(pairs, infratest.InspectionPair{ChainPEM: []byte(entry.value("public-key")),
					KeyPEM: append([]byte(nil), s.keys[xpath]...)})
			}
		}
		// Log each negotiation under the policy it selected, even if the
		// next commit changes the logging flags or removes this rule.
		decryption := s.hasDecryptionLog()
		logSuccess := !decryption || rule.value("log-success") == "yes"
		logFailure := !decryption || rule.value("log-fail") != "no"
		s.selecting.Add(1)
		return rule.name, pairs, func(session infratest.InspectedSession) {
			// A commit can hold mu while it waits. Release the selection
			// before taking mu again to write this connection's log.
			s.selecting.Done()
			if (session.Error == "" && logSuccess) || (session.Error != "" && logFailure) {
				s.record(vsys, session)
			}
		}
	}
	return "", nil, nil
}

func (s *Server) record(vsys string, session infratest.InspectedSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session.At = session.At.Add(s.skew).In(s.zone)
	s.logs = append(s.logs, LogEntry{InspectedSession: session, Vsys: vsys, ID: len(s.logs) + 1})
}

// Logs returns the decryption log, oldest first.
func (s *Server) Logs() []LogEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]LogEntry(nil), s.logs...)
}

var (
	queryPolicy = regexp.MustCompile(`^\(policy_name eq '([^']*)'\)$`)
	queryPath   = regexp.MustCompile(`^\(path contains '([^']*)'\)$`)
	queryRule   = regexp.MustCompile(`^\(rule eq '([^']*)'\)$`)
	querySource = regexp.MustCompile(`^\(addr\.src in ([0-9a-fA-F.:]+)\)$`)
)

// handleLog serves the log retrieval of the XML API: a query starts a job, and
// the job is read once. Versions before 10.0 have no decryption log, only the
// traffic log with its mark for decrypted sessions.
func (s *Server) handleLog(w http.ResponseWriter, q url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch q.Get("action") {
	case "get":
		id, _ := strconv.Atoi(q.Get("job-id"))
		body, ok := s.logJobs[id]
		if !ok {
			writeError(w, http.StatusOK, 7, "job not found")
			return
		}
		delete(s.logJobs, id)
		writeResult(w, "<job><status>FIN</status><id>"+q.Get("job-id")+"</id></job><log>"+body+"</log>")
	case "":
		kind := q.Get("log-type")
		if kind == "config" {
			s.queryConfigLog(w, q)
			return
		}
		if kind != "decryption" && kind != "traffic" || kind == "decryption" && !s.hasDecryptionLog() {
			writeError(w, http.StatusBadRequest, 17, "this log is not here")
			return
		}
		entries, err := s.query(kind, q.Get("query"))
		if err != nil {
			writeError(w, http.StatusOK, 17, err.Error())
			return
		}
		limit := 20
		if n, err := strconv.Atoi(q.Get("nlogs")); err == nil && n > 0 && n <= 5000 {
			limit = n
		}
		if q.Get("dir") != "forward" {
			slices.Reverse(entries)
		}
		if len(entries) > limit {
			entries = entries[:limit]
		}
		var b strings.Builder
		b.WriteString("<logs count=\"" + strconv.Itoa(len(entries)) + "\" progress=\"100\">")
		for _, e := range entries {
			b.WriteString(s.entryXML(kind, e))
		}
		b.WriteString("</logs>")
		s.startLog(w, b.String())
	default:
		writeError(w, http.StatusBadRequest, 17, "unsupported log action")
	}
}

// hasDecryptionLog reports whether this version keeps one, from 10.0 on.
func (s *Server) hasDecryptionLog() bool {
	major, _ := strconv.Atoi(strings.SplitN(s.version, ".", 2)[0])
	return major >= 10
}

// splitsSides reports whether this version writes the two sides of a session
// into fields of their own, from 12.1.2 on.
func (s *Server) splitsSides() bool {
	var major, minor, patch int
	parts := strings.SplitN(s.version, ".", 3)
	if len(parts) == 3 {
		major, _ = strconv.Atoi(parts[0])
		minor, _ = strconv.Atoi(parts[1])
		patch, _ = strconv.Atoi(parts[2])
	}
	return major > 12 || major == 12 && (minor > 1 || minor == 1 && patch >= 2)
}

func (s *Server) entryXML(kind string, e LogEntry) string {
	field := func(tag, value string) string { return "<" + tag + ">" + escape(value) + "</" + tag + ">" }
	src, sport, _ := net.SplitHostPort(e.Source)
	dst, dport, _ := net.SplitHostPort(e.Destination)
	at := e.At.Format(logTime)
	out := "<entry logid=\"" + strconv.Itoa(e.ID) + "\">" + field("receive_time", at) + field("time_generated", at) +
		field("serial", s.serial) + field("vsys", e.Vsys) + field("sessionid", strconv.Itoa(1000+e.ID)) +
		field("src", src) + field("sport", sport) + field("dst", dst) + field("dport", dport)
	if kind == "traffic" {
		flags := "0x0"
		if e.Error == "" {
			flags = "0x1000000"
		}
		return out + field("rule", "allow-web") + field("flags", flags) + "</entry>"
	}
	prefix := ""
	if s.splitsSides() {
		prefix = "server_"
	}
	return out + field("policy_name", e.Rule) + field("proxy_type", "Inbound") + field("sni", e.ServerName) +
		field(prefix+"cert_serial", e.Serial) + field(prefix+"fingerprint", e.Fingerprint) + field("error", e.Error) + "</entry>"
}

func (s *Server) query(kind, query string) ([]LogEntry, error) {
	entries := append([]LogEntry(nil), s.logs...)
	if query == "" {
		return entries, nil
	}
	for _, clause := range strings.Split(query, " and ") {
		if m := queryPolicy.FindStringSubmatch(clause); m != nil && kind == "decryption" {
			entries = slices.DeleteFunc(entries, func(e LogEntry) bool { return e.Rule != m[1] })
			continue
		}
		if m := querySource.FindStringSubmatch(clause); m != nil {
			entries = slices.DeleteFunc(entries, func(e LogEntry) bool {
				src, _, _ := net.SplitHostPort(e.Source)
				return src != m[1]
			})
			continue
		}
		if queryRule.MatchString(clause) && kind == "traffic" {
			continue
		}
		return nil, errors.New("query not understood")
	}
	return entries, nil
}

// Rule is a decryption rule to put on a stand-in firewall.
type Rule struct {
	Name        string
	Vsys        string
	Destination []string
	// Certificates are object names that were imported.
	Certificates []string
	LogSuccess   bool
	Disabled     bool
}

// AddRule creates a decryption rule for inbound inspection and commits it, as an
// administrator who set the firewall up would.
func (s *Server) AddRule(admin string, rule Rule) error {
	vsys := rule.Vsys
	if vsys == "" {
		vsys = "vsys1"
	}
	element, err := s.ruleElement(rule)
	if err != nil {
		return err
	}
	if err := s.Change(admin, "set", deviceEntry+"/vsys/entry[@name='"+vsys+"']/rulebase/decryption/rules/entry[@name='"+
		rule.Name+"']", element); err != nil {
		return err
	}
	return s.Commit(admin)
}

// effectiveRules are the decryption rules of a virtual system in the order in
// which they are evaluated: those a Panorama puts before the local ones, the
// local ones, and those it puts after.
func (s *Server) effectiveRules(vsys string) []*node {
	var out []*node
	for _, xpath := range []string{
		"/config/panorama/vsys/entry[@name='" + vsys + "']/pre-rulebase/decryption/rules",
		deviceEntry + "/vsys/entry[@name='" + vsys + "']/rulebase/decryption/rules",
		"/config/panorama/vsys/entry[@name='" + vsys + "']/post-rulebase/decryption/rules",
	} {
		if path, err := parseXPath(xpath); err == nil {
			out = append(out, childrenOf(s.active.find(path))...)
		}
	}
	return out
}

// ruleElement is the XML of an inbound inspection rule.
func (s *Server) ruleElement(rule Rule) (string, error) {
	var inbound strings.Builder
	switch {
	case s.holdsSeveral():
		inbound.WriteString("<certificates>")
		for _, c := range rule.Certificates {
			inbound.WriteString("<member>" + escape(c) + "</member>")
		}
		inbound.WriteString("</certificates>")
	case len(rule.Certificates) == 1:
		inbound.WriteString(escape(rule.Certificates[0]))
	default:
		return "", errors.New("this version takes one certificate in a rule")
	}
	var element strings.Builder
	element.WriteString("<from><member>untrust</member></from><to><member>dmz</member></to><source><member>any</member></source><destination>")
	for _, d := range rule.Destination {
		element.WriteString("<member>" + escape(d) + "</member>")
	}
	element.WriteString("</destination><service><member>service-https</member></service><category><member>any</member></category>" +
		"<action>decrypt</action><type><ssl-inbound-inspection>" + inbound.String() + "</ssl-inbound-inspection></type>")
	if rule.LogSuccess {
		element.WriteString("<log-success>yes</log-success>")
	}
	element.WriteString("<log-fail>yes</log-fail>")
	if rule.Disabled {
		element.WriteString("<disabled>yes</disabled>")
	}
	return element.String(), nil
}

// queryConfigLog starts the job of a configuration log query.
func (s *Server) queryConfigLog(w http.ResponseWriter, q url.Values) {
	m := queryPath.FindStringSubmatch(q.Get("query"))
	if m == nil {
		writeError(w, http.StatusOK, 17, "query not understood")
		return
	}
	limit, err := strconv.Atoi(q.Get("nlogs"))
	if err != nil || limit < 1 {
		limit = 20
	}
	var b strings.Builder
	b.WriteString("<logs>")
	for i := len(s.configLog) - 1; i >= 0 && limit > 0; i-- {
		e := s.configLog[i]
		if !strings.Contains(e.path, m[1]) {
			continue
		}
		limit--
		b.WriteString("<entry><seqno>" + strconv.Itoa(e.seq) + "</seqno><time_generated>" + e.at.Format(logTime) + "</time_generated><admin>" +
			escape(e.admin) + "</admin><cmd>" + e.cmd + "</cmd><path>" + escape(e.path) + "</path></entry>")
	}
	b.WriteString("</logs>")
	s.startLog(w, b.String())
}

// startLog keeps the answer of a log query until its job is read.
func (s *Server) startLog(w http.ResponseWriter, body string) {
	id := 1
	for {
		if _, taken := s.logJobs[id]; !taken {
			break
		}
		id++
	}
	s.logJobs[id] = body
	writeResult(w, "<msg><line>query job enqueued with jobid "+strconv.Itoa(id)+"</line></msg><job>"+strconv.Itoa(id)+"</job>")
}
