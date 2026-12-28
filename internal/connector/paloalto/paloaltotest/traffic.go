// SPDX-License-Identifier: BUSL-1.1

package paloaltotest

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/infratest"
)

// LogEntry is one decryption log entry.
type LogEntry struct {
	infratest.InspectedSession
	Vsys string
}

const logTime = "2006/01/02 15:04:05"

// StartTraffic puts the firewall into the path to backend: it listens on
// address and passes connections on, inspecting those that the active
// decryption rules of vsys match for destination. It returns the address.
func (s *Server) StartTraffic(address, backend, vsys, destination string) (*infratest.InspectingProxy, string, error) {
	proxy := &infratest.InspectingProxy{
		Backend: backend,
		Match:   func() (string, []infratest.InspectionPair, bool) { return s.match(vsys, destination) },
		Record:  func(session infratest.InspectedSession) { s.record(vsys, session) },
	}
	bound, err := proxy.Start(address)
	return proxy, bound, err
}

// match finds the first enabled inbound inspection rule of the active
// configuration that names destination, and the certificates it holds.
func (s *Server) match(vsys, destination string) (string, []infratest.InspectionPair, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	path, err := parseXPath(deviceEntry + "/vsys/entry[@name='" + vsys + "']/rulebase/decryption/rules")
	if err != nil {
		return "", nil, false
	}
	rules := s.active.find(path)
	entries := s.certificateEntries(s.active)
	for _, rule := range childrenOf(rules) {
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
		return rule.name, pairs, true
	}
	return "", nil, false
}

// record keeps the entry that the rule's log settings ask for: a failed
// session unless the rule says no, a successful one only when it says yes.
func (s *Server) record(vsys string, session infratest.InspectedSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := parseXPath(deviceEntry + "/vsys/entry[@name='" + vsys + "']/rulebase/decryption/rules/entry[@name='" + session.Rule + "']")
	if err != nil {
		return
	}
	rule := s.active.find(path)
	if rule == nil || session.Error == "" && rule.value("log-success") != "yes" || session.Error != "" && rule.value("log-fail") == "no" {
		return
	}
	s.logs = append(s.logs, LogEntry{InspectedSession: session, Vsys: vsys})
}

// Logs returns the decryption log, oldest first.
func (s *Server) Logs() []LogEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]LogEntry(nil), s.logs...)
}

var (
	queryPolicy = regexp.MustCompile(`^\(policy_name eq '([^']*)'\)$`)
	querySince  = regexp.MustCompile(`^\(receive_time geq '([^']*)'\)$`)
)

// handleLog serves the log retrieval of the XML API: a query starts a job, and
// the job is read once.
func (s *Server) handleLog(w http.ResponseWriter, q url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch q.Get("action") {
	case "get":
		id, _ := strconv.Atoi(q.Get("job-id"))
		entries, ok := s.logJobs[id]
		if !ok {
			writeError(w, http.StatusOK, 7, "job not found")
			return
		}
		delete(s.logJobs, id)
		var b strings.Builder
		b.WriteString("<job><status>FIN</status><id>" + q.Get("job-id") + "</id></job><log><logs count=\"" +
			strconv.Itoa(len(entries)) + "\" progress=\"100\">")
		for _, e := range entries {
			b.WriteString("<entry><receive_time>" + e.At.Format(logTime) + "</receive_time><serial>" + escape(s.serial) +
				"</serial><vsys>" + escape(e.Vsys) + "</vsys><policy_name>" + escape(e.Rule) + "</policy_name>" +
				"<proxy_type>Inbound</proxy_type><sni>" + escape(e.ServerName) + "</sni><cert_serial>" + escape(e.Serial) +
				"</cert_serial><fingerprint>" + escape(e.Fingerprint) + "</fingerprint><error>" + escape(e.Error) +
				"</error></entry>")
		}
		b.WriteString("</logs></log>")
		writeResult(w, b.String())
	case "":
		if q.Get("log-type") != "decryption" {
			writeError(w, http.StatusBadRequest, 17, "only the decryption log is here")
			return
		}
		entries, err := s.query(q.Get("query"))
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
		id := len(s.logJobs) + 1
		for s.logJobs[id] != nil {
			id++
		}
		s.logJobs[id] = append([]LogEntry{}, entries...)
		writeResult(w, "<msg><line>query job enqueued with jobid "+strconv.Itoa(id)+"</line></msg><job>"+strconv.Itoa(id)+"</job>")
	default:
		writeError(w, http.StatusBadRequest, 17, "unsupported log action")
	}
}

func (s *Server) query(query string) ([]LogEntry, error) {
	entries := append([]LogEntry(nil), s.logs...)
	if query == "" {
		return entries, nil
	}
	for _, clause := range strings.Split(query, " and ") {
		if m := queryPolicy.FindStringSubmatch(clause); m != nil {
			entries = slices.DeleteFunc(entries, func(e LogEntry) bool { return e.Rule != m[1] })
			continue
		}
		if m := querySince.FindStringSubmatch(clause); m != nil {
			since, err := time.ParseInLocation(logTime, m[1], time.Local)
			if err == nil {
				entries = slices.DeleteFunc(entries, func(e LogEntry) bool { return e.At.Before(since.Truncate(time.Second)) })
				continue
			}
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
		return errors.New("this version takes one certificate in a rule")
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
	if err := s.Change(admin, "set", deviceEntry+"/vsys/entry[@name='"+vsys+"']/rulebase/decryption/rules/entry[@name='"+
		rule.Name+"']", element.String()); err != nil {
		return err
	}
	return s.Commit(admin)
}
