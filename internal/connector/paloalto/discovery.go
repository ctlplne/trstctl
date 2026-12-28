// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"context"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// Which decryption rules inspect which server: read from the firewall's active
// configuration, and matched with the certificates that the inventory saw at
// servers. Nothing is changed.

// InspectionRule is one enabled SSL Inbound Inspection rule.
type InspectionRule struct {
	Vsys string `json:"vsys"`
	Name string `json:"rule"`
	// Destinations are the addresses that the rule matches, with address objects
	// resolved where they name one address or network.
	Destinations []string `json:"destinations"`
	Services     []string `json:"services"`
	LogsSuccess  bool     `json:"logs_successful_handshakes"`
	// Certificates are the certificates that the rule holds.
	Certificates []InspectionCertificate `json:"certificates"`
}

// InspectionCertificate is a certificate of a rule.
type InspectionCertificate struct {
	Object      string    `json:"object"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Names       []string  `json:"names,omitempty"`
	NotAfter    time.Time `json:"not_after"`
	KeyInHSM    bool      `json:"key_in_hsm,omitempty"`
}

// Device is the firewall that was read.
type Device struct {
	Serial, Hostname, Version string
}

// DiscoverInspection names the firewall and lists the inbound inspection rules
// of every virtual system of its active configuration.
func (c *Connector) DiscoverInspection(ctx context.Context, sb connector.Sandbox) (Device, []InspectionRule, error) {
	info, err := c.systemInfo(ctx, sb)
	if err != nil {
		return Device{}, nil, err
	}
	rules, err := c.inspectionRules(ctx, sb)
	return Device{Serial: info.serial, Hostname: info.hostname, Version: info.version}, rules, err
}

func (c *Connector) inspectionRules(ctx context.Context, sb connector.Sandbox) ([]InspectionRule, error) {
	// Names first: a virtual system's subtree holds its certificates and their
	// sealed private keys.
	systems, err := c.entryNames(ctx, sb, "show", deviceEntryPath+"/vsys")
	if err != nil {
		return nil, err
	}
	var out []InspectionRule
	for _, vsys := range systems {
		if !vsysName.MatchString(vsys) {
			continue
		}
		// The firewall's own rules, and those that a Panorama pushed before and
		// after them.
		rules := &element{}
		for _, at := range []string{
			"/config/panorama/vsys/entry[@name='" + vsys + "']/pre-rulebase/decryption/rules",
			deviceEntryPath + "/vsys/entry[@name='" + vsys + "']/rulebase/decryption/rules",
			"/config/panorama/vsys/entry[@name='" + vsys + "']/post-rulebase/decryption/rules",
		} {
			part, err := c.configEntry(ctx, sb, "show", at)
			if err != nil {
				return nil, err
			}
			if part != nil {
				rules.Nodes = append(rules.Nodes, part.Nodes...)
			}
		}
		var used []string
		for j := range rules.Nodes {
			if view, err := viewRule(&rules.Nodes[j]); err == nil {
				used = append(used, view.certificates...)
			}
		}
		objects, err := c.certificateObjects(ctx, sb, "show", firewallHolders(vsys), func(name string) bool { return slices.Contains(used, name) })
		if err != nil {
			return nil, err
		}
		addresses, err := c.addressObjects(ctx, sb, vsys)
		if err != nil {
			return nil, err
		}
		for j := range rules.Nodes {
			rule := &rules.Nodes[j]
			if rule.at("type", "ssl-inbound-inspection") == nil {
				continue
			}
			view, err := viewRule(rule)
			if err != nil {
				continue // disabled, or not decrypting
			}
			found := InspectionRule{Vsys: vsys, Name: rule.name(), Services: rule.child("service").members(), LogsSuccess: view.logSuccess}
			for _, d := range rule.child("destination").members() {
				if value, ok := addresses[d]; ok {
					d = value
				}
				found.Destinations = append(found.Destinations, d)
			}
			for _, name := range view.certificates {
				object := objects[name]
				certificate := InspectionCertificate{Object: name, Fingerprint: object.fingerprint, KeyInHSM: object.onHSM}
				if info, err := certinfo.Inspect(object.certPEM); err == nil {
					certificate.Names, certificate.NotAfter = info.Names(), info.NotAfter
				}
				found.Certificates = append(found.Certificates, certificate)
			}
			out = append(out, found)
		}
	}
	return out, nil
}

// addressObjects maps the names of address objects to their address or network.
func (c *Connector) addressObjects(ctx context.Context, sb connector.Sandbox, vsys string) (map[string]string, error) {
	out := map[string]string{}
	for _, holder := range []string{"/config/shared", deviceEntryPath + "/vsys/entry[@name='" + vsys + "']"} {
		list, err := c.configEntry(ctx, sb, "show", holder+"/address")
		if err != nil {
			return nil, err
		}
		if list == nil {
			continue
		}
		for i := range list.Nodes {
			if value := list.Nodes[i].value("ip-netmask"); value != "" {
				out[list.Nodes[i].name()] = value
			}
		}
	}
	return out, nil
}

// ServerCertificate is a certificate that the inventory saw at a server.
type ServerCertificate struct {
	Address     string // an IP address, with or without a port
	Name        string // what a person calls the server
	Names       []string
	Fingerprint string
}

// What does not fit between a rule and the servers.
const (
	FindingCertificateUnused = "certificate_without_server"
	FindingServerNotInRule   = "server_certificate_not_in_rule"
	FindingEndsSoon          = "certificate_ends_soon"
	FindingNotLogged         = "successful_handshakes_not_logged"
)

// InspectedServer is one certificate of a rule with the servers it belongs to.
type InspectedServer struct {
	Vsys        string   `json:"vsys"`
	Rule        string   `json:"rule"`
	Object      string   `json:"object,omitempty"`
	Fingerprint string   `json:"fingerprint"`
	Servers     []string `json:"servers"`
	// ServerCount is how many servers there are; Servers names the first of them.
	ServerCount int `json:"server_count"`
	// MatchedBy says how the servers were found: "certificate" or "address".
	MatchedBy string   `json:"matched_by,omitempty"`
	Findings  []string `json:"findings,omitempty"`
}

// maxNamedServers is how many servers one line names. A rule whose destination
// is a wide network covers every server of the inventory, so above this number
// the servers that are not in the rule are counted in one line, not listed one
// line each.
const maxNamedServers = 10

// named keeps the first names of a line and counts them all.
func (s *InspectedServer) named() {
	sort.Strings(s.Servers)
	s.Servers = slices.Compact(s.Servers)
	s.ServerCount = len(s.Servers)
	s.Servers = s.Servers[:min(len(s.Servers), maxNamedServers)]
}

// AssociateServers says which server each certificate of each rule belongs to:
// by the certificate that was seen at a server, else by the address in the rule.
func AssociateServers(rules []InspectionRule, seen []ServerCertificate, now time.Time, soon time.Duration) []InspectedServer {
	var out []InspectedServer
	for _, rule := range rules {
		var atRule []ServerCertificate // servers that the rule's addresses cover
		destinations := parseDestinations(rule.Destinations)
		for _, s := range seen {
			if destinations.cover(s.Address) {
				atRule = append(atRule, s)
			}
		}
		for _, certificate := range rule.Certificates {
			entry := InspectedServer{Vsys: rule.Vsys, Rule: rule.Name, Object: certificate.Object, Fingerprint: certificate.Fingerprint}
			for _, s := range seen {
				if sameFingerprint(s.Fingerprint, certificate.Fingerprint) {
					entry.Servers, entry.MatchedBy = append(entry.Servers, s.Name), "certificate"
				}
			}
			if len(entry.Servers) == 0 {
				entry.Findings = append(entry.Findings, FindingCertificateUnused)
				for _, s := range atRule {
					if slices.ContainsFunc(certificate.Names, func(n string) bool {
						return strings.EqualFold(n, s.Name) || slices.ContainsFunc(s.Names, func(o string) bool { return strings.EqualFold(n, o) })
					}) {
						entry.Servers, entry.MatchedBy = append(entry.Servers, s.Name), "address"
					}
				}
			}
			if !certificate.NotAfter.IsZero() && certificate.NotAfter.Before(now.Add(soon)) {
				entry.Findings = append(entry.Findings, FindingEndsSoon)
			}
			if !rule.LogsSuccess {
				entry.Findings = append(entry.Findings, FindingNotLogged)
			}
			entry.named()
			out = append(out, entry)
		}
		var missing []InspectedServer
		for _, s := range atRule {
			if !slices.ContainsFunc(rule.Certificates, func(c InspectionCertificate) bool { return sameFingerprint(c.Fingerprint, s.Fingerprint) }) {
				missing = append(missing, InspectedServer{Vsys: rule.Vsys, Rule: rule.Name, Fingerprint: s.Fingerprint,
					Servers: []string{s.Name}, ServerCount: 1, MatchedBy: "address", Findings: []string{FindingServerNotInRule}})
			}
		}
		if len(missing) > maxNamedServers {
			many := missing[0]
			for _, other := range missing[1:] {
				many.Servers = append(many.Servers, other.Servers...)
			}
			many.named()
			many.Fingerprint = "" // each of them has a certificate of its own
			missing = []InspectedServer{many}
		}
		out = append(out, missing...)
	}
	return out
}

// ruleDestinations are the addresses and networks of a rule, read once for all
// servers. "any" and object names are neither: they would assign every server to
// the rule.
type ruleDestinations struct {
	addresses []netip.Addr
	networks  []netip.Prefix
}

func parseDestinations(destinations []string) ruleDestinations {
	var out ruleDestinations
	for _, d := range destinations {
		if one, err := netip.ParseAddr(d); err == nil {
			out.addresses = append(out.addresses, one)
		} else if network, err := netip.ParsePrefix(d); err == nil {
			out.networks = append(out.networks, network)
		}
	}
	return out
}

// cover reports whether one of the destinations is, or holds, the address.
func (r ruleDestinations) cover(address string) bool {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		withPort, err := netip.ParseAddrPort(address)
		if err != nil {
			return false
		}
		ip = withPort.Addr()
	}
	return slices.Contains(r.addresses, ip) || slices.ContainsFunc(r.networks, func(n netip.Prefix) bool { return n.Contains(ip) })
}
