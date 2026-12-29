// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// The firewall's log says whether the connection that an agent made was
// inspected. An entry counts only for that connection: the source address that
// the agent connected from, the destination it connected to, and its time on the
// firewall's own clock. With several servers behind one rule, each connection
// needs an entry of its own.
//
// PAN-OS has a decryption log from 10.0 on, which names the certificate. Before
// that the traffic log marks a decrypted session and names no certificate.

const (
	logEntries = "200"
	// clockAllowance is how far apart the agent's time of a connection and the
	// firewall's entry for it may be, after the firewall's clock is read.
	clockAllowance = 2 * time.Minute
	// decryptedFlag is the traffic log's mark of a decrypted session.
	decryptedFlag = 0x01000000
	firewallTime  = "2006/01/02 15:04:05"
)

// connection is what an entry has to match to be the entry of one probe.
type connection struct {
	source, sourcePort string
	destinations       []string // empty: the address could not be resolved
	destinationPort    string
	at                 time.Time // on the firewall's clock
	serverName         string
}

// sourceOf reads the address that a probe connected from: "ip" or "ip:port".
func sourceOf(from string) (address, port string) {
	if host, p, err := net.SplitHostPort(from); err == nil {
		from, port = host, p
	}
	if net.ParseIP(from) == nil {
		return "", ""
	}
	return from, port
}

// firewallNow reads the firewall's clock as a wall time, so that log times,
// which carry no zone, compare with it.
func (r *phaseRun) firewallNow(ctx context.Context) (time.Time, error) {
	result, err := r.d.c.op(ctx, r.sb, "<show><clock></clock></show>")
	if err != nil {
		return time.Time{}, err
	}
	// "Mon Jan 2 15:04:05 MST 2006": the zone's name is not needed.
	fields := strings.Fields(result.value())
	if len(fields) != 6 {
		return time.Time{}, errors.New("the firewall's clock could not be read")
	}
	return time.Parse("Jan 2 15:04:05 2006", strings.Join([]string{fields[1], fields[2], fields[3], fields[5]}, " "))
}

func (r *phaseRun) connectionOf(ctx context.Context, probe orderedrollout.Probe, offset time.Duration) (connection, error) {
	c := connection{serverName: probe.ServerName, at: probe.At.UTC().Add(offset)}
	c.source, c.sourcePort = sourceOf(probe.FromAddress)
	if seen := r.settings.ClientSourceAddress; seen != "" {
		c.source, c.sourcePort = seen, "" // the firewall sees the agent behind an address translation
	}
	if c.source == "" {
		return c, waiting("The agent that connected did not say which address it connected from, so no log entry can be tied to its connection.",
			"Upgrade that agent, or set client_source_address on the destination to the address that the firewall sees.")
	}
	host, port, err := net.SplitHostPort(probe.To)
	if err != nil {
		host = probe.To
	}
	c.destinationPort = port
	if net.ParseIP(host) != nil {
		c.destinations = []string{host}
	} else if found, err := r.d.Resolve(ctx, host); err == nil {
		c.destinations = found
	}
	return c, nil
}

// searchLog returns the newest entries of one log that a query selects.
func (r *phaseRun) searchLog(ctx context.Context, kind, query, count string) ([]element, error) {
	result, err := r.d.c.call(ctx, r.sb, maxConfigBytes, "type", "log", "log-type", kind,
		"query", query, "nlogs", count, "dir", "backward")
	if err != nil {
		return nil, err
	}
	job := result.value("job")
	if job == "" {
		return nil, errors.New("the firewall started no log query")
	}
	deadline := time.Now().Add(r.d.Wait)
	for {
		result, err = r.d.c.call(ctx, r.sb, maxConfigBytes, "type", "log", "action", "get", "job-id", job)
		if err != nil {
			return nil, err
		}
		if result.value("job", "status") == "FIN" {
			break
		}
		if time.Now().After(deadline) {
			return nil, working("The firewall is still searching its log.")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(min(time.Second, r.d.Wait)):
		}
	}
	if logs := result.at("log", "logs"); logs != nil {
		return logs.Nodes, nil
	}
	return nil, nil
}

// sameConnection reports whether an entry is of the connection.
func sameConnection(entry *element, c connection) bool {
	if entry.value("src") != c.source || c.sourcePort != "" && entry.value("sport") != c.sourcePort {
		return false
	}
	if c.destinationPort != "" && entry.value("dport") != c.destinationPort ||
		len(c.destinations) > 0 && !slices.ContainsFunc(c.destinations, func(d string) bool {
			return net.ParseIP(d).Equal(net.ParseIP(entry.value("dst")))
		}) {
		return false
	}
	at := entry.value("time_generated")
	if at == "" {
		at = entry.value("receive_time")
	}
	logged, err := time.Parse(firewallTime, at)
	return err == nil && logged.Sub(c.at).Abs() <= clockAllowance
}

// namesCertificate reports whether a decryption log entry names the
// certificate. From 12.1.2 the fields of the two sides of a session are apart.
func namesCertificate(entry *element, serial, fingerprint string) bool {
	for _, side := range []string{"", "server_", "client_"} {
		if sameSerial(entry.value(side+"cert_serial"), serial) || sameFingerprint(entry.value(side+"fingerprint"), fingerprint) {
			return true
		}
	}
	return false
}

// describeEntry names a log entry so that a person can find it on the firewall.
func describeEntry(kind string, entry *element) string {
	at := entry.value("time_generated")
	if at == "" {
		at = entry.value("receive_time")
	}
	return fmt.Sprintf("%s log, session %s at %s, %s to %s", kind, entry.value("sessionid"), at,
		net.JoinHostPort(entry.value("src"), entry.value("sport")), net.JoinHostPort(entry.value("dst"), entry.value("dport")))
}

// sameSerial compares a serial number as a log writes it, in hex or in decimal,
// with the certificate's.
func sameSerial(logged, serial string) bool {
	want, ok := new(big.Int).SetString(strings.ReplaceAll(serial, ":", ""), 16)
	if !ok || logged == "" {
		return false
	}
	logged = strings.ReplaceAll(logged, ":", "")
	for _, base := range []int{16, 10} {
		if got, ok := new(big.Int).SetString(logged, base); ok && got.Cmp(want) == 0 {
			return true
		}
	}
	return false
}

// entryFor finds the entry of one connection that no earlier one took.
func (r *phaseRun) entryFor(ctx context.Context, c connection, serial, fingerprint, device string, taken map[string]bool) (string, error) {
	kind, query := "decryption", "(policy_name eq '"+r.settings.Rule+"') and (addr.src in "+c.source+")"
	if !r.info.hasDecryptionLog() {
		kind, query = "traffic", "(addr.src in "+c.source+")"
	}
	entries, err := r.searchLog(ctx, kind, query, logEntries)
	if err != nil {
		return "", err
	}
	for i := range entries {
		entry := &entries[i]
		found := describeEntry(kind, entry)
		if taken[device+" "+found] || !sameConnection(entry, c) {
			continue
		}
		if kind == "traffic" {
			flags, err := strconv.ParseUint(strings.TrimPrefix(entry.value("flags"), "0x"), 16, 64)
			if err != nil || flags&decryptedFlag == 0 {
				return "", failed("The traffic log shows the connection, and the firewall did not decrypt it.", "Look at the decryption rule "+r.settings.Rule+".")
			}
			return found, nil
		}
		if entry.value("policy_name") != r.settings.Rule || entry.value("proxy_type") != "Inbound" {
			continue
		}
		if name := entry.value("sni"); name != "" && c.serverName != "" && !strings.EqualFold(name, c.serverName) {
			continue
		}
		if problem := entry.value("error"); problem != "" {
			if len(problem) > 120 {
				problem = problem[:120]
			}
			r.proof["log_entry"] = found
			return "", failed("The firewall's decryption log reports an error for this connection: "+problem, "Look at the decryption log of the rule.")
		}
		if namesCertificate(entry, serial, fingerprint) {
			return found, nil
		}
	}
	return "", nil
}

// freshProbes are the connections of the request that got the new certificate,
// with what a log entry has to name.
func (r *phaseRun) freshProbes() (fresh []orderedrollout.Probe, info certinfo.Info, fingerprint string, err error) {
	if fingerprint, err = r.newFingerprint(); err != nil {
		return nil, info, "", err
	}
	leaf, err := certinfo.LeafDER(r.request.New.ChainPEM)
	if err != nil {
		return nil, info, "", errors.New("paloalto: the new certificate cannot be read")
	}
	if info, err = certinfo.Inspect(leaf); err != nil {
		return nil, info, "", errors.New("paloalto: the new certificate cannot be read")
	}
	if len(r.request.Probes) == 0 {
		return nil, info, "", waiting("No connection from the clients' side has been made yet.", "trstctl looks again after the next connection.")
	}
	for _, probe := range r.request.Probes {
		if sameFingerprint(probe.Fingerprint, fingerprint) {
			fresh = append(fresh, probe)
		}
	}
	if len(fresh) == 0 {
		return nil, info, "", failed("A client that connected to "+r.request.Probes[0].ServerName+" did not get the new certificate.",
			"Check that the server installed it and that this is the address that the clients use.")
	}
	return fresh, info, fingerprint, nil
}

// entries looks in one firewall's log for the connections that no firewall
// has shown yet, marks those it finds as shown by unit, and returns how many.
func (r *phaseRun) entries(ctx context.Context, probes []orderedrollout.Probe, shown []int, unit int, serial, fingerprint string, taken map[string]bool, device string) (int, error) {
	now, err := r.firewallNow(ctx)
	if err != nil {
		return 0, err
	}
	offset := now.Sub(time.Now().UTC())
	seen := 0
	for i, probe := range probes {
		if shown[i] >= 0 {
			continue
		}
		c, err := r.connectionOf(ctx, probe, offset)
		if err != nil {
			return seen, err
		}
		found, err := r.entryFor(ctx, c, serial, fingerprint, device, taken)
		if err != nil {
			return seen, err
		}
		if found == "" {
			continue
		}
		shown[i], taken[device+" "+found] = unit, true
		seen++
		key := "log_entry"
		if seen > 1 {
			key += "_" + strconv.Itoa(seen)
		}
		r.proof[key] = found
		if !r.info.hasDecryptionLog() {
			r.proof["certificate_in_log"] = "no: PAN-OS " + r.info.version + " records none"
		}
	}
	return seen, nil
}

func (r *phaseRun) observe(ctx context.Context) error {
	s, err := r.read(ctx)
	if err != nil {
		return err
	}
	if r.info.hasDecryptionLog() && !s.active.logSuccess {
		return refused("The rule does not log successful TLS handshakes.", "Turn that option on in the rule, commit, then try again.")
	}
	probes, info, fingerprint, err := r.freshProbes()
	if err != nil {
		return err
	}
	shown := make([]int, len(probes))
	for i := range shown {
		shown[i] = -1
	}
	if _, err := r.entries(ctx, probes, shown, 0, info.SerialNumber, fingerprint, map[string]bool{}, ""); err != nil {
		return err
	}
	for i, probe := range probes {
		if shown[i] < 0 {
			source, _ := sourceOf(probe.FromAddress)
			if r.settings.ClientSourceAddress != "" {
				source = r.settings.ClientSourceAddress
			}
			return waiting("The firewall's log has no entry for the connection to "+probe.To+" yet. The connection was made, but nothing shows that it was inspected.",
				"If this stays, check that the traffic to "+probe.ServerName+" matches the rule "+r.settings.Rule+
					" and that the firewall sees the agent's address "+source+".")
		}
	}
	return nil
}
