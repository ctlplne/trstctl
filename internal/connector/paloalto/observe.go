// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// The firewall's decryption log says which certificate a session was inspected
// with. A log entry counts when it is of the approved rule, inbound, without an
// error, and names the new certificate by its serial number or fingerprint.

const logEntries = "200"

// logged is what the newest entries of the rule's decryption log say about one
// certificate.
func (r *phaseRun) logged(ctx context.Context, serial, fingerprint, serverName string) (seen bool, failure string, at string, err error) {
	result, err := r.d.c.call(ctx, r.sb, maxConfigBytes, "type", "log", "log-type", "decryption",
		"query", "(policy_name eq '"+r.settings.Rule+"')", "nlogs", logEntries, "dir", "backward")
	if err != nil {
		return false, "", "", err
	}
	job := result.value("job")
	if job == "" {
		return false, "", "", errors.New("the firewall started no log query")
	}
	deadline := time.Now().Add(r.d.Wait)
	for {
		result, err = r.d.c.call(ctx, r.sb, maxConfigBytes, "type", "log", "action", "get", "job-id", job)
		if err != nil {
			return false, "", "", err
		}
		if result.value("job", "status") == "FIN" {
			break
		}
		if time.Now().After(deadline) {
			return false, "", "", working("The firewall is still searching its decryption log.")
		}
		select {
		case <-ctx.Done():
			return false, "", "", ctx.Err()
		case <-time.After(min(time.Second, r.d.Wait)):
		}
	}
	logs := result.at("log", "logs")
	if logs == nil {
		return false, "", "", nil
	}
	for i := range logs.Nodes {
		entry := &logs.Nodes[i]
		if entry.value("policy_name") != r.settings.Rule || entry.value("proxy_type") != "Inbound" ||
			!sameSerial(entry.value("cert_serial"), serial) && !sameFingerprint(entry.value("fingerprint"), fingerprint) {
			continue
		}
		if name := entry.value("sni"); name != "" && serverName != "" && !strings.EqualFold(name, serverName) {
			continue
		}
		if problem := entry.value("error"); problem != "" {
			// The newest entry comes first: a failure after a success counts.
			if !seen {
				return false, problem, entry.value("receive_time"), nil
			}
			continue
		}
		return true, "", entry.value("receive_time"), nil
	}
	return false, "", "", nil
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

func (r *phaseRun) observe(ctx context.Context) error {
	fingerprint, err := r.newFingerprint()
	if err != nil {
		return err
	}
	leaf, err := certinfo.LeafDER(r.request.New.ChainPEM)
	if err != nil {
		return errors.New("paloalto: the new certificate cannot be read")
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil {
		return errors.New("paloalto: the new certificate cannot be read")
	}
	s, err := r.read(ctx)
	if err != nil {
		return err
	}
	if !s.active.logSuccess {
		return refused("The rule does not log successful TLS handshakes.", "Turn that option on in the rule, commit, then try again.")
	}
	if len(r.request.Probes) == 0 {
		return waiting("No connection from the clients' side has been made yet.", "trstctl looks again after the next connection.")
	}
	var probe = r.request.Probes[len(r.request.Probes)-1]
	if !sameFingerprint(probe.Fingerprint, fingerprint) {
		return failed("A client that connected to "+probe.ServerName+" did not get the new certificate.",
			"Check that the server installed it and that this is the address that the clients use.")
	}
	seen, problem, at, err := r.logged(ctx, info.SerialNumber, fingerprint, probe.ServerName)
	switch {
	case err != nil:
		return err
	case problem != "":
		r.proof["log_time"] = at
		if len(problem) > 120 {
			problem = problem[:120]
		}
		return failed("The firewall's decryption log reports an error for the new certificate: "+problem, "Look at the decryption log of the rule.")
	case !seen:
		return waiting("The decryption log has no entry for the new certificate yet. The connection was made, but nothing shows that it was inspected.",
			"If this stays, check that the traffic to "+probe.ServerName+" matches the rule "+r.settings.Rule+".")
	}
	r.proof["log_time"] = at
	return nil
}
