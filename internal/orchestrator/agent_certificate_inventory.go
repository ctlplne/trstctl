// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// agentCertificateObservation accepts only the public fields emitted by certificate
// collectors. A generic finding, a key fingerprint, an incomplete legacy report
// or a claimed owner is not authority to issue, enroll, deploy or manage a key.
// File paths and secret names remain in the permissioned discovery finding.
func agentCertificateObservation(source string, f store.DiscoveryFinding) (store.Certificate, bool) {
	var c store.Certificate
	switch source {
	case "filesystem", "k8s-secret", "pkcs11", "windows-store":
		if f.Kind != "x509_certificate" {
			return c, false
		}
	case "trust-store":
		if f.Kind != "trust-store" {
			return c, false
		}
	default:
		return c, false
	}
	if len(f.Fingerprint) != 64 {
		return c, false
	}
	if _, err := hex.DecodeString(f.Fingerprint); err != nil {
		return c, false
	}
	var fields struct {
		Subject   string `json:"subject"`
		Issuer    string `json:"issuer"`
		Serial    string `json:"serial"`
		Algorithm string `json:"key_algorithm"`
		KeyBits   string `json:"public_key_bits"`
		SigAlg    string `json:"signature_algorithm"`
		SANs      string `json:"sans"`
		Start     string `json:"not_before"`
		End       string `json:"not_after"`
	}
	if json.Unmarshal(f.Metadata, &fields) != nil || fields.Serial == "" || fields.Algorithm == "" || fields.Issuer == "" {
		return c, false
	}
	for _, v := range []string{fields.Subject, fields.Issuer, fields.Serial, fields.Algorithm} {
		if strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return c, false
		}
	}
	if len(fields.Serial) > 128 || strings.Trim(fields.Serial, "0123456789abcdefABCDEF") != "" {
		return c, false
	}
	end, err := time.Parse(time.RFC3339, fields.End)
	if err != nil || end.IsZero() || end.Year() < 1 {
		return c, false
	}
	// Older agent versions carried the expiration only. Preserve an unknown
	// start rather than substituting the time the file was first seen.
	if fields.Start != "" {
		start, err := time.Parse(time.RFC3339, fields.Start)
		if err != nil || start.Year() < 1 || !start.Before(end) {
			return c, false
		}
		c.NotBefore = &start
	}
	c.NotAfter = &end
	c.Fingerprint = strings.ToLower(f.Fingerprint)
	c.Subject, c.Issuer, c.Serial, c.KeyAlgorithm = fields.Subject, fields.Issuer, fields.Serial, fields.Algorithm
	if bits, err := strconv.Atoi(fields.KeyBits); err == nil && bits > 0 && bits <= maxReportedKeyBits {
		c.KeyBits = bits
	}
	if len(fields.SigAlg) <= 64 && strings.IndexFunc(fields.SigAlg, unicode.IsControl) < 0 {
		c.SignatureAlgorithm = fields.SigAlg
	}
	c.SANs = reportedSANs(fields.SANs)
	c.Source = "discovery:agent:" + source
	c.ObservationOnly = true
	return c, true
}

const (
	maxReportedKeyBits = 65536
	maxReportedSANs    = 256
	maxReportedSANLen  = 512
)

// reportedSANs reads the names an agent sent as one JSON list, keeping the ones that are
// short plain text. A list that does not parse gives no names.
func reportedSANs(raw string) []string {
	var names []string
	if raw == "" || json.Unmarshal([]byte(raw), &names) != nil {
		return nil
	}
	out := make([]string, 0, min(len(names), maxReportedSANs))
	for _, name := range names {
		if len(out) == maxReportedSANs {
			break
		}
		if name == "" || len(name) > maxReportedSANLen || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			continue
		}
		out = append(out, name)
	}
	return out
}

// recordAgentCertificate runs only for admitted reports after the agent row,
// source, individual finding and batch limits have been checked. A rescan can
// refresh discovery evidence but cannot edit existing inventory.
func (o *Orchestrator) recordAgentCertificate(ctx context.Context, tenant, source string, f store.DiscoveryFinding) error {
	c, ok := agentCertificateObservation(source, f)
	if !ok {
		return nil
	}
	body, err := json.Marshal(certificateRecordedPayload(uuid.NewString(), c, nil, nil))
	if err != nil {
		return err
	}
	_, err = o.appendCertificateRecording(ctx, events.Event{
		Type: projections.EventCertificateRecorded, TenantID: tenant, SchemaVersion: certificateRecordingSchema(c), Data: body,
	}, true)
	return err
}
