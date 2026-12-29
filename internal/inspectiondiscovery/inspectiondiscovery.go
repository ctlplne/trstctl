// SPDX-License-Identifier: BUSL-1.1

// Package inspectiondiscovery is the contract of the discovery source that asks
// a firewall, through a network relay, which decryption rules inspect which
// certificates. It reads public material only.
package inspectiondiscovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
)

const (
	// SourceKind is the discovery source.
	SourceKind = "tls_inspection"
	// Destination is the job that a relay runs for it.
	Destination = "inspection.discover"
	// FindingKind is one certificate of one rule of one firewall.
	FindingKind = "tls_inspection_certificate"
	// RequiredRole is the role of the agent that runs the job.
	RequiredRole = "network"

	// MaxReportBytes bounds what a relay sends back.
	MaxReportBytes = 1 << 20
	maxInputBytes  = 64 << 10
	defaultSoon    = 30
)

// Config is the saved source.
type Config struct {
	Endpoint     string `json:"endpoint"`
	APIKeyRef    string `json:"api_key_ref"`
	RelayAgentID string `json:"relay_agent_id"`
	// ExpiryWarningDays is how long before its end a certificate is reported as
	// ending soon, 30 days unless set.
	ExpiryWarningDays int `json:"expiry_warning_days,omitempty"`
}

// Command is the immutable run of a source. It carries a reference to the API
// key and never its value.
type Command struct {
	ID                string  `json:"id"`
	SourceID          string  `json:"source_id"`
	JobKind           string  `json:"job_kind"`
	ScheduleID        *string `json:"schedule_id,omitempty"`
	RetryOfRunID      string  `json:"retry_of_run_id,omitempty"`
	RequestedBy       string  `json:"requested_by,omitempty"`
	Execution         string  `json:"execution"`
	RequiredAgentRole string  `json:"required_agent_role"`
	RequiredAgentID   string  `json:"required_agent_id"`
	Endpoint          string  `json:"endpoint"`
	APIKeyRef         string  `json:"api_key_ref"`
	ExpiryWarningDays int     `json:"expiry_warning_days"`
}

// Report is what the relay read. Exactly one of Rules (with the device) or
// Failure is set.
type Report struct {
	CommandDigest string                    `json:"command_digest"`
	Serial        string                    `json:"serial,omitempty"`
	Hostname      string                    `json:"hostname,omitempty"`
	Version       string                    `json:"version,omitempty"`
	Rules         []paloalto.InspectionRule `json:"rules"`
	// Failure is one of a closed set of words, never a device's own text.
	Failure string `json:"failure,omitempty"`
}

// The ways a run can fail.
const (
	FailureUnreachable = "firewall_unreachable_or_refused"
	FailureTooLarge    = "report_too_large"
)

// Failures a person reads.
var failureText = map[string]string{
	FailureUnreachable: "The relay could not read the firewall. Check the management address, the API key, the account's read rights and the relay's network access.",
	FailureTooLarge:    "The firewall has more inspection rules than one report holds.",
}

// Explain is the sentence for a failure word.
func Explain(failure string) string { return failureText[failure] }

func decode(raw []byte, limit int, out any) error {
	if len(raw) == 0 || len(raw) > limit {
		return errors.New("inspection discovery input exceeds its bound")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("inspection discovery input has trailing data")
	}
	return nil
}

// DecodeConfig reads and checks a saved source.
func DecodeConfig(raw []byte) (Config, error) {
	var c Config
	if err := decode(raw, maxInputBytes, &c); err != nil {
		return c, errors.New("the inspection source takes endpoint, api_key_ref, relay_agent_id and expiry_warning_days")
	}
	return c, c.Validate()
}

func canonicalID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

// Validate checks a source's settings.
func (c Config) Validate() error {
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" || u.User != nil || len(c.Endpoint) > 512 {
		return errors.New("endpoint must be the management address of the firewall, such as https://fw.example.com")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())) {
		return errors.New("endpoint must use https: the API key goes to it")
	}
	if !strings.HasPrefix(c.APIKeyRef, "secret://") || len(c.APIKeyRef) > 512 {
		return errors.New("api_key_ref must name a secret, as secret://path")
	}
	if !canonicalID(c.RelayAgentID) {
		return errors.New("relay_agent_id must name one enrolled network relay")
	}
	if c.ExpiryWarningDays < 0 || c.ExpiryWarningDays > 825 {
		return errors.New("expiry_warning_days must be between 0 and 825")
	}
	return nil
}

// Resolve starts a command from a source.
func (c Config) Resolve() Command {
	soon := c.ExpiryWarningDays
	if soon == 0 {
		soon = defaultSoon
	}
	return Command{JobKind: Destination, Execution: segmentscan.ExecutionRelay, RequiredAgentRole: RequiredRole,
		RequiredAgentID: c.RelayAgentID, Endpoint: c.Endpoint, APIKeyRef: c.APIKeyRef, ExpiryWarningDays: soon}
}

// Validate checks a command.
func (c Command) Validate() error {
	if !canonicalID(c.ID) || !canonicalID(c.SourceID) || c.JobKind != Destination || c.Execution == "" || c.RequiredAgentRole != RequiredRole {
		return errors.New("invalid inspection discovery command")
	}
	return Config{Endpoint: c.Endpoint, APIKeyRef: c.APIKeyRef, RelayAgentID: c.RequiredAgentID, ExpiryWarningDays: c.ExpiryWarningDays}.Validate()
}

// DecodeCommand reads and checks a command.
func DecodeCommand(raw []byte) (Command, error) {
	var c Command
	if err := decode(raw, maxInputBytes, &c); err != nil {
		return c, err
	}
	return c, c.Validate()
}

// Digest names a command by its content.
func (c Command) Digest() (string, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return "sha256:" + crypto.SHA256Hex(raw), nil
}

// DecodeReport reads a report and checks that it answers the command.
func DecodeReport(raw []byte, command Command) (Report, error) {
	var out Report
	if err := decode(raw, MaxReportBytes, &out); err != nil {
		return out, err
	}
	digest, err := command.Digest()
	if err != nil {
		return out, err
	}
	if out.CommandDigest != digest {
		return out, errors.New("the inspection report answers another command")
	}
	if out.Failure != "" {
		if Explain(out.Failure) == "" || len(out.Rules) > 0 {
			return out, errors.New("the inspection report has an unknown outcome")
		}
		return out, nil
	}
	if out.Serial == "" || len(out.Serial) > 64 || len(out.Hostname) > 255 || len(out.Version) > 64 {
		return out, errors.New("the inspection report names no firewall")
	}
	return out, nil
}

// EvidenceDigest is what the relay signs beside the report.
func (r Report) EvidenceDigest() string {
	raw, _ := json.Marshal(r)
	return "sha256:" + crypto.SHA256Hex(raw)
}

// What one report makes is limited: every line of it becomes a record that
// stays. A firewall that holds more is read up to these limits, and the run
// says so.
const (
	MaxRules            = 500
	MaxFindings         = 2000
	MaxDestinations     = 200
	MaxRuleCertificates = 64
	MaxNames            = 100
)

// CutMessage is what a run says that was cut. It is one fixed sentence, so that
// it is shown as it is.
const CutMessage = "The result was cut: one run reads at most 500 rules (200 destinations, 64 certificates and 100 names of each) and records at most 2,000 results."

// Bounded cuts a report to the limits and says whether something was left out.
func Bounded(report Report) (Report, bool) {
	cut := len(report.Rules) > MaxRules
	report.Rules = slices.Clone(report.Rules[:min(len(report.Rules), MaxRules)])
	for i := range report.Rules {
		rule := &report.Rules[i]
		cut = cut || len(rule.Destinations) > MaxDestinations || len(rule.Certificates) > MaxRuleCertificates
		rule.Destinations = rule.Destinations[:min(len(rule.Destinations), MaxDestinations)]
		rule.Certificates = slices.Clone(rule.Certificates[:min(len(rule.Certificates), MaxRuleCertificates)])
		for j := range rule.Certificates {
			names := rule.Certificates[j].Names
			cut = cut || len(names) > MaxNames
			rule.Certificates[j].Names = names[:min(len(names), MaxNames)]
		}
	}
	return report, cut
}
