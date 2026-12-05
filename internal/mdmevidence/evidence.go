// SPDX-License-Identifier: BUSL-1.1

// Package mdmevidence reads immutable SCEP attempt facts for the MDM
// correlation and trace surfaces. It deliberately lives outside internal/mdm:
// the latter is linked into the relay binary and must remain an agent-safe leaf
// with no event-log dependency.
package mdmevidence

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/protocols/scep"
)

// Fact is one request or terminal issuance observation with its event time.
type Fact struct {
	Outcome string
	Detail  string
	At      time.Time
}

// Attempt is one transaction reconstructed only from immutable protocol facts.
// A missing Request or Issuance fact stays missing; the transaction id and
// device serial are join keys and never manufacture an outcome.
type Attempt struct {
	TransactionID          string
	DeviceSerial           string
	Profile                string
	EnrollmentAuthorized   bool
	Request                *Fact
	Issuance               *Fact
	CertificateSerial      string
	CertificateFingerprint string
	CertificateNotAfter    time.Time
}

// At is the earliest durable evidence time for the attempt.
func (a Attempt) At() time.Time {
	if a.Request != nil {
		return a.Request.At
	}
	if a.Issuance != nil {
		return a.Issuance.At
	}
	return time.Time{}
}

// Load returns the tenant's attempts matching the exact normalized device
// serial. transactionID optionally admits one legacy terminal event whose old
// payload had no serial; this preserves honest request history for rows written
// before AUD-50 without inventing issued certificate evidence.
func Load(ctx context.Context, log *events.Log, tenantID string, first uint64, deviceSerial, transactionID string) ([]Attempt, error) {
	return load(ctx, log, tenantID, first, deviceSerial, transactionID, nil)
}

// LoadSerials reads one SCEP history cut for a closed set of device serials.
// Unselected serials are discarded before attempt records are allocated.
func LoadSerials(ctx context.Context, log *events.Log, tenantID string, first uint64, serials []string) ([]Attempt, error) {
	selected := make(map[string]bool, len(serials))
	for _, serial := range serials {
		if serial = normalizeSerial(serial); serial != "" {
			selected[serial] = true
		}
	}
	if len(selected) == 0 {
		return nil, nil
	}
	return load(ctx, log, tenantID, first, "", "", selected)
}

// first is the earliest event sequence of the tenant's current registration:
// a tenant UUID registered again after offboarding must not read the SCEP
// history of its previous lifetime (M0011). Zero reads from the start.
func load(ctx context.Context, log *events.Log, tenantID string, first uint64, deviceSerial, transactionID string, selected map[string]bool) ([]Attempt, error) {
	if log == nil || strings.TrimSpace(tenantID) == "" {
		return nil, nil
	}
	wantSerial := normalizeSerial(deviceSerial)
	wantTransaction := strings.TrimSpace(transactionID)
	byTransaction := map[string]*Attempt{}
	head, err := log.LastSequence(ctx)
	if err != nil {
		return nil, err
	}
	if first == 0 {
		first = 1
	}
	err = log.ReplayTenantIndexedTypesThrough(ctx, tenantID, first, head,
		[]string{scep.EventRequestObserved, scep.EventIssuanceObserved, "protocol.scep.enroll"}, func(ev events.Event) error {
			switch ev.Type {
			case scep.EventRequestObserved, scep.EventIssuanceObserved:
				var payload scep.AttemptEvidence
				if err := json.Unmarshal(ev.Data, &payload); err != nil {
					return nil
				}
				payload.TransactionID = strings.TrimSpace(payload.TransactionID)
				payload.DeviceSerial = normalizeSerial(payload.DeviceSerial)
				if payload.TransactionID == "" || payload.DeviceSerial == "" {
					return nil
				}
				if wantSerial != "" && payload.DeviceSerial != wantSerial {
					return nil
				}
				if selected != nil && !selected[payload.DeviceSerial] {
					return nil
				}
				if wantSerial == "" && wantTransaction != "" && payload.TransactionID != wantTransaction {
					return nil
				}
				key := payload.DeviceSerial + "\x00" + payload.TransactionID
				attempt := byTransaction[key]
				if attempt == nil {
					attempt = &Attempt{TransactionID: payload.TransactionID, DeviceSerial: payload.DeviceSerial, Profile: payload.Profile}
					byTransaction[key] = attempt
				}
				attempt.EnrollmentAuthorized = attempt.EnrollmentAuthorized || payload.EnrollmentAuthorized
				fact := &Fact{Outcome: payload.Outcome, Detail: payload.Detail, At: ev.Time.UTC()}
				if ev.Type == scep.EventRequestObserved {
					attempt.Request = newerFact(attempt.Request, fact)
					return nil
				}
				attempt.Issuance = newerFact(attempt.Issuance, fact)
				if payload.Outcome == "ok" {
					attempt.CertificateSerial = payload.CertificateSerial
					attempt.CertificateFingerprint = payload.CertificateFingerprint
					attempt.CertificateNotAfter = payload.CertificateNotAfter.UTC()
				}
			case "protocol.scep.enroll":
				// Compatibility for pre-AUD-50 rows: the old event proves that the
				// exact transaction reached a terminal SCEP decision, but it carries
				// no device serial or minted certificate identity. Only an existing
				// correlation row may select it by transaction id, and it can prove
				// requested/accepted — never issued or renewing.
				if wantTransaction == "" {
					return nil
				}
				var legacy struct {
					Decision      string `json:"decision"`
					Reason        string `json:"reason"`
					TransactionID string `json:"transaction_id"`
					Profile       string `json:"profile"`
				}
				if err := json.Unmarshal(ev.Data, &legacy); err != nil || strings.TrimSpace(legacy.TransactionID) != wantTransaction {
					return nil
				}
				key := wantSerial + "\x00" + wantTransaction
				if byTransaction[key] != nil {
					return nil
				}
				outcome := "failed"
				if legacy.Decision == "allow" {
					outcome = "ok"
				}
				detail := strings.TrimSpace(legacy.Reason)
				if detail == "" {
					detail = "Legacy SCEP terminal evidence was recorded before certificate identity fields were available."
				}
				byTransaction[key] = &Attempt{
					TransactionID: wantTransaction, DeviceSerial: wantSerial, Profile: legacy.Profile,
					Request: &Fact{Outcome: outcome, Detail: detail, At: ev.Time.UTC()},
				}
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	out := make([]Attempt, 0, len(byTransaction))
	for _, attempt := range byTransaction {
		out = append(out, *attempt)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].At().Equal(out[j].At()) {
			return out[i].TransactionID < out[j].TransactionID
		}
		return out[i].At().Before(out[j].At())
	})
	return out, nil
}

// Latest returns the most recent attempt with verified enrollment admission or
// a signer-minted certificate. Older request-only facts remain visible in Load.
func Latest(ctx context.Context, log *events.Log, tenantID string, first uint64, deviceSerial string) (Attempt, bool, error) {
	attempts, err := Load(ctx, log, tenantID, first, deviceSerial, "")
	if err != nil {
		return Attempt{}, false, err
	}
	for i := len(attempts) - 1; i >= 0; i-- {
		if attempts[i].EnrollmentAuthorized || attempts[i].CertificateSerial != "" {
			return attempts[i], true, nil
		}
	}
	return Attempt{}, false, nil
}

func newerFact(current, next *Fact) *Fact {
	if current == nil || !next.At.Before(current.At) {
		return next
	}
	return current
}

func normalizeSerial(value string) string {
	return strings.ToUpper(strings.TrimSpace(value))
}
