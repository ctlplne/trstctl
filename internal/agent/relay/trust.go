// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

const (
	KindTrustDistribute = "trust.distribute"
	TrustInstall        = "install"
	TrustRemove         = "remove"
	TrustVerified       = "verified"
	maxTrustAnchorBytes = 1 << 20
)

// TrustDistributionIntent is one exact host-local trust mutation. The anchor is
// public certificate material, never a private key or secret reference.
type TrustDistributionIntent struct {
	RunID             string `json:"run_id"`
	WaveID            string `json:"wave_id"`
	IdentityID        string `json:"identity_id"`
	Operation         string `json:"operation"`
	AnchorPath        string `json:"anchor_path"`
	AnchorPEM         []byte `json:"anchor_pem,omitempty"`
	AnchorFingerprint string `json:"anchor_fingerprint"`
	RequiredAgentID   string `json:"required_agent_id,omitempty"`
	// FindingID names the discovery finding a remove_distrusted intent acts
	// on (eMudhra, Part 4). Migration intents leave it empty.
	FindingID string `json:"finding_id,omitempty"`
}

// TrustDistributionReport is closed evidence derived by readback. Free-form
// target output never enters this contract.
type TrustDistributionReport struct {
	RunID               string `json:"run_id"`
	WaveID              string `json:"wave_id"`
	IdentityID          string `json:"identity_id"`
	Operation           string `json:"operation"`
	Verdict             string `json:"verdict"`
	ObservedFingerprint string `json:"observed_fingerprint,omitempty"`
	// AlreadyPresent says that the file held the anchor before this job, so it
	// is not the run's to remove.
	AlreadyPresent bool `json:"already_present,omitempty"`
}

var (
	errTrustPathOccupied = errors.New("relay: trust path contains a different anchor")
	errTrustNotOne       = errors.New("relay: trust anchor is not exactly one certificate PEM block")
	errTrustNotCA        = errors.New("relay: trust anchor is not a CA certificate")
	errTrustNotNamed     = errors.New("relay: trust anchor is not the named certificate")
)

// namedAnchor returns the one CA certificate that the intent names, re-encoded.
func namedAnchor(intent TrustDistributionIntent) ([]byte, error) {
	anchorPEM, err := certinfo.CanonicalCertificatePEM(intent.AnchorPEM)
	if err != nil {
		return nil, errTrustNotOne
	}
	info, err := certinfo.Inspect(anchorPEM)
	switch {
	case err != nil || !info.IsCA:
		return nil, errTrustNotCA
	case normalizeTrustFingerprint(info.SHA256Fingerprint) != intent.AnchorFingerprint:
		return nil, errTrustNotNamed
	}
	return anchorPEM, nil
}

// trustFailure is the closed phrase for a trust file that the host could not install or remove.
func trustFailure(profile connector.LocalOpsConfig, err error) string {
	switch {
	case len(profile.AllowedRoots) == 0:
		return transport.HostRenewNoExecProfileDetail
	case errors.Is(err, errTrustNotOne):
		return transport.TrustAnchorNotOne
	case errors.Is(err, errTrustNotCA):
		return transport.TrustAnchorNotCA
	case errors.Is(err, errTrustNotNamed):
		return transport.TrustAnchorNotNamed
	case errors.Is(err, errTrustPathOccupied):
		return transport.TrustFileOccupied
	case errors.Is(err, connector.ErrLocalPathRefused):
		return transport.TrustFileRefusedPath
	case errors.Is(err, os.ErrNotExist):
		return transport.TrustFileNoFolder
	case errors.Is(err, os.ErrPermission):
		return transport.TrustFileNotWritable
	}
	return transport.TrustFileNotVerified
}

// ExecuteTrustDistribution writes or removes one operator-confined anchor and
// independently reads the file back before returning verified. notes is the
// host's memory of the files it wrote; without one, a file found in place counts
// as there before the run.
func ExecuteTrustDistribution(ctx context.Context, profile connector.LocalOpsConfig, intent TrustDistributionIntent, notes ...*HostRollbackStore) (TrustDistributionReport, error) {
	_ = ctx // filesystem primitives are bounded local operations.
	intent.RunID = strings.TrimSpace(intent.RunID)
	intent.WaveID = strings.TrimSpace(intent.WaveID)
	intent.IdentityID = strings.TrimSpace(intent.IdentityID)
	intent.Operation = strings.TrimSpace(intent.Operation)
	intent.AnchorPath = strings.TrimSpace(intent.AnchorPath)
	intent.AnchorFingerprint = normalizeTrustFingerprint(intent.AnchorFingerprint)
	if intent.RunID == "" || intent.WaveID == "" || intent.IdentityID == "" || intent.AnchorPath == "" || intent.AnchorFingerprint == "" {
		return TrustDistributionReport{}, errors.New("relay: trust intent requires run, wave, identity, path, and fingerprint")
	}
	if len(intent.AnchorPEM) > maxTrustAnchorBytes {
		return TrustDistributionReport{}, errors.New("relay: trust anchor exceeds the bounded size")
	}
	report := TrustDistributionReport{
		RunID: intent.RunID, WaveID: intent.WaveID, IdentityID: intent.IdentityID, Operation: intent.Operation,
	}
	ops, err := connector.NewLocalOps(profile)
	if err != nil {
		return report, err
	}
	reader, ok := ops.(connector.FileReader)
	if !ok {
		return report, errors.New("relay: trust executor has no readback capability")
	}

	var written *HostRollbackStore
	if len(notes) > 0 {
		written = notes[0]
	}
	switch intent.Operation {
	case TrustInstall:
		// The file gets the certificate and nothing else: the intent's bytes
		// must be one certificate PEM block with no text, headers or blocks
		// around it, and what is written is that certificate re-encoded.
		anchorPEM, anchorErr := namedAnchor(intent)
		if anchorErr != nil {
			return report, anchorErr
		}
		if current, readErr := reader.ReadFile(intent.AnchorPath); readErr == nil {
			if !bytes.Equal(current, anchorPEM) && !bytes.Equal(current, intent.AnchorPEM) {
				return report, errTrustPathOccupied
			}
			ours, err := written.wroteTrust(intent)
			if err != nil {
				return report, err
			}
			report.AlreadyPresent = !ours
		} else {
			if err := written.noteTrustWrite(intent); err != nil {
				return report, err
			}
			if err := ops.WriteFile(intent.AnchorPath, anchorPEM); err != nil {
				return report, errors.Join(fmt.Errorf("relay: install trust anchor: %w", err), written.forgetTrustWrite(intent))
			}
		}
		observed, readErr := reader.ReadFile(intent.AnchorPath)
		if readErr != nil {
			return report, fmt.Errorf("relay: read back trust anchor: %w", readErr)
		}
		observedInfo, inspectErr := certinfo.Inspect(observed)
		if inspectErr != nil || !observedInfo.IsCA || normalizeTrustFingerprint(observedInfo.SHA256Fingerprint) != intent.AnchorFingerprint {
			return report, errors.New("relay: installed trust anchor did not verify on readback")
		}
		report.Verdict = TrustVerified
		report.ObservedFingerprint = intent.AnchorFingerprint
		return report, nil

	case TrustRemove:
		anchorPEM, anchorErr := namedAnchor(intent)
		if anchorErr != nil {
			return report, anchorErr
		}
		// RemoveLocalFile accepts only absence or an exact byte match. An
		// unreadable/mutated path therefore cannot be mistaken for absence and
		// deleted as though this run still owned it. The file holds the
		// re-encoded certificate; one an earlier agent installed holds the
		// intent's own bytes, which differ only in line layout.
		// A folder that does not exist holds no file either.
		if err := connector.RemoveLocalFile(profile, intent.AnchorPath, anchorPEM); err != nil && !errors.Is(err, os.ErrNotExist) {
			if bytes.Equal(anchorPEM, intent.AnchorPEM) {
				return report, fmt.Errorf("relay: remove trust anchor: %w", err)
			}
			if legacyErr := connector.RemoveLocalFile(profile, intent.AnchorPath, intent.AnchorPEM); legacyErr != nil {
				return report, fmt.Errorf("relay: remove trust anchor: %w", err)
			}
		}
		if _, readErr := reader.ReadFile(intent.AnchorPath); readErr == nil {
			return report, errors.New("relay: trust anchor remained after removal")
		}
		if err := written.forgetTrustWrite(intent); err != nil {
			return report, err
		}
		report.Verdict = TrustVerified
		report.ObservedFingerprint = intent.AnchorFingerprint
		return report, nil
	default:
		return report, fmt.Errorf("relay: unsupported trust operation %q", intent.Operation)
	}
}

func runTrustDistribution(ctx context.Context, ch Channel, profile connector.LocalOpsConfig, notes *HostRollbackStore, job Job) bool {
	var intent TrustDistributionIntent
	if err := decodeJobPayload(job.Payload, &intent); err != nil {
		report(ctx, ch, job, OutcomeFailed, "job payload is not a trust distribution intent")
		return false
	}
	if intent.Operation == TrustRemoveDistrusted {
		return runDistrustedRootRemoval(ctx, ch, profile, job, intent)
	}
	result, err := ExecuteTrustDistribution(ctx, profile, intent, notes)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, trustFailure(profile, err))
		return false
	}
	detail, err := json.Marshal(result)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "trust evidence could not be encoded")
		return false
	}
	reportWithEvidence(ctx, ch, job, OutcomeExecuted, string(detail), crypto.SHA256Hex(detail))
	return true
}

func normalizeTrustFingerprint(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "sha256:")
	return strings.ReplaceAll(value, ":", "")
}
