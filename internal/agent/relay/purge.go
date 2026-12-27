// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Removing compromised material from a host (A49).
//
// Containment stops a listener; it leaves the compromised private key on disk
// and in the agent's rollback ledger, where a later rollback or a curious
// process can still reach it. A purge is the second half: the exact enrolled
// host agent proves the installed leaf is the compromised one, overwrites and
// removes the certificate and key files the target's file layout names, wipes
// every ledger snapshot carrying that fingerprint so no rollback can restore
// it, and, when the host profile binds a stop action to the target, runs that
// action so the key is not kept alive in a running process either.
//
// It is host-only and reference-only like containment: the control plane
// selects the agent and the exact fingerprint; the host profile's allowed
// roots bound which files may be touched; nothing in the job can name a path
// outside the target's own configuration.

// KindEndpointPurge is the host-only material-removal command.
const KindEndpointPurge = "endpoint.purge"

// PurgeIntent names the exact target, leaf and agent. TargetConfig is the
// target's own configuration, from which the file layout is derived.
type PurgeIntent struct {
	TargetID            string          `json:"target_id"`
	TargetRevision      string          `json:"target_revision"`
	IdentityID          string          `json:"identity_id"`
	ExpectedFingerprint string          `json:"expected_fingerprint"`
	RequiredAgentID     string          `json:"required_agent_id"`
	Connector           string          `json:"connector"`
	TargetConfig        json.RawMessage `json:"target_config,omitempty"`
}

const (
	// PurgeRemoved: the installed leaf matched, its files were overwritten and
	// removed, and every ledger snapshot with that fingerprint was wiped.
	PurgeRemoved = "removed"
	// PurgeDifferentLeaf: the files hold another certificate; the installed
	// files were not touched. Any ledger snapshot carrying the expected
	// fingerprint (the replaced predecessor) is wiped; ledger_wiped says so.
	PurgeDifferentLeaf = "different_leaf"
	// PurgeAbsent: the target's files do not exist; only the ledger was wiped.
	PurgeAbsent = "absent"
	// PurgeFailed: the leaf matched but removal or the ledger wipe failed; the
	// report says which. Material may remain.
	PurgeFailed = "failed"

	// Listener dispositions after a removal.
	PurgeListenerNotBound  = "not_bound"
	PurgeListenerStopped   = "stopped"
	PurgeListenerStopError = "stop_failed"
)

// PurgeReport is the public, signed account of one purge. It carries file
// paths (tenant configuration) and fingerprints, never bytes.
type PurgeReport struct {
	TargetID            string   `json:"target_id"`
	TargetRevision      string   `json:"target_revision"`
	IdentityID          string   `json:"identity_id"`
	ExpectedFingerprint string   `json:"expected_fingerprint"`
	Connector           string   `json:"connector"`
	State               string   `json:"state"`
	ObservedFingerprint string   `json:"observed_fingerprint,omitempty"`
	RemovedFiles        []string `json:"removed_files"`
	LedgerWiped         bool     `json:"ledger_wiped"`
	Listener            string   `json:"listener"`
	Failure             string   `json:"failure,omitempty"`
}

// Digest binds the whole decision to the signed job receipt. The server
// re-derives it from the structured report.
func (r PurgeReport) Digest() string {
	var bytes []byte
	for _, part := range []string{"trstctl-purge-report/v1", r.TargetID, r.TargetRevision, r.IdentityID,
		r.ExpectedFingerprint, r.Connector, r.State, r.ObservedFingerprint, r.Listener, r.Failure} {
		bytes = append(bytes, part...)
		bytes = append(bytes, 0)
	}
	for _, path := range r.RemovedFiles {
		bytes = append(bytes, path...)
		bytes = append(bytes, 0)
	}
	if r.LedgerWiped {
		bytes = append(bytes, 1)
	} else {
		bytes = append(bytes, 0)
	}
	return crypto.SHA256Hex(bytes)
}

// ValidatePurgeReport checks that a signed report answers exactly the queued
// intent and that the evidence digest the agent signed is the report's own.
func ValidatePurgeReport(intent PurgeIntent, report PurgeReport, digest string) error {
	if report.TargetID != intent.TargetID || report.TargetRevision != intent.TargetRevision ||
		report.IdentityID != intent.IdentityID || report.Connector != intent.Connector ||
		!strings.EqualFold(report.ExpectedFingerprint, intent.ExpectedFingerprint) {
		return errors.New("purge report does not answer the queued intent")
	}
	switch report.State {
	case PurgeRemoved, PurgeDifferentLeaf, PurgeAbsent, PurgeFailed:
	default:
		return errors.New("purge report carries an unknown state")
	}
	switch report.Listener {
	case PurgeListenerNotBound, PurgeListenerStopped, PurgeListenerStopError:
	default:
		return errors.New("purge report carries an unknown listener disposition")
	}
	if report.State == PurgeRemoved && len(report.RemovedFiles) == 0 {
		return errors.New("a removed purge report names no files")
	}
	if report.State != PurgeRemoved && report.State != PurgeFailed && len(report.RemovedFiles) != 0 {
		return errors.New("a non-removal purge report must not name removed files")
	}
	if report.Failure != "" && report.State != PurgeFailed {
		return errors.New("only a failed purge report carries a failure")
	}
	if digest == "" || digest != report.Digest() {
		return errors.New("purge report digest does not match the signed evidence")
	}
	return nil
}

func validPurgeIntent(intent PurgeIntent) bool {
	for _, value := range []string{intent.TargetID, intent.TargetRevision, intent.IdentityID,
		intent.RequiredAgentID, intent.Connector} {
		if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n") {
			return false
		}
	}
	fp, err := hex.DecodeString(strings.TrimSpace(intent.ExpectedFingerprint))
	return err == nil && len(fp) == 32 && len(intent.TargetConfig) > 0
}

// stagedLeftoverAge is past any delivery that runs now: a staged file is renamed
// into place at once.
const stagedLeftoverAge = time.Minute

func runPurge(ctx context.Context, ch Channel, profile connector.LocalOpsConfig, hostRollback *HostRollbackStore, job Job) bool {
	var intent PurgeIntent
	if err := decodeJobPayload(job.Payload, &intent); err != nil || !validPurgeIntent(intent) {
		report(ctx, ch, job, OutcomeFailed, "endpoint purge intent is invalid")
		return false
	}
	if hostRollback == nil {
		report(ctx, ch, job, OutcomeFailed, "host rollback ledger is unavailable for purge")
		return false
	}
	var stop func() error
	if binding, found := containmentForTarget(profile, intent.TargetID); found {
		ops, err := connector.NewLocalOps(profile)
		if err != nil {
			report(ctx, ch, job, OutcomeFailed, "host purge profile is unusable")
			return false
		}
		executor, ok := ops.(connector.ContextExecutor)
		if !ok {
			report(ctx, ch, job, OutcomeFailed, "host purge executor is unavailable")
			return false
		}
		stop = func() error { return executor.ExecContext(ctx, binding.Action, []string{}) }
	}
	result := executePurge(profile, intent, hostRollback, stop)
	encoded, err := json.Marshal(result)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "host purge report could not be encoded")
		return false
	}
	reportWithEvidence(ctx, ch, job, OutcomeExecuted, string(encoded), result.Digest())
	return result.State == PurgeRemoved
}

// executePurge is the whole decision, separated from the channel so the file,
// ledger and listener behavior is testable against a temporary root. stop is
// nil when the host profile binds no stop action to this target.
func executePurge(profile connector.LocalOpsConfig, intent PurgeIntent, ledger *HostRollbackStore, stop func() error) PurgeReport {
	report := PurgeReport{TargetID: intent.TargetID, TargetRevision: intent.TargetRevision,
		IdentityID: intent.IdentityID, ExpectedFingerprint: strings.ToLower(intent.ExpectedFingerprint),
		Connector: intent.Connector, RemovedFiles: []string{}, Listener: PurgeListenerNotBound}
	var target HostTargetConfig
	if err := json.Unmarshal(intent.TargetConfig, &target); err != nil {
		report.State, report.Failure = PurgeFailed, "target configuration is not readable"
		return report
	}
	layout, err := hostPredecessorLayout(intent.Connector, target)
	if err != nil {
		report.State, report.Failure = PurgeFailed, "no exact file layout for this connector family: "+err.Error()
		return report
	}
	// What an interrupted delivery left beside these files can hold the compromised key.
	files := []string{layout.bundlePath, layout.certPath, layout.keyPath, layout.mirrorCertPath, layout.mirrorKeyPath}
	if err := connector.RemoveStagedLeftoversBeside(profile, files, stagedLeftoverAge); err != nil {
		report.State, report.Failure = PurgeFailed, "could not remove what an interrupted delivery left beside the files"
		return report
	}
	// Each place of the destination is looked at by itself: a bundle that is gone says
	// nothing about the certificate and key files beside it.
	places := layout.purgePlaces()
	var errRead error
	for i := range places {
		if errRead = places[i].inspect(profile); errRead != nil {
			report.State, report.Failure = PurgeFailed, "installed material could not be read: "+errRead.Error()
			return report
		}
	}
	// A file that stays with another certificate keeps its key.
	kept := map[string]bool{}
	for _, place := range places {
		if place.present && !place.holds(intent.ExpectedFingerprint) {
			report.ObservedFingerprint = place.fingerprint
			kept[place.keyPath], kept[place.certPath] = true, true
		}
	}
	removed := false
	for _, place := range places {
		switch {
		case place.present && place.holds(intent.ExpectedFingerprint):
			// Overwrite every file before unlinking it, key first, so the key bytes do
			// not survive in the freed blocks of a filesystem that would keep them.
			for _, path := range []string{place.keyPath, place.certPath} {
				if path == "" {
					continue
				}
				if err := scrubAndRemoveLocalFile(profile, path); err != nil {
					report.State, report.Failure = PurgeFailed, "could not remove "+path+": "+err.Error()
					return report
				}
				if !slices.Contains(report.RemovedFiles, path) {
					report.RemovedFiles = append(report.RemovedFiles, path)
				}
			}
			removed, report.ObservedFingerprint = true, place.fingerprint
		case !place.present && place.keyPath != "" && !kept[place.keyPath]:
			// C0264: a key file left beside a missing certificate is orphaned
			// compromised-key material; scrub it.
			if err := scrubAndRemoveLocalFile(profile, place.keyPath); err != nil {
				report.State, report.Failure = PurgeFailed, "could not scrub an orphaned key file: "+err.Error()
				return report
			}
		}
	}
	if !removed {
		report.State = PurgeAbsent
		if len(kept) > 0 {
			// C0264: the usual incident order is contain, replace, purge, so the
			// compromised leaf is now the ledger's retained predecessor. The
			// installed files are left alone, but every ledger snapshot that
			// carries the expected fingerprint is wiped; PurgeFingerprint selects
			// slots by fingerprint, so the installed successor stays restorable.
			report.State = PurgeDifferentLeaf
		}
		report.LedgerWiped = wipeLedgerFingerprint(ledger, intent, &report)
		return report
	}
	report.LedgerWiped = wipeLedgerFingerprint(ledger, intent, &report)
	if report.State == PurgeFailed {
		return report
	}
	report.State = PurgeRemoved
	if stop != nil {
		if err := stop(); err != nil {
			report.Listener = PurgeListenerStopError
		} else {
			report.Listener = PurgeListenerStopped
		}
	}
	return report
}

// purgePlace is one place of a destination that holds a certificate: a bundle of the
// certificate and its key, or a certificate file with its key file.
type purgePlace struct {
	certPath    string
	keyPath     string // empty for a bundle
	present     bool
	fingerprint string // of the first certificate there, or "" for a bundle without one
}

// purgePlaces lists every place the layout names.
func (f hostPredecessorFiles) purgePlaces() []purgePlace {
	var out []purgePlace
	for _, place := range []purgePlace{{certPath: f.bundlePath}, {certPath: f.certPath, keyPath: f.keyPath},
		{certPath: f.mirrorCertPath, keyPath: f.mirrorKeyPath}} {
		if place.certPath != "" {
			out = append(out, place)
		}
	}
	return out
}

// inspect reads which certificate the place holds. A missing file holds none.
func (p *purgePlace) inspect(profile connector.LocalOpsConfig) error {
	raw, err := connector.ReadLocalFile(profile, p.certPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// A bundle holds the key as well.
	defer secret.Wipe(raw)
	certificate, hasKey := []byte(nil), false
	for rest := raw; ; {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		switch {
		case block.Type == "CERTIFICATE" && certificate == nil:
			certificate = block.Bytes
		case strings.HasSuffix(block.Type, "PRIVATE KEY"):
			hasKey = true
			defer secret.Wipe(block.Bytes)
		}
	}
	p.present = true
	if certificate == nil && hasKey && p.keyPath == "" {
		return nil
	}
	info, err := certinfo.Inspect(certificate)
	if err != nil {
		return fmt.Errorf("the certificate in %s could not be parsed", p.certPath)
	}
	p.fingerprint = strings.ToLower(info.SHA256Fingerprint)
	return nil
}

// holds reports whether the place has the compromised certificate, or a key in a bundle
// whose certificate is gone.
func (p purgePlace) holds(fingerprint string) bool {
	return p.fingerprint == "" || sameHostRollbackFingerprint(p.fingerprint, fingerprint)
}

func wipeLedgerFingerprint(ledger *HostRollbackStore, intent PurgeIntent, report *PurgeReport) bool {
	wiped, err := ledger.PurgeFingerprint(intent.Connector, intent.TargetID, intent.ExpectedFingerprint)
	if err != nil {
		report.State, report.Failure = PurgeFailed, "host rollback ledger could not be wiped: "+err.Error()
		return false
	}
	return wiped
}

// scrubAndRemoveLocalFile overwrites a regular file inside the operator's
// allowed roots with zeros of the same length, syncs it, then removes it. A
// missing file is not an error: the material is already gone.
func scrubAndRemoveLocalFile(profile connector.LocalOpsConfig, path string) error {
	// A service_read_groups entry reserves its file for installing. The file is
	// being destroyed here, so the reservation must not keep the key on disk.
	profile.ServiceReadGroups = nil
	return connector.ScrubLocalFile(profile, path)
}
