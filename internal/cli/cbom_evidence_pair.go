// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto/jose"
)

type applicationFiles struct {
	ticketFile, clientFile                                   string
	requireTickets, requireClients                           bool
	assuranceFiles                                           []string
	requireAssurance, requireRecovery                        bool
	export, catalog, pin, previous, baseline, bundle, output string
	traceFiles                                               []string
	requireTraces                                            bool
}

type listenerChange struct {
	IdentityID string                    `json:"identity_id"`
	TargetID   string                    `json:"target_id"`
	Before     *cbom.BackendVerification `json:"before,omitempty"`
	After      *cbom.BackendVerification `json:"after,omitempty"`
}

// Preserve both readings for an observed change. A removed observation
// cannot establish that the service was retired. A later timestamp alone
// does not mean the service changed.
func changedListeners(before, after []cbom.ApplicationReading) []listenerChange {
	type key struct{ identity, target string }
	byKey := map[key]*cbom.BackendVerification{}
	var ordered []key
	for _, r := range before {
		if r.Verification == nil {
			continue
		}
		for i := range r.Verification.Backends {
			b := &r.Verification.Backends[i]
			k := key{r.IdentityID, b.TargetID}
			ordered = append(ordered, k)
			byKey[k] = b
		}
	}
	var changes []listenerChange
	for _, r := range after {
		if r.Verification == nil {
			continue
		}
		for i := range r.Verification.Backends {
			b := &r.Verification.Backends[i]
			k := key{r.IdentityID, b.TargetID}
			a := byKey[k]
			delete(byKey, k)
			if a != nil && a.ReviewedBackend == b.ReviewedBackend && a.Agent == b.Agent && a.State == b.State && a.ObservedFingerprint == b.ObservedFingerprint {
				continue
			}
			changes = append(changes, listenerChange{k.identity, k.target, a, b})
		}
	}
	for _, k := range ordered {
		if a := byKey[k]; a != nil {
			changes = append(changes, listenerChange{k.identity, k.target, a, nil})
		}
	}
	return changes
}

func verifyApplicationFiles(paths applicationFiles, now time.Time) (checkedApplication, error) {
	var empty checkedApplication
	raw, err := readCBOMVerifyFile(paths.pin)
	if err != nil {
		return empty, err
	}
	keys, err := jose.ParseJWKSet(raw)
	if err != nil {
		return empty, err
	}
	catalog, err := readCBOMVerifyFile(paths.catalog)
	if err != nil {
		return empty, err
	}
	pair, err := readApplicationPair(paths, catalog)
	if err != nil {
		return empty, err
	}
	// The final list always comes from the reviewer, even when a copy
	// travels with a report. The archive cannot choose what was in scope.
	if !bytes.Equal(catalog, pair.afterList) {
		return empty, errors.New("the bundled service list differs from the approved catalog")
	}
	prior := pair.beforeList
	// The same list can apply to two moments in one rollout. Never
	// silently drop an explicit --previous-catalog assertion.
	if paths.previous == "" && pair.before != nil && bytes.Equal(pair.beforeList, catalog) {
		prior = nil
	}
	after, err := checkApplicationProof(pair.after, catalog, prior, keys, now)
	if err != nil {
		return empty, err
	}
	if pair.before == nil {
		if err := pair.verifyInputs(paths, &after, keys, now); err != nil {
			return empty, err
		}
		return after, nil
	}
	before, err := checkApplicationProof(pair.before, pair.beforeList, nil, keys, now)
	if err != nil {
		return empty, fmt.Errorf("before export: %w", err)
	}
	if !before.Active || !before.proof.AsOf.Before(after.proof.AsOf) {
		return empty, errors.New("the before report must be an earlier capture of its then-active service list")
	}
	expected := &after.proof.Selected
	if before.ReviewID != after.ReviewID {
		expected = after.proof.Previous
	}
	if expected == nil || !reflect.DeepEqual(before.proof.Selected, *expected) ||
		(before.ReviewID != after.ReviewID && before.proof.AsOf.After(after.ReviewedAt)) {
		return empty, errors.New("the two reports must cover the same review or consecutive reviews of one application")
	}
	after.Before = &before
	after.ListenerChanges = changedListeners(before.proof.Readings, after.proof.Readings)
	if err := pair.verifyInputs(paths, &after, keys, now); err != nil {
		return empty, err
	}
	if paths.output != "" {
		if err := pair.writeNew(paths.output); err != nil {
			return empty, err
		}
	}
	return after, nil
}

type applicationPair struct {
	ticketReadings, clientReceipts       []byte
	records                              applicationAssuranceFiles
	before, beforeList, after, afterList []byte
	files                                applicationTraceFiles
}

func readApplicationPair(paths applicationFiles, catalog []byte) (applicationPair, error) {
	var p applicationPair
	if paths.bundle != "" {
		return readApplicationArchive(paths.bundle)
	}
	p.afterList = catalog
	var err error
	p.after, err = readCBOMVerifyFile(paths.export)
	if err != nil {
		return p, err
	}
	if paths.previous != "" {
		p.beforeList, err = readCBOMVerifyFile(paths.previous)
		if err != nil {
			return p, err
		}
	}
	if paths.baseline != "" {
		p.before, err = readCBOMVerifyFile(paths.baseline)
		if err != nil {
			return p, err
		}
		if paths.previous == "" {
			p.beforeList = catalog
		}
	}
	return p, nil
}

func (p *applicationPair) members() map[string]*[]byte {
	return map[string]*[]byte{"before.json": &p.before, "before-catalog.json": &p.beforeList, "after.json": &p.after, "after-catalog.json": &p.afterList}
}

// Read the four documents and optional original inputs directly. Never extract an archive
// path to disk or read the verification keys from this package.
func readApplicationArchive(path string) (applicationPair, error) {
	var p applicationPair
	f, err := os.Open(path) // #nosec G304 -- operator-selected application evidence archive (CWE-22)
	if err != nil {
		return p, err
	}
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	if err != nil {
		return p, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > 5*cbomVerifyFileLimit+(512<<10) {
		return p, errors.New("expected a bounded application evidence ZIP file")
	}
	z, err := zip.NewReader(f, stat.Size())
	if err != nil {
		return p, err
	}
	wanted := p.members()
	if len(z.File) < len(wanted) || len(z.File) > len(wanted)+maxTraceFiles {
		return p, errors.New("expected exactly two exports and two catalogs")
	}
	for _, item := range z.File {
		dest, ok := wanted[item.Name]
		trace := strings.HasPrefix(item.Name, "traces/")
		record := strings.HasPrefix(item.Name, "assurance/")
		optional, limit := p.optionalEvidence(item.Name)
		if optional != nil && (*optional != nil || item.UncompressedSize64 > limit) {
			return p, fmt.Errorf("repeated or oversized %s", item.Name)
		}
		if (record || trace || optional != nil) && item.UncompressedSize64 > cbomVerifyFileLimit-p.attachmentBytes() {
			return p, errors.New("application attachments exceed 64 MiB")
		}
		if (!ok && !trace && !record && optional == nil) || !item.Mode().IsRegular() || item.Method != zip.Store || item.UncompressedSize64 == 0 || item.UncompressedSize64 > cbomVerifyFileLimit || item.CompressedSize64 != item.UncompressedSize64 {
			return p, errors.New("unexpected, repeated, compressed, empty or oversized application document")
		}
		delete(wanted, item.Name)
		r, err := item.Open()
		if err != nil {
			return p, err
		}
		b, err := io.ReadAll(io.LimitReader(r, cbomVerifyFileLimit+1))
		closeErr := r.Close()
		if err != nil || closeErr != nil || uint64(len(b)) != item.UncompressedSize64 {
			return p, errors.New("application evidence archive contains a damaged file")
		}
		if optional != nil {
			*optional = b
		} else if record {
			if err := p.records.add(b, item.Name); err != nil {
				return p, err
			}
		} else if trace {
			if err := p.files.add(b, item.Name); err != nil {
				return p, err
			}
		} else {
			*dest = b
		}
	}
	if len(wanted) != 0 {
		return p, errors.New("expected exactly two exports and two catalogs")
	}
	return p, nil
}

func (p applicationPair) writeNew(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- new operator-named evidence archive, exclusive creation (CWE-22)
	if err != nil {
		return err
	}
	z := zip.NewWriter(f)
	members := p.members()
	names := []string{"before.json", "before-catalog.json", "after.json", "after-catalog.json"}
	for _, name := range []string{ticketReadingMember, clientReceiptMember} {
		if data, _ := p.optionalEvidence(name); data != nil && *data != nil {
			names = append(names, name)
			members[name] = data
		}
	}
	for digest, raw := range p.files.byDigest {
		name := traceMember(digest)
		names = append(names, name)
		members[name] = &raw
	}
	for digest, raw := range p.records.byDigest {
		name := assuranceMember(digest)
		names = append(names, name)
		members[name] = &raw
	}
	slices.Sort(names[4:])
	for _, name := range names {
		var w io.Writer
		w, err = z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			break
		}
		if _, err = w.Write(*members[name]); err != nil {
			break
		}
	}
	err = errors.Join(err, z.Close(), f.Close())
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// Each optional array has one reserved ZIP member and its own size limit.
func (p *applicationPair) optionalEvidence(name string) (*[]byte, uint64) {
	switch name {
	case ticketReadingMember:
		return &p.ticketReadings, maxTicketReadingBytes
	case clientReceiptMember:
		return &p.clientReceipts, maxClientReceiptBytes
	}
	return nil, 0
}

func (p *applicationPair) attachmentBytes() uint64 {
	return p.files.size + p.records.size + uint64(len(p.clientReceipts)) + uint64(len(p.ticketReadings))
}
