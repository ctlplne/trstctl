// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cbom/sourcescan"
	"trstctl.com/trstctl/internal/crypto"
)

// The service lists name the files by digest. No workstation paths or keys
// belong in an archive. A source report can be shared across two builds.
const maxTraceFiles = 1024

type applicationTraceFiles struct {
	byDigest map[string][]byte
	size     uint64
}

type traceFileCheck struct {
	Services int `json:"services"`
	Traced   int `json:"traced_services"`
	Verified int `json:"verified_services"`
}

func traceMember(digest string) string {
	return "traces/" + strings.TrimPrefix(digest, "sha256:") + ".json"
}

func (f *applicationTraceFiles) add(data []byte, member string) error {
	if len(data) == 0 || len(f.byDigest) >= maxTraceFiles || uint64(len(data)) > cbomVerifyFileLimit-f.size {
		return errors.New("supply at most 1024 nonempty trace files totaling at most 64 MiB")
	}
	digest := "sha256:" + crypto.SHA256Hex(data)
	if member != "" && member != traceMember(digest) {
		return errors.New("archived trace file name does not match its contents")
	}
	if f.byDigest == nil {
		f.byDigest = make(map[string][]byte)
	}
	if _, exists := f.byDigest[digest]; exists {
		return errors.New("supply each original trace file once, including files shared across reviews")
	}
	f.byDigest[digest] = data
	f.size += uint64(len(data))
	return nil
}

// Check the bytes and the interpretation of each input against the selected
// signed service entry. Matching these files cannot prove code execution.
func (f *applicationTraceFiles) check(paths applicationFiles, after *checkedApplication) error {
	for _, path := range paths.traceFiles {
		raw, err := readCBOMVerifyFile(path)
		if err != nil {
			return err
		}
		if err = f.add(raw, ""); err != nil {
			return err
		}
	}
	used := map[string]bool{}
	sources := map[string]cbom.SourceEvidence{}
	for _, snapshot := range []*checkedApplication{after, after.Before} {
		if snapshot == nil {
			continue
		}
		c := snapshot.proof.Selected.Catalog
		totals := traceFileCheck{Services: len(c.Services)}
		for _, svc := range c.Services {
			t := svc.Trace
			if t == nil {
				if paths.requireTraces {
					return fmt.Errorf("review %q has no build trace for %q in %q", snapshot.ReviewID, svc.Service, svc.Environment)
				}
				continue
			}
			totals.Traced++
			if !paths.requireTraces && len(f.byDigest) == 0 {
				continue
			}
			for _, digest := range []string{t.SourceReport, t.BuildRecord, t.RuntimeRecord} {
				if _, ok := f.byDigest[digest]; !ok {
					return fmt.Errorf("review %q needs original trace file %s for %q in %q", snapshot.ReviewID, digest, svc.Service, svc.Environment)
				}
				used[digest] = true
			}
			source, ok := sources[t.SourceReport]
			if !ok {
				var err error
				source, err = sourcescan.ReadSourceEvidence(f.byDigest[t.SourceReport])
				if err != nil {
					return fmt.Errorf("source report %s: %w", t.SourceReport, err)
				}
				sources[t.SourceReport] = source
			}
			// Only this exact service may satisfy this check.
			one := c
			one.Services = []cbom.CatalogService{svc}
			if _, err := one.WithTrace(source, f.byDigest[t.BuildRecord], f.byDigest[t.RuntimeRecord], true); err != nil {
				return fmt.Errorf("review %q service %q in %q: %w", snapshot.ReviewID, svc.Service, svc.Environment, err)
			}
			totals.Verified++
		}
		snapshot.TraceFiles = totals
	}
	if len(used) != len(f.byDigest) {
		return errors.New("a supplied trace file belongs to neither signed service list")
	}
	return nil
}
