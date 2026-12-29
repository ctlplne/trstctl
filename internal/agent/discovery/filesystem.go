// SPDX-License-Identifier: BUSL-1.1

package discovery

import (
	"bytes"
	"context"
	"encoding/pem"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/agent/decoy"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/safefile"
)

// maxCertFileSize bounds how large a file the filesystem source will read and
// scan for certificates, so a stray large file in a watched directory is cheap
// to skip.
const maxCertFileSize = 1 << 20

// maxCertsPerFile bounds how many certificates one file may contribute, and
// maxCertFindings bounds one scan. A 1 MiB file can hold thousands of tiny
// certificates, and each finding carries a copy of its file's chain list, so
// without these limits one planted file costs quadratic memory and parses
// (CWE-770).
const (
	maxCertsPerFile = 128
	maxCertFindings = 1 << 16
)

// FilesystemSource discovers certificates in files under one or more directory
// roots. It reads each regular file, extracts every PEM CERTIFICATE block (or
// treats the file as a single DER certificate when it is not PEM), and inventories
// each. A file that is not a certificate, is unreadable, or is too large is
// skipped — discovery never fails because of one bad file.
type FilesystemSource struct {
	roots   []string
	maxSize int64
}

var _ Source = (*FilesystemSource)(nil)

// NewFilesystemSource discovers certificates under the given directory roots.
func NewFilesystemSource(roots ...string) *FilesystemSource {
	return &FilesystemSource{roots: roots, maxSize: maxCertFileSize}
}

// Kind names the source.
func (s *FilesystemSource) Kind() string { return SourceFilesystem }

// Discover walks the roots and returns every certificate found.
func (s *FilesystemSource) Discover(ctx context.Context) ([]Found, error) {
	rows, _, err := s.Scan(ctx)
	return rows, err
}

// FilesystemCoverage accompanies a scan, including a successful empty scan.
// Only a digest of the configured directories and counts leave the agent.
type FilesystemCoverage struct {
	Scope      string
	Malformed  int
	Unreadable int
	Limited    int
	// Skipped names the first entries behind those counts, for the agent's own
	// log. It does not leave the host.
	Skipped []string
}

// skippedNamed bounds how many entries a scan names.
const skippedNamed = 5

// unreadable counts an entry that the scan could not read, and names it.
func (c *FilesystemCoverage) unreadable(path string) {
	c.Unreadable++
	c.skip(path)
}

// limited counts a file or directory that reached a bound of the scan, and names it.
func (c *FilesystemCoverage) limited(path string) {
	c.Limited++
	c.skip(path)
}

func (c *FilesystemCoverage) skip(path string) {
	if len(c.Skipped) < skippedNamed && !slices.Contains(c.Skipped, path) {
		c.Skipped = append(c.Skipped, path)
	}
}

// SkippedText lists the named entries for a log line, or "" when there are none.
func (c FilesystemCoverage) SkippedText() string {
	if len(c.Skipped) == 0 {
		return ""
	}
	quoted := make([]string, len(c.Skipped))
	for i, path := range c.Skipped {
		quoted[i] = strconv.Quote(path)
	}
	return " Not read, among them: " + strings.Join(quoted, ", ") + "."
}

// Complete means this result can establish absence within the same scope.
func (c FilesystemCoverage) Complete() bool {
	return c.Scope != "" && c.Malformed == 0 && c.Unreadable == 0 && c.Limited == 0
}

// Scan keeps valid observations even when one file cannot be inventoried.
// An unreadable root, bad certificate or scan cap precludes proving removal.
func (s *FilesystemSource) Scan(ctx context.Context) ([]Found, FilesystemCoverage, error) {
	var out []Found
	var coverage FilesystemCoverage
	roots, err := coveredRoots(s.roots, &coverage)
	if err != nil {
		return nil, coverage, err
	}
	for _, root := range roots {
		if err := ctx.Err(); err != nil {
			return out, coverage, err
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				coverage.unreadable(path)
				return nil
			}
			if d.IsDir() || decoy.Is(path) {
				return nil
			}
			// Only read regular files within the existing byte bound. Keep support
			// for certificate hash links and never follow a FIFO or device.
			data, rerr := safefile.ReadRegularPath(ctx, path, s.maxSize)
			if rerr != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				coverage.unreadable(path)
				return nil
			}
			rows, malformed, limited := inspectCertificateFile(path, data)
			if osTrustStoreFile(path) {
				rows = withoutCAs(rows)
			}
			if malformed {
				coverage.Malformed++
			}
			if limited {
				coverage.limited(path)
			}
			remaining := maxCertFindings - len(out)
			if len(rows) >= remaining {
				out = append(out, rows[:remaining]...)
				coverage.limited(path)
				return fs.SkipAll
			}
			out = append(out, rows...)
			return nil
		})
		if err != nil {
			return out, coverage, err
		}
		if len(out) >= maxCertFindings {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return out, coverage, err
	}
	coverage.Scope = coverageScope(roots)
	return out, coverage, nil
}

// coveredRoots are the absolute directories that a scan walks, each once. An empty
// entry counts as unreadable, so the scan cannot prove that anything is gone.
func coveredRoots(configured []string, coverage *FilesystemCoverage) ([]string, error) {
	var roots []string
	for _, root := range configured {
		if root == "" {
			coverage.Unreadable++
			continue
		}
		absolute, err := filepath.Abs(root)
		if err != nil {
			return nil, err
		}
		roots = append(roots, absolute)
	}
	slices.Sort(roots)
	return slices.Compact(roots), nil
}

// coverageScope names the set of directories a scan covered without naming them.
func coverageScope(roots []string) string {
	if len(roots) == 0 {
		return ""
	}
	return crypto.SHA256Hex([]byte(strings.Join(roots, "\x00")))
}

// withoutCAs drops the CA certificates. In the trust store of the operating system they are the roots
// that the host trusts, which the trust store source reports when somebody asks for them; a server
// certificate that sits beside them stays.
func withoutCAs(rows []Found) []Found {
	return slices.DeleteFunc(rows, func(f Found) bool { return f.Cert.IsCA })
}

// A directory can contain private keys, CSRs and unrelated files. Only
// diagnose certificate-shaped input. pem.Decode can silently move past a
// malformed block and return a later valid sibling, so check the markers too.
func inspectCertificateFile(path string, data []byte) ([]Found, bool, bool) {
	var out []Found
	blocks := certBlocks(data)
	limited := len(blocks) > maxCertsPerFile
	if limited {
		blocks = blocks[:maxCertsPerFile]
	}
	begins := bytes.Count(data, []byte("-----BEGIN CERTIFICATE-----"))
	ends := bytes.Count(data, []byte("-----END CERTIFICATE-----"))
	bad := begins != ends || begins > len(blocks) && !limited
	for _, der := range blocks {
		info, err := certinfo.Inspect(der)
		if err != nil {
			if begins > 0 || ends > 0 {
				bad = true
			}
			continue
		}
		out = append(out, Found{Source: SourceFilesystem, Location: path, Cert: info, Raw: der})
	}
	if len(out) == 0 {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".crt", ".cer", ".der":
			bad = true
		case ".pem":
			block, _ := pem.Decode(data)
			if block == nil {
				bad = true
			}
		}
	}
	for i := range out {
		for j := range out {
			if i != j {
				out[i].Chain = append(out[i].Chain, out[j].Raw)
			}
		}
	}
	return out, bad, limited
}

// certBlocks returns the DER bytes of each PEM CERTIFICATE block in data, or the
// whole input as a single DER candidate when it contains no PEM.
func certBlocks(data []byte) [][]byte {
	var ders [][]byte
	rest := data
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type == "CERTIFICATE" {
			ders = append(ders, block.Bytes)
		}
	}
	if len(ders) == 0 {
		ders = append(ders, data)
	}
	return ders
}
