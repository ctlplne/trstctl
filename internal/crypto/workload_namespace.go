// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"encoding/hex"
	"errors"
	"net/url"
	"path"
	"strings"
)

// ReservedWorkloadSPIFFEPath belongs to the authenticated automatic workload
// issuers. Ordinary CSR profiles and manual registration cannot grant this
// namespace, regardless of which trust domain or SAN allow-list they use.
const ReservedWorkloadSPIFFEPath = "/_trstctl"

// A SPIFFE path segment holds letters, digits, dots, dashes and underscores
// only. A segment of a subject that is such a name stays as it is. Any other is
// written after escapedSegmentPrefix, with each byte outside letters, digits,
// dots and dashes as "_" and two hex digits, so that a person can still read it:
// "repo:org" is "esc.repo_3aorg" and "mia@corp.example" is
// "esc.mia_40corp.example". A plain name that looks like either written form is
// escaped too, so two subjects never share a segment.
const (
	escapedSegmentPrefix = "esc."
	// hexSegmentPrefix is the form written before escapedSegmentPrefix. Retained
	// certificates carry it, so it is still read and never written.
	hexSegmentPrefix = "trstctl-hex-"
)

func plainSegment(segment string) bool {
	return ValidateSPIFFEPathSegment(segment) == nil &&
		!strings.HasPrefix(segment, escapedSegmentPrefix) && !strings.HasPrefix(segment, hexSegmentPrefix)
}

func escapeSPIFFESegment(segment string) string {
	if plainSegment(segment) {
		return segment
	}
	const digits = "0123456789abcdef"
	out := []byte(escapedSegmentPrefix)
	// "." and ".." are relative path segments, so their dots are escaped.
	dots := strings.Trim(segment, ".") == ""
	for i := range len(segment) {
		c := segment[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' && !dots {
			out = append(out, c)
			continue
		}
		out = append(out, '_', digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

// SPIFFESubjectPath writes a subject of any form as SPIFFE path segments, one
// for each part between slashes, without a leading slash. It is the one way a
// verified subject becomes part of a SPIFFE ID: the result is valid, and two
// different subjects never give the same path.
func SPIFFESubjectPath(subject string) string {
	parts := strings.Split(subject, "/")
	for i := range parts {
		parts[i] = escapeSPIFFESegment(parts[i])
	}
	return strings.Join(parts, "/")
}

// EncodeWorkloadSPIFFESegment writes one field of a workload identity as one
// segment. Callers split subject hierarchy first; method and agent fields remain
// one segment even with slashes.
func EncodeWorkloadSPIFFESegment(segment string) (string, error) {
	if segment == "" || segment == "." || segment == ".." || len(segment) > MaxSPIFFEIDLength {
		return "", errors.New("workload identity fields must be nonempty, bounded and not relative path segments")
	}
	return escapeSPIFFESegment(segment), nil
}

// EscapedWorkloadSPIFFESegment reports a segment in the escaped form, which 0.7.5 does
// not know: it reads such a segment literally.
func EscapedWorkloadSPIFFESegment(segment string) bool {
	return strings.HasPrefix(segment, escapedSegmentPrefix)
}

// DecodeWorkloadSPIFFESegment accepts only an encoder's exact canonical output.
// It is used to verify an approved subject against a signed, versioned identity;
// it never grants authority and must not be applied to historical literal names.
func DecodeWorkloadSPIFFESegment(segment string) (string, error) {
	invalid := errors.New("noncanonical workload identity segment")
	if len(segment) > MaxSPIFFEIDLength || ValidateSPIFFEPathSegment(segment) != nil {
		return "", errors.New("invalid encoded workload identity segment")
	}
	switch {
	case strings.HasPrefix(segment, hexSegmentPrefix):
		raw, err := hex.DecodeString(strings.TrimPrefix(segment, hexSegmentPrefix))
		decoded := string(raw)
		// Canonical only for a name that needed it, in lowercase hex.
		needed := ValidateSPIFFEPathSegment(decoded) != nil || strings.HasPrefix(decoded, hexSegmentPrefix)
		if err != nil || !needed || decoded == "" || decoded == "." || decoded == ".." || hexSegmentPrefix+hex.EncodeToString(raw) != segment {
			return "", invalid
		}
		return decoded, nil
	case strings.HasPrefix(segment, escapedSegmentPrefix):
		body := strings.TrimPrefix(segment, escapedSegmentPrefix)
		var decoded []byte
		for i := 0; i < len(body); i++ {
			if body[i] != '_' {
				decoded = append(decoded, body[i])
				continue
			}
			if i+2 >= len(body) {
				return "", invalid
			}
			b, err := hex.DecodeString(body[i+1 : i+3])
			if err != nil {
				return "", invalid
			}
			decoded = append(decoded, b[0])
			i += 2
		}
		canonical, err := EncodeWorkloadSPIFFESegment(string(decoded))
		if err != nil || canonical != segment {
			return "", invalid
		}
		return string(decoded), nil
	}
	canonical, err := EncodeWorkloadSPIFFESegment(segment)
	if err != nil || canonical != segment {
		return "", invalid
	}
	return segment, nil
}

// IsReservedWorkloadSPIFFEID recognizes the protected namespace and encoded or
// relative-path attempts to reach it. URL decoding/cleaning is used ONLY to
// reject aliases, never to authorize, rename or sign an alternative identity.
// Canonical automatic identities are separately checked by ParseSPIFFEID.
func IsReservedWorkloadSPIFFEID(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "spiffe") {
		return false
	}
	cleaned := path.Clean(u.Path)
	return cleaned == ReservedWorkloadSPIFFEPath || strings.HasPrefix(cleaned, ReservedWorkloadSPIFFEPath+"/")
}
