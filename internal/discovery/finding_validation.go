// SPDX-License-Identifier: BUSL-1.1

package discovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"strings"

	"trstctl.com/trstctl/internal/oneline"
)

// These limits keep one observation bounded and its indexed natural key below
// PostgreSQL's btree entry limit, including the fixed UUID columns.
const (
	MaxFindingKindBytes        = 128
	MaxFindingRefBytes         = 1024
	MaxFindingProvenanceBytes  = 1024
	MaxFindingFingerprintBytes = 256
	MaxFindingMetadataBytes    = 16 << 10
)

var ErrFindingShape = errors.New("discovery: finding is empty, oversized, or malformed")

// ValidateFindingShape is shared by event admission and historical replay.
func ValidateFindingShape(kind, ref, provenance, fingerprint string, metadata []byte) error {
	if strings.TrimSpace(kind) == "" || len(kind) > MaxFindingKindBytes ||
		strings.TrimSpace(ref) == "" || len(ref) > MaxFindingRefBytes ||
		len(provenance) > MaxFindingProvenanceBytes ||
		len(fingerprint) > MaxFindingFingerprintBytes ||
		len(metadata) > MaxFindingMetadataBytes ||
		(len(metadata) > 0 && (!json.Valid(metadata) || bytes.TrimSpace(metadata)[0] != '{')) {
		return ErrFindingShape
	}
	return nil
}

const (
	findingTextRunes = 256 // of one text, when a certificate does not fit
	findingAddresses = 64  // likewise
)

// EncodeFindingMetadata encodes what a scan read from a certificate within the size that one
// finding may have. A certificate can carry more names than that, and one such host must not end
// the scan of all the others. The inventory keeps every name; the finding keeps the first ones
// and their number in sans_total.
func EncodeFindingMetadata(metadata map[string]any) ([]byte, error) {
	encoded, err := json.Marshal(metadata)
	if err != nil || len(encoded) <= MaxFindingMetadataBytes {
		return encoded, err
	}
	bounded := maps.Clone(metadata)
	for _, key := range []string{"subject", "issuer", "serial"} {
		if text, ok := bounded[key].(string); ok {
			bounded[key] = oneline.Text(text, findingTextRunes)
		}
	}
	if addresses, ok := bounded["ip_addresses"].([]string); ok && len(addresses) > findingAddresses {
		bounded["ip_addresses"] = addresses[:findingAddresses]
	}
	names, _ := bounded["sans"].([]string)
	bounded["sans_total"] = len(names)
	for {
		bounded["sans"] = names
		if encoded, err = json.Marshal(bounded); err != nil || len(encoded) <= MaxFindingMetadataBytes || len(names) == 0 {
			return encoded, err
		}
		names = names[:len(names)/2]
	}
}
