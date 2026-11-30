// SPDX-License-Identifier: BUSL-1.1

package digest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Witness record identifiers are typed names, while the other witness strings
// carry metadata or explanatory text. Apply marker checks by JSON field so
// identifier names retain their meaning and other fields keep value checks.
func containsSecretEvidenceOutsideWitnessIdentifiers(payload []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(payload))
	bad, err := scanWitnessEvidenceValue(dec, false, false, false, 0)
	if err != nil || bad {
		return true
	}
	_, err = dec.Token()
	return !errors.Is(err, io.EOF)
}

func scanWitnessEvidenceValue(dec *json.Decoder, inEntries, inRecordKey, identifier bool, depth int) (bool, error) {
	if depth > 64 {
		return true, nil
	}
	token, err := dec.Token()
	if err != nil {
		return true, err
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			for dec.More() {
				keyToken, err := dec.Token()
				if err != nil {
					return true, err
				}
				key, ok := keyToken.(string)
				if !ok || containsSecretEvidence([]byte(key)) {
					return true, nil
				}
				childEntries := inEntries || (depth == 0 && key == "entries")
				childRecordKey := inEntries && key == "record_key"
				childIdentifier := inRecordKey && (key == "stable_id" || key == "StableID")
				bad, err := scanWitnessEvidenceValue(dec, childEntries, childRecordKey, childIdentifier, depth+1)
				if err != nil || bad {
					return true, err
				}
			}
			_, err := dec.Token()
			return false, err
		case '[':
			for dec.More() {
				bad, err := scanWitnessEvidenceValue(dec, inEntries, false, false, depth+1)
				if err != nil || bad {
					return true, err
				}
			}
			_, err := dec.Token()
			return false, err
		default:
			return true, nil
		}
	case string:
		if identifier {
			return containsSecretEvidenceMarkers([]byte(value), true), nil
		}
		return containsSecretEvidence([]byte(value)), nil
	default:
		if identifier {
			return true, nil
		}
		return false, nil
	}
}
