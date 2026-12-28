// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/inputtext"
)

// A saved signed answer shows things beside its signature so that a person can read it. The
// signature does not cover them, so every check reads the file with these rules: it holds only
// the fields of such an answer, each once and as named, and nothing after it. The check then
// compares each readable field with what was signed.

// decodeSaved reads a saved answer into out, a struct of every field the answer has.
func decodeSaved(raw []byte, out any, fields ...string) error {
	if err := inputtext.SavedFile(raw, fields...); err != nil {
		return err
	}
	var shown map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&shown); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("there is something after the answer: the file was changed")
	}
	known := make(map[string]bool, len(fields))
	for _, field := range fields {
		known[field] = true
	}
	for field := range shown {
		if !known[field] {
			return fmt.Errorf("%q is no field of this answer: the file was changed", field)
		}
	}
	return json.Unmarshal(raw, out)
}

// changedCopy says that a readable field does not say what the signature covers.
func changedCopy(field string) error {
	return fmt.Errorf("%q is not what was signed: the file was changed", field)
}
