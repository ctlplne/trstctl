// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"io"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// writeTo sends the canonical inventory in batches of at most 128 nodes or
// edges. A single large row can still determine the size of a batch.
func (response graphResponse) writeTo(w io.Writer) error {
	var batch bytes.Buffer
	encoder := json.NewEncoder(&batch)
	if _, err := io.WriteString(w, `{"nodes":[`); err != nil {
		return err
	}
	if err := writeGraphItems(w, encoder, &batch, response.Nodes); err != nil {
		return err
	}
	if _, err := io.WriteString(w, `],"edges":[`); err != nil {
		return err
	}
	if err := writeGraphItems(w, encoder, &batch, response.Edges); err != nil {
		return err
	}
	end := `]}`
	if response.AccessOmitted {
		end = `],"access_omitted":true}`
	}
	_, err := io.WriteString(w, end)
	return err
}

const graphExportBatchSize = 128

func writeGraphItems[T any](w io.Writer, encoder *json.Encoder, batch *bytes.Buffer, values []T) error {
	for start := 0; start < len(values); start += graphExportBatchSize {
		if start > 0 {
			if _, err := io.WriteString(w, ","); err != nil {
				return err
			}
		}
		batch.Reset()
		end := min(start+graphExportBatchSize, len(values))
		if err := encoder.Encode(values[start:end]); err != nil {
			secret.Wipe(batch.Bytes())
			return err
		}
		// Encode produced an array with a trailing newline. The response
		// supplies the outer brackets and the comma between successive batches.
		full := batch.Bytes()
		items := full[1 : len(full)-2]
		n, err := w.Write(items)
		secret.Wipe(full)
		if err != nil {
			return err
		}
		if n != len(items) {
			return io.ErrShortWrite
		}
	}
	return nil
}
