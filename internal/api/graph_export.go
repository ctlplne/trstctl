// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"iter"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/graph"
)

// writeGraphExport sends the canonical inventory in batches of at most 128 nodes or
// edges. A single large row can still determine the size of a batch.
func writeGraphExport(w io.Writer, nodes iter.Seq[graph.Node], edges iter.Seq[graph.Edge], omitAccess bool) error {
	var batch bytes.Buffer
	encoder := json.NewEncoder(&batch)
	if err := writeGraphDelimiter(w, `{"nodes":[`); err != nil {
		return err
	}
	if err := writeGraphItems(w, encoder, &batch, nodes); err != nil {
		return err
	}
	if err := writeGraphDelimiter(w, `],"edges":[`); err != nil {
		return err
	}
	if err := writeGraphItems(w, encoder, &batch, edges); err != nil {
		return err
	}
	end := `]}`
	if omitAccess {
		end = `],"access_omitted":true}`
	}
	return writeGraphDelimiter(w, end)
}

func writeGraphDelimiter(w io.Writer, delimiter string) error {
	n, err := io.WriteString(w, delimiter)
	if err == nil && n != len(delimiter) {
		return io.ErrShortWrite
	}
	return err
}

const graphExportBatchSize = 128

func writeGraphItems[T any](w io.Writer, encoder *json.Encoder, batch *bytes.Buffer, values iter.Seq[T]) error {
	var items []T
	first := true
	flush := func() error {
		if !first {
			if err := writeGraphDelimiter(w, ","); err != nil {
				return err
			}
		}
		first = false
		batch.Reset()
		if err := encoder.Encode(items); err != nil {
			secret.Wipe(batch.Bytes())
			return err
		}
		// Encode supplies array brackets and a trailing newline. The
		// response supplies its own brackets and commas between batches.
		full := batch.Bytes()
		body := full[1 : len(full)-2]
		n, err := w.Write(body)
		secret.Wipe(full)
		if err == nil && n != len(body) {
			return io.ErrShortWrite
		}
		return err
	}
	for value := range values {
		if items == nil {
			items = make([]T, 0, graphExportBatchSize)
		}
		items = append(items, value)
		if len(items) == graphExportBatchSize {
			if err := flush(); err != nil {
				return err
			}
			items = items[:0]
		}
	}
	if len(items) > 0 {
		return flush()
	}
	return nil
}
