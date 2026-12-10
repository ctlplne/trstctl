// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"bytes"
	"encoding/json"
	"io"
	"iter"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// WriteExport sends the canonical inventory in batches of at most 128 nodes or
// edges. A single large row can still determine the size of a batch.
func WriteExport(w io.Writer, nodes iter.Seq[Node], edges iter.Seq[Edge], omitAccess bool) error {
	var batch bytes.Buffer
	encoder := json.NewEncoder(&batch)
	return writeGraphDocument(w, omitAccess,
		func(parts *listingParts) error { return writeGraphItems(parts, encoder, &batch, nodes) },
		func(parts *listingParts) error { return writeGraphItems(parts, encoder, &batch, edges) })
}

func writeGraphDocument(w io.Writer, omitAccess bool, nodes, edges func(*listingParts) error) error {
	if err := writeGraphDelimiter(w, `{"nodes":[`); err != nil {
		return err
	}
	if err := nodes(&listingParts{w: w}); err != nil {
		return err
	}
	if err := writeGraphDelimiter(w, `],"edges":[`); err != nil {
		return err
	}
	if err := edges(&listingParts{w: w}); err != nil {
		return err
	}
	if omitAccess {
		return writeGraphDelimiter(w, `],"access_omitted":true}`)
	}
	return writeGraphDelimiter(w, `]}`)
}

func writeGraphDelimiter(w io.Writer, delimiter string) error {
	n, err := io.WriteString(w, delimiter)
	if err == nil && n != len(delimiter) {
		return io.ErrShortWrite
	}
	return err
}

type listingParts struct {
	w     io.Writer
	wrote bool
}

func (p *listingParts) write(data []byte) error {
	if p.wrote {
		if err := writeGraphDelimiter(p.w, ","); err != nil {
			return err
		}
	}
	p.wrote = true
	n, err := p.w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

const graphExportBatchSize = 128

func writeGraphItems[T any](parts *listingParts, encoder *json.Encoder, batch *bytes.Buffer, values iter.Seq[T]) error {
	var items []T
	flush := func() error {
		batch.Reset()
		if err := encoder.Encode(items); err != nil {
			secret.Wipe(batch.Bytes())
			return err
		}
		// Encode supplies array brackets and a trailing newline. The
		// response supplies its own brackets and commas between batches.
		full := batch.Bytes()
		body := full[1 : len(full)-2]
		err := parts.write(body)
		secret.Wipe(full)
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
