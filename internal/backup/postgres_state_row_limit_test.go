// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestPostgresStateWriterBoundsRowsBeforeWriting(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	writer := &boundedPostgresStateRowWriter{writer: &output, table: "idempotency_keys", limit: 128}
	largeRow, err := json.Marshal(map[string]string{"payload": strings.Repeat("a", 256)})
	if err != nil {
		t.Fatal(err)
	}
	row := postgresStateRecord{Table: "idempotency_keys", Row: largeRow}
	if err := json.NewEncoder(writer).Encode(row); err == nil || !strings.Contains(err.Error(), "idempotency_keys") {
		t.Fatalf("row limit error = %v", err)
	}
	if output.Len() != 0 {
		t.Fatalf("row writer wrote %d bytes after rejection", output.Len())
	}
	if err := json.NewEncoder(&boundedPostgresStateRowWriter{writer: &output, table: "owners", limit: 128}).Encode(postgresStateRecord{Table: "owners", Row: json.RawMessage("{}")}); err != nil {
		t.Fatalf("bounded row: %v", err)
	}
	if output.Len() == 0 {
		t.Fatal("bounded row was not written")
	}
}
