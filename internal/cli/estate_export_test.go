// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// The table of an estate names every fact of several inventories, which passes
// the ordinary bound on an answer.
func TestEstateExportReadsMoreThanTheOrdinaryBound(t *testing.T) {
	row := bytes.Repeat([]byte("x"), 1<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/csv")
		for range 65 {
			_, _ = w.Write(row)
		}
	}))
	defer srv.Close()
	var stdout, stderr bytes.Buffer
	env := cli.Env{Server: srv.URL, Token: "test", HTTPClient: srv.Client()}
	if code := cli.Run(t.Context(), []string{"estate", "export", "--format", "csv"}, env, nil, &stdout, &stderr); code != 0 || stdout.Len() != 65<<20 {
		t.Fatalf("exit %d, %d bytes: %s", code, stdout.Len(), stderr.String())
	}
}
