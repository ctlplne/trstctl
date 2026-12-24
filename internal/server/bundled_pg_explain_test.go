// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"strings"
	"testing"
)

func TestBundledPostgresThatCannotRunNamesTheExternalDatabaseAndCompose(t *testing.T) {
	failed := errors.New("unable to init database: exec: \"initdb\": fork/exec /tmp/pg/bin/initdb: no such file or directory")
	got := explainBundledPostgresFailure(failed)
	for _, want := range []string{"TRSTCTL_POSTGRES_DSN", "TRSTCTL_POSTGRES_MODE=external", "docker-compose.yml", "container image"} {
		if !strings.Contains(got.Error(), want) {
			t.Errorf("message %q lacks %q", got, want)
		}
	}
	if !errors.Is(got, failed) {
		t.Error("the original error is lost")
	}
	other := errors.New("port in use")
	if explainBundledPostgresFailure(other) != other {
		t.Error("an unrelated failure was rewritten")
	}
}
