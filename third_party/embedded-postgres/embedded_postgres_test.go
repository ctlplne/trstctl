// SPDX-License-Identifier: MIT

package embeddedpostgres

import (
	"reflect"
	"testing"
	"time"
)

func TestPostgresStartArgsCaptureServerLog(t *testing.T) {
	config := Config{
		binariesPath: "/private/bin",
		dataPath:     "/private/data",
		port:         42405,
		startTimeout: 5 * time.Minute,
	}
	want := []string{
		"/private/bin/bin/pg_ctl", "start", "-w", "-t", "300",
		"-D", "/private/data",
		"-l", "/private/runtime/postgres.log",
		"-o", "-p 42405",
	}
	if got := postgresStartArgs(config, "/private/runtime/postgres.log"); !reflect.DeepEqual(got, want) {
		t.Fatalf("postgres start args = %q, want %q", got, want)
	}
}

// pg_ctl waits at least as long as it does by itself, and as long as the caller allows.
func TestPgCtlWaitFollowsTheStartTimeout(t *testing.T) {
	for limit, want := range map[time.Duration]string{0: "60", 15 * time.Second: "60", 5 * time.Minute: "300"} {
		if got := pgCtlWait(Config{startTimeout: limit}); got != want {
			t.Errorf("a start timeout of %s gives pg_ctl %s seconds, want %s", limit, got, want)
		}
	}
}

// A database for one test does not force its writes to disk, unless the test asks for it.
func TestEphemeralServerParameters(t *testing.T) {
	if got := DefaultConfig().StartParameters(map[string]string{"ssl": "on"}).serverParameters(); !reflect.DeepEqual(got, map[string]string{"ssl": "on"}) {
		t.Fatalf("an ordinary server starts with %v", got)
	}
	got := DefaultConfig().Ephemeral().StartParameters(map[string]string{"ssl": "on", "fsync": "on"}).serverParameters()
	if want := map[string]string{"ssl": "on", "fsync": "on", "full_page_writes": "off"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("an ephemeral server starts with %v, want %v", got, want)
	}
}
