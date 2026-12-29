// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"os"
	"reflect"
	"regexp"
	"testing"
)

// The console decides what it shows as failed or waiting with the same two
// sets that the attention lists use; they must not drift apart.
func TestAttentionStatusSetsMatchTheConsole(t *testing.T) {
	src, err := os.ReadFile("../../web/src/lib/operationStatus.ts")
	if err != nil {
		t.Skipf("console sources are not in this checkout: %v", err)
	}
	read := func(name string) []string {
		m := regexp.MustCompile(`export const ` + name + ` = \[([^\]]*)\]`).FindSubmatch(src)
		if m == nil {
			t.Fatalf("%s not found in operationStatus.ts", name)
		}
		var out []string
		for _, q := range regexp.MustCompile(`"([a-z_]+)"`).FindAllSubmatch(m[1], -1) {
			out = append(out, string(q[1]))
		}
		return out
	}
	if got := read("failureStatuses"); !reflect.DeepEqual(got, AttentionFailureStatuses) {
		t.Fatalf("console failure statuses %v, server %v", got, AttentionFailureStatuses)
	}
	if got := read("activeStatuses"); !reflect.DeepEqual(got, AttentionActiveStatuses) {
		t.Fatalf("console active statuses %v, server %v", got, AttentionActiveStatuses)
	}
}
