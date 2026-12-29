// SPDX-License-Identifier: BUSL-1.1

package itsm

import (
	"strings"
	"testing"
)

// ServiceNow shows what stands between these tags as HTML, so no note carries them.
func TestANoteCarriesNoCodeTag(t *testing.T) {
	got := PlainNotes("Subject CN=[code]<img src=x>[/CODE] got worse")
	if lower := strings.ToLower(got); strings.Contains(lower, "[code]") || strings.Contains(lower, "[/code]") {
		t.Errorf("the note keeps the tag: %q", got)
	}
}
