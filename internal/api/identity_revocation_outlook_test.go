// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"strings"
	"testing"
)

func TestRevocationReviewSaysWhoIsToldAndHow(t *testing.T) {
	none, noChannel, err := (&API{}).revocationNotice(context.Background(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(none, "No one is told outside the console") || !strings.Contains(none, "Notifications") {
		t.Fatalf("without a channel the review says %q", none)
	}
	told, toldNoChannel, err := (&API{notificationChannels: []string{"email"}}).revocationNotice(context.Background(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if !noChannel || toldNoChannel {
		t.Fatalf("no-channel flags: without %v, with %v", noChannel, toldNoChannel)
	}
	if !strings.Contains(told, "Email") || strings.Contains(told, "No one is told") {
		t.Fatalf("with email the review says %q", told)
	}
}
