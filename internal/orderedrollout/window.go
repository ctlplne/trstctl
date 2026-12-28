// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"fmt"
	"time"
)

// Margin is the time a run has beside its overlap: a weekend with a destination
// that is away.
const Margin = 72 * time.Hour

// RenewalLead is how long before a certificate of this lifetime ends its renewal
// starts, so that a run has its overlap and the margin. A renewal never starts in
// the first third of a life, or one short-lived certificate would follow another.
func RenewalLead(overlap, life time.Duration) time.Duration {
	if life <= 0 {
		return 0
	}
	return min(overlap+Margin, life/3*2)
}

// WindowSentence says to the person who sets up or approves a rollout whether
// the renewal of a certificate of this lifetime leaves a run its time, and if
// not, what to change.
func WindowSentence(overlap, life time.Duration) string {
	need := overlap + Margin
	// Without a rollout a certificate is renewed in the last third of its life.
	window := max(life/3, RenewalLead(overlap, life))
	if window >= need {
		return fmt.Sprintf("Renewal starts %s or more before a certificate that lives %s ends: enough for the overlap of %s and a weekend with a destination that is away.",
			span(window), span(life), span(overlap))
	}
	change := fmt.Sprintf("issue certificates that live at least %s", span((need*3+1)/2))
	if fit := (window - Margin).Truncate(time.Hour); fit >= 0 {
		change = fmt.Sprintf("set overlap_hours to %d or less, or %s", int(fit/time.Hour), change)
	}
	return fmt.Sprintf("Too little time: renewal starts %s before a certificate that lives %s ends, and the overlap of %s and a weekend with a destination that is away need %s. To fix this, %s.",
		span(window), span(life), span(overlap), span(need), change)
}

// span writes a duration in whole days or hours.
func span(d time.Duration) string {
	hours := int(d.Round(time.Hour) / time.Hour)
	switch {
	case hours >= 48 && hours%24 == 0:
		return fmt.Sprintf("%d days", hours/24)
	case hours == 1:
		return "1 hour"
	}
	return fmt.Sprintf("%d hours", hours)
}
