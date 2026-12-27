// SPDX-License-Identifier: BUSL-1.1

// Package lifetime reads the lengths of time that people type: certificate lives, retention
// periods and intervals.
package lifetime

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Example says what Parse accepts, for the message that refuses something else.
const Example = "such as 90d, 12w, 10y or 36h"

var units = map[string]time.Duration{
	"d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour,
	"w": 7 * 24 * time.Hour, "week": 7 * 24 * time.Hour, "weeks": 7 * 24 * time.Hour,
	"y": 365 * 24 * time.Hour, "year": 365 * 24 * time.Hour, "years": 365 * 24 * time.Hour,
}

var calendar = regexp.MustCompile(`^(\d+)\s*(d|days?|w|weeks?|y|years?)$`)

// Parse reads a number of days, weeks or years (a year is 365 days), or a duration in the form
// that time.ParseDuration takes.
func Parse(text string) (time.Duration, error) {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if m := calendar.FindStringSubmatch(trimmed); m != nil {
		n, err := strconv.ParseInt(m[1], 10, 64)
		unit := units[m[2]]
		if err != nil || n > int64(math.MaxInt64/unit) {
			return 0, fmt.Errorf("%q is too long", text)
		}
		return time.Duration(n) * unit, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("%q is not a length of time: write one %s", text, Example)
	}
	return d, nil
}

// GoForm writes text in the form that every release reads ("90d" becomes "2160h"). Text that
// already has that form, or that Parse refuses, stays as it is.
func GoForm(text string) string {
	if _, err := time.ParseDuration(text); err == nil {
		return text
	}
	d, err := Parse(text)
	if err != nil {
		return text
	}
	if d%time.Hour == 0 {
		return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
	}
	return d.String()
}
