// SPDX-License-Identifier: BUSL-1.1

package approvalresource

import (
	"fmt"
	"math"

	"trstctl.com/trstctl/internal/oneline"
)

// AskedPrefix marks a line of an approval request that says one fact of what is asked, in
// words. The lines stand beside the evidence, which binds the same facts by their digests.
const AskedPrefix = "asks:"

// Asked collects the facts of a request for the second person: one line each and whole,
// because a fact that is cut off or stands only as a digest cannot be agreed to.
type Asked []string

// Add appends a fact. A fact without a value is left out.
func (a *Asked) Add(name, value string) {
	// The text is somebody else's: it may not start a line or turn the reading direction.
	if value = oneline.Text(value, math.MaxInt32); value != "" {
		*a = append(*a, AskedPrefix+name+": "+value)
	}
}

// Each appends one numbered line for every value, or none as what an empty list means.
func (a *Asked) Each(name string, values []string, none string) {
	if len(values) == 0 {
		a.Add(name, none)
		return
	}
	for i, value := range values {
		a.Add(fmt.Sprintf("%s %d of %d", name, i+1, len(values)), value)
	}
}
