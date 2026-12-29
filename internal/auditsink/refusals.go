// SPDX-License-Identifier: BUSL-1.1

package auditsink

import (
	"context"
	"encoding/hex"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// What refused requests may write to the record: one kind of refusal gets a few
// records a minute, and the refusals of one organization together a few more. A
// refused caller can repeat itself for nothing, and every record stays for good.
const (
	refusalsPerKind   = 6
	refusalsPerWindow = 60
	refusalWindow     = time.Minute
	refusalTenants    = 4096
)

type refusalBudget struct {
	start time.Time
	total int
	kinds map[string]int
}

var (
	refusalMu      sync.Mutex
	refusalBudgets = map[string]*refusalBudget{}
)

// AdmitRefusal reports whether one more refusal of this kind may be recorded for
// the tenant now. kind must not hold anything the caller chose freely, or each
// repetition would count as new.
func AdmitRefusal(tenantID, kind string, now time.Time) bool {
	refusalMu.Lock()
	defer refusalMu.Unlock()
	b := refusalBudgets[tenantID]
	if b == nil || now.Sub(b.start) >= refusalWindow {
		if b == nil && len(refusalBudgets) >= refusalTenants {
			for id, old := range refusalBudgets {
				if now.Sub(old.start) >= refusalWindow {
					delete(refusalBudgets, id)
				}
			}
			if len(refusalBudgets) >= refusalTenants {
				return false
			}
		}
		b = &refusalBudget{start: now, kinds: map[string]int{}}
		refusalBudgets[tenantID] = b
	}
	if b.total >= refusalsPerWindow || b.kinds[kind] >= refusalsPerKind {
		return false
	}
	b.total++
	b.kinds[kind]++
	return true
}

// RecordRefusal writes one refused request to the record, within the budget of
// AdmitRefusal. payload gets the reference that the caller is told, so that an
// administrator finds the record by it. The reference is "" when the budget held
// the record back: there is then nothing to find.
func RecordRefusal(ctx context.Context, a Auditor, eventType, tenantID, kind string, payload func(reference string) []byte) (string, error) {
	if a == nil || !AdmitRefusal(tenantID, eventType+" "+kind, time.Now()) {
		return "", nil
	}
	raw, err := crypto.RandomBytes(6)
	if err != nil {
		return "", err
	}
	reference := "ref-" + hex.EncodeToString(raw)
	if err := Emit(ctx, a, nil, eventType, tenantID, payload(reference)); err != nil {
		return "", err
	}
	return reference, nil
}

// RefusalSentence is what a refused caller reads: the general refusal, the
// class of it where naming one helps nobody who should not be there, and the
// reference of the record.
func RefusalSentence(refusal, class, reference string) string {
	if class != "" {
		refusal += ": " + class
	}
	if reference != "" {
		refusal += " (look up " + reference + " in the audit log)"
	}
	return refusal
}
