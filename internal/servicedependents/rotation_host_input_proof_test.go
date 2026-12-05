// SPDX-License-Identifier: BUSL-1.1

package servicedependents

import "testing"

// A proven input gives the same step as an unproven one, and the proof covers
// only the exact inventory it was made for: a proven input whose inventory or
// digest is then changed is checked again and refused.
func TestProvenHostInputIsTrustedOnlyForItsExactInventoryA267(t *testing.T) {
	intent, inputs, r := cursorFixture(t, 1, true)
	cursor, err := r.Initial(Forward)
	if err != nil {
		t.Fatal(err)
	}
	plain, plainApplicable, err := r.Step(intent, cursor, inputs[0])
	if err != nil {
		t.Fatal(err)
	}
	proven, err := inputs[0].Prove()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := r.Entry(cursor)
	if err != nil {
		t.Fatal(err)
	}
	if inputs[0].provenFor(entry.Host) || !proven.provenFor(entry.Host) {
		t.Fatal("the proof mark is not exactly on the proven input")
	}
	step, applicable, err := r.Step(intent, cursor, proven)
	if err != nil || applicable != plainApplicable || step.ID != plain.ID || step.Ref != plain.Ref {
		t.Fatalf("proven input step = (%+v, %t, %v), want the unproven step %+v", step, applicable, err, plain)
	}

	// The mark names what was proven. Changing the digest or the scan the
	// inventory claims drops the proof, and the full check refuses the input.
	redigested := proven
	redigested.InventoryDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	if redigested.provenFor(entry.Host) {
		t.Fatal("a changed digest kept its proof")
	}
	if _, _, err := r.Step(intent, cursor, redigested); err == nil {
		t.Fatal("a proven input with a changed digest selected native work")
	}
	rebound := proven
	rebound.Inventory.RunID = "00000000-0000-4000-8000-000000000000"
	if rebound.provenFor(entry.Host) {
		t.Fatal("a changed scan id kept its proof")
	}
	if _, _, err := r.Step(intent, cursor, rebound); err == nil {
		t.Fatal("a proven input for another scan selected native work")
	}

	// An inventory that does not hash to its digest cannot be proven at all.
	bad := inputs[0]
	bad.InventoryDigest = redigested.InventoryDigest
	if _, err := bad.Prove(); err == nil {
		t.Fatal("an inventory that does not match its digest was proven")
	}
}
