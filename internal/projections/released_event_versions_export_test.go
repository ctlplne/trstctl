// SPDX-License-Identifier: BUSL-1.1

package projections

// VersionedEventTypes lists every event type with a version table and the versions that
// this build reads, for the released-versions guard.
func VersionedEventTypes() map[string]map[int]bool { return knownSchemaVersions }

// LearnSchemaVersion stands for the newer program: it adds a version to the table of this
// one and returns the step back to the older program.
func LearnSchemaVersion(eventType string, version int) (forget func()) {
	knownSchemaVersions[eventType][version] = true
	return func() { delete(knownSchemaVersions[eventType], version) }
}
