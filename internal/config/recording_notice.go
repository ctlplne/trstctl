// SPDX-License-Identifier: BUSL-1.1

package config

// The two answers of pam.gateway_recording.
const (
	GatewayRecordingRequired = "required"
	GatewayRecordingOptional = "optional"
)

// RecordingStorageGap says which setting is missing for recordings of privileged
// sessions, or "" when the deployment keeps them.
func (c *Config) RecordingStorageGap() string {
	switch {
	case c.Audit.ArchiveObjectStore:
		return ""
	case c.ObjectStore.Configured():
		return "audit.archive_object_store is off, so the object store keeps no recordings; set audit.archive_object_store to true (TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE=true) and restart"
	}
	return "no object store keeps recordings; set object_store and audit.archive_object_store (TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE=true) and restart"
}

// RecordingNotices says, before the first session, what happens to a privileged
// session when nothing keeps its recording.
func (c *Config) RecordingNotices() []string {
	gap := c.RecordingStorageGap()
	if !c.PAM.Enabled || gap == "" {
		return nil
	}
	if c.PAM.GatewayRecording == GatewayRecordingOptional {
		return []string{"Privileged sessions are not recorded: " + gap + ". Sessions through a gateway open all the same, because pam.gateway_recording is optional."}
	}
	return []string{"Privileged sessions through a gateway will be refused, because recording is required and " + gap +
		". To open them unrecorded instead, set pam.gateway_recording to optional. Sessions that go straight to their target are never recorded."}
}
