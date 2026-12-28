// SPDX-License-Identifier: BUSL-1.1

package server

// readinessGuide says one check in words for the people who act on it. System
// health, the API and the command line all read this table.
type readinessGuide struct {
	name, title, stops, advice, anchor string
	// shared marks a check whose detail counts or names things of the whole
	// installation, which the people of one organization do not read.
	shared bool
}

const readinessGuideURL = "https://docs.trstctl.com/observability/#"

// readinessGuides is in the order in which System health lists the checks: the
// way of a change first (database, event log, read model, signer).
var readinessGuides = []readinessGuide{
	{name: "db", title: "PostgreSQL database", anchor: "check-database",
		stops:  "Everything. Nobody can sign in, read or change anything.",
		advice: "Check that PostgreSQL runs and that this server can reach it. Check its disk space and its connection limit."},
	{name: "nats", title: "NATS event log", anchor: "check-event-log",
		stops:  "No change can be recorded, so nothing can be issued, renewed or revoked.",
		advice: "Check that NATS runs and that this server can reach it. Check its disk space and the number of copies of the event stream."},
	{name: "projection", title: "Read model", anchor: "check-read-model", shared: true,
		stops:  "Pages and answers stop showing new changes.",
		advice: "Read the server log for the record that could not be applied, then fix the cause. Do not edit the database by hand."},
	{name: "signer", title: "Signing service", anchor: "check-signing-service",
		stops:  "Nothing can be signed: no certificate, revocation list or token.",
		advice: "Check that the signing service runs, that this server can reach it and that it can open its key store."},
	{name: "federation_import", title: "Copying from the other region", anchor: "check-copy-from-the-other-region", shared: true,
		stops:  "Recent changes of the other region are missing here. A failover now would lose them.",
		advice: "Look at The other region on this page. Check the network and the event log of the other region before you fail over."},
	{name: "audit_read", title: "Audit history", anchor: "check-audit-history",
		stops:  "The audit history cannot be searched or exported.",
		advice: "If a restore is running, wait for it to finish. Otherwise check the event log and read the server log."},
	{name: "ssh_krl", title: "SSH revocation list", anchor: "check-ssh-revocation-list",
		stops:  "SSH servers cannot fetch a current list of revoked SSH certificates.",
		advice: "Check the event log. The list catches up by itself once the log can be read."},
	{name: "organizations", title: "Organizations", anchor: "check-organizations", shared: true,
		stops:  "A stopped organization refuses every request. The others are not affected.",
		advice: "Read the server log, which names the stopped organizations, and follow the guide for a stopped organization."},
	{name: "event_key_custody", title: "Event key custody", anchor: "check-event-key-custody",
		stops:  "Events cannot be protected with the key that this installation requires, so the server takes no requests.",
		advice: "Check that the key custodian runs and that its key files or key service are reachable. A very slow database fails this check too."},
	{name: "application_secret_reconciliation", title: "Unfinished secret changes", anchor: "check-unfinished-secret-changes", shared: true,
		stops:  "Secrets with an unfinished change stay locked until it is settled.",
		advice: "Read the server log for what blocks the recovery. It usually waits for the encryption key of an organization."},
	{name: "secret_sync_recovery_authority", title: "Sending secrets after a restore", anchor: "check-sending-secrets-after-a-restore",
		stops:  "No secret is sent to an outside store.",
		advice: "Finish the restore with the full backup. Do not change the database by hand."},
	{name: "managed_key_providers", title: "Cloud key services", anchor: "check-cloud-key-services",
		stops:  "Keys in the named cloud key service cannot be used. Other keys keep working.",
		advice: "Check the workload identity of the signing service in that cloud. It retries by itself."},
	{name: approvalAuthorityDependency, title: "Approval authority", anchor: "check-approval-authority",
		stops:  "Once no authority answers, no certificate, revocation list or token can be signed. It does not take the server out of rotation.",
		advice: "Start the approval authority, or check the network and the certificates between it and this server."},
}
