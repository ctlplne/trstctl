// SPDX-License-Identifier: LicenseRef-trstctl-EE
//
// Every sentence of the paid screens. After a change run `npm run gen:i18n-runtime`
// and `npm run i18n:check` in web/.

export const messages = {
  "adcsForests.accept": {
    defaultMessage: "Leave it",
    description: "Forest migration page.",
  },
  "adcsForests.accepted": {
    defaultMessage: "Left behind by {who}: {reason}",
    description: "Forest migration page.",
  },
  "adcsForests.accounts": {
    defaultMessage: "Accounts that enrolled: {list}",
    description: "Forest migration page.",
  },
  "adcsForests.add": {
    defaultMessage: "Add a forest",
    description: "Forest migration page.",
  },
  "adcsForests.addButton": {
    defaultMessage: "Add forest",
    description: "Forest migration page.",
  },
  "adcsForests.addGroup": {
    defaultMessage: "Add another group",
    description: "Forest migration page.",
  },
  "adcsForests.added": {
    defaultMessage: "{name} is added. Its relay reads it within a minute.",
    description: "Forest migration page.",
  },
  "adcsForests.applications": {
    defaultMessage: "Applications: {list}",
    description: "Forest migration page.",
  },
  "adcsForests.approve": {
    defaultMessage: "Approve {group}",
    description: "Forest migration page.",
  },
  "adcsForests.approved": {
    defaultMessage: "Approved.",
    description: "Forest migration page.",
  },
  "adcsForests.approver": {
    defaultMessage: "Who approves this group (their sign-in name)",
    description: "Forest migration page.",
  },
  "adcsForests.authorities": {
    defaultMessage: "Authorities: {list}.",
    description: "Forest migration page.",
  },
  "adcsForests.authority": {
    defaultMessage: "Authority",
    description: "Forest migration page.",
  },
  "adcsForests.caConfigs": {
    defaultMessage: "Authorities, one per line, as HOST\\CA-Name",
    description: "Forest migration page.",
  },
  "adcsForests.canStart": {
    defaultMessage: "Can start.",
    description: "Forest migration page.",
  },
  "adcsForests.cannotMove": {
    defaultMessage: "Cannot be moved from here:",
    description: "Forest migration page.",
  },
  "adcsForests.cannotStart": {
    defaultMessage: "Does not start: {why}",
    description: "Forest migration page.",
  },
  "adcsForests.certificates": {
    defaultMessage: "Certificates of {name}",
    description: "Forest migration page.",
  },
  "adcsForests.certificatesOf": {
    defaultMessage: "Certificates of {name}",
    description: "Forest migration page.",
  },
  "adcsForests.chooseAuthority": {
    defaultMessage: "Choose an authority",
    description: "Forest migration page.",
  },
  "adcsForests.chooseForest": {
    defaultMessage: "Choose a forest",
    description: "Forest migration page.",
  },
  "adcsForests.chooseIssuer": {
    defaultMessage: "Choose an issuer",
    description: "Forest migration page.",
  },
  "adcsForests.chooseSource": {
    defaultMessage: "Choose a source",
    description: "Forest migration page.",
  },
  "adcsForests.confirmRemove": {
    defaultMessage: "Confirm: remove {name}",
    description: "Forest migration page.",
  },
  "adcsForests.connector": {
    defaultMessage: "Service on hosts that only a scan found",
    description: "Forest migration page.",
  },
  "adcsForests.connectorNone": {
    defaultMessage: "None: move managed destinations only",
    description: "Forest migration page.",
  },
  "adcsForests.continue": {
    defaultMessage: "Continue {group}",
    description: "Forest migration page.",
  },
  "adcsForests.count": {
    defaultMessage: "{count} certificates not expired.",
    description: "Forest migration page.",
  },
  "adcsForests.countUnknown": {
    defaultMessage: "How many certificates it has is not known yet.",
    description: "Forest migration page.",
  },
  "adcsForests.dependencies": {
    defaultMessage: "What depends on {name}",
    description: "Forest migration page.",
  },
  "adcsForests.description": {
    defaultMessage:
      "Move the certificates of several Active Directory forests to the issuers you choose, forest by forest. trstctl never changes a directory or a trust.",
    description: "Forest migration page.",
  },
  "adcsForests.dnsName": {
    defaultMessage: "DNS name of the forest",
    description: "Forest migration page.",
  },
  "adcsForests.enrolledBy": {
    defaultMessage: "Enrolled by",
    description: "Forest migration page.",
  },
  "adcsForests.evidence": {
    defaultMessage: "Save signed evidence",
    description: "Forest migration page.",
  },
  "adcsForests.evidenceSaved": {
    defaultMessage: "The evidence file is saved.",
    description: "Forest migration page.",
  },
  "adcsForests.expires": {
    defaultMessage: "Expires",
    description: "Forest migration page.",
  },
  "adcsForests.failed": {
    defaultMessage: "This could not be done",
    description: "Forest migration page.",
  },
  "adcsForests.forest": {
    defaultMessage: "Forest",
    description: "Forest migration page.",
  },
  "adcsForests.forestName": {
    defaultMessage: "Name",
    description: "Forest migration page.",
  },
  "adcsForests.forests": {
    defaultMessage: "Forests",
    description: "Forest migration page.",
  },
  "adcsForests.from": {
    defaultMessage: "The window opens",
    description: "Forest migration page.",
  },
  "adcsForests.group": {
    defaultMessage: "Group {number}",
    description: "Forest migration page.",
  },
  "adcsForests.groupLine": {
    defaultMessage: "{forest}, {ca}. Approver: {approver}.",
    description: "Forest migration page.",
  },
  "adcsForests.held": {
    defaultMessage: "{count} more sites go with the next start, because one move takes 100.",
    description: "Forest migration page.",
  },
  "adcsForests.hosts": {
    defaultMessage: "Installed at: {list}",
    description: "Forest migration page.",
  },
  "adcsForests.ifEnded": {
    defaultMessage: "If {ca} ended today",
    description: "Forest migration page.",
  },
  "adcsForests.installed": {
    defaultMessage: "Installed at",
    description: "Forest migration page.",
  },
  "adcsForests.issuedSince": {
    defaultMessage: "{count} certificates were issued after this authority was retired.",
    description: "Forest migration page.",
  },
  "adcsForests.issuer": {
    defaultMessage: "New issuer",
    description: "Forest migration page.",
  },
  "adcsForests.known": {
    defaultMessage: "Known, as read {time}.",
    description: "Forest migration page.",
  },
  "adcsForests.lastRead": {
    defaultMessage: "What is shown was read {time}.",
    description: "Forest migration page.",
  },
  "adcsForests.leaveHead": {
    defaultMessage: "Leave behind",
    description: "Forest migration page.",
  },
  "adcsForests.leaveReason": {
    defaultMessage: "Why {name} stays at the old authority",
    description: "Forest migration page.",
  },
  "adcsForests.leftAt": {
    defaultMessage: "Certificates not moved from {ca}",
    description: "Forest migration page.",
  },
  "adcsForests.loading": {
    defaultMessage: "Loading",
    description: "Forest migration page.",
  },
  "adcsForests.madeBy": {
    defaultMessage: "Planned by {who}.",
    description: "Forest migration page.",
  },
  "adcsForests.met": {
    defaultMessage: "Met.",
    description: "Forest migration page.",
  },
  "adcsForests.more": {
    defaultMessage: "Show more",
    description: "Forest migration page.",
  },
  "adcsForests.moved": {
    defaultMessage: "Sites of its moves:",
    description: "Forest migration page.",
  },
  "adcsForests.name": {
    defaultMessage: "Name",
    description: "Forest migration page.",
  },
  "adcsForests.never": {
    defaultMessage: "never",
    description: "Forest migration page.",
  },
  "adcsForests.newProgram": {
    defaultMessage: "Plan a migration",
    description: "Forest migration page.",
  },
  "adcsForests.noCertificates": {
    defaultMessage: "No certificates. A forest that has not been read shows none here; see its state above.",
    description: "Forest migration page.",
  },
  "adcsForests.noForests": {
    defaultMessage: "No forest is added yet. Save an AD CS discovery source for each forest, then add the forest below.",
    description: "Forest migration page.",
  },
  "adcsForests.noPrograms": {
    defaultMessage: "No migration is planned yet.",
    description: "Forest migration page.",
  },
  "adcsForests.noTrusts": {
    defaultMessage: "No trust was read.",
    description: "Forest migration page.",
  },
  "adcsForests.notMet": {
    defaultMessage: "Not met.",
    description: "Forest migration page.",
  },
  "adcsForests.notObserved": {
    defaultMessage: "not observed by discovery",
    description: "Forest migration page.",
  },
  "adcsForests.notStarted": {
    defaultMessage: "{group} did not start: {why}",
    description: "Forest migration page.",
  },
  "adcsForests.open": {
    defaultMessage: "Open {name}",
    description: "Forest migration page.",
  },
  "adcsForests.preview": {
    defaultMessage: "Preview",
    description: "Forest migration page.",
  },
  "adcsForests.programName": {
    defaultMessage: "Name of the migration",
    description: "Forest migration page.",
  },
  "adcsForests.programs": {
    defaultMessage: "Migrations",
    description: "Forest migration page.",
  },
  "adcsForests.readAsked": {
    defaultMessage: "The read is queued. Reload to see the result.",
    description: "Forest migration page.",
  },
  "adcsForests.readNow": {
    defaultMessage: "Read {name} now",
    description: "Forest migration page.",
  },
  "adcsForests.reading": {
    defaultMessage: "A read is running.",
    description: "Forest migration page.",
  },
  "adcsForests.reason": {
    defaultMessage: "Reason for {group}",
    description: "Forest migration page.",
  },
  "adcsForests.refuse": {
    defaultMessage: "Refuse {group}",
    description: "Forest migration page.",
  },
  "adcsForests.refused": {
    defaultMessage: "Refused.",
    description: "Forest migration page.",
  },
  "adcsForests.reload": {
    defaultMessage: "Reload",
    description: "Forest migration page.",
  },
  "adcsForests.remove": {
    defaultMessage: "Remove {name}",
    description: "Forest migration page.",
  },
  "adcsForests.retire": {
    defaultMessage: "Retire {ca}",
    description: "Forest migration page.",
  },
  "adcsForests.retiredAt": {
    defaultMessage: "Retired {time} by {who}.",
    description: "Forest migration page.",
  },
  "adcsForests.retirement": {
    defaultMessage: "Retiring the old authorities",
    description: "Forest migration page.",
  },
  "adcsForests.rollback": {
    defaultMessage: "Take back {group}",
    description: "Forest migration page.",
  },
  "adcsForests.save": {
    defaultMessage: "Save plan",
    description: "Forest migration page.",
  },
  "adcsForests.saved": {
    defaultMessage: "{name} is saved. Each approver now approves their group.",
    description: "Forest migration page.",
  },
  "adcsForests.sharedNames": {
    defaultMessage: "{list} One name is one managed identity: move the first forest, then add the other host as another server of it.",
    description: "Forest migration page.",
  },
  "adcsForests.site": {
    defaultMessage: "{name} at {place}: {state}.",
    description: "Forest migration page.",
  },
  "adcsForests.source": {
    defaultMessage: "AD CS discovery source of this forest",
    description: "Forest migration page.",
  },
  "adcsForests.startWave": {
    defaultMessage: "Start wave {wave}",
    description: "Forest migration page.",
  },
  "adcsForests.started": {
    defaultMessage: "{group} started for {sites} sites.",
    description: "Forest migration page.",
  },
  "adcsForests.state.approved": {
    defaultMessage: "Approved.",
    description: "Forest migration page.",
  },
  "adcsForests.state.moved": {
    defaultMessage: "Moved.",
    description: "Forest migration page.",
  },
  "adcsForests.state.moving": {
    defaultMessage: "Moving.",
    description: "Forest migration page.",
  },
  "adcsForests.state.needs_attention": {
    defaultMessage: "Needs attention.",
    description: "Forest migration page.",
  },
  "adcsForests.state.nothing_to_move": {
    defaultMessage: "Nothing to move.",
    description: "Forest migration page.",
  },
  "adcsForests.state.refused": {
    defaultMessage: "Refused.",
    description: "Forest migration page.",
  },
  "adcsForests.state.rolling_back": {
    defaultMessage: "Being taken back.",
    description: "Forest migration page.",
  },
  "adcsForests.state.rolled_back": {
    defaultMessage: "Taken back.",
    description: "Forest migration page.",
  },
  "adcsForests.state.waiting_approval": {
    defaultMessage: "Waiting for approval.",
    description: "Forest migration page.",
  },
  "adcsForests.template": {
    defaultMessage: "Template {name}: {count} certificates. May enroll: {who}.",
    description: "Forest migration page.",
  },
  "adcsForests.templateHead": {
    defaultMessage: "Template",
    description: "Forest migration page.",
  },
  "adcsForests.title": {
    defaultMessage: "Forest migration",
    description: "Forest migration page.",
  },
  "adcsForests.toMove": {
    defaultMessage: "To move:",
    description: "Forest migration page.",
  },
  "adcsForests.trusts": {
    defaultMessage: "Trusts: {list}.",
    description: "Forest migration page.",
  },
  "adcsForests.trustsFailed": {
    defaultMessage: "The trusts could not be read: {reason}",
    description: "Forest migration page.",
  },
  "adcsForests.unknown": {
    defaultMessage: "Unknown since {time}.",
    description: "Forest migration page.",
  },
  "adcsForests.unplaced": {
    defaultMessage: "no known site",
    description: "Forest migration page.",
  },
  "adcsForests.unplacedCount": {
    defaultMessage: "{count} certificates of this authority were found at no site. Scan the hosts of this forest.",
    description: "Forest migration page.",
  },
  "adcsForests.until": {
    defaultMessage: "The window closes",
    description: "Forest migration page.",
  },
  "adcsForests.wave": {
    defaultMessage: "Wave {wave}: from {from} until {until}",
    description: "Forest migration page.",
  },
  "adcsForests.waveNumber": {
    defaultMessage: "Wave",
    description: "Forest migration page.",
  },
  "adcsForests.willMove": {
    defaultMessage: "will move",
    description: "Forest migration page.",
  },
  "applianceHsm.destination.title": {
    defaultMessage: "Keys in the BIG-IP's HSM",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.where": {
    defaultMessage: "Where new keys are made",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.whereHelp": {
    defaultMessage:
      "The BIG-IP makes the key in its HSM and returns only a certificate request. The key never leaves the HSM. Needs a network agent. Tested on a stand-in only.",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.notHsm": {
    defaultMessage: "Not in the HSM",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.onboard": {
    defaultMessage: "Onboard FIPS card",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.network": {
    defaultMessage: "Network HSM",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.vendor": {
    defaultMessage: "Network HSM vendor",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.choose": {
    defaultMessage: "Choose the vendor",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.partition": {
    defaultMessage: "HSM partition",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.partitionHelp": {
    defaultMessage: "Optional. Leave empty to use the first partition the BIG-IP detects. Naming one needs commands on the device.",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.key": {
    defaultMessage: "Key type and size",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.keyHelp": {
    defaultMessage: "The connection test says if this HSM does not offer it.",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.group": {
    defaultMessage: "Device group of the pair",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.overlap": {
    defaultMessage: "Days to keep the replaced key",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.destination.commands": {
    defaultMessage:
      "Allow commands on the device. The account must then be an Administrator with shell access, which can do everything on the BIG-IP. Needed for a pair, a named partition and the card's fill level.",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.title": {
    defaultMessage: "BIG-IP HSM keys",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.description": {
    defaultMessage: "Every key that trstctl had a BIG-IP make in its HSM: what serves it, how long it is kept and what remains in a network HSM.",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.failed": {
    defaultMessage: "Could not load or change the keys",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.reload": {
    defaultMessage: "Reload",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.loading": {
    defaultMessage: "Loading keys",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.none": {
    defaultMessage: "trstctl has made no key in a BIG-IP HSM yet. Set up a destination under Connectors.",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.destination": {
    defaultMessage: "Destination",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.key": {
    defaultMessage: "Key on the device",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.state": {
    defaultMessage: "State",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.history": {
    defaultMessage: "History",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.setUpBy": {
    defaultMessage: "Set up by {name}",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.id": {
    defaultMessage: "Key ID {id}",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.keptUntil": {
    defaultMessage: "Kept until {time}",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.removedAt": {
    defaultMessage: "Removed {time}",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.boundAt": {
    defaultMessage: "Put into service {time}",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.markedBy": {
    defaultMessage: "Removed from the HSM, recorded by {name}",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.keys.mark": {
    defaultMessage: "Record that {key} was removed from the HSM",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.state.made": {
    defaultMessage: "Made, not in use",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.state.inUse": {
    defaultMessage: "In use",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.state.kept": {
    defaultMessage: "Replaced, kept",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.state.removing": {
    defaultMessage: "Removal asked",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.state.removed": {
    defaultMessage: "Removed",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.state.remains": {
    defaultMessage: "Remains in the HSM",
    description: "Keys in an appliance's HSM.",
  },
  "applianceHsm.state.cleared": {
    defaultMessage: "Removed from the HSM",
    description: "Keys in an appliance's HSM.",
  },
  "policyFleet.title": { defaultMessage: "Central policy", description: "Central policy page." },
  "policyFleet.description": {
    defaultMessage:
      "Write rules once and bring them to several installations in stages. Each installation decides whether it takes part, previews every change and applies it itself.",
    description: "Central policy page.",
  },
  "policyFleet.loading": { defaultMessage: "Loading", description: "Central policy page." },
  "policyFleet.failed": { defaultMessage: "This could not be done", description: "Central policy page." },
  "policyFleet.reload": { defaultMessage: "Reload", description: "Central policy page." },
  "policyFleet.done": { defaultMessage: "Done.", description: "Central policy page." },
  "policyFleet.tab.send": { defaultMessage: "Releases this installation sends", description: "Central policy page." },
  "policyFleet.tab.receive": { defaultMessage: "Centers this installation follows", description: "Central policy page." },
  "policyFleet.releases": { defaultMessage: "Releases", description: "Central policy page." },
  "policyFleet.releases.none": { defaultMessage: "No release yet. Draft one below.", description: "Central policy page." },
  "policyFleet.release.line": { defaultMessage: "Release {number}: {name}", description: "Central policy page." },
  "policyFleet.release.draft": { defaultMessage: "Draft, waits for publication", description: "Central policy page." },
  "policyFleet.release.published": { defaultMessage: "Published. Made by {maker}, approved by {approver}.", description: "Central policy page." },
  "policyFleet.release.kinds": { defaultMessage: "Holds: {kinds}", description: "Central policy page." },
  "policyFleet.release.publish": { defaultMessage: "Publish", description: "Central policy page." },
  "policyFleet.release.reason": { defaultMessage: "Why (release {number})", description: "Central policy page." },
  "policyFleet.draft": { defaultMessage: "Draft a release", description: "Central policy page." },
  "policyFleet.draft.name": { defaultMessage: "Release name", description: "Central policy page." },
  "policyFleet.draft.set": { defaultMessage: "Change set (the same JSON that you use for changes)", description: "Central policy page." },
  "policyFleet.draft.do": { defaultMessage: "Draft release", description: "Central policy page." },
  "policyFleet.draft.bad": { defaultMessage: "This is not a change set. Paste the JSON of a change set.", description: "Central policy page." },
  "policyFleet.sites": { defaultMessage: "Sites", description: "Central policy page." },
  "policyFleet.sites.none": {
    defaultMessage: "No site yet. Register an installation on the Several installations page, then add it here.",
    description: "Central policy page.",
  },
  "policyFleet.site.follows": { defaultMessage: "Follows release {number}", description: "Central policy page." },
  "policyFleet.site.followsNone": { defaultMessage: "Follows no release", description: "Central policy page." },
  "policyFleet.site.heard": { defaultMessage: "Last heard from: {when}", description: "Central policy page." },
  "policyFleet.site.never": { defaultMessage: "never", description: "Central policy page." },
  "policyFleet.site.drift": { defaultMessage: "Differs locally: {names}", description: "Central policy page." },
  "policyFleet.site.failed": { defaultMessage: "Failed: {name}. {error}", description: "Central policy page." },
  "policyFleet.site.exemption": { defaultMessage: "Exemption: {name}, until {until}. Accountable: {owner}. {reason}", description: "Central policy page." },
  "policyFleet.site.card": { defaultMessage: "Show card", description: "Central policy page." },
  "policyFleet.site.cardHelp": {
    defaultMessage: "Give this card to the administrators of {name}. Read them the fingerprint by phone or another way: {fingerprint}",
    description: "Central policy page.",
  },
  "policyFleet.site.offer": { defaultMessage: "Save offer file", description: "Central policy page." },
  "policyFleet.site.report": { defaultMessage: "Take report file of {name}", description: "Central policy page." },
  "policyFleet.site.remove": { defaultMessage: "Remove {name}", description: "Central policy page." },
  "policyFleet.site.add": { defaultMessage: "Add a site", description: "Central policy page." },
  "policyFleet.site.installation": { defaultMessage: "Installation", description: "Central policy page." },
  "policyFleet.site.centerName": { defaultMessage: "What this center is called", description: "Central policy page." },
  "policyFleet.site.reader": { defaultMessage: "Account of the site's access key (leave empty to carry files)", description: "Central policy page." },
  "policyFleet.site.addDo": { defaultMessage: "Add site", description: "Central policy page." },
  "policyFleet.rollouts": { defaultMessage: "Rollouts", description: "Central policy page." },
  "policyFleet.rollout.line": { defaultMessage: "Release {name}: stage {open} of {stages} is open", description: "Central policy page." },
  "policyFleet.rollout.sites": { defaultMessage: "Stage {number}: {names}", description: "Central policy page." },
  "policyFleet.rollout.advance": { defaultMessage: "Open next stage", description: "Central policy page." },
  "policyFleet.rollout.pause": { defaultMessage: "Pause", description: "Central policy page." },
  "policyFleet.rollout.resume": { defaultMessage: "Resume", description: "Central policy page." },
  "policyFleet.rollout.reason": { defaultMessage: "Why (release {name})", description: "Central policy page." },
  "policyFleet.rollout.leaveOut": { defaultMessage: "Leave out {name}", description: "Central policy page." },
  "policyFleet.rollout.takeBack": { defaultMessage: "Take release back from all", description: "Central policy page." },
  "policyFleet.rollout.takeBackOne": { defaultMessage: "Take back from {name}", description: "Central policy page." },
  "policyFleet.rollout.new": { defaultMessage: "Bring a release to sites", description: "Central policy page." },
  "policyFleet.rollout.release": { defaultMessage: "Published release", description: "Central policy page." },
  "policyFleet.rollout.stage": { defaultMessage: "Stage of {name}", description: "Central policy page." },
  "policyFleet.rollout.notPart": { defaultMessage: "Not part", description: "Central policy page." },
  "policyFleet.rollout.stageN": { defaultMessage: "Stage {number}", description: "Central policy page." },
  "policyFleet.rollout.start": { defaultMessage: "Start rollout", description: "Central policy page." },
  "policyFleet.state.rollout.running": { defaultMessage: "Running", description: "Central policy page." },
  "policyFleet.state.rollout.paused": { defaultMessage: "Paused", description: "Central policy page." },
  "policyFleet.state.rollout.halted": { defaultMessage: "Halted", description: "Central policy page." },
  "policyFleet.state.rollout.completed": { defaultMessage: "Completed", description: "Central policy page." },
  "policyFleet.state.rollout.taken_back": { defaultMessage: "Taken back", description: "Central policy page." },
  "policyFleet.state.not_asked": { defaultMessage: "Nothing asked", description: "Central policy page." },
  "policyFleet.state.waiting_for_stage": { defaultMessage: "Waits for its stage", description: "Central policy page." },
  "policyFleet.state.not_heard_from": { defaultMessage: "Not heard from", description: "Central policy page." },
  "policyFleet.state.not_applied_yet": { defaultMessage: "Newest offer not picked up", description: "Central policy page." },
  "policyFleet.state.held": { defaultMessage: "On hold", description: "Central policy page." },
  "policyFleet.state.left_out": { defaultMessage: "Left out", description: "Central policy page." },
  "policyFleet.state.ended": { defaultMessage: "Ended taking part", description: "Central policy page." },
  "policyFleet.state.drifted": { defaultMessage: "Differs locally", description: "Central policy page." },
  "policyFleet.state.exemption_ended": { defaultMessage: "Exemption ended", description: "Central policy page." },
  "policyFleet.state.none": { defaultMessage: "Nothing applied", description: "Central policy page." },
  "policyFleet.state.offered": { defaultMessage: "Offered, not applied", description: "Central policy page." },
  "policyFleet.state.applying": { defaultMessage: "Applying", description: "Central policy page." },
  "policyFleet.state.awaiting_approval": { defaultMessage: "Waits for a second person", description: "Central policy page." },
  "policyFleet.state.partial": { defaultMessage: "Partly applied", description: "Central policy page." },
  "policyFleet.state.failed": { defaultMessage: "Failed", description: "Central policy page." },
  "policyFleet.state.applied": { defaultMessage: "Applied", description: "Central policy page." },
  "policyFleet.state.refused": { defaultMessage: "Refused", description: "Central policy page." },
  "policyFleet.state.taken_back": { defaultMessage: "Taken back", description: "Central policy page." },
  "policyFleet.centers.none": { defaultMessage: "This installation follows no center. Accept a center card below.", description: "Central policy page." },
  "policyFleet.center.fingerprint": { defaultMessage: "Center key: {fingerprint}", description: "Central policy page." },
  "policyFleet.center.kinds": { defaultMessage: "May offer: {kinds}", description: "Central policy page." },
  "policyFleet.center.offer": { defaultMessage: "Release {number}: {name}. Made by {maker}, approved by {approver}.", description: "Central policy page." },
  "policyFleet.center.noOffer": { defaultMessage: "No release is offered.", description: "Central policy page." },
  "policyFleet.center.takeBack": { defaultMessage: "The center asks you to take release {number} back.", description: "Central policy page." },
  "policyFleet.center.hold": { defaultMessage: "The center paused this rollout.", description: "Central policy page." },
  "policyFleet.center.follows": { defaultMessage: "Applied here: release {number}: {name}", description: "Central policy page." },
  "policyFleet.center.drift": { defaultMessage: "Changed here since the release: {names}", description: "Central policy page." },
  "policyFleet.center.check": { defaultMessage: "Check now", description: "Central policy page." },
  "policyFleet.center.preview": { defaultMessage: "Preview", description: "Central policy page." },
  "policyFleet.center.refuse": { defaultMessage: "Refuse release", description: "Central policy page." },
  "policyFleet.center.refuseReason": { defaultMessage: "Why you refuse ({name})", description: "Central policy page." },
  "policyFleet.center.offerFile": { defaultMessage: "Take offer file of {name}", description: "Central policy page." },
  "policyFleet.center.reportFile": { defaultMessage: "Save report file", description: "Central policy page." },
  "policyFleet.center.end": { defaultMessage: "End taking part", description: "Central policy page." },
  "policyFleet.center.confirmEnd": { defaultMessage: "End taking part with {name}", description: "Central policy page." },
  "policyFleet.center.ended": { defaultMessage: "You ended taking part. What was applied stays.", description: "Central policy page." },
  "policyFleet.center.saveKinds": { defaultMessage: "Save kinds", description: "Central policy page." },
  "policyFleet.preview.title": { defaultMessage: "What applying would do", description: "Central policy page." },
  "policyFleet.preview.takeBack": { defaultMessage: "What putting back would do", description: "Central policy page." },
  "policyFleet.preview.nothing": { defaultMessage: "Nothing would change.", description: "Central policy page." },
  "policyFleet.preview.item": { defaultMessage: "{action} {name}", description: "Central policy page." },
  "policyFleet.preview.approval": { defaultMessage: "Needs approval: {what}", description: "Central policy page." },
  "policyFleet.preview.field": { defaultMessage: "{field}: {current} becomes {planned}", description: "Central policy page." },
  "policyFleet.preview.try": {
    defaultMessage: "Tried on the last 30 days: {evaluated} requests, {refused} would now be refused, {allowed} would now be allowed.",
    description: "Central policy page.",
  },
  "policyFleet.preview.tryNote": { defaultMessage: "{note}", description: "Central policy page." },
  "policyFleet.preview.keep": { defaultMessage: "Keep the local setting of {name}", description: "Central policy page." },
  "policyFleet.preview.notRestored": {
    defaultMessage: "A take back will not remove {name}, because this release creates it.",
    description: "Central policy page.",
  },
  "policyFleet.preview.apply": { defaultMessage: "Apply", description: "Central policy page." },
  "policyFleet.preview.applyBack": { defaultMessage: "Put back", description: "Central policy page." },
  "policyFleet.action.create": { defaultMessage: "Create", description: "Central policy page." },
  "policyFleet.action.update": { defaultMessage: "Update", description: "Central policy page." },
  "policyFleet.action.unchanged": { defaultMessage: "No change to", description: "Central policy page." },
  "policyFleet.keep.owner": { defaultMessage: "Accountable person ({name})", description: "Central policy page." },
  "policyFleet.keep.reason": { defaultMessage: "Why it stays different ({name})", description: "Central policy page." },
  "policyFleet.keep.control": { defaultMessage: "What protects instead ({name})", description: "Central policy page." },
  "policyFleet.keep.ends": { defaultMessage: "Exemption ends ({name})", description: "Central policy page." },
  "policyFleet.exempt.record": { defaultMessage: "Record exemption for {name}", description: "Central policy page." },
  "policyFleet.exemptions": { defaultMessage: "Exemptions", description: "Central policy page." },
  "policyFleet.exemptions.none": { defaultMessage: "No exemption.", description: "Central policy page." },
  "policyFleet.exemption.line": { defaultMessage: "{name}: {owner} answers until {until}. {reason} Instead: {control}", description: "Central policy page." },
  "policyFleet.exemption.closed": { defaultMessage: "Closed: {evidence}", description: "Central policy page." },
  "policyFleet.exemption.evidence": { defaultMessage: "Evidence that it was closed ({name})", description: "Central policy page." },
  "policyFleet.exemption.close": { defaultMessage: "Close exemption", description: "Central policy page." },
  "policyFleet.accept": { defaultMessage: "Accept a center", description: "Central policy page." },
  "policyFleet.accept.card": { defaultMessage: "Center card", description: "Central policy page." },
  "policyFleet.accept.fingerprint": { defaultMessage: "Fingerprint the center read to you", description: "Central policy page." },
  "policyFleet.accept.kinds": { defaultMessage: "Kinds of settings the center may offer", description: "Central policy page." },
  "policyFleet.accept.url": { defaultMessage: "Address of the center (leave empty to carry files)", description: "Central policy page." },
  "policyFleet.accept.token": { defaultMessage: "Access key that the center made", description: "Central policy page." },
  "policyFleet.accept.networks": { defaultMessage: "Private networks to allow", description: "Central policy page." },
  "policyFleet.accept.authority": { defaultMessage: "Certificate authority of the center (PEM)", description: "Central policy page." },
  "policyFleet.accept.do": { defaultMessage: "Accept center", description: "Central policy page." },
  "policyFleet.accept.bad": { defaultMessage: "This is not a center card. Paste the whole card.", description: "Central policy page." },
  "policyFleet.kind.profiles": { defaultMessage: "certificate profiles", description: "Central policy page." },
  "policyFleet.kind.policy": { defaultMessage: "the rule for issue, deploy and revoke", description: "Central policy page." },
  "policyFleet.kind.issuers": { defaultMessage: "CA bindings", description: "Central policy page." },
  "policyFleet.kind.deployment_targets": { defaultMessage: "deployment targets", description: "Central policy page." },
  "policyFleet.kind.notification_channels": { defaultMessage: "notification channels", description: "Central policy page." },
  "policyFleet.kind.report_schedules": { defaultMessage: "report schedules", description: "Central policy page." },
  "policyFleet.kind.members": { defaultMessage: "members and roles", description: "Central policy page." },
  "policyFleet.kind.owners": { defaultMessage: "owners", description: "Central policy page." },
  "policyFleet.kind.agent_roles": { defaultMessage: "agent roles", description: "Central policy page." },
  "policyFleet.kind.secret_projects": { defaultMessage: "secret projects", description: "Central policy page." },
  "policyFleet.object.profile": { defaultMessage: "profile", description: "Central policy page." },
  "policyFleet.object.policy": { defaultMessage: "rule", description: "Central policy page." },
  "policyFleet.object.issuer": { defaultMessage: "CA binding", description: "Central policy page." },
  "policyFleet.object.deployment_target": { defaultMessage: "deployment target", description: "Central policy page." },
  "policyFleet.object.notification_channel": { defaultMessage: "notification channel", description: "Central policy page." },
  "policyFleet.object.report_schedule": { defaultMessage: "report schedule", description: "Central policy page." },
  "policyFleet.object.member": { defaultMessage: "member", description: "Central policy page." },
  "policyFleet.object.owner": { defaultMessage: "owner", description: "Central policy page." },
  "policyFleet.object.agent_roles": { defaultMessage: "agent roles", description: "Central policy page." },
  "policyFleet.object.secret_project": { defaultMessage: "secret project", description: "Central policy page." },
  "accessCampaigns.title": { defaultMessage: "Recurring access reviews", description: "Recurring access reviews." },
  "accessCampaigns.description": {
    defaultMessage: "Reviews of who has which access, on a schedule. Decide the rows that wait for you, and see that what you withdrew is gone.",
    description: "Recurring access reviews.",
  },
  "accessCampaigns.tabs": { defaultMessage: "Parts of this page", description: "Recurring access reviews." },
  "accessCampaigns.tab.queue": { defaultMessage: "Waiting for me", description: "Recurring access reviews." },
  "accessCampaigns.tab.reviews": { defaultMessage: "Reviews", description: "Recurring access reviews." },
  "accessCampaigns.tab.exceptions": { defaultMessage: "Exceptions", description: "Recurring access reviews." },
  "accessCampaigns.tab.away": { defaultMessage: "Away", description: "Recurring access reviews." },
  "accessCampaigns.loading": { defaultMessage: "Loading", description: "Recurring access reviews." },
  "accessCampaigns.failed": { defaultMessage: "This could not be done", description: "Recurring access reviews." },
  "accessCampaigns.queue.empty": { defaultMessage: "Nothing waits for you.", description: "Recurring access reviews." },
  "accessCampaigns.queue.label": { defaultMessage: "Rows that wait for your decision", description: "Recurring access reviews." },
  "accessCampaigns.access": { defaultMessage: "Access", description: "Recurring access reviews." },
  "accessCampaigns.facts": { defaultMessage: "What you need to know", description: "Recurring access reviews." },
  "accessCampaigns.risk": { defaultMessage: "Risk", description: "Recurring access reviews." },
  "accessCampaigns.risk.high": { defaultMessage: "High", description: "Recurring access reviews." },
  "accessCampaigns.risk.medium": { defaultMessage: "Medium", description: "Recurring access reviews." },
  "accessCampaigns.risk.low": { defaultMessage: "Low", description: "Recurring access reviews." },
  "accessCampaigns.decision": { defaultMessage: "Decision", description: "Recurring access reviews." },
  "accessCampaigns.decision.none": { defaultMessage: "Choose", description: "Recurring access reviews." },
  "accessCampaigns.decision.keep": { defaultMessage: "Keep", description: "Recurring access reviews." },
  "accessCampaigns.decision.withdraw": { defaultMessage: "Withdraw", description: "Recurring access reviews." },
  "accessCampaigns.decision.exception": { defaultMessage: "Exception", description: "Recurring access reviews." },
  "accessCampaigns.reason": { defaultMessage: "Reason", description: "Recurring access reviews." },
  "accessCampaigns.reasonFor": { defaultMessage: "Reason for {name}", description: "Recurring access reviews." },
  "accessCampaigns.decisionFor": { defaultMessage: "Decision for {name}", description: "Recurring access reviews." },
  "accessCampaigns.keepAll": { defaultMessage: "Set all open rows to keep", description: "Recurring access reviews." },
  "accessCampaigns.record": { defaultMessage: "Record decisions", description: "Recurring access reviews." },
  "accessCampaigns.recorded": { defaultMessage: "{count} decisions recorded.", description: "Recurring access reviews." },
  "accessCampaigns.refusedRows": { defaultMessage: "{count} rows were not decided: {why}", description: "Recurring access reviews." },
  "accessCampaigns.accountable": { defaultMessage: "Who answers for it (account name)", description: "Recurring access reviews." },
  "accessCampaigns.control": { defaultMessage: "What protects instead", description: "Recurring access reviews." },
  "accessCampaigns.ends": { defaultMessage: "Ends on", description: "Recurring access reviews." },
  "accessCampaigns.previous": { defaultMessage: "Last time: {previous}", description: "Recurring access reviews." },
  "accessCampaigns.change.new": { defaultMessage: "New since the last round", description: "Recurring access reviews." },
  "accessCampaigns.change.reviewed_before": { defaultMessage: "Reviewed before", description: "Recurring access reviews." },
  "accessCampaigns.change.back_after_withdrawal": { defaultMessage: "Back after it was withdrawn", description: "Recurring access reviews." },
  "accessCampaigns.change.withdrawal_still_open": { defaultMessage: "An earlier withdrawal is still open", description: "Recurring access reviews." },
  "accessCampaigns.until": { defaultMessage: "until {date}", description: "Recurring access reviews." },
  "accessCampaigns.reviews.empty": { defaultMessage: "No recurring access review yet. Create one below.", description: "Recurring access reviews." },
  "accessCampaigns.reviews.label": { defaultMessage: "Recurring access reviews", description: "Recurring access reviews." },
  "accessCampaigns.name": { defaultMessage: "Name", description: "Recurring access reviews." },
  "accessCampaigns.scope": { defaultMessage: "What is reviewed", description: "Recurring access reviews." },
  "accessCampaigns.scope.organization": { defaultMessage: "Everything", description: "Recurring access reviews." },
  "accessCampaigns.scope.department": { defaultMessage: "One department", description: "Recurring access reviews." },
  "accessCampaigns.scope.application": { defaultMessage: "One application", description: "Recurring access reviews." },
  "accessCampaigns.scope.administrators": { defaultMessage: "Administrators only", description: "Recurring access reviews." },
  "accessCampaigns.scopeValue": { defaultMessage: "Department or application, as the owner records write it", description: "Recurring access reviews." },
  "accessCampaigns.every": { defaultMessage: "Repeat every (months, 0 for once)", description: "Recurring access reviews." },
  "accessCampaigns.window": { defaultMessage: "Days a round stays open", description: "Recurring access reviews." },
  "accessCampaigns.escalate": { defaultMessage: "Who hears about waiting rows before the end (account name)", description: "Recurring access reviews." },
  "accessCampaigns.reviewers": { defaultMessage: "Who reviews", description: "Recurring access reviews." },
  "accessCampaigns.reviewers.manager": { defaultMessage: "The manager that the owner record names, then the owner", description: "Recurring access reviews." },
  "accessCampaigns.reviewers.owner": { defaultMessage: "The owner that the owner record names", description: "Recurring access reviews." },
  "accessCampaigns.reviewers.named": { defaultMessage: "The named people", description: "Recurring access reviews." },
  "accessCampaigns.named": { defaultMessage: "Named reviewers (account names, separated by commas)", description: "Recurring access reviews." },
  "accessCampaigns.undecided": { defaultMessage: "Rows that nobody decides", description: "Recurring access reviews." },
  "accessCampaigns.undecided.leave": { defaultMessage: "Leave them, and list them as not reviewed", description: "Recurring access reviews." },
  "accessCampaigns.undecided.withdraw": { defaultMessage: "Withdraw them", description: "Recurring access reviews." },
  "accessCampaigns.create": { defaultMessage: "Create review", description: "Recurring access reviews." },
  "accessCampaigns.created": {
    defaultMessage: "The review is created. Its first round starts within a minute, or start it now.",
    description: "Recurring access reviews.",
  },
  "accessCampaigns.startNow": { defaultMessage: "Start a round now", description: "Recurring access reviews." },
  "accessCampaigns.stop": { defaultMessage: "Stop repeating", description: "Recurring access reviews." },
  "accessCampaigns.open": { defaultMessage: "Open round {number}", description: "Recurring access reviews." },
  "accessCampaigns.next": { defaultMessage: "Next round: {date}", description: "Recurring access reviews." },
  "accessCampaigns.stopped": { defaultMessage: "Stopped", description: "Recurring access reviews." },
  "accessCampaigns.counts": {
    defaultMessage: "{rows} rows: {waiting} waiting, {kept} kept, {withdrawn} withdrawn, {excepted} exceptions; {gone} proven gone, {open} still open.",
    description: "Recurring access reviews.",
  },
  "accessCampaigns.round": { defaultMessage: "{name}, round {number}", description: "Recurring access reviews." },
  "accessCampaigns.state.collecting": { defaultMessage: "Being listed", description: "Recurring access reviews." },
  "accessCampaigns.state.open": { defaultMessage: "Open", description: "Recurring access reviews." },
  "accessCampaigns.state.closed": { defaultMessage: "Ended", description: "Recurring access reviews." },
  "accessCampaigns.problems": { defaultMessage: "What needs attention", description: "Recurring access reviews." },
  "accessCampaigns.rows": { defaultMessage: "Rows of this round", description: "Recurring access reviews." },
  "accessCampaigns.reviewer": { defaultMessage: "Reviewer", description: "Recurring access reviews." },
  "accessCampaigns.noReviewer": { defaultMessage: "No reviewer", description: "Recurring access reviews." },
  "accessCampaigns.outcome": { defaultMessage: "Outcome", description: "Recurring access reviews." },
  "accessCampaigns.decidedBy": { defaultMessage: "by {who}", description: "Recurring access reviews." },
  "accessCampaigns.onBehalf": { defaultMessage: "for {who}", description: "Recurring access reviews." },
  "accessCampaigns.byDefault": { defaultMessage: "by the rule at the end", description: "Recurring access reviews." },
  "accessCampaigns.gone": { defaultMessage: "Proven gone on {date}: {detail}", description: "Recurring access reviews." },
  "accessCampaigns.stillThere": { defaultMessage: "Still there: {detail}", description: "Recurring access reviews." },
  "accessCampaigns.due": { defaultMessage: "Waiting to be taken away", description: "Recurring access reviews." },
  "accessCampaigns.takeAway": { defaultMessage: "Take away with my rights", description: "Recurring access reviews." },
  "accessCampaigns.close": { defaultMessage: "End this round now", description: "Recurring access reviews." },
  "accessCampaigns.saveResult": { defaultMessage: "Save signed result", description: "Recurring access reviews." },
  "accessCampaigns.moveTo": { defaultMessage: "Give to (account name)", description: "Recurring access reviews." },
  "accessCampaigns.moveReason": { defaultMessage: "Why", description: "Recurring access reviews." },
  "accessCampaigns.move": { defaultMessage: "Give the chosen rows to them", description: "Recurring access reviews." },
  "accessCampaigns.choose": { defaultMessage: "Choose {name}", description: "Recurring access reviews." },
  "accessCampaigns.exceptions.empty": { defaultMessage: "No exception.", description: "Recurring access reviews." },
  "accessCampaigns.exceptions.label": { defaultMessage: "Access that stays by exception", description: "Recurring access reviews." },
  "accessCampaigns.grantedBy": { defaultMessage: "Granted by", description: "Recurring access reviews." },
  "accessCampaigns.endsAt": { defaultMessage: "Ends", description: "Recurring access reviews." },
  "accessCampaigns.renew": { defaultMessage: "Renew", description: "Recurring access reviews." },
  "accessCampaigns.end": { defaultMessage: "End now", description: "Recurring access reviews." },
  "accessCampaigns.answerReason": { defaultMessage: "Why (for renew or end)", description: "Recurring access reviews." },
  "accessCampaigns.newEnd": { defaultMessage: "New end", description: "Recurring access reviews." },
  "accessCampaigns.ended": { defaultMessage: "Ended: {reason}", description: "Recurring access reviews." },
  "accessCampaigns.asked": { defaultMessage: "Asked about", description: "Recurring access reviews." },
  "accessCampaigns.away.empty": { defaultMessage: "Nobody is away.", description: "Recurring access reviews." },
  "accessCampaigns.away.label": { defaultMessage: "Who decides for whom", description: "Recurring access reviews." },
  "accessCampaigns.delegate": { defaultMessage: "Delegate (account name)", description: "Recurring access reviews." },
  "accessCampaigns.away.for": { defaultMessage: "For (account name, empty for yourself)", description: "Recurring access reviews." },
  "accessCampaigns.away.until": { defaultMessage: "Until", description: "Recurring access reviews." },
  "accessCampaigns.away.why": { defaultMessage: "Why the reviewer is away", description: "Recurring access reviews." },
  "accessCampaigns.away.add": { defaultMessage: "Name the delegate", description: "Recurring access reviews." },
  "accessCampaigns.away.endIt": { defaultMessage: "End", description: "Recurring access reviews." },
  "accessCampaigns.away.active": { defaultMessage: "Active", description: "Recurring access reviews." },
  "pamCases.description": {
    defaultMessage:
      "Look into privileged access together: sessions, a timeline with its sources, notes, a review and a signed export. A case gives nobody a right to a session.",
    description: "Cases for privileged access.",
  },
  "pamCases.failed": { defaultMessage: "This could not be done", description: "Cases for privileged access." },
  "pamCases.saved": { defaultMessage: "Saved", description: "Cases for privileged access." },
  "pamCases.loading": { defaultMessage: "Loading", description: "Cases for privileged access." },
  "pamCases.none": { defaultMessage: "There is no case that you take part in.", description: "Cases for privileged access." },
  "pamCases.open": { defaultMessage: "Open a case", description: "Cases for privileged access." },
  "pamCases.openButton": { defaultMessage: "Open the case", description: "Cases for privileged access." },
  "pamCases.title.label": { defaultMessage: "Title", description: "Cases for privileged access." },
  "pamCases.reason": { defaultMessage: "Why the case is opened", description: "Cases for privileged access." },
  "pamCases.investigators": { defaultMessage: "Investigators, separated by commas", description: "Cases for privileged access." },
  "pamCases.subjects": { defaultMessage: "People the case looks into, separated by commas", description: "Cases for privileged access." },
  "pamCases.noSessions": { defaultMessage: "No session is in this case yet.", description: "Cases for privileged access." },
  "pamCases.session": { defaultMessage: "Session", description: "Cases for privileged access." },
  "pamCases.target": { defaultMessage: "Target", description: "Cases for privileged access." },
  "pamCases.holder": { defaultMessage: "Held by", description: "Cases for privileged access." },
  "pamCases.recording": { defaultMessage: "Recording", description: "Cases for privileged access." },
  "pamCases.action": { defaultMessage: "Action", description: "Cases for privileged access." },
  "pamCases.held": { defaultMessage: "on legal hold", description: "Cases for privileged access." },
  "pamCases.remove": { defaultMessage: "Remove", description: "Cases for privileged access." },
  "pamCases.holds": { defaultMessage: "Preserved recordings", description: "Cases for privileged access." },
  "pamCases.hold": { defaultMessage: "Hold the recordings", description: "Cases for privileged access." },
  "pamCases.release": { defaultMessage: "Release the holds of this case", description: "Cases for privileged access." },
  "pamCases.releaseReason": {
    defaultMessage: "Why the holds end (needed where a second person decides)",
    description: "Cases for privileged access.",
  },
  "pamCases.cannotRead": {
    defaultMessage:
      "Cannot read now: {parts}. They cannot close the case without the recording of a session; a session record that they cannot read is named in the export.",
    description: "Cases for privileged access.",
  },
  "pamCases.sessionID": { defaultMessage: "Session ID", description: "Cases for privileged access." },
  "pamCases.link": { defaultMessage: "Add the session", description: "Cases for privileged access." },
  "pamCases.elsewhere": { defaultMessage: "Sessions of another installation", description: "Cases for privileged access." },
  "pamCases.elsewhereHelp": {
    defaultMessage:
      "Choose a recording export that was saved on an installation you registered under several installations. Its signature and content are checked.",
    description: "Cases for privileged access.",
  },
  "pamCases.installationID": { defaultMessage: "Registered installation ID", description: "Cases for privileged access." },
  "pamCases.recordingFile": { defaultMessage: "Recording export file", description: "Cases for privileged access." },
  "pamCases.output": { defaultMessage: "Also show what the terminals answered", description: "Cases for privileged access." },
  "pamCases.leftOut": { defaultMessage: "Not shown to you", description: "Cases for privileged access." },
  "pamCases.when": { defaultMessage: "When", description: "Cases for privileged access." },
  "pamCases.source": { defaultMessage: "Source", description: "Cases for privileged access." },
  "pamCases.what": { defaultMessage: "What happened", description: "Cases for privileged access." },
  "pamCases.who": { defaultMessage: "Person", description: "Cases for privileged access." },
  "pamCases.addLine": { defaultMessage: "Add a line of your own", description: "Cases for privileged access." },
  "pamCases.happenedAt": { defaultMessage: "Time it happened", description: "Cases for privileged access." },
  "pamCases.noteBy": { defaultMessage: "{author}, {at}.", description: "Cases for privileged access." },
  "pamCases.forTeam": { defaultMessage: "For the whole team.", description: "Cases for privileged access." },
  "pamCases.forReaders": { defaultMessage: "For {readers} only.", description: "Cases for privileged access." },
  "pamCases.withheldNotes": { defaultMessage: "{count} more notes are for a circle without you.", description: "Cases for privileged access." },
  "pamCases.note": { defaultMessage: "New note", description: "Cases for privileged access." },
  "pamCases.readers": { defaultMessage: "Readers, separated by commas. Leave empty for the whole team.", description: "Cases for privileged access." },
  "pamCases.addNote": { defaultMessage: "Add the note", description: "Cases for privileged access." },
  "pamCases.role": { defaultMessage: "Role", description: "Cases for privileged access." },
  "pamCases.role.lead": { defaultMessage: "Lead", description: "Cases for privileged access." },
  "pamCases.role.investigator": { defaultMessage: "Investigator", description: "Cases for privileged access." },
  "pamCases.role.reviewer": { defaultMessage: "Reviewer", description: "Cases for privileged access." },
  "pamCases.role.subject": { defaultMessage: "Looked into", description: "Cases for privileged access." },
  "pamCases.name": { defaultMessage: "Sign-in name", description: "Cases for privileged access." },
  "pamCases.addPerson": { defaultMessage: "Give the role", description: "Cases for privileged access." },
  "pamCases.looks": { defaultMessage: "Who looked", description: "Cases for privileged access." },
  "pamCases.refused": { defaultMessage: "Sessions refused", description: "Cases for privileged access." },
  "pamCases.reviewSaid": { defaultMessage: "Review by {by}: {comment}", description: "Cases for privileged access." },
  "pamCases.reviewedAlone": { defaultMessage: "One person reviewed their own case, in single-operator mode.", description: "Cases for privileged access." },
  "pamCases.finding": { defaultMessage: "Finding", description: "Cases for privileged access." },
  "pamCases.done": { defaultMessage: "What was done", description: "Cases for privileged access." },
  "pamCases.open_items": { defaultMessage: "What stays open", description: "Cases for privileged access." },
  "pamCases.submit": { defaultMessage: "Send to review", description: "Cases for privileged access." },
  "pamCases.comment": { defaultMessage: "Review comment", description: "Cases for privileged access." },
  "pamCases.holdsChoice": { defaultMessage: "Preserved recordings after closing", description: "Cases for privileged access." },
  "pamCases.keep": { defaultMessage: "Keep the holds", description: "Cases for privileged access." },
  "pamCases.releaseChoice": { defaultMessage: "Release the holds", description: "Cases for privileged access." },
  "pamCases.alone": { defaultMessage: "I am the only operator and review my own case", description: "Cases for privileged access." },
  "pamCases.accept": { defaultMessage: "Close the case", description: "Cases for privileged access." },
  "pamCases.return": { defaultMessage: "Return it", description: "Cases for privileged access." },
  "pamCases.reopenReason": { defaultMessage: "Why it is opened again", description: "Cases for privileged access." },
  "pamCases.reopen": { defaultMessage: "Open again", description: "Cases for privileged access." },
  "pamCases.recipient": { defaultMessage: "Who the export is for", description: "Cases for privileged access." },
  "pamCases.export": { defaultMessage: "Save the signed export", description: "Cases for privileged access." },
  "pamCases.exported": { defaultMessage: "The export was saved. Check it with the audit verification keys.", description: "Cases for privileged access." },
  "pamCases.all": { defaultMessage: "All cases", description: "Cases for privileged access." },
  "pamCases.tabs": { defaultMessage: "Parts of the case", description: "Cases for privileged access." },
  "pamCases.tab.sessions": { defaultMessage: "Sessions", description: "Cases for privileged access." },
  "pamCases.tab.timeline": { defaultMessage: "Timeline", description: "Cases for privileged access." },
  "pamCases.tab.notes": { defaultMessage: "Notes", description: "Cases for privileged access." },
  "pamCases.tab.team": { defaultMessage: "Team", description: "Cases for privileged access." },
  "pamCases.tab.review": { defaultMessage: "Review and export", description: "Cases for privileged access." },
  "pamCases.state.open": { defaultMessage: "Open", description: "Cases for privileged access." },
  "pamCases.state.in_review": { defaultMessage: "In review", description: "Cases for privileged access." },
  "pamCases.state.closed": { defaultMessage: "Closed", description: "Cases for privileged access." },
  "pamCases.stateHead": { defaultMessage: "State", description: "Cases for privileged access." },
  "pamCases.lead": { defaultMessage: "Lead", description: "Cases for privileged access." },
  "pamCases.opened": { defaultMessage: "Opened", description: "Cases for privileged access." },
  "pamCases.ledBy": { defaultMessage: "Led by {lead}.", description: "Cases for privileged access." },
  "pamCases.notMember": {
    defaultMessage: "You look after the team of this case. Only its people read what is in it.",
    description: "Cases for privileged access.",
  },
  "cmdbSync.title": { defaultMessage: "ServiceNow sync", description: "One ServiceNow record page." },
  "cmdbSync.description": {
    defaultMessage:
      "trstctl keeps certificate records in ServiceNow right after every renewal, revocation, retirement and rollback. It never writes a field of yours, and never writes over an edit without asking.",
    description: "One ServiceNow record page.",
  },
  "cmdbSync.loading": { defaultMessage: "Loading", description: "One ServiceNow record page." },
  "cmdbSync.failed": { defaultMessage: "This could not be done", description: "One ServiceNow record page." },
  "cmdbSync.none": { defaultMessage: "No ServiceNow instance is configured yet. Add one below.", description: "One ServiceNow record page." },
  "cmdbSync.reload": { defaultMessage: "Reload", description: "One ServiceNow record page." },
  "cmdbSync.never": { defaultMessage: "never", description: "One ServiceNow record page." },
  "cmdbSync.where": { defaultMessage: "{url}, table {table}, user {user}", description: "One ServiceNow record page." },
  "cmdbSync.state.draft": { defaultMessage: "Not switched on", description: "One ServiceNow record page." },
  "cmdbSync.state.enabled": { defaultMessage: "On", description: "One ServiceNow record page." },
  "cmdbSync.state.off": { defaultMessage: "Off", description: "One ServiceNow record page." },
  "cmdbSync.counts": {
    defaultMessage: "{waiting} waiting to be written. {synced} up to date, {conflict} in conflict, {duplicate} doubled, {failed} refused, {missing} gone.",
    description: "One ServiceNow record page.",
  },
  "cmdbSync.last": { defaultMessage: "Last write: {success}. Last check for edits: {checked}.", description: "One ServiceNow record page." },
  "cmdbSync.paused": { defaultMessage: "Waiting until {until}.", description: "One ServiceNow record page." },
  "cmdbSync.sync": { defaultMessage: "Try again and check now", description: "One ServiceNow record page." },
  "cmdbSync.syncAsked": { defaultMessage: "trstctl tries again in a few seconds. Reload to see the result.", description: "One ServiceNow record page." },
  "cmdbSync.disable": { defaultMessage: "Switch off", description: "One ServiceNow record page." },
  "cmdbSync.preview": { defaultMessage: "Preview", description: "One ServiceNow record page." },
  "cmdbSync.remove": { defaultMessage: "Remove", description: "One ServiceNow record page." },
  "cmdbSync.confirmRemove": { defaultMessage: "Confirm: forget {name}", description: "One ServiceNow record page." },
  "cmdbSync.records": { defaultMessage: "Records", description: "One ServiceNow record page." },
  "cmdbSync.previewTotal": {
    defaultMessage: "The next run writes or checks {total} records. {shown} are shown. Nothing has been written.",
    description: "One ServiceNow record page.",
  },
  "cmdbSync.action.create": { defaultMessage: "Create", description: "One ServiceNow record page." },
  "cmdbSync.action.update": { defaultMessage: "Update", description: "One ServiceNow record page." },
  "cmdbSync.action.unchanged": { defaultMessage: "Already right", description: "One ServiceNow record page." },
  "cmdbSync.action.conflict": { defaultMessage: "Conflict", description: "One ServiceNow record page." },
  "cmdbSync.action.duplicate": { defaultMessage: "Doubled", description: "One ServiceNow record page." },
  "cmdbSync.action.missing": { defaultMessage: "Gone", description: "One ServiceNow record page." },
  "cmdbSync.action.cannot_write": { defaultMessage: "Cannot write", description: "One ServiceNow record page." },
  "cmdbSync.reason": { defaultMessage: "Why you switch this on", description: "One ServiceNow record page." },
  "cmdbSync.enable": { defaultMessage: "Switch on", description: "One ServiceNow record page." },
  "cmdbSync.enabled": { defaultMessage: "Switched on. The first records are written within a few seconds.", description: "One ServiceNow record page." },
  "cmdbSync.newCredential": { defaultMessage: "New password for {name}", description: "One ServiceNow record page." },
  "cmdbSync.saveCredential": { defaultMessage: "Save password", description: "One ServiceNow record page." },
  "cmdbSync.credentialSaved": { defaultMessage: "Password saved.", description: "One ServiceNow record page." },
  "cmdbSync.show": { defaultMessage: "Show", description: "One ServiceNow record page." },
  "cmdbSync.status.all": { defaultMessage: "All", description: "One ServiceNow record page." },
  "cmdbSync.status.synced": { defaultMessage: "Up to date", description: "One ServiceNow record page." },
  "cmdbSync.status.conflict": { defaultMessage: "Conflict", description: "One ServiceNow record page." },
  "cmdbSync.status.duplicate": { defaultMessage: "Doubled", description: "One ServiceNow record page." },
  "cmdbSync.status.failed": { defaultMessage: "Refused", description: "One ServiceNow record page." },
  "cmdbSync.status.missing": { defaultMessage: "Gone", description: "One ServiceNow record page." },
  "cmdbSync.noRecords": { defaultMessage: "No records.", description: "One ServiceNow record page." },
  "cmdbSync.recordsOf": { defaultMessage: "Records of {name}", description: "One ServiceNow record page." },
  "cmdbSync.certificate": { defaultMessage: "Certificate", description: "One ServiceNow record page." },
  "cmdbSync.record": { defaultMessage: "ServiceNow record", description: "One ServiceNow record page." },
  "cmdbSync.statusHead": { defaultMessage: "State", description: "One ServiceNow record page." },
  "cmdbSync.what": { defaultMessage: "What it needs", description: "One ServiceNow record page." },
  "cmdbSync.more": { defaultMessage: "Show more", description: "One ServiceNow record page." },
  "cmdbSync.why": { defaultMessage: "Why ({name})", description: "One ServiceNow record page." },
  "cmdbSync.conflict": { defaultMessage: '{field}: ServiceNow now says "{theirs}". trstctl has "{ours}".', description: "One ServiceNow record page." },
  "cmdbSync.keep": { defaultMessage: "Keep ServiceNow's {field}", description: "One ServiceNow record page." },
  "cmdbSync.overwrite": { defaultMessage: "Write trstctl's {field}", description: "One ServiceNow record page." },
  "cmdbSync.recreate": { defaultMessage: "Make the record again", description: "One ServiceNow record page." },
  "cmdbSync.kept": { defaultMessage: "Left to ServiceNow: {fields}", description: "One ServiceNow record page." },
  "cmdbSync.add": { defaultMessage: "Add a ServiceNow instance", description: "One ServiceNow record page." },
  "cmdbSync.name": { defaultMessage: "Name", description: "One ServiceNow record page." },
  "cmdbSync.address": { defaultMessage: "Instance address", description: "One ServiceNow record page." },
  "cmdbSync.user": { defaultMessage: "Integration user", description: "One ServiceNow record page." },
  "cmdbSync.password": { defaultMessage: "Password of the integration user", description: "One ServiceNow record page." },
  "cmdbSync.source": { defaultMessage: "Discovery source registered for trstctl", description: "One ServiceNow record page." },
  "cmdbSync.mode": { defaultMessage: "On renewal", description: "One ServiceNow record page." },
  "cmdbSync.mode.update": { defaultMessage: "Update the same record", description: "One ServiceNow record page." },
  "cmdbSync.mode.link": { defaultMessage: "Make a new record and retire the old one", description: "One ServiceNow record page." },
  "cmdbSync.suffixes": { defaultMessage: "Only certificates for names ending in (optional)", description: "One ServiceNow record page." },
  "cmdbSync.custom": { defaultMessage: "Columns that are yours and are never written (optional)", description: "One ServiceNow record page." },
  "cmdbSync.networks": { defaultMessage: "Private networks of the instance, as CIDR (optional)", description: "One ServiceNow record page." },
  "cmdbSync.authority": { defaultMessage: "Certificate authority of the instance, PEM (optional)", description: "One ServiceNow record page." },
  "cmdbSync.more.settings": {
    defaultMessage: "Other settings, such as another table, the Table API or a relationship type, are set with the command line.",
    description: "One ServiceNow record page.",
  },
  "cmdbSync.addDo": { defaultMessage: "Add", description: "One ServiceNow record page." },
  "cmdbSync.added": { defaultMessage: "{name} is added. Preview it, then switch it on.", description: "One ServiceNow record page." },
  "estateCbom.inventoryPlace": { defaultMessage: "certificate inventory", description: "One picture of several installations." },
  "estateCbom.fingerprint": { defaultMessage: "Key fingerprint", description: "One picture of several installations." },
  "estateCbom.compareCard": {
    defaultMessage: "Compare this fingerprint with the center by phone or another way than the one that carries the card.",
    description: "One picture of several installations.",
  },
  "estateCbom.checkCard": { defaultMessage: "Check the card", description: "One picture of several installations." },
  "estateCbom.cardFingerprint": {
    defaultMessage:
      "The card's key fingerprint is {fingerprint}. It names the center {center}. Ask the administrator of that installation to read theirs to you, by phone or another way than the one that brought the card.",
    description: "One picture of several installations.",
  },
  "estateCbom.cardEarlier": {
    defaultMessage: "{name} was registered for the same agreement or key with the fingerprint {fingerprint}.",
    description: "One picture of several installations.",
  },
  "estateCbom.confirmFingerprint": { defaultMessage: "I compared the fingerprint and it is the same", description: "One picture of several installations." },
  "estateCbom.restoreNote": {
    defaultMessage:
      "The access keys for collection are kept in this installation's database, not in its history. A full backup brings them back. After a restore from the history alone, register those installations again. A file that was still being read is sent again.",
    description: "One picture of several installations.",
  },
  "estateCbom.reading": { defaultMessage: "Reading the export: {entries} entries so far.", description: "One picture of several installations." },
  "estateCbom.recording": { defaultMessage: "Recording the export: {recorded} of {total} changes.", description: "One picture of several installations." },
  "estateCbom.waiting": { defaultMessage: "The export is waiting to be read.", description: "One picture of several installations." },
  "estateCbom.readDone": {
    defaultMessage: "Last export: {added} new, {changed} changed, {removed} gone.",
    description: "One picture of several installations.",
  },
  "estateCbom.readFailed": { defaultMessage: "The last export was refused: {why}", description: "One picture of several installations." },
  "estateCbom.sent": { defaultMessage: "The export arrived. It is read in the background.", description: "One picture of several installations." },
  "estateCbom.fetched": {
    defaultMessage: "Fetches: {count}. Last: {when} by {reader}, {entries} entries.",
    description: "One picture of several installations.",
  },
  "estateCbom.neverFetched": { defaultMessage: "Nothing was fetched yet.", description: "One picture of several installations." },
  "estateCbom.confirm": { defaultMessage: "Confirm this agreement", description: "One picture of several installations." },
  "estateCbom.keyChanged": {
    defaultMessage: "The signing key changed. The card carried {before}; it is now {after}.",
    description: "One picture of several installations.",
  },
  "estateCbom.title": { defaultMessage: "Several installations", description: "One picture of several installations." },
  "estateCbom.description": {
    defaultMessage: "One picture of the certificates, keys and algorithms of installations that agreed to share them. Each installation keeps its own data.",
    description: "One picture of several installations.",
  },
  "estateCbom.tabs": { defaultMessage: "Parts of this page", description: "One picture of several installations." },
  "estateCbom.tab.picture": { defaultMessage: "Picture", description: "One picture of several installations." },
  "estateCbom.tab.installations": { defaultMessage: "Installations", description: "One picture of several installations." },
  "estateCbom.tab.conflicts": { defaultMessage: "Disagreements", description: "One picture of several installations." },
  "estateCbom.tab.share": { defaultMessage: "Share this installation", description: "One picture of several installations." },
  "estateCbom.loading": { defaultMessage: "Loading", description: "One picture of several installations." },
  "estateCbom.failed": { defaultMessage: "This could not be done", description: "One picture of several installations." },
  "estateCbom.view": { defaultMessage: "Group by", description: "One picture of several installations." },
  "estateCbom.view.algorithm": { defaultMessage: "Algorithm", description: "One picture of several installations." },
  "estateCbom.view.issuer": { defaultMessage: "Issuer", description: "One picture of several installations." },
  "estateCbom.view.owner": { defaultMessage: "Owner", description: "One picture of several installations." },
  "estateCbom.view.application": { defaultMessage: "Application", description: "One picture of several installations." },
  "estateCbom.view.business_unit": { defaultMessage: "Business unit", description: "One picture of several installations." },
  "estateCbom.view.readiness": { defaultMessage: "Migration readiness", description: "One picture of several installations." },
  "estateCbom.riskOnly": { defaultMessage: "Only what is at risk", description: "One picture of several installations." },
  "estateCbom.total": {
    defaultMessage:
      "{items} entries: {certificates} certificates and {keys} keys. {risk} at risk, {quantum} exposed to a quantum computer, {unknown} with an unknown algorithm, {conflicts} open disagreements.",
    description: "One picture of several installations.",
  },
  "estateCbom.group": { defaultMessage: "Group", description: "One picture of several installations." },
  "estateCbom.entries": { defaultMessage: "Entries", description: "One picture of several installations." },
  "estateCbom.atRisk": { defaultMessage: "At risk", description: "One picture of several installations." },
  "estateCbom.quantum": { defaultMessage: "Quantum exposed", description: "One picture of several installations." },
  "estateCbom.groups": { defaultMessage: "Counts by group", description: "One picture of several installations." },
  "estateCbom.notCovered": { defaultMessage: "What this does not cover", description: "One picture of several installations." },
  "estateCbom.first": { defaultMessage: "What must move first", description: "One picture of several installations." },
  "estateCbom.disagrees": { defaultMessage: "Disagreement about {what}", description: "One picture of several installations." },
  "estateCbom.more": { defaultMessage: "Show more", description: "One picture of several installations." },
  "estateCbom.saveTable": { defaultMessage: "Save the table", description: "One picture of several installations." },
  "estateCbom.saveEvidence": { defaultMessage: "Save signed evidence", description: "One picture of several installations." },
  "estateCbom.lastData": { defaultMessage: "Data from", description: "One picture of several installations." },
  "estateCbom.never": { defaultMessage: "No data yet", description: "One picture of several installations." },
  "estateCbom.current": { defaultMessage: "Current", description: "One picture of several installations." },
  "estateCbom.stale": { defaultMessage: "Out of date", description: "One picture of several installations." },
  "estateCbom.collect": { defaultMessage: "Collect now", description: "One picture of several installations." },
  "estateCbom.import": { defaultMessage: "Import export file", description: "One picture of several installations." },
  "estateCbom.importFor": { defaultMessage: "Export file of {name}", description: "One picture of several installations." },
  "estateCbom.collectAsked": { defaultMessage: "Collection is queued. Reload in a moment.", description: "One picture of several installations." },
  "estateCbom.remove": { defaultMessage: "Remove", description: "One picture of several installations." },
  "estateCbom.confirmRemove": { defaultMessage: "Remove {name} and its data", description: "One picture of several installations." },
  "estateCbom.none": {
    defaultMessage: "No installation is registered. Register one with the card that it shows when it agrees to share.",
    description: "One picture of several installations.",
  },
  "estateCbom.register": { defaultMessage: "Register an installation", description: "One picture of several installations." },
  "estateCbom.registerName": { defaultMessage: "Name", description: "One picture of several installations." },
  "estateCbom.registerUnit": { defaultMessage: "Business unit", description: "One picture of several installations." },
  "estateCbom.registerCard": { defaultMessage: "Card of the installation", description: "One picture of several installations." },
  "estateCbom.registerAddress": { defaultMessage: "Address (leave empty to carry files)", description: "One picture of several installations." },
  "estateCbom.registerKey": { defaultMessage: "Access key for this center", description: "One picture of several installations." },
  "estateCbom.registerNetworks": { defaultMessage: "Private networks to reach, separated by spaces", description: "One picture of several installations." },
  "estateCbom.registerAuthority": {
    defaultMessage: "Certificate authority of its address (PEM, if it is your own)",
    description: "One picture of several installations.",
  },
  "estateCbom.registerDo": { defaultMessage: "Register", description: "One picture of several installations." },
  "estateCbom.badCard": { defaultMessage: "The card is not complete. Copy all of it.", description: "One picture of several installations." },
  "estateCbom.noConflicts": { defaultMessage: "Installations do not disagree on anything you can see.", description: "One picture of several installations." },
  "estateCbom.open": { defaultMessage: "Open", description: "One picture of several installations." },
  "estateCbom.decided": { defaultMessage: "Decided: {value}, by {by}. {reason}", description: "One picture of several installations." },
  "estateCbom.choose": { defaultMessage: "Value that holds", description: "One picture of several installations." },
  "estateCbom.reason": { defaultMessage: "Why", description: "One picture of several installations." },
  "estateCbom.decide": { defaultMessage: "Decide", description: "One picture of several installations." },
  "estateCbom.shareHelp": {
    defaultMessage:
      "Choose what a center may receive from this installation, until when, and the name of the access key that fetches it. You can end this at any moment.",
    description: "One picture of several installations.",
  },
  "estateCbom.center": { defaultMessage: "Center", description: "One picture of several installations." },
  "estateCbom.reader": { defaultMessage: "Name of the access key", description: "One picture of several installations." },
  "estateCbom.until": { defaultMessage: "Until", description: "One picture of several installations." },
  "estateCbom.data": { defaultMessage: "What goes out", description: "One picture of several installations." },
  "estateCbom.data.inventory": {
    defaultMessage: "Algorithms, protocols and where they were seen (always)",
    description: "One picture of several installations.",
  },
  "estateCbom.data.certificates": { defaultMessage: "Certificates", description: "One picture of several installations." },
  "estateCbom.data.host_keys": { defaultMessage: "Keys in keystores and files", description: "One picture of several installations." },
  "estateCbom.data.software": { defaultMessage: "Libraries and observed handshakes", description: "One picture of several installations." },
  "estateCbom.data.owners": { defaultMessage: "Owners and applications", description: "One picture of several installations." },
  "estateCbom.data.locations": { defaultMessage: "Addresses and file paths", description: "One picture of several installations." },
  "estateCbom.allow": { defaultMessage: "Allow", description: "One picture of several installations." },
  "estateCbom.active": { defaultMessage: "Active", description: "One picture of several installations." },
  "estateCbom.ended": { defaultMessage: "Ended", description: "One picture of several installations." },
  "estateCbom.cardLabel": { defaultMessage: "Card to give to the center", description: "One picture of several installations." },
  "estateCbom.end": { defaultMessage: "End now", description: "One picture of several installations." },
  "estateCbom.saveExport": { defaultMessage: "Save export file", description: "One picture of several installations." },
  "estateCbom.noShares": { defaultMessage: "This installation shares nothing.", description: "One picture of several installations." },
  "provider.overview.title": {
    defaultMessage: "All customers",
    description: "Provider overview of every customer.",
  },
  "provider.overview.filter": {
    defaultMessage: "Name contains",
    description: "Provider overview of every customer.",
  },
  "provider.overview.show": {
    defaultMessage: "Show",
    description: "Provider overview of every customer.",
  },
  "provider.overview.all": {
    defaultMessage: "Every state",
    description: "Provider overview of every customer.",
  },
  "provider.overview.sort": {
    defaultMessage: "Order",
    description: "Provider overview of every customer.",
  },
  "provider.overview.sort.worst": {
    defaultMessage: "Worst first",
    description: "Provider overview of every customer.",
  },
  "provider.overview.sort.name": {
    defaultMessage: "Name",
    description: "Provider overview of every customer.",
  },
  "provider.overview.sort.contact": {
    defaultMessage: "Longest without contact",
    description: "Provider overview of every customer.",
  },
  "provider.overview.export": {
    defaultMessage: "Export as CSV",
    description: "Provider overview of every customer.",
  },
  "provider.overview.none": {
    defaultMessage: "No customer matches.",
    description: "Provider overview of every customer.",
  },
  "provider.overview.unknown": {
    defaultMessage: "Not known",
    description: "Provider overview of every customer.",
  },
  "provider.overview.state.attention": {
    defaultMessage: "Needs attention",
    description: "Provider overview of every customer.",
  },
  "provider.overview.state.healthy": {
    defaultMessage: "Healthy",
    description: "Provider overview of every customer.",
  },
  "provider.overview.state.noCertificates": {
    defaultMessage: "No certificates yet",
    description: "Provider overview of every customer.",
  },
  "provider.overview.state.notShared": {
    defaultMessage: "Not shared",
    description: "Provider overview of every customer.",
  },
  "provider.overview.state.unavailable": {
    defaultMessage: "Could not be read",
    description: "Provider overview of every customer.",
  },
  "provider.overview.state.leaving": {
    defaultMessage: "Being offboarded",
    description: "Provider overview of every customer.",
  },
  "provider.overview.waitingStep": {
    defaultMessage: "Offboarding waits on {step}. It is tried again by itself.",
    description: "Provider overview of every customer.",
  },
  "provider.overview.col.ended": {
    defaultMessage: "Ended",
    description: "Provider overview of every customer.",
  },
  "provider.overview.col.ending7": {
    defaultMessage: "Ending in 7 days",
    description: "Provider overview of every customer.",
  },
  "provider.overview.col.ending30": {
    defaultMessage: "Ending in 30 days",
    description: "Provider overview of every customer.",
  },
  "provider.overview.col.failed": {
    defaultMessage: "Renewals failed",
    description: "Provider overview of every customer.",
  },
  "provider.overview.col.waiting": {
    defaultMessage: "Renewals waiting",
    description: "Provider overview of every customer.",
  },
  "provider.overview.col.agentsOff": {
    defaultMessage: "Agents off",
    description: "Provider overview of every customer.",
  },
  "provider.overview.col.approvals": {
    defaultMessage: "Approvals waiting",
    description: "Provider overview of every customer.",
  },
  "provider.overview.col.lastContact": {
    defaultMessage: "Last contact",
    description: "Provider overview of every customer.",
  },
  "provider.emergency.open": {
    defaultMessage: "Emergency access",
    description: "Open one customer's Provider emergency workflow.",
  },
  "provider.emergency.title": {
    defaultMessage: "Emergency customer access",
    description: "Provider emergency workflow title.",
  },
  "provider.emergency.help": {
    defaultMessage:
      "One operator requests access. Two other operators with this customer's emergency delegation must approve before the requester can see the narrow health result.",
    description: "Explain Provider two-person control.",
  },
  "provider.emergency.close": {
    defaultMessage: "Close emergency access",
    description: "Close Provider emergency panel.",
  },
  "provider.emergency.reason": {
    defaultMessage: "Incident reason",
    description: "Reason for Provider emergency request.",
  },
  "provider.emergency.reasonRequired": {
    defaultMessage: "Give an incident reason of at least 10 characters.",
    description: "Provider emergency form validation.",
  },
  "provider.emergency.duration": {
    defaultMessage: "Access duration",
    description: "Provider emergency request TTL.",
  },
  "provider.emergency.minutes": {
    defaultMessage: "minutes",
    description: "Provider emergency TTL unit.",
  },
  "provider.emergency.hour": {
    defaultMessage: "hour",
    description: "Provider emergency TTL unit.",
  },
  "provider.emergency.hours": {
    defaultMessage: "hours",
    description: "Provider emergency TTL unit.",
  },
  "provider.emergency.request": {
    defaultMessage: "Request emergency access",
    description: "Submit Provider emergency request.",
  },
  "provider.emergency.queue": {
    defaultMessage: "Requests for this customer",
    description: "Exact-customer Provider emergency queue.",
  },
  "provider.emergency.refresh": {
    defaultMessage: "Refresh requests",
    description: "Refresh Provider emergency queue.",
  },
  "provider.emergency.empty": {
    defaultMessage: "No emergency requests for this customer.",
    description: "Empty Provider emergency queue.",
  },
  "provider.emergency.requestedBy": {
    defaultMessage: "Requested by {operator}",
    description: "Identity on Provider emergency request.",
  },
  "provider.emergency.expires": {
    defaultMessage: "Expires {at}",
    description: "Expiry on Provider emergency request.",
  },
  "provider.emergency.grantId": {
    defaultMessage: "Request ID: {id}",
    description: "Provider emergency request identifier.",
  },
  "provider.emergency.approvals": {
    defaultMessage: "{count} of 2 approvals",
    description: "Provider emergency approval progress.",
  },
  "provider.emergency.state.pending": {
    defaultMessage: "Awaiting two approvals",
    description: "Provider emergency state.",
  },
  "provider.emergency.state.awaiting": {
    defaultMessage: "Awaiting second approval",
    description: "Provider emergency state.",
  },
  "provider.emergency.state.active": {
    defaultMessage: "Approved for requester",
    description: "Provider emergency state.",
  },
  "provider.emergency.state.denied": {
    defaultMessage: "Denied",
    description: "Provider emergency state.",
  },
  "provider.emergency.state.withdrawn": {
    defaultMessage: "Withdrawn by requester",
    description: "Requester closed their own pending Provider emergency request.",
  },
  "provider.emergency.state.revoked": {
    defaultMessage: "Revoked",
    description: "Provider emergency state.",
  },
  "provider.emergency.state.expired": {
    defaultMessage: "Expired",
    description: "Provider emergency state.",
  },
  "provider.emergency.approve": {
    defaultMessage: "Approve",
    description: "Approve one Provider emergency request as a distinct operator.",
  },
  "provider.emergency.deny": {
    defaultMessage: "Deny",
    description: "Deny one Provider emergency request.",
  },
  "provider.emergency.withdraw": {
    defaultMessage: "Withdraw request",
    description: "Requester closes their pending emergency request.",
  },
  "provider.emergency.viewResult": {
    defaultMessage: "View authorized result",
    description: "Requester reads the approved narrow customer result.",
  },
  "provider.emergency.newer": {
    defaultMessage: "Newer requests",
    description: "Previous Provider emergency queue page.",
  },
  "provider.emergency.older": {
    defaultMessage: "Older requests",
    description: "Next Provider emergency queue page.",
  },
  "provider.emergency.result": {
    defaultMessage: "Customer health result",
    description: "Authorized Provider emergency response.",
  },
  "provider.emergency.health": {
    defaultMessage: "Health: {health}",
    description: "Provider emergency customer health.",
  },
  "provider.emergency.certificates": {
    defaultMessage: "Active certificates: {count}",
    description: "Provider emergency customer count.",
  },
  "provider.emergency.workspace": {
    defaultMessage: "Workspace: {status}",
    description: "Provider emergency customer setup state.",
  },
  "provider.emergency.mismatchedCustomer": {
    defaultMessage: "Emergency response does not match this customer.",
    description: "Provider emergency response safety check.",
  },
  "provider.setup.fieldRequired": {
    defaultMessage: "This field is required.",
    description: "Required Provider provisioning field.",
  },
  "provider.setup.open": {
    defaultMessage: "View setup",
    description: "Inspect the selected customer's access setup.",
  },
  "provider.setup.title": {
    defaultMessage: "Customer setup: {customer}",
    description: "Setup panel bound to one delegated customer.",
  },
  "provider.setup.serviceHelp": {
    defaultMessage: "Active means the customer's service is permitted to run. Access setup and agent enrollment are separate steps.",
    description: "Distinguish service state from onboarding completion.",
  },
  "provider.setup.required": {
    defaultMessage: "Initialize customer workspace",
    description: "The customer workspace has not been initialized.",
  },
  "provider.billingSync.title": {
    defaultMessage: "Billing systems",
    description: "MSP-2: heading of the customer billing company mappings.",
  },
  "provider.billingSync.description": {
    defaultMessage:
      "Map each customer to its company in the billing systems this deployment pushes usage to. Its closed, signed usage periods go only to the company mapped here, and one company belongs to one customer.",
    description: "MSP-2: billing systems panel help.",
  },
  "provider.billingSync.targetsLabel": {
    defaultMessage: "Configured billing systems",
    description: "MSP-2: accessible label of the target list.",
  },
  "provider.billingSync.noTargets": {
    defaultMessage: "No billing system is configured on this deployment (provider.billing_sync.targets).",
    description: "MSP-2: no targets configured.",
  },
  "provider.billingSync.type.json": {
    defaultMessage: "Signed JSON push",
    description: "MSP-3: a generic json billing target.",
  },
  "provider.billingSync.type.connectwise": {
    defaultMessage: "ConnectWise PSA, agreement additions",
    description: "MSP-3: a ConnectWise PSA billing target.",
  },
  "provider.billingSync.type.autotask": {
    defaultMessage: "Autotask PSA, contract services",
    description: "MSP-4: an Autotask PSA billing target.",
  },
  "provider.billingSync.autotaskCompanyHint": {
    defaultMessage: "The Autotask company ID, a number. Usage sets the units of that company's Recurring Service contract services.",
    description: "MSP-4: what to enter as the company in an Autotask target.",
  },
  "provider.billingSync.type.syncro": {
    defaultMessage: "Syncro, recurring invoice lines",
    description: "MSP-6: a Syncro billing target.",
  },
  "provider.billingSync.syncroCompanyHint": {
    defaultMessage: "The Syncro customer ID, a number. Usage sets the line quantities of that customer's one active recurring invoice schedule.",
    description: "MSP-6: what to enter as the company in a Syncro target.",
  },
  "provider.billingSync.type.halopsa": {
    defaultMessage: "HaloPSA, recurring invoice lines",
    description: "MSP-5: a HaloPSA billing target.",
  },
  "provider.billingSync.halopsaCompanyHint": {
    defaultMessage: "The HaloPSA client ID, a number. Usage sets the line quantities of that client's recurring invoice.",
    description: "MSP-5: what to enter as the company in a HaloPSA target.",
  },
  "provider.billingSync.type.gradient": {
    defaultMessage: "Gradient Synthesize, service counts",
    description: "MSP-7: a Gradient Synthesize billing target.",
  },
  "provider.billingSync.gradientCompanyHint": {
    defaultMessage: "The Gradient account ID trstctl reports this customer under. Map it to the customer's PSA company in Gradient.",
    description: "MSP-7: what to enter as the company in a Gradient target.",
  },
  "provider.billingSync.type.pax8": {
    defaultMessage: "Pax8, usage lines",
    description: "MSP-8: a Pax8 billing target.",
  },
  "provider.billingSync.pax8CompanyHint": {
    defaultMessage: "The customer's Pax8 subscription ID (a UUID). Usage is uploaded as lines of that subscription.",
    description: "MSP-8: what to enter as the company in a Pax8 target.",
  },
  "provider.billingSync.type.ninjaone": {
    defaultMessage: "NinjaOne RMM, devices and agents",
    description: "MSP-9: a NinjaOne RMM target.",
  },
  "provider.billingSync.ninjaoneCompanyHint": {
    defaultMessage: "The NinjaOne organization ID, a number. Its devices are listed and matched to this customer's agents.",
    description: "MSP-9: what to enter as the company in a NinjaOne target.",
  },
  "provider.billingSync.type.datto": {
    defaultMessage: "Datto RMM, devices and agents",
    description: "MSP-10: a Datto RMM target.",
  },
  "provider.billingSync.dattoCompanyHint": {
    defaultMessage: "The Datto RMM site UID. The site's devices are listed and matched to this customer's agents.",
    description: "MSP-10: what to enter as the company in a Datto RMM target.",
  },
  "provider.billingSync.type.ncentral": {
    defaultMessage: "N-able N-central, devices and agents",
    description: "MSP-12: an N-central RMM target.",
  },
  "provider.billingSync.ncentralCompanyHint": {
    defaultMessage: "The N-central customer ID, a number. The customer's devices are listed and matched to this customer's agents.",
    description: "MSP-12: what to enter as the company in an N-central target.",
  },
  "provider.billingSync.type.kaseya": {
    defaultMessage: "Kaseya VSA, devices and agents",
    description: "MSP-13: a Kaseya VSA target.",
  },
  "provider.billingSync.kaseyaCompanyHint": {
    defaultMessage: "The VSA organization ID, a number. The organization's agents are listed and matched to this customer's trstctl agents.",
    description: "MSP-13: what to enter as the company in a Kaseya VSA target.",
  },
  "provider.billingSync.type.itglue": {
    defaultMessage: "IT Glue, certificate records",
    description: "MSP-14: an IT Glue documentation target.",
  },
  "provider.billingSync.itglueCompanyHint": {
    defaultMessage: "The IT Glue organization ID, a number. The customer's certificate inventory is kept in one record under it.",
    description: "MSP-14: what to enter as the company in an IT Glue target.",
  },
  "provider.billingSync.type.hudu": {
    defaultMessage: "Hudu, certificate records",
    description: "MSP-15: a Hudu documentation target.",
  },
  "provider.billingSync.huduCompanyHint": {
    defaultMessage: "The Hudu company ID, a number. The customer's certificate inventory is kept in one asset under it.",
    description: "MSP-15: what to enter as the company in a Hudu target.",
  },
  "provider.docRecords.caption": {
    defaultMessage: "Certificate records in documentation systems",
    description: "MSP-14: documentation records table caption.",
  },
  "provider.docRecords.system": {
    defaultMessage: "System",
    description: "MSP-14: documentation records table column.",
  },
  "provider.docRecords.status": {
    defaultMessage: "Record",
    description: "MSP-14: documentation records table column.",
  },
  "provider.docRecords.certificates": {
    defaultMessage: "Certificates",
    description: "MSP-14: documentation records table column.",
  },
  "provider.docRecords.nextExpiry": {
    defaultMessage: "Next expiry",
    description: "MSP-14: documentation records table column.",
  },
  "provider.docRecords.synced": {
    defaultMessage: "Last written",
    description: "MSP-14: documentation records table column.",
  },
  "provider.docRecords.empty": {
    defaultMessage: "No record written yet: the customer's record is written within ten minutes of mapping its organization.",
    description: "MSP-14: no documentation records yet.",
  },
  "provider.docRecords.ok": {
    defaultMessage: "Record {record} in organization {org}",
    description: "MSP-14: a record that was written.",
  },
  "provider.docRecords.failed": {
    defaultMessage: "Not written: {reason}",
    description: "MSP-14: why the last write failed.",
  },
  "provider.billingSync.type.automate": {
    defaultMessage: "ConnectWise Automate, devices and agents",
    description: "MSP-11: a ConnectWise Automate target.",
  },
  "provider.billingSync.automateCompanyHint": {
    defaultMessage: "The Automate client ID, a number. The client's computers are listed and matched to this customer's agents.",
    description: "MSP-11: what to enter as the company in a ConnectWise Automate target.",
  },
  "provider.rmmDevices.caption": {
    defaultMessage: "Devices in the RMM and the customer's agents on them",
    description: "MSP-9: RMM device table caption.",
  },
  "provider.rmmDevices.device": {
    defaultMessage: "Device",
    description: "MSP-9: RMM device table column.",
  },
  "provider.rmmDevices.agent": {
    defaultMessage: "Agent",
    description: "MSP-9: RMM device table column.",
  },
  "provider.rmmDevices.health": {
    defaultMessage: "Health reported to the RMM",
    description: "MSP-9: RMM device table column.",
  },
  "provider.rmmDevices.lastAction": {
    defaultMessage: "Last agent action",
    description: "MSP-9: RMM device table column.",
  },
  "provider.rmmDevices.empty": {
    defaultMessage: "No device listed yet: devices appear after the next inventory of the customer's organization.",
    description: "MSP-9: no RMM devices yet.",
  },
  "provider.rmmDevices.gone": {
    defaultMessage: "no longer in the RMM",
    description: "MSP-9: a device the RMM no longer lists.",
  },
  "provider.rmmDevices.match.installed": {
    defaultMessage: "Installed through the RMM",
    description: "MSP-9: agent installed through the RMM.",
  },
  "provider.rmmDevices.match.hostname": {
    defaultMessage: "Matched by host name",
    description: "MSP-9: agent matched by host name.",
  },
  "provider.rmmDevices.match.none": {
    defaultMessage: "No agent",
    description: "MSP-9: no agent on the device.",
  },
  "provider.rmmDevices.action": {
    defaultMessage: "{action}: {status}",
    description: "MSP-9: the last agent action and its status.",
  },
  "provider.rmmDevices.actions": {
    defaultMessage: "Agent actions",
    description: "MSP-9: RMM device table column with the agent action buttons.",
  },
  "provider.rmmDevices.install": {
    defaultMessage: "Install agent",
    description: "MSP-9: run the agent install through the RMM.",
  },
  "provider.rmmDevices.upgrade": {
    defaultMessage: "Upgrade agent",
    description: "MSP-9: run the agent upgrade through the RMM.",
  },
  "provider.rmmDevices.remove": {
    defaultMessage: "Remove agent",
    description: "MSP-9: run the agent removal through the RMM.",
  },
  "provider.rmmDevices.cancel": {
    defaultMessage: "Cancel",
    description: "MSP-9: keep the agent on the device.",
  },
  "provider.rmmDevices.confirmRemove": {
    defaultMessage: "Remove the trstctl agent from {device}?",
    description: "MSP-9: confirm removing the agent from a device through the RMM.",
  },
  "provider.rmmDevices.requested.install": {
    defaultMessage: "Install requested on {device}. The RMM runs it with a one-time enrollment token for this customer; the device shows the outcome.",
    description: "MSP-9: an install was queued.",
  },
  "provider.rmmDevices.requested.upgrade": {
    defaultMessage: "Upgrade requested on {device}; the device shows the outcome.",
    description: "MSP-9: an upgrade was queued.",
  },
  "provider.rmmDevices.requested.remove": {
    defaultMessage: "Removal requested on {device}; the device shows the outcome.",
    description: "MSP-9: a removal was queued.",
  },
  "provider.rmmDevices.inFlight": {
    defaultMessage: "An agent action is still running on {device}; wait for its outcome before asking again.",
    description: "MSP-9: another action is in flight on the device.",
  },
  "provider.billingSync.connectwiseCompanyHint": {
    defaultMessage: "The ConnectWise company record ID or its identifier. Usage lands on that company's one active agreement of the configured type.",
    description: "MSP-3: what to enter as the company in a ConnectWise target.",
  },
  "provider.psaTickets.caption": {
    defaultMessage: "Tickets opened in the PSA for this customer's alerts",
    description: "MSP-3: PSA ticket table caption.",
  },
  "provider.psaTickets.alert": {
    defaultMessage: "Alert",
    description: "MSP-3: ticket table column.",
  },
  "provider.psaTickets.subject": {
    defaultMessage: "Subject",
    description: "MSP-3: ticket table column.",
  },
  "provider.psaTickets.status": {
    defaultMessage: "Status",
    description: "MSP-3: ticket table column.",
  },
  "provider.psaTickets.ticket": {
    defaultMessage: "PSA ticket",
    description: "MSP-3: ticket table column.",
  },
  "provider.psaTickets.detail": {
    defaultMessage: "Detail",
    description: "MSP-3: ticket table column.",
  },
  "provider.psaTickets.empty": {
    defaultMessage: "No ticket yet: an expiry, failed renewal, revocation endpoint or drift alert opens one.",
    description: "MSP-3: no tickets for the customer.",
  },
  "provider.psaTickets.ticketRef": {
    defaultMessage: "#{ticket} (company {company})",
    description: "MSP-3: the PSA's ticket number and the company it is under.",
  },
  "provider.psaTickets.notes": {
    defaultMessage: "Notes from later alerts: {count}",
    description: "MSP-3: how many later alerts added a note.",
  },
  "provider.psaTickets.status.opening": {
    defaultMessage: "Opening",
    description: "MSP-3: ticket status.",
  },
  "provider.psaTickets.status.open": {
    defaultMessage: "Open",
    description: "MSP-3: ticket status.",
  },
  "provider.psaTickets.status.closing": {
    defaultMessage: "Closing",
    description: "MSP-3: ticket status.",
  },
  "provider.psaTickets.status.closed": {
    defaultMessage: "Closed",
    description: "MSP-3: ticket status.",
  },
  "provider.psaTickets.status.failed": {
    defaultMessage: "Failed",
    description: "MSP-3: ticket status.",
  },
  "provider.psaTickets.kind.expiry": {
    defaultMessage: "Certificate expiry",
    description: "MSP-3: ticketed alert kind.",
  },
  "provider.psaTickets.kind.renewal": {
    defaultMessage: "Renewal failed",
    description: "MSP-3: ticketed alert kind.",
  },
  "provider.psaTickets.kind.revocation": {
    defaultMessage: "Revocation endpoint",
    description: "MSP-3: ticketed alert kind.",
  },
  "provider.psaTickets.kind.drift": {
    defaultMessage: "Credential drift",
    description: "MSP-3: ticketed alert kind.",
  },
  "provider.billingSync.cadence": {
    defaultMessage: "Pushes {cadence} periods",
    description: "MSP-2: a target's push cadence.",
  },
  "provider.billingSync.mapped": {
    defaultMessage: "Mapped to company {company}",
    description: "MSP-2: the customer's mapped company.",
  },
  "provider.billingSync.notMapped": {
    defaultMessage: "Not mapped: nothing is pushed to this system for this customer.",
    description: "MSP-2: no mapping in a target.",
  },
  "provider.billingSync.companyLabel": {
    defaultMessage: "Company ID in {target}",
    description: "MSP-2: company ID input label.",
  },
  "provider.billingSync.save": {
    defaultMessage: "Save company",
    description: "MSP-2: save mapping button.",
  },
  "provider.billingSync.remove": {
    defaultMessage: "Remove mapping",
    description: "MSP-2: remove mapping button.",
  },
  "provider.billingSync.saved": {
    defaultMessage: "Saved the company for {target}.",
    description: "MSP-2: mapping saved notice.",
  },
  "provider.billingSync.removed": {
    defaultMessage: "Removed the mapping for {target}.",
    description: "MSP-2: mapping removed notice.",
  },
  "provider.billingSync.historyCaption": {
    defaultMessage: "Usage pushes",
    description: "MSP-2: caption of the customer's usage push history.",
  },
  "provider.billingSync.historyTarget": {
    defaultMessage: "System",
    description: "MSP-2: push history target column.",
  },
  "provider.billingSync.historyPeriod": {
    defaultMessage: "Period (UTC)",
    description: "MSP-2: push history period column.",
  },
  "provider.billingSync.historyStatus": {
    defaultMessage: "Status",
    description: "MSP-2: push history status column.",
  },
  "provider.billingSync.historyDetail": {
    defaultMessage: "Detail",
    description: "MSP-2: push history detail column.",
  },
  "provider.billingSync.historyEmpty": {
    defaultMessage: "No period has been pushed for this customer yet.",
    description: "MSP-2: empty push history.",
  },
  "provider.billingSync.historyCompany": {
    defaultMessage: "To company {company}",
    description: "MSP-2: the company a period went to.",
  },
  "provider.billingSync.status.queued": {
    defaultMessage: "Queued",
    description: "MSP-2: push status queued.",
  },
  "provider.billingSync.status.held": {
    defaultMessage: "Held: not signable",
    description: "MSP-2: push status held.",
  },
  "provider.billingSync.status.delivered": {
    defaultMessage: "Delivered",
    description: "MSP-2: push status delivered.",
  },
  "provider.billingSync.status.failed": {
    defaultMessage: "Failed",
    description: "MSP-2: push status failed.",
  },
  "provider.billingSync.conflict": {
    defaultMessage: "That company is already mapped to another customer in this billing system. Remove it there first.",
    description: "MSP-2: company already mapped to another customer.",
  },
  "provider.setup.configured": {
    defaultMessage: "Customer workspace is initialized",
    description: "The server verified a customer registration.",
  },
  "provider.setup.unknown": {
    defaultMessage: "Workspace setup could not be verified",
    description: "Missing or unavailable setup evidence.",
  },
  "provider.setup.unknownHelp": {
    defaultMessage: "Check again before creating credentials. If this continues, ask the deployment administrator to check customer access.",
    description: "Safe recovery from unavailable customer setup evidence.",
  },
  "provider.setup.inactive": {
    defaultMessage: "This customer's service is not active. Resolve its service state before continuing setup; this view does not resume service.",
    description: "Do not instruct credential creation for a suspended or retiring customer.",
  },
  "provider.setup.adminHelp": {
    defaultMessage:
      "Ask the deployment administrator to run this command on the control-plane host with the same configuration as the running service. It creates the first customer-scoped API token; a Provider sign-in cannot perform this host-admin step.",
    description: "Explain the existing custody-authorized customer bootstrap.",
  },
  "provider.setup.command": {
    defaultMessage: "Administrator command",
    description: "Disclosure containing an exact customer-bound command.",
  },
  "provider.setup.commandLabel": {
    defaultMessage: "setup command",
    description: "Copy label for the administrator bootstrap command.",
  },
  "provider.setup.fileHelp": {
    defaultMessage:
      "The command writes the token to a private file in the current directory and refuses to overwrite an existing file. Transfer it securely to the customer's administrator. Do not paste the token into this Provider page.",
    description: "Protect the newly created customer credential.",
  },
  "provider.assurance.isolation": {
    defaultMessage: "Isolation in force for this customer",
    description: "A96: heading of the per-customer isolation readout in the Provider assurance view.",
  },
  "provider.assurance.separator": {
    defaultMessage: " · ",
    description: "A96: separator between the isolation facts (model, schema, lane, prefix) on one line.",
  },
  "provider.assurance.model": {
    defaultMessage: "Model: {model}",
    description: "A96: the customer's isolation model (pooled, siloed, hybrid).",
  },
  "provider.assurance.schema": {
    defaultMessage: "schema {schema}",
    description: "A96: the customer's PostgreSQL schema.",
  },
  "provider.assurance.lane": {
    defaultMessage: "event lane {lane}",
    description: "A96: the customer's JetStream subject lane.",
  },
  "provider.assurance.prefix": {
    defaultMessage: "object prefix {prefix}",
    description: "A96: the customer's object-key prefix.",
  },
  "provider.assurance.auditStream": {
    defaultMessage: "Audit stream {name}: {count, plural, one {# event} other {# events}} sourced from this customer's lane.",
    description: "A96: the customer's per-tenant audit stream and its size.",
  },
  "provider.assurance.noAuditStream": {
    defaultMessage: "No per-tenant audit stream yet for this customer.",
    description: "A96: the customer has no audit stream.",
  },
  "provider.setup.metering": {
    defaultMessage:
      "Metering starts after the customer workspace is initialized. Provisioning alone does not prove observed usage. Check setup again after the administrator finishes.",
    description: "Explain when automatic collection can begin.",
  },
  "provider.setup.next": {
    defaultMessage:
      "Use a session authenticated for this customer to configure customer access, choose the issuer and enroll that customer's agent. The Provider sign-in is not a customer credential. This workspace check does not verify a usable sign-in, agent enrollment or certificate deployment. If token creation failed, ask the deployment administrator to finish that step.",
    description: "Customer-bound next steps after registration.",
  },
  "provider.setup.coverage": {
    defaultMessage:
      "Automatic resource collection runs each minute. Signed usage evidence still requires a complete observed period and successful reconciliation; workspace initialization is not proof of billable coverage.",
    description: "Separate access readiness from verified metering.",
  },
  "provider.setup.refresh": {
    defaultMessage: "Check setup again",
    description: "Refresh setup from the server.",
  },
  "provider.setup.close": {
    defaultMessage: "Close setup",
    description: "Close the customer setup panel.",
  },
  "provider.access.delegations.open": {
    defaultMessage: "View delegations ({count})",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.access.delegations.title": {
    defaultMessage: "Delegations for {operator}",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.access.delegations.description": {
    defaultMessage: "Review active, expired and revoked customer grants. Retained records remain available after access ends.",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.access.delegations.source": {
    defaultMessage: "Grant source",
    description: "Delegation entry point, separate from the operator's SCIM or IdP identity source.",
  },
  "provider.login.oidc": {
    defaultMessage: "Sign in with your identity provider",
    description: "A222: starts the Provider console's OIDC sign-in; the session is an HttpOnly cookie.",
  },
  "provider.access.role.unassigned": {
    defaultMessage: "No role",
    description:
      "A221: an operator holding no Provider role (created without one, or removed from its IdP group by a SCIM push), who cannot sign in until one is assigned.",
  },
  "provider.access.roles.heading": {
    defaultMessage: "Custom Provider roles",
    description: "A90: heading of the custom role editor in the Provider access console.",
  },
  "provider.access.roles.intro": {
    defaultMessage:
      "admin and operator are built in. A custom role is a named subset of the Provider permissions below; an operator's effective rights are the role's permissions within the ceiling the signed IdP role allows. A role still assigned cannot be deleted.",
    description: "A90: explains custom Provider roles.",
  },
  "provider.access.roles.name": {
    defaultMessage: "Role name",
    description: "A90: custom role name input label.",
  },
  "provider.access.roles.description": {
    defaultMessage: "Description",
    description: "A90: custom role description input label.",
  },
  "provider.access.roles.save": {
    defaultMessage: "Save role",
    description: "A90: saves a custom role definition.",
  },
  "provider.access.roles.delete": {
    defaultMessage: "Delete",
    description: "A90: deletes an unused custom role.",
  },
  "provider.access.roles.edit": {
    defaultMessage: "Edit",
    description: "A90: loads a custom role into the editor.",
  },
  "provider.access.roles.saved": {
    defaultMessage: "Role {name} saved.",
    description: "A90: a custom role was defined or replaced.",
  },
  "provider.access.roles.deleted": {
    defaultMessage: "Role {name} deleted.",
    description: "A90: a custom role was deleted.",
  },
  "provider.access.roles.none": {
    defaultMessage: "No custom roles are defined.",
    description: "A90: empty custom role list.",
  },
  "provider.access.roles.permissions": {
    defaultMessage: "Permissions",
    description: "A90: permission checklist label.",
  },
  "provider.access.delegations.source.http": {
    defaultMessage: "Provider API / console",
    description: "Both stock HTTP clients and the Provider console use the Provider API.",
  },
  "provider.access.delegations.source.legacy": {
    defaultMessage: "Legacy HTTP (console or API)",
    description: "Historical console source values cannot distinguish browser and direct API callers.",
  },
  "provider.access.role.ceiling": {
    defaultMessage: "Maximum role is a ceiling. The signed IdP role may further restrict access; a later IdP role change can activate a stored admin ceiling.",
    description: "The Provider workforce row stores a maximum role, not the operator's current effective signed role.",
  },
  "provider.access.delegations.evidence": {
    defaultMessage: "Grant history",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.access.delegations.granted": {
    defaultMessage: "Granted",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.offboard.attention": {
    defaultMessage: "Offboarding needs attention",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.activity.event": {
    defaultMessage: "Event",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.activity.result": {
    defaultMessage: "Result",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.activity.time": {
    defaultMessage: "Time",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.activity.sequence": {
    defaultMessage: "Sequence",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.activity.newer": {
    defaultMessage: "Newer activity",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.activity.older": {
    defaultMessage: "Older activity",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.activity.loadOlder": {
    defaultMessage: "Load older activity",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.activity.loadOlderFailed": {
    defaultMessage: "Older activity could not be loaded. Try again.",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.activity.range": {
    defaultMessage: "{start}–{end} of {total} recent events",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.access.delegations.previous": {
    defaultMessage: "Previous delegations",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.access.delegations.next": {
    defaultMessage: "Next delegations",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "provider.access.delegations.range": {
    defaultMessage: "{start}–{end} of {total} delegations",
    description: "Provider customer operations and retained delegation or activity evidence.",
  },
  "managedRecovery.reviewShort": {
    defaultMessage: "Review",
    description: "Compact saved-provisioning-request action; the accessible label names its customer.",
  },
  "managedRecovery.signIn": {
    defaultMessage: "Sign in to provision a customer tenant.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.changed": {
    defaultMessage: "A saved request already exists for this tenant. Review that request and retry it unchanged before changing its details.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.limit": {
    defaultMessage: "This account has 128 unresolved requests saved in this browser. Finish an existing request before starting another.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.invalidRecord": {
    defaultMessage: "The saved recovery record could not be read safely. Keep it for support; no provisioning request was sent.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.invalidRequest": {
    defaultMessage: "Check the customer ID, name and service details before continuing.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.storageUnavailable": {
    defaultMessage: "This browser could not retain the request for recovery. Allow site storage, then retry. No new provisioning request was sent.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.retryNeeded": {
    defaultMessage: "The result could not be confirmed. Use the original account to review the saved request and retry it unchanged.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.unverifiedResponse": {
    defaultMessage: "The response did not match the saved customer request. The recovery record is retained; review it before retrying.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.cleanupFailed": {
    defaultMessage:
      "The tenant was created, but this browser could not clear its recovery record. Retrying the saved request will retrieve the original result.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.customer": {
    defaultMessage: "Customer",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.placement": {
    defaultMessage: "Placement",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.service": {
    defaultMessage: "Service details",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.review": {
    defaultMessage: "Review and provision",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.customerHelp": {
    defaultMessage: "Choose the customer name and its unique tenant ID.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.placementHelp": {
    defaultMessage: "Record the customer region and residency. These labels do not deploy or relocate infrastructure.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.serviceHelp": {
    defaultMessage: "Record the agreed plan, support tier and service target.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.reviewHelp": {
    defaultMessage: "Check the customer details. Provisioning creates the tenant and retains an event receipt.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.created": {
    defaultMessage: "Created customer tenant {name}.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.event": {
    defaultMessage: "Registration event:",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.pending": {
    defaultMessage: "Saved provisioning requests",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.pendingHelp": {
    defaultMessage: "Saved in this browser for your current account. Review and retry the original request to recover its result.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.resume": {
    defaultMessage: "Review request for {name}",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.progress": {
    defaultMessage: "Customer tenant provisioning",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.uuidRequired": {
    defaultMessage: "Enter a tenant ID in UUID format.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.nameRequired": {
    defaultMessage: "Enter a customer name using at most 120 UTF-8 bytes.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.metadataLimit": {
    defaultMessage: "Use at most 80 UTF-8 bytes for this field.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.savedRequest": {
    defaultMessage: "This is the saved request. Retrying preserves its original details and retrieves or completes the same operation.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.retry": {
    defaultMessage: "Retry unchanged request",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.requestKey": {
    defaultMessage: "Recovery request key",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.another": {
    defaultMessage: "Provision another customer",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.refreshFailed": {
    defaultMessage: "The tenant was created, but the saved-request list could not be refreshed. Reload this page to check the list.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.off": {
    defaultMessage:
      "You cannot create a customer here yet. This installation needs a Provider license, and your account needs the right to create customers. Ask your Provider administrator.",
    description: "Why the steps of managed customer provisioning are off, and who can help.",
  },
  "managedRecovery.sessionExpired": {
    defaultMessage: "Your session ended. Sign in with the same account, then review and retry the saved request.",
    description: "Managed customer provisioning and recovery.",
  },
  "managedRecovery.recovery": {
    defaultMessage: "Recovery",
    description: "Managed customer provisioning and recovery.",
  },
  "provider.assuranceReports.title": {
    defaultMessage: "Signed assurance reports",
    description: "Provider console customer assurance reports heading (A187-L1).",
  },
  "provider.assuranceReports.signingKey": {
    defaultMessage: "Signed by the governance report key, SHA-256 {sha256}. Share this fingerprint with the customer over a channel of its own.",
    description: "The public key that signs a customer's assurance reports (A187-L1).",
  },
  "provider.assuranceReports.none": {
    defaultMessage: "No assurance report has run for this customer yet. Schedule one through a template's report schedules.",
    description: "A customer with no completed assurance report run (A187-L1).",
  },
  "provider.assuranceReports.run": {
    defaultMessage: "Due {due}, completed {completed}, file {digest}",
    description: "One signed assurance report run (A187-L1).",
  },
  "provider.assuranceReports.download": {
    defaultMessage: "Download the report due {due}",
    description: "Saves one signed assurance report run (A187-L1).",
  },
  "provider.assuranceReports.verify": {
    defaultMessage: "The customer verifies a downloaded report offline with trstctl-cli compliance report-runs verify.",
    description: "How a customer verifies an assurance report (A187-L1).",
  },
  "provider.templates.heading": {
    defaultMessage: "Tenant templates",
    description: "Provider console tenant templates panel heading (A186-L1).",
  },
  "provider.templates.intro": {
    defaultMessage:
      "The baselines this provider records for its customers: every version, and the delegated customers bound to each. Record, apply and roll out templates through the provider API or CLI.",
    description: "Provider console tenant templates panel introduction (A186-L1).",
  },
  "provider.templates.empty": {
    defaultMessage: "No tenant templates recorded yet.",
    description: "Provider console tenant templates empty state (A186-L1).",
  },
  "provider.templates.columnName": {
    defaultMessage: "Template",
    description: "Provider tenant templates table column (A186-L1).",
  },
  "provider.templates.columnVersion": {
    defaultMessage: "Latest version",
    description: "Provider tenant templates table column (A186-L1).",
  },
  "provider.templates.columnDigest": {
    defaultMessage: "Digest",
    description: "Provider tenant templates table column (A186-L1).",
  },
  "provider.templates.columnRecorded": {
    defaultMessage: "Recorded",
    description: "Provider tenant templates table column (A186-L1).",
  },
  "provider.templates.columnActions": {
    defaultMessage: "Actions",
    description: "Provider tenant templates table column (A186-L1).",
  },
  "provider.templates.recordedBy": {
    defaultMessage: "{who}, {at}",
    description: "Who recorded a template version and when (A186-L1).",
  },
  "provider.templates.view": {
    defaultMessage: "View {name}",
    description: "Shows a tenant template's versions and customers (A186-L1).",
  },
  "provider.templates.detailHeading": {
    defaultMessage: "{name}, version {version}",
    description: "Tenant template detail heading (A186-L1).",
  },
  "provider.templates.section.profiles": {
    defaultMessage: "Profiles: {count}",
    description: "Objects of one kind in a template baseline (A186-L1).",
  },
  "provider.templates.section.policy": {
    defaultMessage: "Lifecycle policy: {count}",
    description: "Objects of one kind in a template baseline (A186-L1).",
  },
  "provider.templates.section.issuers": {
    defaultMessage: "CA bindings: {count}",
    description: "Objects of one kind in a template baseline (A186-L1).",
  },
  "provider.templates.section.deployment_targets": {
    defaultMessage: "Connector targets: {count}",
    description: "Objects of one kind in a template baseline (A186-L1).",
  },
  "provider.templates.section.notification_channels": {
    defaultMessage: "Notification channels: {count}",
    description: "Objects of one kind in a template baseline (A186-L1).",
  },
  "provider.templates.section.members": {
    defaultMessage: "Member roles: {count}",
    description: "Objects of one kind in a template baseline (A186-L1).",
  },
  "provider.templates.section.report_schedules": {
    defaultMessage: "Report schedules: {count}",
    description: "Objects of one kind in a template baseline (A186-L1).",
  },
  "provider.templates.versions": {
    defaultMessage: "Versions",
    description: "Tenant template versions list heading (A186-L1).",
  },
  "provider.templates.versionLine": {
    defaultMessage: "Version {version}: {digest}, recorded by {who}, {at}",
    description: "One tenant template version (A186-L1).",
  },
  "provider.templates.customers": {
    defaultMessage: "Customers bound to this template",
    description: "Tenant template customers heading (A186-L1).",
  },
  "provider.templates.noCustomers": {
    defaultMessage: "No delegated customer is bound to this template.",
    description: "Tenant template with no bound customers (A186-L1).",
  },
  "provider.templates.customerApplied": {
    defaultMessage: "{customer}: version {version}, applied {at}",
    description: "A customer bound to a template version, fully applied (A186-L1).",
  },
  "provider.templates.customerIncomplete": {
    defaultMessage: "{customer}: version {version} not fully applied ({at})",
    description: "A customer whose template application did not complete (A186-L1).",
  },
  "source.provider.console.l3prov0001": {
    defaultMessage: "Provider console",
    description: "L3: provider console heading.",
  },
  "source.provider.login.intro.l3prov0002": {
    defaultMessage:
      "Sign in with SAML when offered, or paste a short-lived OIDC operator token. This plane manages customer tenants, so its identity and session are separate from the tenant console.",
    description: "L3: provider login intro.",
  },
  "source.provider.token.l3prov0003": {
    defaultMessage: "Operator bearer token",
    description: "L3: provider token field label.",
  },
  "source.provider.login.refused.f2280001": {
    defaultMessage:
      "Your Provider sign-in could not be verified. Sign in again with a fresh operator token, or use SAML if offered. If the problem continues, ask your Provider administrator to check your access.",
    description: "Generic recovery after rejected Provider sign-in or session expiry; never reveals directory or credential details.",
  },
  "source.provider.signin.l3prov0004": {
    defaultMessage: "Sign in",
    description: "L3: provider sign-in button.",
  },
  "source.provider.availability.checking.g26prov0001": {
    defaultMessage: "Checking whether this deployment includes the separately secured Provider plane.",
    description: "Provider preflight loading state; no Provider API has been called yet.",
  },
  "source.provider.availability.unknown.g26prov0002": {
    defaultMessage: "trstctl could not verify whether the Provider plane is attached, so Provider sign-in stays closed. The tenant console is not affected.",
    description: "Fail-closed Provider preflight error state.",
  },
  "source.provider.availability.unattached.g26prov0003": {
    defaultMessage:
      "This deployment does not include the Provider plane. Provider-only APIs stay closed; use the tenant console to manage this trstctl installation.",
    description: "Honest unattached Provider plane state.",
  },
  "source.provider.availability.tenantConsole.g26prov0004": {
    defaultMessage: "Open the tenant console",
    description: "Safe next step from an unavailable Provider console.",
  },
  "source.provider.customers.intro.l3prov0005": {
    defaultMessage: "Your customer tenants and their lifecycle state.",
    description: "L3: provider console subtitle.",
  },
  "source.provider.signout.l3prov0006": {
    defaultMessage: "Sign out",
    description: "L3: provider sign-out button.",
  },
  "source.provider.provision.l3prov0007": {
    defaultMessage: "Provision a customer",
    description: "L3: provision section heading.",
  },
  "source.provider.slug.l3prov0008": {
    defaultMessage: "Slug",
    description: "L3: tenant slug field.",
  },
  "source.provider.name.l3prov0009": {
    defaultMessage: "Name",
    description: "L3: tenant name field.",
  },
  "source.provider.provision.action.l3prov0010": {
    defaultMessage: "Provision",
    description: "L3: provision button.",
  },
  "provider.provision.exactGrantHelp": {
    defaultMessage:
      "A new customer slug needs its own host-admin grant before provisioning. Ask a Provider host administrator to run trstctl provider-grant for your operator ID and the exact slug with provision and read. A grant for another customer does not apply.",
    description: "Explain exact-slug bootstrap authority without offering a self-grant.",
  },
  "provider.provision.operatorId": {
    defaultMessage: "Your Provider operator ID: {operatorId}",
    description: "Identity the host administrator must grant for a new customer slug.",
  },
  "provider.provision.awaitExactGrant": {
    defaultMessage: "The provision form appears after a customer-specific provision grant becomes active.",
    description: "Bootstrap state for a Provider administrator with no provisioning delegation.",
  },
  "provider.provision.exactGrantRefused": {
    defaultMessage:
      "Provisioning {slug} was refused (HTTP 403). Ask a Provider host administrator to check the exact-slug provision grant using trstctl provider-grant, then retry. No customer was created.",
    description: "Recovery from a Provider forbidden problem during new-customer provisioning.",
  },
  "source.provider.customers.l3prov0011": {
    defaultMessage: "Customers",
    description: "L3: customer list heading.",
  },
  "source.provider.none.l3prov0012": {
    defaultMessage: "No customer tenants yet. Provision one above.",
    description: "L3: empty customer list.",
  },
  "source.provider.col.slug.l3prov0014": {
    defaultMessage: "Slug",
    description: "L3: table column.",
  },
  "source.provider.col.status.l3prov0015": {
    defaultMessage: "Service state",
    description: "L3: table column.",
  },
  "source.provider.col.created.l3prov0016": {
    defaultMessage: "Provisioned",
    description: "L3: table column.",
  },
  "source.provider.col.actions.l3prov0017": {
    defaultMessage: "Actions",
    description: "L3: table column.",
  },
  "source.provider.suspend.confirm.l3prov0018": {
    defaultMessage: "Suspend this customer? Their tenancy stops serving until you reactivate it.",
    description: "L3: suspend confirmation.",
  },
  "source.provider.suspend.l3prov0019": {
    defaultMessage: "Suspend",
    description: "L3: suspend action.",
  },
  "source.provider.resume.confirm.qa1850001": {
    defaultMessage: "Resume this suspended customer? Their provider status will return to active.",
    description: "Provider customer resume confirmation.",
  },
  "source.provider.resume.action.qa1850002": {
    defaultMessage: "Resume",
    description: "Provider customer resume action.",
  },
  "source.provider.offboard.confirm.l3prov0020": {
    defaultMessage: "Offboard this customer? This begins deleting their tenancy and cannot be undone.",
    description: "L3: offboard confirmation.",
  },
  "provider.offboard.pending": {
    defaultMessage: "Offboarding pending",
    description: "Customer deletion has not completed.",
  },
  "provider.suspend.pending": {
    defaultMessage: "Suspension pending",
    description: "Customer service is denied while the suspension event is being recovered.",
  },
  "provider.suspend.pendingHelp": {
    defaultMessage: "Customer access is blocked. Retry the suspension with its original request key, then refresh before resuming or offboarding.",
    description: "Retained suspension command needs exact recovery.",
  },
  "provider.offboard.completed": {
    defaultMessage: "Deletion verified",
    description: "The durable completion record confirms the deletion operation finished.",
  },
  "provider.offboard.continue": {
    defaultMessage: "Continue offboarding",
    description: "Resume the original authorized deletion using its durable request reference.",
  },
  "provider.offboard.continueConfirm": {
    defaultMessage: "Continue this previously authorized deletion? It cannot be undone.",
    description: "Confirmation for continuing the original deletion, never authorizing a new customer lifecycle.",
  },
  "provider.offboard.failed": {
    defaultMessage: "Offboarding needs review",
    description: "Customer deletion refused after its authorized state changed.",
  },
  "provider.offboard.pendingHelp": {
    defaultMessage: "Customer access remains blocked. Deletion is not yet confirmed. Check recent activity before taking further action.",
    description: "Pending deletion must not be represented as success.",
  },
  "provider.offboard.failedHelp": {
    defaultMessage: "Customer access remains blocked. Review the customer before submitting a new deletion request.",
    description: "Refused deletion requires a new authorized decision.",
  },
  "provider.offboard.review": {
    defaultMessage: "Review offboarding",
    description: "Action for a refused deletion.",
  },
  "provider.offboard.reviewConfirm": {
    defaultMessage: "Review this customer before continuing. Submit a new deletion request for its current state? This cannot be undone.",
    description: "Fresh confirmation after a refused deletion.",
  },
  "source.provider.offboard.l3prov0021": {
    defaultMessage: "Offboard",
    description: "L3: offboard action.",
  },
  "source.provider.quota.l3prov0022": {
    defaultMessage: "Quota",
    description: "L3: per-customer quota action.",
  },
  "source.provider.quota.none.l3prov0023": {
    defaultMessage: "No quota is set for this customer \u2014 they are uncapped.",
    description: "L3: quota fetch empty/failed.",
  },
  "source.provider.quota.agents.l3prov0024": {
    defaultMessage: "Max agents",
    description: "L3: quota limit.",
  },
  "source.provider.quota.certs.l3prov0025": {
    defaultMessage: "Max current certificates",
    description: "L3: quota limit.",
  },
  "source.provider.quota.secrets.l3prov0026": {
    defaultMessage: "Max secrets",
    description: "L3: quota limit.",
  },
  "source.provider.quota.unlimited.l3prov0027": {
    defaultMessage: "unlimited",
    description: "L3: an unset quota limit is the absence of a cap, not a cap of zero.",
  },
  "source.provider.quota.edit.hint.l3prov0028": {
    defaultMessage: "Leave a field blank for no limit. A limit of zero means the customer may create nothing \u2014 different from no cap.",
    description: "L3: quota editor hint \u2014 blank is unlimited, not zero.",
  },
  "source.provider.quota.save.l3prov0029": {
    defaultMessage: "Save quota",
    description: "L3: quota save button.",
  },
  "source.provider.brand.l3prov0030": {
    defaultMessage: "Brand",
    description: "L3: per-customer brand action.",
  },
  "source.provider.brand.hint.l3prov0031": {
    defaultMessage:
      "Set this customer's white-label brand. A custom domain must be unique \u2014 two customers cannot claim one host, and the plane refuses a duplicate.",
    description: "L3: brand editor hint \u2014 custom domain uniqueness.",
  },
  "source.provider.brand.product.l3prov0032": {
    defaultMessage: "Product name",
    description: "L3: brand product name.",
  },
  "source.provider.brand.domain.l3prov0033": {
    defaultMessage: "Custom domain",
    description: "L3: brand custom domain.",
  },
  "source.provider.brand.message.l3prov0034": {
    defaultMessage: "Login message",
    description: "L3: brand login message.",
  },
  "source.provider.brand.save.l3prov0035": {
    defaultMessage: "Save brand",
    description: "L3: brand save button.",
  },
  "provider.brand.loadFailed": {
    defaultMessage: "The current brand could not be read. Reload it before editing this customer.",
    description: "Provider brand read failure; do not permit a blind write.",
  },
  "provider.brand.default": {
    defaultMessage: "Default brand: no customer-specific brand has been saved.",
    description: "Provider brand editor readback before its first save.",
  },
  "provider.brand.saved": {
    defaultMessage: "Saved customer brand loaded.",
    description: "Provider brand editor shows a persisted customer-specific brand.",
  },
  "provider.brand.reload": {
    defaultMessage: "Reload current brand",
    description: "Refresh the authorized brand and its edit revision.",
  },
  "provider.brand.stale": {
    defaultMessage: "This brand changed after you opened it. Reload the current brand, review it, then save again.",
    description: "Provider brand optimistic concurrency refusal.",
  },
  "source.provider.drill.title.l3prov0036": {
    defaultMessage: "Tenant isolation",
    description: "L3: isolation-drill section heading.",
  },
  "source.provider.drill.intro.l3prov0037": {
    defaultMessage: "Run an on-demand drill that proves one customer cannot read or overwrite another customer's data. Admin only.",
    description: "L3: isolation-drill section description.",
  },
  "source.provider.drill.run.l3prov0038": {
    defaultMessage: "Run isolation drill",
    description: "L3: isolation-drill run button.",
  },
  "source.provider.drill.pass.l3prov0039": {
    defaultMessage: "Isolation holds — every check passed.",
    description: "L3: isolation-drill passed result.",
  },
  "source.provider.drill.fail.l3prov0040": {
    defaultMessage: "Isolation drill FAILED — investigate immediately.",
    description: "L3: isolation-drill failed result.",
  },
  "source.provider.access.title.aud580001": {
    defaultMessage: "Operator access",
    description: "AUD-58: Provider workforce access-management heading.",
  },
  "source.provider.access.intro.aud580002": {
    defaultMessage:
      "SCIM owns joiner/leaver state. Grant only the customer and operation this operator needs; expired and revoked rows remain visible as evidence.",
    description: "AUD-58: Exact authority and retained lifecycle explanation.",
  },
  "source.provider.access.operator.aud580003": {
    defaultMessage: "Operator",
    description: "AUD-58: Operator selector.",
  },
  "source.provider.access.customer.aud580004": {
    defaultMessage: "Customer",
    description: "AUD-58: Customer scope selector.",
  },
  "source.provider.access.operation.aud580005": {
    defaultMessage: "Operation",
    description: "AUD-58: Delegated operation selector.",
  },
  "source.provider.access.expiry.aud580006": {
    defaultMessage: "Expires (optional)",
    description: "AUD-58: Delegation expiry field.",
  },
  "source.provider.access.grant.aud580007": {
    defaultMessage: "Grant access",
    description: "AUD-58: Exact authority grant action.",
  },
  "source.provider.access.empty.aud580008": {
    defaultMessage: "No Provider operators have been provisioned by SCIM yet.",
    description: "AUD-58: Empty workforce directory.",
  },
  "source.provider.access.identity.aud580009": {
    defaultMessage: "Identity",
    description: "AUD-58: Operator identity column.",
  },
  "source.provider.access.role.aud580010": {
    defaultMessage: "Maximum Provider role",
    description: "AUD-58: Stored Provider role ceiling column/control.",
  },
  "source.provider.access.source.aud580011": {
    defaultMessage: "Identity source",
    description: "AUD-58: IdP/SCIM source column.",
  },
  "source.provider.access.scope.aud580012": {
    defaultMessage: "Customer authority",
    description: "AUD-58: Exact grants column.",
  },
  "source.provider.access.active.aud580013": {
    defaultMessage: "active",
    description: "AUD-58: Active operator lifecycle.",
  },
  "source.provider.access.inactive.aud580014": {
    defaultMessage: "deprovisioned",
    description: "AUD-58: SCIM leaver lifecycle.",
  },
  "source.provider.access.none.aud580015": {
    defaultMessage: "No customer authority",
    description: "AUD-58: Empty delegation set.",
  },
  "source.provider.access.expires.aud580016": {
    defaultMessage: "Expires",
    description: "AUD-58: Delegation expiry evidence.",
  },
  "source.provider.access.lastused.aud580017": {
    defaultMessage: "Last used",
    description: "AUD-58: Delegation last-use evidence.",
  },
  "source.provider.access.revoked.aud580018": {
    defaultMessage: "Revoked",
    description: "AUD-58: Revocation evidence.",
  },
  "source.provider.access.revoke.aud580019": {
    defaultMessage: "Revoke",
    description: "AUD-58: Exact grant revocation action.",
  },
  "source.provider.saml.signin.aud580020": {
    defaultMessage: "Sign in with SAML",
    description: "AUD-58: Provider SAML login action.",
  },
  "source.provider.access.role.admin.aud580021": {
    defaultMessage: "admin",
    description: "AUD-58: Provider administrator role option.",
  },
  "source.provider.access.role.operator.aud580022": {
    defaultMessage: "operator",
    description: "AUD-58: Delegated Provider operator role option.",
  },
  "source.provider.billing.title.aud590001": {
    defaultMessage: "Invoice evidence",
    description: "AUD-59: Provider customer billing-evidence heading.",
  },
  "source.provider.billing.intro.aud590002": {
    defaultMessage:
      "Pull one delegated customer's signed, reconciled period without impersonating that tenant. Verify the signature before finance uses the numbers.",
    description: "AUD-59: Provider billing boundary and verification guidance.",
  },
  "source.provider.billing.customer.aud590003": {
    defaultMessage: "Billing customer",
    description: "AUD-59: Billing customer selector.",
  },
  "source.provider.billing.start.aud590004": {
    defaultMessage: "Billing period start (UTC)",
    description: "AUD-59: Exact UTC evidence period start.",
  },
  "source.provider.billing.end.aud590005": {
    defaultMessage: "Billing period end (UTC)",
    description: "AUD-59: Exact UTC evidence period end.",
  },
  "source.provider.billing.utcHint.qa000001": {
    defaultMessage: "Enter UTC date and time to the minute. The end must be later than the start; only a fully covered, reconciled period can be billed.",
    description: "Provider billing exact-period and signability guidance.",
  },
  "source.provider.billing.pull.aud590006": {
    defaultMessage: "Pull invoice evidence",
    description: "AUD-59: Evidence request action.",
  },
  "source.provider.billing.loading.aud590007": {
    defaultMessage: "Pulling evidence…",
    description: "AUD-59: Evidence request loading state.",
  },
  "source.provider.billing.billable.aud590008": {
    defaultMessage: "Billable",
    description: "AUD-59: Complete and reconciled evidence verdict.",
  },
  "source.provider.billing.notbillable.aud590009": {
    defaultMessage: "Not billable",
    description: "AUD-59: Incomplete or divergent evidence verdict.",
  },
  "source.provider.billing.digest.aud590011": {
    defaultMessage: "Digest",
    description: "AUD-59: Canonical evidence digest label.",
  },
  "source.provider.billing.signature.verified.aud590012": {
    defaultMessage: "Signature verified",
    description: "AUD-59: Browser verification passed.",
  },
  "source.provider.billing.signature.failed.aud590013": {
    defaultMessage: "Signature verification failed",
    description: "AUD-59: Browser verification failed.",
  },
  "source.provider.billing.signature.unsigned.aud590014": {
    defaultMessage: "Unsigned",
    description: "AUD-59: Evidence has no signature.",
  },
  "source.provider.billing.meter.aud590015": {
    defaultMessage: "Meter",
    description: "AUD-59: Finance evidence meter column.",
  },
  "source.provider.billing.kind.aud590016": {
    defaultMessage: "Kind",
    description: "AUD-59: Finance evidence kind column.",
  },
  "source.provider.billing.value.aud590017": {
    defaultMessage: "Value",
    description: "AUD-59: Finance evidence value column.",
  },
  "source.provider.billing.empty.aud590018": {
    defaultMessage: "No usage lines for this period.",
    description: "AUD-59: Zero-usage evidence state.",
  },
  "source.provider.billing.reconciled.aud590019": {
    defaultMessage: "{meter}: reconciled to {events} event-history records.",
    description: "AUD-59: Matching reconciliation evidence.",
  },
  "source.provider.billing.notCrossChecked.qa000002": {
    defaultMessage: "{meter}: no independent event-history comparison exists; this metered value stands alone. Use the billability verdict above.",
    description: "Provider billing: an unchecked snapshot meter is not a failed reconciliation.",
  },
  "source.provider.billing.unreconciled.aud590020": {
    defaultMessage: "{meter}: not reconciled; do not invoice until the reason above is resolved.",
    description: "AUD-59: Missing or divergent reconciliation warning.",
  },
  "source.provider.billing.download.csv.aud590021": {
    defaultMessage: "Download finance CSV",
    description: "AUD-59: Finance CSV download.",
  },
  "source.provider.health.title.aud600001": {
    defaultMessage: "Customer health",
    description: "AUD-60: Delegated customer health heading.",
  },
  "source.provider.health.loading.aud600002": {
    defaultMessage: "Loading customer health…",
    description: "AUD-60: Customer health loading state.",
  },
  "source.provider.health.unknown.aud600003": {
    defaultMessage: "Health unknown",
    description: "AUD-60: Health has not been loaded or cannot be classified.",
  },
  "source.provider.health.healthy.aud600004": {
    defaultMessage: "Healthy",
    description: "AUD-60: Customer has active certificates and active lifecycle.",
  },
  "source.provider.health.suspended.aud600005": {
    defaultMessage: "Suspended",
    description: "AUD-60: Customer lifecycle is suspended.",
  },
  "source.provider.health.offboarded.aud600006": {
    defaultMessage: "Offboarded",
    description: "AUD-60: Customer lifecycle is offboarded.",
  },
  "source.provider.health.noCertificates.aud600007": {
    defaultMessage: "No active certificates",
    description: "AUD-60: Active customer has zero active certificates.",
  },
  "source.provider.health.status.aud600008": {
    defaultMessage: "Status",
    description: "AUD-60: Customer health status label.",
  },
  "source.provider.health.activeCertificates.aud600009": {
    defaultMessage: "Active certificates",
    description: "AUD-60: Tenant-confined active-certificate count label.",
  },
  "source.provider.health.unavailable.aud600010": {
    defaultMessage: "Health unavailable",
    description: "AUD-60: Explicit customer health read failure.",
  },
  "providerWork.consoleHeading": {
    defaultMessage: "Work in a customer",
    description: "A provider's limited work in a customer's workspace.",
  },
  "providerWork.consoleWhat": {
    defaultMessage: "You sign in to the customer's console under your own name. The customer must allow the role first, and sees everything you do.",
    description: "A provider's limited work in a customer's workspace.",
  },
  "providerWork.customer": {
    defaultMessage: "Customer",
    description: "A provider's limited work in a customer's workspace.",
  },
  "providerWork.choose": {
    defaultMessage: "Choose a customer",
    description: "A provider's limited work in a customer's workspace.",
  },
  "providerWork.role": {
    defaultMessage: "Role",
    description: "A provider's limited work in a customer's workspace.",
  },
  "providerWork.reason": {
    defaultMessage: "Reason (the customer reads it)",
    description: "A provider's limited work in a customer's workspace.",
  },
  "providerWork.minutes": {
    defaultMessage: "Minutes",
    description: "A provider's limited work in a customer's workspace.",
  },
  "providerWork.start": {
    defaultMessage: "Choose a customer to work in",
    description: "Opens the form for a work session.",
  },
  "providerWork.open": {
    defaultMessage: "Open the workspace",
    description: "A provider's limited work in a customer's workspace.",
  },
  "providerDirectory.before": {
    defaultMessage:
      "Before you connect your directory: operators who hold grants and have no account there: {count}. Give each an externalId equal to the subject below and a provider role, or they cannot sign in once it is connected.",
    description: "Operators who hold grants without a directory account.",
  },
  "providerDirectory.locked": {
    defaultMessage:
      "Operators who hold grants and have no active directory account with a role, so cannot sign in: {count}. Add them in your identity provider with the subject below as externalId.",
    description: "Operators who hold grants without a directory account.",
  },
  "providerLeaver.heading": {
    defaultMessage: "An operator left",
    description: "Ending the access of an operator who left.",
  },
  "providerLeaver.what": {
    defaultMessage:
      "Stops their sign-in and open sessions, takes away their grants and work sessions, and revokes the tokens of your host that act as them, in every customer.",
    description: "Ending the access of an operator who left.",
  },
  "providerLeaver.operator": {
    defaultMessage: "Operator (identity provider subject or directory ID)",
    description: "Ending the access of an operator who left.",
  },
  "providerLeaver.reason": {
    defaultMessage: "Reason",
    description: "Ending the access of an operator who left.",
  },
  "providerLeaver.action": {
    defaultMessage: "End all access",
    description: "Ending the access of an operator who left.",
  },
  "providerLeaver.confirm": {
    defaultMessage: "Confirm: end all access of this person",
    description: "Ending the access of an operator who left.",
  },
  "providerLeaver.row": {
    defaultMessage: "{customer}: grants removed: {grants}; work sessions ended: {sessions}; tokens revoked: {revoked}.",
    description: "Ending the access of an operator who left.",
  },
  "providerLeaver.kept": {
    defaultMessage: "Still working tokens of your host: {tokens}.",
    description: "Ending the access of an operator who left.",
  },
  "provider.overview.col.revocationLists": {
    defaultMessage: "Revocation lists failed",
    description: "A column of the provider overview.",
  },
  "providerWork.receipt": {
    defaultMessage: "Download erasure receipt",
    description: "The signed record of an offboarding.",
  },
  "provider.login.expired": {
    defaultMessage: "That sign-in took too long or was already used. Sign in again.",
    description: "Why a Provider sign-in was refused.",
  },
  "provider.login.notAllowed": {
    defaultMessage:
      "Your identity provider signed you in, but you have no access as a provider operator. Ask a provider administrator to check that you are in a provider group and, if your directory is connected, that your account is active there with a provider role.",
    description: "Why a Provider sign-in was refused.",
  },
  "source.data.residency.4ab08acdfa": {
    defaultMessage: "Data residency",
    description: "DA-14 sweep: migrated hardcoded copy from src/pages/Platform.tsx.",
  },
  "source.hosted.id.16f3dc88ea": {
    defaultMessage: "Hosted ID",
    description: "DA-14 sweep: migrated hardcoded copy from src/pages/Platform.tsx.",
  },
  "source.hosted.name.af1e0d31be": {
    defaultMessage: "Hosted name",
    description: "DA-14 sweep: migrated hardcoded copy from src/pages/Platform.tsx.",
  },
  "provider.emergency.tenantApprovals": {
    defaultMessage:
      "{count, plural, =0 {Customer consent required: none recorded yet} one {Customer consent: # approval recorded} other {Customer consent: # approvals recorded}}",
    description: "A95: the customer's consent standing in the Provider queue.",
  },
  "provider.emergency.tenantDenied": {
    defaultMessage: "Denied by the customer",
    description: "A95: the customer denied the grant.",
  },
  "source.provision.tenant.e6e411f04c": {
    defaultMessage: "Provision tenant",
    description: "DA-14 sweep: migrated hardcoded copy from src/pages/Platform.tsx.",
  },
  "source.region.d3a008ef13": {
    defaultMessage: "Region",
    description: "DA-14 sweep: migrated hardcoded copy from src/pages/Platform.tsx.",
  },
  "source.slo.tier.9d31a12006": {
    defaultMessage: "SLO tier",
    description: "DA-14 sweep: migrated hardcoded copy from src/pages/Platform.tsx.",
  },
  "source.support.tier.2dfba0f890": {
    defaultMessage: "Support tier",
    description: "DA-14 sweep: migrated hardcoded copy from src/pages/Platform.tsx.",
  },
  "takeOn.title": {
    defaultMessage: "Take on a customer",
    description: "Provider page to take on a customer.",
  },
  "takeOn.what": {
    defaultMessage: "Work through the five steps for a new customer, or see what a customer you already have is missing.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.start": {
    defaultMessage: "Take on a customer",
    description: "Provider page to take on a customer.",
  },
  "takeOn.failed": {
    defaultMessage: "That did not work. Try again.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.done": {
    defaultMessage: "Done",
    description: "Provider page to take on a customer.",
  },
  "takeOn.missing": {
    defaultMessage: "Missing",
    description: "Provider page to take on a customer.",
  },
  "takeOn.step.name": {
    defaultMessage: "1. Customer",
    description: "Provider page to take on a customer.",
  },
  "takeOn.step.names": {
    defaultMessage: "2. Permitted domain names",
    description: "Provider page to take on a customer.",
  },
  "takeOn.step.signIn": {
    defaultMessage: "3. Sign-in",
    description: "Provider page to take on a customer.",
  },
  "takeOn.step.staff": {
    defaultMessage: "4. Who on your staff may see it",
    description: "Provider page to take on a customer.",
  },
  "takeOn.step.link": {
    defaultMessage: "5. First administrator",
    description: "Provider page to take on a customer.",
  },
  "takeOn.customer": {
    defaultMessage: "Customer",
    description: "Provider page to take on a customer.",
  },
  "takeOn.newCustomer": {
    defaultMessage: "New customer",
    description: "Provider page to take on a customer.",
  },
  "takeOn.name": {
    defaultMessage: "Name",
    description: "Provider page to take on a customer.",
  },
  "takeOn.shortName": {
    defaultMessage: "Short name",
    description: "Provider page to take on a customer.",
  },
  "takeOn.create": {
    defaultMessage: "Add the customer",
    description: "Provider page to take on a customer.",
  },
  "takeOn.fixedName": {
    defaultMessage: "{name} is set in the settings file.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.proven": {
    defaultMessage: "Proven.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.notProven": {
    defaultMessage: "Not proven.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.since": {
    defaultMessage: "Since {date}.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.because": {
    defaultMessage: "Permitted without proof: {reason}",
    description: "Provider page to take on a customer.",
  },
  "takeOn.publish": {
    defaultMessage: "To prove it, publish a TXT record {record} with the value {value}",
    description: "Provider page to take on a customer.",
  },
  "takeOn.check": {
    defaultMessage: "Check now",
    description: "Provider page to take on a customer.",
  },
  "takeOn.domain": {
    defaultMessage: "Domain name",
    description: "Provider page to take on a customer.",
  },
  "takeOn.reason": {
    defaultMessage: "Reason to permit it without proof (optional)",
    description: "Provider page to take on a customer.",
  },
  "takeOn.permit": {
    defaultMessage: "Permit the name",
    description: "Provider page to take on a customer.",
  },
  "takeOn.fixedSignIn": {
    defaultMessage: "The settings file already leads some people to this customer. Change those lines in the settings file.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.signInOn": {
    defaultMessage: "Sign-in is on. Nobody has used it yet. The customer signs in at {address}",
    description: "Provider page to take on a customer.",
  },
  "takeOn.signInUsed": {
    defaultMessage: "Sign-in is on and has been used. The customer signs in at {address}",
    description: "Provider page to take on a customer.",
  },
  "takeOn.draftUntested": {
    defaultMessage: "A draft is saved. Sign in once through this test address as a member of the administrator group, then refresh: {address}",
    description: "Provider page to take on a customer.",
  },
  "takeOn.draftTested": {
    defaultMessage: "The draft passed its test. You can switch it on. The test address was {address}",
    description: "Provider page to take on a customer.",
  },
  "takeOn.kind": {
    defaultMessage: "Identity provider",
    description: "Provider page to take on a customer.",
  },
  "takeOn.kindOwn": {
    defaultMessage: "The customer's own",
    description: "Provider page to take on a customer.",
  },
  "takeOn.kindGroup": {
    defaultMessage: "A group of your shared one",
    description: "Provider page to take on a customer.",
  },
  "takeOn.adminGroup": {
    defaultMessage: "Group that becomes administrator",
    description: "Provider page to take on a customer.",
  },
  "takeOn.issuer": {
    defaultMessage: "Issuer address",
    description: "Provider page to take on a customer.",
  },
  "takeOn.clientID": {
    defaultMessage: "Client ID",
    description: "Provider page to take on a customer.",
  },
  "takeOn.secretRef": {
    defaultMessage: "Client secret reference (optional)",
    description: "Provider page to take on a customer.",
  },
  "takeOn.saveDraft": {
    defaultMessage: "Save draft",
    description: "Provider page to take on a customer.",
  },
  "takeOn.refresh": {
    defaultMessage: "Refresh",
    description: "Provider page to take on a customer.",
  },
  "takeOn.switchOn": {
    defaultMessage: "Switch on",
    description: "Provider page to take on a customer.",
  },
  "takeOn.switchOff": {
    defaultMessage: "Switch off",
    description: "Provider page to take on a customer.",
  },
  "takeOn.staffByAdministrator": {
    defaultMessage: "A provider administrator decides which of your staff may see this customer.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.nobody": {
    defaultMessage: "Nobody on your staff may see this customer yet.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.person": {
    defaultMessage: "Person",
    description: "Provider page to take on a customer.",
  },
  "takeOn.choose": {
    defaultMessage: "Choose a person",
    description: "Provider page to take on a customer.",
  },
  "takeOn.allow": {
    defaultMessage: "Let this person see and set up the customer",
    description: "Provider page to take on a customer.",
  },
  "takeOn.hasAdministrator": {
    defaultMessage: "The customer has its administrator. They invite further people themselves.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.username": {
    defaultMessage: "User name for the administrator",
    description: "Provider page to take on a customer.",
  },
  "takeOn.makeLink": {
    defaultMessage: "Make the one-time link",
    description: "Provider page to take on a customer.",
  },
  "takeOn.link": {
    defaultMessage: "One-time link",
    description: "Provider page to take on a customer.",
  },
  "takeOn.linkOnce": {
    defaultMessage: "Give this link to {name} now. It is shown once, works once and ends on {date}.",
    description: "Provider page to take on a customer.",
  },
  "takeOn.withdraw": {
    defaultMessage: "Withdraw the unused link",
    description: "Provider page to take on a customer.",
  },
  "admin.access.recordingSearch.heading": {
    defaultMessage: "Search session recordings",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.description": {
    defaultMessage:
      "Find a command, statement or text across every recorded session: SSH commands and output, SQL statements and results, remote desktop indexes. Results are masked, typed input is never searched, and every search is recorded.",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.form": {
    defaultMessage: "Search recordings",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.query": {
    defaultMessage: "Text to find (at least 3 characters)",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.target": {
    defaultMessage: "Target ID (optional)",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.search": {
    defaultMessage: "Search",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.searching": {
    defaultMessage: "Searching recordings",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.failed": {
    defaultMessage: "The recordings could not be searched",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.summary": {
    defaultMessage: "{matches, plural, one {# match} other {# matches}} in {sessions, plural, one {# recording} other {# recordings}} searched.",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.summaryTruncated": {
    defaultMessage:
      "{matches, plural, one {# match} other {# matches}} in {sessions, plural, one {# recording} other {# recordings}} searched; a limit stopped the search early — narrow it to see more.",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.none": {
    defaultMessage: "Nothing in the recordings matches.",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.results": {
    defaultMessage: "Matching recorded lines",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.session": {
    defaultMessage: "Session",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.where": {
    defaultMessage: "Target and person",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.what": {
    defaultMessage: "Found in",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.line": {
    defaultMessage: "Line (masked)",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.open": {
    defaultMessage: "{started}, at {at}",
    description: "Recording search (A275): a link to the session; its start and the line's offset.",
  },
  "admin.access.recordingSearch.sourceCommand": {
    defaultMessage: "SSH command",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.sourceSQL": {
    defaultMessage: "SQL statement",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.sourceResult": {
    defaultMessage: "SQL result",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.sourceOutput": {
    defaultMessage: "Terminal output",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.sourceIndex": {
    defaultMessage: "Desktop index",
    description: "Recording search (A275).",
  },
  "admin.access.recordingSearch.sourceRequest": {
    defaultMessage: "Recorded request",
    description: "Recording search (A275).",
  },
  "caHierarchy.custody.title": {
    defaultMessage: "Managed key custody",
    description: "Heading for the managed-key custody workspace.",
  },
  "caHierarchy.custody.description": {
    defaultMessage: "Create and manage provider-held keys.",
    description: "Plain-language explanation of the managed-key custody journey and its private-key boundary.",
  },
  "caHierarchy.custody.loading": {
    defaultMessage: "Checking custody...",
    description: "Managed-key custody loading state.",
  },
  "caHierarchy.custody.unavailable": {
    defaultMessage: "Key custody is unavailable",
    description: "Heading when the custody plan cannot be read.",
  },
  "caHierarchy.custody.loadFailed": {
    defaultMessage: "Could not load custody setup",
    description: "Fallback error when the custody plan request fails.",
  },
  "caHierarchy.custody.steps.configure.label": {
    defaultMessage: "Choose custody",
    description: "First managed-key journey step.",
  },
  "caHierarchy.custody.steps.configure.description": {
    defaultMessage: "Choose provider and algorithm.",
    description: "Description of the managed-key custody selection step.",
  },
  "caHierarchy.custody.steps.preview.label": {
    defaultMessage: "Review the plan",
    description: "Second managed-key journey step.",
  },
  "caHierarchy.custody.steps.preview.description": {
    defaultMessage: "Check before creating a key.",
    description: "Description of the effect-free managed-key preview step.",
  },
  "caHierarchy.custody.steps.generate.label": {
    defaultMessage: "Generate and manage",
    description: "Third managed-key journey step.",
  },
  "caHierarchy.custody.steps.generate.description": {
    defaultMessage: "Create the reviewed key.",
    description: "Description of the managed-key execution step.",
  },
  "caHierarchy.custody.progress": {
    defaultMessage: "Managed key custody progress",
    description: "Accessible label for managed-key journey progress.",
  },
  "caHierarchy.custody.roleNeeded": {
    defaultMessage: "Your role can see keys but not make them. Ask a tenant administrator for the Operator role.",
    description: "Why the key generation steps are closed to this role.",
  },
  "caHierarchy.custody.review": {
    defaultMessage: "Review generation plan",
    description: "Action that requests an effect-free managed-key preview.",
  },
  "caHierarchy.custody.continue": {
    defaultMessage: "Continue to generation",
    description: "Action that advances from a safe preview to generation.",
  },
  "caHierarchy.custody.chooseTitle": {
    defaultMessage: "Choose key custody",
    description: "Heading above custody provider and algorithm selection.",
  },
  "caHierarchy.custody.chooseDescription": {
    defaultMessage: "Provider holds private bytes; trstctl holds the handle.",
    description: "Explanation of custody provider selection and non-extractability.",
  },
  "caHierarchy.custody.provider": {
    defaultMessage: "Custody provider",
    description: "Label for the managed-key custody provider selection.",
  },
  "caHierarchy.custody.providerHelp": {
    defaultMessage: "Use this server's provider.",
    description: "Help below custody provider selection.",
  },
  "caHierarchy.custody.algorithm": {
    defaultMessage: "Key algorithm",
    description: "Label for managed-key algorithm selection.",
  },
  "caHierarchy.custody.algorithmHelp": {
    defaultMessage: "Match policy and clients.",
    description: "Help below managed-key algorithm selection.",
  },
  "caHierarchy.custody.configured": {
    defaultMessage: "Configured now: {provider}",
    description: "Heading naming the provider configured in the running server.",
  },
  "caHierarchy.custody.configuredMany": {
    defaultMessage: "Running now: {providers}",
    description: "A199: heading naming every provider the running server holds at once.",
  },
  "caHierarchy.custody.tenantPinned": {
    defaultMessage: "This tenant's managed keys are pinned to {provider}.",
    description: "A199: the caller's tenant may generate keys only under this provider.",
  },
  "caHierarchy.custody.notConfigured": {
    defaultMessage: "No provider is configured yet",
    description: "Heading when managed-key custody is disabled.",
  },
  "caHierarchy.custody.startupOnly": {
    defaultMessage: "Set host file refs; restart control plane and signer.",
    description: "Security guidance for custody configuration changes.",
  },
  "caHierarchy.custody.signerAttached": {
    defaultMessage: "Managed-key lifecycle is attached.",
    description: "Positive signer attachment status.",
  },
  "caHierarchy.custody.signerNotAttached": {
    defaultMessage: "Managed-key lifecycle is not attached.",
    description: "Negative signer attachment status.",
  },
  "caHierarchy.custody.requirements": {
    defaultMessage: "Provider requirements",
    description: "Fallback heading for custody provider requirements.",
  },
  "caHierarchy.custody.required": {
    defaultMessage: "Required",
    description: "Badge for a required custody setting.",
  },
  "caHierarchy.custody.optional": {
    defaultMessage: "Optional",
    description: "Badge for an optional custody setting.",
  },
  "caHierarchy.custody.fileReference": {
    defaultMessage: "Secret file ref",
    description: "Badge for a signer-only file reference that locates a secret.",
  },
  "caHierarchy.custody.noRequirements": {
    defaultMessage: "No extra settings.",
    description: "Empty state for a provider without settings.",
  },
  "caHierarchy.custody.setupNeeded": {
    defaultMessage: "Setup required",
    description: "Heading above custody configuration blockers.",
  },
  "caHierarchy.custody.previewLoading": {
    defaultMessage: "Checking without changes.",
    description: "Managed-key preview loading state.",
  },
  "caHierarchy.custody.previewFailed": {
    defaultMessage: "Plan review failed",
    description: "Fallback and heading for a managed-key preview error.",
  },
  "caHierarchy.custody.nothingChanged": {
    defaultMessage: "Nothing changed yet",
    description: "Heading confirming that a managed-key preview has no effects.",
  },
  "caHierarchy.custody.previewCounts": {
    defaultMessage: "{writes} preview writes · {calls} outside calls",
    description: "Counts proving the preview did not write state or call an external system.",
  },
  "caHierarchy.custody.privateKey": {
    defaultMessage: "Private key stays in",
    description: "Label for the provider custody boundary.",
  },
  "caHierarchy.custody.extractable": {
    defaultMessage: "Extractable",
    description: "Label showing whether private-key bytes can leave custody.",
  },
  "caHierarchy.custody.permission": {
    defaultMessage: "Permission needed",
    description: "Label for the generation permission.",
  },
  "caHierarchy.custody.approval": {
    defaultMessage: "Extra approval required",
    description: "Label for managed-key generation approval policy.",
  },
  "caHierarchy.custody.blocked": {
    defaultMessage: "Generation stays locked",
    description: "Heading above blockers returned by the managed-key preview.",
  },
  "caHierarchy.custody.executionWrites": {
    defaultMessage: "Records to write",
    description: "Heading above state writes expected during managed-key generation.",
  },
  "caHierarchy.custody.outsideEffects": {
    defaultMessage: "Outside calls",
    description: "Heading above external effects expected during managed-key generation.",
  },
  "caHierarchy.custody.proof": {
    defaultMessage: "How to prove it worked",
    description: "Heading above managed-key verification evidence.",
  },
  "caHierarchy.custody.reviewedReady": {
    defaultMessage: "Plan reviewed",
    description: "Heading before managed-key execution.",
  },
  "caHierarchy.custody.reviewedReadyDetail": {
    defaultMessage: "Create {algorithm} in {provider}; private bytes stay there.",
    description: "Final summary of the reviewed managed-key plan.",
  },
  "caHierarchy.custody.generating": {
    defaultMessage: "Generating key...",
    description: "Busy label while managed-key generation runs.",
  },
  "caHierarchy.custody.generate": {
    defaultMessage: "Generate managed key",
    description: "Action that executes the reviewed managed-key plan.",
  },
  "caHierarchy.custody.generateFailed": {
    defaultMessage: "Could not create managed key",
    description: "Fallback error for managed-key generation.",
  },
  "caHierarchy.custody.actionFailed": {
    defaultMessage: "Could not {action} the managed key",
    description: "Fallback error for a managed-key lifecycle action.",
  },
  "caHierarchy.custody.actionFailedTitle": {
    defaultMessage: "Managed key action failed",
    description: "Heading for a managed-key lifecycle action error.",
  },
  "caHierarchy.custody.operation.queued": {
    defaultMessage: "Accepted. Checking provider.",
    description: "A provider operation remains queued after its request returns.",
  },
  "caHierarchy.custody.operation.completed": {
    defaultMessage: "Action recorded. Key refreshed.",
    description: "A provider operation completed and inventory will refresh.",
  },
  "caHierarchy.custody.operation.failed": {
    defaultMessage: "Provider failed. Check audit, restore, retry.",
    description: "A provider operation exhausted its retries.",
  },
  "caHierarchy.custody.approvalPendingTitle": {
    defaultMessage: "Approval needed",
    description: "Heading for an exact pending managed-key dual-control request.",
  },
  "caHierarchy.custody.approvalPendingDetail": {
    defaultMessage: "A different custodian must approve.",
    description: "Explain the managed-key dual-control boundary.",
  },
  "caHierarchy.custody.approvalRequestID": {
    defaultMessage: "Approval request ID",
    description: "Accessible label for the exact pending managed-key request ID.",
  },
  "caHierarchy.custody.approvalPendingNext": {
    defaultMessage: "After approval, retry here. Key unchanged.",
    description: "Next step and exact browser request retention after a protected managed-key action opens approval.",
  },
  "caHierarchy.custody.intent.unavailable": {
    defaultMessage: "Sign in and enable site storage; ask an admin about pending approval.",
    description: "Fail closed when the browser cannot safely retain the exact managed-key action request through approval.",
  },
  "caHierarchy.custody.openApprovalRequests": {
    defaultMessage: "Open approval requests",
    description: "Link from key custody to the separate approval queue.",
  },
  "caHierarchy.custody.noKey": {
    defaultMessage: "No managed key yet",
    description: "Empty-state heading before reviewed key generation.",
  },
  "caHierarchy.custody.noKeyDetail": {
    defaultMessage: "Create a key to inspect it.",
    description: "Empty-state guidance before managed-key generation.",
  },
  "caHierarchy.custody.managedKey": {
    defaultMessage: "Managed key",
    description: "Heading for generated managed-key metadata.",
  },
  "caHierarchy.custody.inventoryTitle": {
    defaultMessage: "Managed keys",
    description: "Heading for durable managed-key inventory.",
  },
  "caHierarchy.custody.inventoryDetail": {
    defaultMessage: "Records survive restart. Prove custody before use.",
    description: "Distinguishes the durable managed-key record from the provider's actual retained key.",
  },
  "caHierarchy.custody.inventoryEmpty": {
    defaultMessage: "No managed keys yet",
    description: "Empty durable managed-key inventory.",
  },
  "caHierarchy.custody.inventoryLoading": {
    defaultMessage: "Loading keys...",
    description: "Busy state for managed-key inventory.",
  },
  "caHierarchy.custody.inventoryLoadFailed": {
    defaultMessage: "Could not load keys",
    description: "Error reading the managed-key inventory or one key.",
  },
  "caHierarchy.custody.inspectKey": {
    defaultMessage: "Inspect key",
    description: "Select a durable managed key to inspect and manage.",
  },
  "caHierarchy.custody.verifyButton": {
    defaultMessage: "Verify key",
    description: "Queue a fresh signer-isolated signature proof for the selected provider key.",
  },
  "caHierarchy.custody.custodyStatus": {
    defaultMessage: "Last custody proof",
    description: "Historical status of the last provider challenge signature.",
  },
  "caHierarchy.custody.providerCreated": {
    defaultMessage: "Created at the provider {at}",
    description: "A168-L3: when the cloud KMS itself created the managed key, as the provider reported it.",
  },
  "caHierarchy.custody.providerDeletion": {
    defaultMessage: "Provider deletes it {at}",
    description: "A168-L3: when the cloud KMS will destroy the key's material, once deletion is scheduled.",
  },
  "caHierarchy.custody.status.not_checked": {
    defaultMessage: "Not checked",
    description: "No provider proof has been recorded.",
  },
  "caHierarchy.custody.status.pending": {
    defaultMessage: "Checking provider",
    description: "The signer proof is queued or running.",
  },
  "caHierarchy.custody.status.verified": {
    defaultMessage: "Verified then",
    description: "The provider signed a challenge at the displayed time; it may have changed since.",
  },
  "caHierarchy.custody.status.unavailable": {
    defaultMessage: "Could not verify",
    description: "The last challenge could not prove provider custody.",
  },
  "caHierarchy.custody.loadMore": {
    defaultMessage: "Load more keys",
    description: "Read the next page of durable managed keys.",
  },
  "caHierarchy.custody.providerUnavailable": {
    defaultMessage: "Restore provider to change key.",
    description: "Prevents lifecycle actions on a key whose provider is not currently attached.",
  },
  "caHierarchy.custody.keyID": {
    defaultMessage: "key ID",
    description: "Accessible copy label for a managed-key identifier.",
  },
  "caHierarchy.custody.actions.rotate.button": {
    defaultMessage: "Rotate",
    description: "Managed-key rotate action.",
  },
  "caHierarchy.custody.actions.rotate.label": {
    defaultMessage: "Rotate key {keyId}",
    description: "Accessible label for managed-key rotation.",
  },
  "caHierarchy.custody.actions.revoke.button": {
    defaultMessage: "Revoke",
    description: "Managed-key revoke action.",
  },
  "caHierarchy.custody.actions.revoke.label": {
    defaultMessage: "Revoke key {keyId}",
    description: "Accessible label for managed-key revocation.",
  },
  "caHierarchy.custody.actions.zeroize.button": {
    defaultMessage: "Request deletion",
    description: "Cloud deletion may remain pending after provider acceptance.",
  },
  "caHierarchy.custody.version": {
    defaultMessage: "Version",
    description: "Managed-key version label.",
  },
  "caHierarchy.custody.versionValue": {
    defaultMessage: "Version {version}",
    description: "Managed-key version value.",
  },
  "caHierarchy.custody.state": {
    defaultMessage: "Lifecycle state",
    description: "Historical managed-key lifecycle state, separate from provider custody proof.",
  },
  "caHierarchy.custody.deletionPending": {
    defaultMessage: "Deletion pending",
    description: "Cloud managed-key deletion accepted but material may remain.",
  },
  "caHierarchy.custody.deletionPendingDetail": {
    defaultMessage: "Signing blocked. Provider may retain this key; check its deletion deadline.",
    description: "Cloud deletion is pending, not proven destruction.",
  },
  "audit.anchoring.heading": {
    defaultMessage: "Continuous anchoring",
    description: "Heading for the scheduled RFC 3161 timestamps over the tenant's full audit chain.",
  },
  "audit.anchoring.description": {
    defaultMessage:
      "Whenever this tenant's audit log grows, its full chain is timestamped on a fixed cadence and the timestamp is added to the log itself, so a record withheld and slipped in later, or one rewritten after it was anchored, shows up when an export is verified offline.",
    description: "Explains what continuous audit anchoring proves.",
  },
  "audit.anchoring.descriptionUnlicensed": {
    defaultMessage:
      "This edition does not timestamp the audit log. A signed export still proves its own records and chain when you verify it offline, but no outside timestamp backs it.",
    description: "States that continuous audit anchoring does not run in this edition.",
  },
  "audit.anchoring.state.anchoring": {
    defaultMessage: "Anchoring",
    description: "Continuous anchoring is running.",
  },
  "audit.anchoring.state.failing": {
    defaultMessage: "Failing",
    description: "The last continuous anchoring pass failed.",
  },
  "audit.anchoring.state.off": {
    defaultMessage: "Off",
    description: "Continuous anchoring is configured off.",
  },
  "audit.anchoring.state.unlicensed": {
    defaultMessage: "Not in this edition",
    description: "Continuous anchoring needs Enterprise audit compliance.",
  },
  "audit.anchoring.cadence": {
    defaultMessage: "Every {cadence}",
    description: "The anchoring cadence, such as every 60 minutes.",
  },
  "audit.anchoring.minutes": {
    defaultMessage: "{count} min",
    description: "A cadence in minutes.",
  },
  "audit.anchoring.count": {
    defaultMessage: "{count} anchors",
    description: "How many anchors the tenant has.",
  },
  "audit.anchoring.last": {
    defaultMessage: "Last anchored {time}",
    description: "When the tenant's chain was last anchored.",
  },
  "audit.anchoring.none": {
    defaultMessage: "No anchors yet.",
    description: "The tenant has no anchors.",
  },
  "audit.anchoring.through": {
    defaultMessage: "Through record",
    description: "Column: the tenant-local record the anchored head covers.",
  },
  "audit.anchoring.anchoredAt": {
    defaultMessage: "Timestamped",
    description: "Column: when the timestamp authority signed the anchor.",
  },
  "audit.anchoring.head": {
    defaultMessage: "Chain head",
    description: "Column: the anchored chain head.",
  },
  "audit.anchoring.verify": {
    defaultMessage: "Verify offline",
    description: "Label for the offline verification instructions.",
  },
  "audit.anchoring.error": {
    defaultMessage: "Could not load continuous anchoring.",
    description: "Error loading the anchoring status.",
  },
  "caHierarchy.custody.compromised": {
    defaultMessage: "Recorded as stolen or exposed: a certificate for this key was revoked. Make a new key and stop using this one.",
    description: "Managed key: its certificate was revoked for key compromise.",
  },
  "policy.reporting.reportType": {
    defaultMessage: "Report type",
    description: "Label for compliance report type.",
  },
  "policy.reporting.cadenceDays": {
    defaultMessage: "Cadence days",
    description: "Label for compliance report schedule interval in days.",
  },
  "policy.reporting.recipientRef": {
    defaultMessage: "Archive label (optional)",
    description: "Operator correlation label only; it does not route a signed report.",
  },
  "policy.reporting.dispatchChannels": {
    defaultMessage: "Announce on notification channels (optional)",
    description: "Schedule form field: comma-separated notification channel IDs that receive a notice after each completed run.",
  },
  "policy.reporting.dispatchChannelsPlaceholder": {
    defaultMessage: "webhook, email",
    description: "Example notification channel IDs shown in the empty channels field.",
  },
  "policy.reporting.availableChannels": {
    defaultMessage: "Available delivery channels",
    description: "Tenant channels enabled to receive signed report notifications.",
  },
  "policy.reporting.noReadyChannels": {
    defaultMessage: "No delivery channels are enabled. Review the schedule to check the report signer and archive.",
    description: "Report routing guidance when a tenant has no enabled channels.",
  },
  "policy.reporting.configureChannels": {
    defaultMessage: "Configure delivery channels",
    description: "Open the alert center in a separate tab while keeping the report draft.",
  },
  "policy.reporting.ticketInstanceURLPlaceholder": {
    defaultMessage: "https://example.service-now.com",
    description: "Example ServiceNow instance URL shown in the empty field.",
  },
  "policy.reporting.dispatchChannelsHint": {
    defaultMessage: "Each notice names the run, its SHA-256 and where to download it; the report itself stays in the archive.",
    description: "Hint under the channels field explaining what a report notice carries.",
  },
  "policy.reporting.ticketEnabled": {
    defaultMessage: "Open a ServiceNow ticket for each completed run",
    description: "Schedule form checkbox that adds a ServiceNow ticket to the run's announcements.",
  },
  "policy.reporting.ticketInstanceURL": {
    defaultMessage: "ServiceNow instance URL",
    description: "Schedule form field: the operator-approved ServiceNow instance.",
  },
  "policy.reporting.ticketTokenRef": {
    defaultMessage: "ServiceNow token reference",
    description: "Schedule form field: the operator-approved credential reference, never a token value.",
  },
  "policy.reporting.ticketTable": {
    defaultMessage: "ServiceNow table",
    description: "Schedule form field: the ServiceNow table the ticket is opened in.",
  },
  "policy.reporting.afterEachRun": {
    defaultMessage: "After each completed run",
    description: "Schedule review heading for the announcements each completed run makes.",
  },
  "policy.reporting.scheduling": {
    defaultMessage: "Scheduling...",
    description: "Busy label while creating a compliance report schedule.",
  },
  "policy.reporting.createSchedule": {
    defaultMessage: "Create schedule",
    description: "Button label for creating a compliance report schedule.",
  },
  "policy.reporting.review": {
    defaultMessage: "Review exact schedule",
    description: "Ask the server to validate and fingerprint the unsaved report schedule without effects.",
  },
  "policy.reporting.reviewing": {
    defaultMessage: "Reviewing exact schedule…",
    description: "Effect-free report schedule review pending state.",
  },
  "policy.reporting.reviewHeading": {
    defaultMessage: "Exact schedule review",
    description: "Heading for the server-owned report schedule preview.",
  },
  "policy.reporting.blockers": {
    defaultMessage: "Fix before saving",
    description: "Server-owned prerequisites for a signed schedule.",
  },
  "policy.reporting.warnings": {
    defaultMessage: "Review notes",
    description: "Server-owned scheduled report caveats.",
  },
  "policy.reporting.executeWrites": {
    defaultMessage: "What save writes",
    description: "Durable writes performed by report schedule creation.",
  },
  "policy.reporting.intervalError": {
    defaultMessage: "Cadence must be a whole number from 1 through 366 days.",
    description: "Bounded report cadence validation error.",
  },
  "policy.reporting.reviewRequired": {
    defaultMessage: "Review this exact schedule before saving it.",
    description: "Save guard shown when an exact server review is missing or stale.",
  },
  "policy.reporting.runNow.action": {
    defaultMessage: "Run now",
    description: "Button that makes a schedule due now.",
  },
  "policy.reporting.runNow.open": {
    defaultMessage: "Run {name} now",
    description: "Accessible name of the row Run now button.",
  },
  "policy.reporting.runNow.title": {
    defaultMessage: "Run {name} now?",
    description: "Title of the run now confirmation.",
  },
  "policy.reporting.runNow.body": {
    defaultMessage:
      "This makes the schedule due now instead of {due}. The report worker makes the signed run on its next pass, so the run can take a short while to appear under Runs.",
    description: "Run now confirmation text.",
  },
  "policy.reporting.runNow.dispatch": {
    defaultMessage: "The completed run is announced on the schedule's channels like any other run.",
    description: "Shown when the schedule announces runs.",
  },
  "policy.reporting.runNow.once": {
    defaultMessage: "Select Run now once. A repeated request does not make a second run.",
    description: "Explains idempotent run now.",
  },
  "policy.reporting.runNow.confirm": {
    defaultMessage: "Run now",
    description: "Confirm button.",
  },
  "policy.reporting.runNow.cancel": {
    defaultMessage: "Cancel",
    description: "Cancel button.",
  },
  "policy.reporting.runNow.failed": {
    defaultMessage: "The run could not be requested",
    description: "Title when run now fails.",
  },
  "policy.reporting.runNow.requested": {
    defaultMessage: "{name} is due now. Its signed run appears under Runs after the report worker's next pass.",
    description: "Confirmation after run now.",
  },
  "policy.reporting.signingKey.action": {
    defaultMessage: "Download signing key",
    description: "Button that saves the public report signing key.",
  },
  "policy.reporting.signingKey.purpose": {
    defaultMessage:
      "This public key signs every scheduled report. Pin it once, then use it to check a saved report on a machine with no access to this server.",
    description: "Says what the signing key is for.",
  },
  "policy.reporting.signingKey.failed": {
    defaultMessage: "The signing key could not be downloaded",
    description: "Title when the download fails.",
  },
  "policy.reporting.signingKey.saved": {
    defaultMessage: "Saved {name}. Compare this fingerprint with your provider over another channel.",
    description: "Confirmation after the key is saved.",
  },
  "policy.reporting.signingKey.fingerprint": {
    defaultMessage: "signing key fingerprint",
    description: "Copy label for the key fingerprint.",
  },
  "license.needed.recordingSearch": {
    defaultMessage: "Searching across session recordings needs an Enterprise license.",
    description: "Shown where the search would be, without a license.",
  },
  "license.needed.anchoring": {
    defaultMessage: "Continuous audit anchoring needs an Enterprise license.",
    description: "Shown where the anchoring series would be, without a license.",
  },
  "license.needed.reportSchedules": {
    defaultMessage: "Scheduled compliance reports need an Enterprise license.",
    description: "Shown where a report schedule would be made, without a license.",
  },
  "license.needed.managedKeys": {
    defaultMessage: "Managed keys need an Enterprise license.",
    description: "Shown where key custody would be, without a license.",
  },
  "license.lapsed.reportSchedules": {
    defaultMessage: "The Enterprise license has lapsed. Existing schedules and reports stay here; renew the license to add, resume or run a schedule.",
    description: "Why the controls for new reports are gone.",
  },
  "license.lapsed.managedKeys": {
    defaultMessage: "The Enterprise license has lapsed. Your keys stay listed and usable; renew the license to create a new key or key version.",
    description: "Why the controls for new keys are gone.",
  },
  "policy.reporting.reviewFailed": {
    defaultMessage: "The schedule could not be reviewed",
    description: "A review of a new report schedule failed.",
  },
  "policy.reporting.createFailed": {
    defaultMessage: "The schedule could not be created",
    description: "Creating a report schedule failed.",
  },
  "policy.reporting.scheduled": {
    defaultMessage: "{name} scheduled for {date}.",
    description: "A report schedule was created.",
  },
  "pamCases.frozen": {
    defaultMessage: "Sessions can change only while the case is open. A reviewer of the case decides when it opens again.",
    description: "Why adding and removing sessions is off.",
  },
  "pamCases.noHolds": {
    defaultMessage: "No recording is held by this case, so there is nothing to release.",
    description: "Why release is off.",
  },
  "accessCampaigns.recordNeeds": {
    defaultMessage: "Choose a decision for at least one item first.",
    description: "Why Record is off.",
  },
  "caHierarchy.custody.notActive": {
    defaultMessage: "Only an active key can be verified, rotated or revoked. A revoked key can still be erased.",
    description: "Why key actions are off.",
  },
} as const;
