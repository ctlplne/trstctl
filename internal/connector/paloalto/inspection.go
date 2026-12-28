// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/pluginhost"
)

// SSL Inbound Inspection: the firewall holds the certificate and key of a server
// and decrypts the sessions to it. A renewal puts the new certificate beside the
// old one in one decryption rule, so that both of the server's certificates are
// inspected while the server changes, and takes the old one away afterwards.
//
// Only the certificates of the approved rule change. A rule that somebody else
// changed, another administrator's lock, and changes of the same account that
// trstctl did not make are refused, because a commit would take them along or a
// write would undo them.

const (
	managerFirewall = "firewall"
	managerPanorama = "panorama"

	maxInspectionCertificates = 12
	defaultJobWait            = 15 * time.Second
	againWorking              = 10 * time.Second
	againWaiting              = time.Minute
)

// InspectionSettings are the settings of a saved destination that keeps an
// inspection rule's certificate current.
type InspectionSettings struct {
	Endpoint  string `json:"endpoint"`
	APIKeyRef string `json:"api_key_ref"`
	// CommitAdmin is the administrator that the API key belongs to. Commits are
	// limited to its changes.
	CommitAdmin string `json:"commit_admin"`
	// PeerEndpoint is the management address of the other member of a
	// high-availability pair, and PeerAPIKeyRef its API key, when that is not
	// the same as the first one's.
	PeerEndpoint  string `json:"peer_endpoint,omitempty"`
	PeerAPIKeyRef string `json:"peer_api_key_ref,omitempty"`
	// Rule is the decryption rule whose certificates are replaced.
	Rule string `json:"inspection_rule"`
	// Vsys is the virtual system of the rule, "vsys1" unless set.
	Vsys string `json:"vsys,omitempty"`
	// CertificateLocation is where certificates are imported: "shared" (unless
	// set) or "vsys".
	CertificateLocation string `json:"certificate_location,omitempty"`
	// CertificateName starts the name of each certificate object, "trstctl"
	// unless set.
	CertificateName string `json:"certificate_name,omitempty"`
	// Manager is "firewall" (unless set), for a firewall that is managed
	// directly, or "panorama": endpoint and commit_admin are then Panorama's.
	Manager string `json:"manager,omitempty"`
	// DeviceGroup is the Panorama device group whose rulebase holds the rule
	// ("shared" for the shared one). The firewalls of the group and of the
	// groups below it get the certificate.
	DeviceGroup string `json:"device_group,omitempty"`
	// Rulebase is "pre-rulebase" (unless set) or "post-rulebase".
	Rulebase string `json:"rulebase,omitempty"`
	// Template is the template that the certificate is imported into, and
	// TemplateVsys its virtual system; without one the certificate is shared.
	Template     string `json:"template,omitempty"`
	TemplateVsys string `json:"template_vsys,omitempty"`
	// ClientSourceAddress is the address that the firewall sees for the agent
	// that connects as a client, when something translates it on the way.
	ClientSourceAddress string `json:"client_source_address,omitempty"`
}

// ParseInspectionSettings reads and checks the settings of a destination.
// Fields that trstctl reads from any destination are passed over.
func ParseInspectionSettings(config []byte) (InspectionSettings, error) {
	var s InspectionSettings
	var all map[string]any
	if json.Unmarshal(config, &all) != nil || json.Unmarshal(config, &s) != nil {
		return s, errors.New("paloalto: the destination settings are not a JSON object of the expected shape")
	}
	if set, _ := all["ssl_tls_profile"].(string); set != "" {
		return s, errors.New("paloalto: set inspection_rule or ssl_tls_profile, not both: one destination keeps one of them current")
	}
	if s.Manager == "" {
		s.Manager = managerFirewall
	}
	if s.Vsys == "" {
		s.Vsys = "vsys1"
	}
	if s.Rulebase == "" {
		s.Rulebase = "pre-rulebase"
	}
	if s.CertificateLocation == "" {
		s.CertificateLocation = "shared"
	}
	if s.CertificateName == "" {
		s.CertificateName = defaultName
	}
	switch {
	case s.Endpoint == "" || s.APIKeyRef == "":
		return s, errors.New("paloalto: an inspection destination needs endpoint and api_key_ref")
	case s.ClientSourceAddress != "" && net.ParseIP(s.ClientSourceAddress) == nil:
		return s, errors.New("paloalto: client_source_address must be an IP address")
	case s.PeerEndpoint != "" && (!managementAddress(s.PeerEndpoint) || s.PeerEndpoint == s.Endpoint):
		return s, errors.New("paloalto: peer_endpoint must be the https management address of the other member")
	case s.PeerEndpoint != "" && s.Manager == managerPanorama:
		return s, errors.New("paloalto: a Panorama destination takes no peer_endpoint: the members of a pair are in the device group")
	case !managementAddress(s.Endpoint):
		return s, errors.New("paloalto: endpoint must use https: the API key and the private key go to it")
	case !panObjectName.MatchString(s.CommitAdmin):
		return s, errors.New("paloalto: an inspection destination needs commit_admin, the administrator that the API key belongs to")
	case !ruleName.MatchString(s.Rule):
		return s, errors.New("paloalto: inspection_rule must be the name of a decryption rule: 1-63 letters, digits, spaces, '.', '_' or '-'")
	case !vsysName.MatchString(s.Vsys):
		return s, errors.New("paloalto: vsys must be a virtual system such as vsys1")
	case s.CertificateLocation != "shared" && s.CertificateLocation != "vsys":
		return s, errors.New("paloalto: certificate_location must be shared or vsys")
	case s.Manager != managerFirewall && s.Manager != managerPanorama:
		return s, errors.New("paloalto: manager must be firewall or panorama")
	case s.Manager == managerFirewall && (s.DeviceGroup != "" || s.Template != "" || s.TemplateVsys != ""):
		return s, errors.New("paloalto: device_group and template belong to a destination with manager panorama")
	case s.Manager == managerPanorama && (!ruleName.MatchString(s.DeviceGroup) || !ruleName.MatchString(s.Template)):
		return s, errors.New("paloalto: a Panorama destination needs device_group and template")
	case s.TemplateVsys != "" && !vsysName.MatchString(s.TemplateVsys):
		return s, errors.New("paloalto: template_vsys must be a virtual system such as vsys1")
	case s.Rulebase != "pre-rulebase" && s.Rulebase != "post-rulebase":
		return s, errors.New("paloalto: rulebase must be pre-rulebase or post-rulebase")
	case !inspectionObjectBase.MatchString(s.CertificateName):
		return s, errors.New("paloalto: certificate_name must be 1-50 letters, digits, '_' or '-'")
	}
	return s, nil
}

// Inspection is the destination of an ordered rollout at a firewall that looks
// into the TLS sessions of a server.
type Inspection struct {
	c *Connector
	// Peer reaches the other member of a high-availability pair.
	Peer *Connector
	// Wait is how long one call waits for a commit job before it answers that
	// the unit is working.
	Wait time.Duration
	// Resolve looks up the addresses of the name that clients connect to.
	Resolve func(ctx context.Context, host string) ([]string, error)
	// RetryPush is how long after a failed push the push is not tried again.
	RetryPush time.Duration
}

var _ orderedrollout.Destination = (*Inspection)(nil)

// NewInspection returns the destination for the firewall that c reaches.
func NewInspection(c *Connector) *Inspection {
	return &Inspection{c: c, Wait: defaultJobWait, Resolve: net.DefaultResolver.LookupHost, RetryPush: defaultRetryPush}
}

// Capabilities is the grant of the destination: the firewall, and its peer in a
// pair, and nothing else.
func (d *Inspection) Capabilities() pluginhost.Grant {
	grant := d.c.Capabilities()
	if d.Peer != nil {
		grant = grant.WithPathPrefix(pluginhost.CapNetDial, d.Peer.host)
	}
	return grant
}

// Phases lists what a firewall does. It never serves, so it has no switch.
func (*Inspection) Phases() []orderedrollout.Phase {
	return []orderedrollout.Phase{orderedrollout.PhaseCheck, orderedrollout.PhaseAdd, orderedrollout.PhaseObserve,
		orderedrollout.PhaseRemove, orderedrollout.PhaseUndo}
}

// outcome is a state of the unit other than done, with its two sentences.
type outcome struct {
	state     orderedrollout.UnitState
	why, next string
}

func (o *outcome) Error() string { return o.why }

func refused(why, next string) error {
	return &outcome{state: orderedrollout.UnitRefused, why: why, next: next}
}

func waiting(why, next string) error {
	return &outcome{state: orderedrollout.UnitWaiting, why: why, next: next}
}

func failed(why, next string) error {
	return &outcome{state: orderedrollout.UnitFailed, why: why, next: next}
}

func working(why string) error { return &outcome{state: orderedrollout.UnitWorking, why: why} }

// phaseRun is one call of one phase on one firewall.
type phaseRun struct {
	d        *Inspection
	sb       connector.Sandbox
	request  orderedrollout.Request
	settings InspectionSettings
	info     systemInfo
	active   []string
	proof    map[string]string
	// adds and removes are the certificates that this phase puts into the rule
	// and takes out of it: what a failed commit takes back.
	adds, removes []string
	// ruleAt is the xpath of the rule, holders the places of certificate objects
	// and into where a new object is imported: on a firewall or on a Panorama.
	ruleAt  string
	holders []string
	into    importTarget
	// single says that the firewalls that get the rule hold one certificate, so
	// the new one takes the old one's place.
	single bool
	// oldest is the version of the oldest firewall that gets the rule.
	oldest string
	// clockOffset is the device's clock against this machine's.
	clockOffset time.Duration
	// configSeq is the newest entry of the configuration log before the rule was
	// read, on a version that holds the rule's certificate as one value.
	configSeq uint64
}

// Run does one phase. It looks first at what is there, so that any call may be
// repeated, also after an interrupted one.
func (d *Inspection) Run(ctx context.Context, sb connector.Sandbox, request orderedrollout.Request) (orderedrollout.Answer, error) {
	settings, err := ParseInspectionSettings(request.Config)
	if err != nil {
		return orderedrollout.Answer{}, err
	}
	if !slices.Contains(d.Phases(), request.Phase) {
		return orderedrollout.Answer{}, fmt.Errorf("paloalto: a firewall has no phase %q", request.Phase)
	}
	r := &phaseRun{d: d, sb: sb, request: request, settings: settings, proof: map[string]string{"rule": settings.Rule}}
	if settings.Manager == managerPanorama {
		return r.runPanorama(ctx)
	}
	r.ruleAt = deviceEntryPath + "/vsys/entry[@name='" + settings.Vsys + "']/rulebase/decryption/rules/entry[@name='" + settings.Rule + "']"
	r.holders = firewallHolders(settings.Vsys)
	if settings.CertificateLocation == "vsys" {
		r.into.Vsys = settings.Vsys
	}
	if settings.PeerEndpoint != "" {
		return r.runPair(ctx)
	}
	unit := orderedrollout.Unit{Kind: "firewall", State: orderedrollout.UnitDone}
	r.info, err = d.c.systemInfo(ctx, sb)
	if err != nil {
		// A firewall that cannot be reached is asked again. Its serial number is
		// known only from the approval.
		if len(request.Units) != 1 {
			return orderedrollout.Answer{}, fmt.Errorf("paloalto: reach the firewall: %w", err)
		}
		unit.ID, unit.State = request.Units[0], orderedrollout.UnitWaiting
		unit.Why, unit.Next = "The firewall does not answer.", "Check that it is on and that the relay reaches its management address."
		unit.At = time.Now().UTC()
		return orderedrollout.Answer{Units: []orderedrollout.Unit{unit}, Again: againWaiting}, nil
	}
	unit.ID, unit.Name, unit.Version = r.info.serial, r.info.hostname, r.info.version
	r.single, r.oldest = !r.info.holdsSeveral(), r.info.version
	if len(request.Only) > 0 && !slices.Contains(request.Only, unit.ID) {
		return orderedrollout.Answer{}, nil
	}
	switch {
	case len(request.Units) > 0 && !slices.Contains(request.Units, unit.ID):
		err = refused("This firewall (serial "+unit.ID+") is not one that the approval names.",
			"Check the management address of the destination, then approve the rollout again.")
	default:
		if request.Phase == orderedrollout.PhaseCheck || request.Phase == orderedrollout.PhaseAdd {
			err = r.refusePairWithoutPeer(ctx)
		}
		if err == nil {
			err = r.phase(ctx)
		}
	}
	answer := orderedrollout.Answer{Again: applyOutcome(&unit, err)}
	unit.Active, unit.Proof, unit.At = r.active, r.proof, time.Now().UTC()
	answer.Units = []orderedrollout.Unit{unit}
	return answer, nil
}

// applyOutcome writes what a phase came to into the unit and says when to ask
// again.
func applyOutcome(unit *orderedrollout.Unit, err error) time.Duration {
	var state *outcome
	switch {
	case errors.As(err, &state):
		unit.State, unit.Why, unit.Next = state.state, state.why, state.next
		if state.state == orderedrollout.UnitWorking {
			return againWorking
		}
		if state.state == orderedrollout.UnitWaiting {
			return againWaiting
		}
	case err != nil:
		unit.State, unit.Why = orderedrollout.UnitFailed, "A request to the firewall did not succeed: "+err.Error()
		unit.Next = "Try again. The relay's log says more."
	}
	return 0
}

func (r *phaseRun) phase(ctx context.Context) error {
	switch r.request.Phase {
	case orderedrollout.PhaseCheck:
		return r.check(ctx)
	case orderedrollout.PhaseAdd:
		return r.add(ctx)
	case orderedrollout.PhaseObserve:
		return r.observe(ctx)
	case orderedrollout.PhaseRemove:
		return r.remove(ctx)
	}
	return r.undo(ctx)
}

// ---- the rule ----

// several reports whether the new certificate stands beside the old one in the
// rule.
func (r *phaseRun) several() bool { return !r.single }

// ruleView is a rule without its certificates, and its certificates.
type ruleView struct {
	rest         string
	certificates []string
	logSuccess   bool
}

func viewRule(rule *element) (ruleView, error) {
	inbound := rule.at("type", "ssl-inbound-inspection")
	switch {
	case inbound == nil:
		return ruleView{}, refused("The rule is not an SSL Inbound Inspection rule.", "Name the decryption rule that inspects the server.")
	case rule.value("action") != "decrypt":
		return ruleView{}, refused("The rule does not decrypt.", "Name the decryption rule that inspects the server.")
	case rule.value("disabled") == "yes":
		return ruleView{}, refused("The rule is disabled, so it inspects nothing.", "Enable the rule on the firewall, or name another one.")
	}
	view := ruleView{certificates: inbound.child("certificates").members(), logSuccess: rule.value("log-success") == "yes"}
	if single := strings.TrimSpace(inbound.Text); single != "" {
		view.certificates = []string{single}
	}
	var b strings.Builder
	writeRest(&b, rule)
	view.rest = b.String()
	return view, nil
}

// writeRest writes everything of a rule but the certificates it holds, without
// the attributes that a device adds about who changed what.
func writeRest(b *strings.Builder, e *element) {
	b.WriteString("<" + e.XMLName.Local + " " + e.name() + ">")
	if e.XMLName.Local == "ssl-inbound-inspection" {
		b.WriteString("</>")
		return
	}
	_ = xml.EscapeText(b, []byte(strings.TrimSpace(e.Text)))
	for i := range e.Nodes {
		writeRest(b, &e.Nodes[i])
	}
	b.WriteString("</>")
}

// rule reads the rule in the active and in the candidate configuration and
// refuses one that holds somebody's uncommitted change.
func (r *phaseRun) rule(ctx context.Context) (active, candidate ruleView, err error) {
	read := func(action string) (ruleView, error) {
		entry, err := r.d.c.configEntry(ctx, r.sb, action, r.ruleAt)
		if err != nil {
			return ruleView{}, err
		}
		if entry == nil {
			if r.settings.Manager == managerPanorama {
				return ruleView{}, refused("Panorama has no decryption rule "+r.settings.Rule+" in the "+r.settings.Rulebase+" of "+r.settings.DeviceGroup+".",
					"Check the rule's name, device group and rulebase.")
			}
			return ruleView{}, refused("The firewall's own configuration has no decryption rule "+r.settings.Rule+" in "+r.settings.Vsys+".",
				"Check the rule's name and virtual system. A rule that Panorama pushes is changed in Panorama: set manager to panorama.")
		}
		return viewRule(entry)
	}
	if active, err = read("show"); err != nil {
		return
	}
	if candidate, err = read("get"); err != nil {
		return
	}
	if active.rest != candidate.rest {
		err = refused("Somebody changed the rule "+r.settings.Rule+" and has not committed the change.",
			"Commit or revert that change on the firewall, then try again.")
	}
	return
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	sort.Strings(x)
	sort.Strings(y)
	return slices.Equal(x, y)
}

func without(all, take []string) []string {
	return slices.DeleteFunc(slices.Clone(all), func(v string) bool { return slices.Contains(take, v) })
}

// ---- preconditions ----

// idle refuses to change anything while another administrator holds a lock or
// this account has changes that trstctl did not make.
func (r *phaseRun) idle(ctx context.Context, objects []string) error {
	holders, err := r.d.c.otherLockHolders(ctx, r.sb, r.settings.CommitAdmin)
	if err != nil {
		return err
	}
	if len(holders) > 0 {
		return waiting("Another administrator holds a lock on the firewall: "+strings.Join(holders, ", ")+".",
			"trstctl goes on when the lock is released.")
	}
	changed, err := r.d.c.uncommitted(ctx, r.sb, r.settings.CommitAdmin)
	if err != nil {
		return err
	}
	gone, err := r.goneObjects(ctx, changed)
	if err != nil {
		return err
	}
	for _, xpath := range changed {
		if !strings.HasPrefix(xpath, r.ruleAt) && !slices.ContainsFunc(slices.Concat(objects, gone), func(name string) bool {
			return strings.HasSuffix(xpath, "/certificate/entry[@name='"+name+"']")
		}) {
			return refused("The account "+r.settings.CommitAdmin+" has uncommitted changes that trstctl did not make. A commit would take them along.",
				"Commit or revert them on the firewall, and give trstctl an account of its own.")
		}
	}
	return nil
}

// goneObjects are the certificate objects that trstctl named, that the account
// has on its list of changes and that neither configuration holds: an import
// that was taken back. A commit changes nothing for them.
func (r *phaseRun) goneObjects(ctx context.Context, changed []string) ([]string, error) {
	var named []string
	for _, xpath := range changed {
		_, entry, found := strings.Cut(xpath, "/certificate/entry[@name='")
		if name, ok := strings.CutSuffix(entry, "']"); found && ok && strings.HasPrefix(name, r.settings.CertificateName+"-") {
			named = append(named, name)
		}
	}
	if len(named) == 0 {
		return nil, nil
	}
	ours := func(name string) bool { return slices.Contains(named, name) }
	running, err := r.d.c.certificateObjects(ctx, r.sb, "show", r.holders, ours)
	if err != nil {
		return nil, err
	}
	staged, err := r.d.c.certificateObjects(ctx, r.sb, "get", r.holders, ours)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(named, func(name string) bool {
		_, active := running[name]
		_, candidate := staged[name]
		return active || candidate
	}), nil
}

func (r *phaseRun) objectName(fingerprint string) string {
	return connector.DeployedObjectName(r.settings.CertificateName, fingerprint)
}

// fingerprintsOf returns the fingerprints of the certificates that names stand for.
func fingerprintsOf(objects map[string]certificateObject, names []string) []string {
	var out []string
	for _, name := range names {
		if o, ok := objects[name]; ok && o.fingerprint != "" {
			out = append(out, o.fingerprint)
		}
	}
	return out
}

func namesOf(objects map[string]certificateObject, fingerprint string) []string {
	var out []string
	for name, o := range objects {
		if sameFingerprint(o.fingerprint, fingerprint) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// state is what the firewall holds for the phase that runs.
type ruleState struct {
	active, candidate ruleView
	running, staged   map[string]certificateObject
}

func (r *phaseRun) read(ctx context.Context) (ruleState, error) {
	var s ruleState
	var err error
	if !r.info.holdsSeveral() {
		if r.configSeq, err = r.newestConfigChange(ctx); err != nil {
			return s, err
		}
	}
	if s.active, s.candidate, err = r.rule(ctx); err != nil {
		return s, err
	}
	// The certificates of the rule, and the objects with trstctl's own names.
	needed := func(name string) bool {
		return slices.Contains(s.active.certificates, name) || slices.Contains(s.candidate.certificates, name) ||
			strings.HasPrefix(name, r.settings.CertificateName+"-")
	}
	if s.running, err = r.d.c.certificateObjects(ctx, r.sb, "show", r.holders, needed); err != nil {
		return s, err
	}
	if s.staged, err = r.d.c.certificateObjects(ctx, r.sb, "get", r.holders, needed); err != nil {
		return s, err
	}
	r.active = fingerprintsOf(s.running, s.active.certificates)
	for _, name := range slices.Concat(s.active.certificates, s.candidate.certificates) {
		if s.staged[name].onHSM {
			return s, refused("The rule's certificate "+name+" has its key in a hardware security module, which an import cannot reach.",
				"Load the new key into the module and replace the certificate on the firewall by hand, or leave this rule to trstctl's records only.")
		}
	}
	return s, nil
}

func (r *phaseRun) newFingerprint() (string, error) {
	if r.request.New == nil || r.request.New.Fingerprint == "" {
		return "", errors.New("paloalto: the request names no new certificate")
	}
	return r.request.New.Fingerprint, nil
}

// room is what the rule can take for this renewal.
func (r *phaseRun) room(s ruleState) error {
	fingerprint := ""
	if r.request.New != nil {
		fingerprint = r.request.New.Fingerprint
	}
	if fingerprint != "" && slices.ContainsFunc(r.active, func(f string) bool { return sameFingerprint(f, fingerprint) }) {
		return nil
	}
	if !r.several() {
		if r.request.WindowOpen {
			return nil
		}
		return refused("PAN-OS "+r.oldest+" holds one certificate in a rule, so there is a moment in which the firewall and the server differ and sessions end.",
			"Choose a maintenance window for this firewall, or upgrade it to PAN-OS 10.2 or later.")
	}
	if len(s.candidate.certificates) >= maxInspectionCertificates && !slices.Contains(s.candidate.certificates, r.objectName(fingerprint)) {
		return refused(fmt.Sprintf("The rule holds %d certificates, which is the most that PAN-OS takes.", len(s.candidate.certificates)),
			"Remove a certificate that no server uses, then try again.")
	}
	return nil
}

// ---- phases ----

// check changes nothing.
func (r *phaseRun) check(ctx context.Context) error {
	s, err := r.read(ctx)
	if err != nil {
		return err
	}
	if r.info.hasDecryptionLog() && !s.active.logSuccess {
		return refused("The rule does not log successful TLS handshakes, so nothing would show that a session was inspected.",
			"Turn on Log Successful TLS Handshakes in the rule's options, commit, then try again.")
	}
	new := ""
	if r.request.New != nil {
		if _, err := orderedChain(r.request.New.ChainPEM, time.Now()); err != nil {
			return refused("The new certificate cannot be imported: "+err.Error()+".", "Check the certificate chain of the issuing authority.")
		}
		new = r.objectName(r.request.New.Fingerprint)
	}
	if old := r.request.Old; old != nil && !slices.ContainsFunc(r.active, func(f string) bool { return sameFingerprint(f, old.Fingerprint) }) &&
		!slices.ContainsFunc(r.active, func(f string) bool { return r.request.New != nil && sameFingerprint(f, r.request.New.Fingerprint) }) {
		return refused("The rule does not hold the certificate that is being replaced.",
			"Check that this is the rule that inspects the server.")
	}
	if err := r.room(s); err != nil {
		return err
	}
	return r.idle(ctx, []string{new})
}

func (r *phaseRun) add(ctx context.Context) error {
	fingerprint, err := r.newFingerprint()
	if err != nil {
		return err
	}
	s, err := r.read(ctx)
	if err != nil {
		return err
	}
	name := r.objectName(fingerprint)
	if existing := namesOf(s.running, fingerprint); slices.ContainsFunc(s.active.certificates, func(n string) bool { return slices.Contains(existing, n) }) &&
		sameSet(s.active.certificates, s.candidate.certificates) {
		return nil
	}
	if err := r.room(s); err != nil {
		return err
	}
	r.adds, r.proof["object"] = []string{name}, name
	if err := r.lastCommit(ctx); err != nil {
		return err
	}
	if err := r.idle(ctx, []string{name}); err != nil {
		return err
	}
	// What is pending on the rule may only be this certificate from an earlier call.
	target := r.withNew(s.active.certificates, name)
	if !sameSet(s.candidate.certificates, s.active.certificates) && !sameSet(s.candidate.certificates, target) {
		return r.foreign()
	}
	if err := r.importNew(ctx, s, name, fingerprint); err != nil {
		return err
	}
	if err := r.write(ctx, s.candidate, target); err != nil {
		return err
	}
	if err := r.commit(ctx); err != nil {
		return err
	}
	return r.verify(ctx, target)
}

// withNew is the list of certificates after the new one joined: beside the
// others, or in place of them on a version that holds one.
func (r *phaseRun) withNew(certificates []string, name string) []string {
	if !r.several() {
		return []string{name}
	}
	if slices.Contains(certificates, name) {
		return certificates
	}
	return append(slices.Clone(certificates), name)
}

func (r *phaseRun) foreign() error {
	return refused("Somebody changed the certificates of the rule "+r.settings.Rule+" and has not committed the change.",
		"Commit or revert that change on the firewall, then try again.")
}

func (r *phaseRun) importNew(ctx context.Context, s ruleState, name, fingerprint string) error {
	r.proof["object"] = name
	if existing, ok := s.staged[name]; ok {
		if !sameFingerprint(existing.fingerprint, fingerprint) {
			return refused("The firewall already has a certificate named "+name+" with another certificate in it.",
				"Rename or delete that object, or set another certificate_name on the destination.")
		}
		return nil
	}
	if len(r.request.Key) == 0 {
		return refused("No copy of the private key came with this step.", "Start the step again from the rollout.")
	}
	to := r.into
	to.Name = name
	if err := r.d.c.importCertificate(ctx, r.sb, to, r.request.New.ChainPEM, r.request.Key); err != nil {
		return r.lockedOr(ctx, fmt.Errorf("import the certificate and key: %w", err))
	}
	return nil
}

// write changes the certificates of the candidate rule to target, one member at
// a time, and then reads the rule again: any other difference is somebody
// else's, and the write is taken back.
func (r *phaseRun) write(ctx context.Context, before ruleView, target []string) error {
	if sameSet(before.certificates, target) {
		return nil
	}
	if err := r.setCertificates(ctx, before.certificates, target); err != nil {
		return r.lockedOr(ctx, err)
	}
	if !r.info.holdsSeveral() {
		// The one certificate is written as one value, so a change that
		// somebody made since the reading was overwritten: find it and say so.
		who, at, err := r.foreignChange(ctx)
		if err != nil {
			return err
		}
		if who != "" {
			if undo := r.setCertificates(ctx, target, before.certificates); undo != nil {
				return undo
			}
			return refused(who+" changed the rule "+r.settings.Rule+" at "+at+" while trstctl was writing it, and that change of the certificate may be overwritten.",
				"Look at the rule's certificate with "+who+", commit what it should be, then try again.")
		}
	}
	entry, err := r.d.c.configEntry(ctx, r.sb, "get", r.ruleAt)
	if err != nil {
		return err
	}
	after, err := viewRule(entry)
	if err == nil && after.rest == before.rest && sameSet(after.certificates, target) {
		return nil
	}
	if undo := r.setCertificates(ctx, target, before.certificates); undo != nil {
		return errors.Join(r.foreign(), undo)
	}
	return r.foreign()
}

// lockedOr explains a refused request by another administrator's lock, when one
// was taken since the last look.
func (r *phaseRun) lockedOr(ctx context.Context, err error) error {
	holders, lockErr := r.d.c.otherLockHolders(ctx, r.sb, r.settings.CommitAdmin)
	if lockErr != nil || len(holders) == 0 {
		return err
	}
	return waiting("Another administrator holds a lock on the firewall: "+strings.Join(holders, ", ")+".",
		"trstctl goes on when the lock is released.")
}

func (r *phaseRun) setCertificates(ctx context.Context, have, want []string) error {
	path := r.ruleAt + "/type/ssl-inbound-inspection"
	if !r.info.holdsSeveral() {
		if len(want) != 1 {
			return errors.New("this version takes one certificate in a rule")
		}
		_, err := r.d.c.call(ctx, r.sb, 1<<20, "type", "config", "action", "edit", "xpath", path,
			"element", "<ssl-inbound-inspection>"+want[0]+"</ssl-inbound-inspection>")
		return err
	}
	path += "/certificates"
	for _, name := range without(want, have) {
		if _, err := r.d.c.call(ctx, r.sb, 1<<20, "type", "config", "action", "set", "xpath", path,
			"element", "<member>"+name+"</member>"); err != nil {
			return err
		}
	}
	for _, name := range without(have, want) {
		if _, err := r.d.c.call(ctx, r.sb, 1<<20, "type", "config", "action", "delete",
			"xpath", path+"/member[text()='"+name+"']"); err != nil {
			return err
		}
	}
	return nil
}

func (r *phaseRun) description() string {
	return "trstctl " + r.request.RunID + " " + string(r.request.Phase)
}

func (r *phaseRun) ourJob(j deviceJob) bool {
	return j.kind == "Commit" && j.user == r.settings.CommitAdmin && (j.describe == "" || j.describe == r.description())
}

// lastCommit looks at the commit jobs before anything is changed. A commit that
// still runs is waited for. A commit of this run that failed leaves its changes
// pending: they are taken back, so that the firewall holds what it held before
// and no other administrator is left with trstctl's half step.
func (r *phaseRun) lastCommit(ctx context.Context) error {
	jobs, err := r.d.c.jobs(ctx, r.sb, "")
	if err != nil {
		return err
	}
	last := deviceJob{}
	for _, j := range jobs {
		if j.kind == "Commit" && j.user == r.settings.CommitAdmin && j.running() {
			r.proof["job"] = fmt.Sprint(j.id)
			return working("A commit runs on the firewall.")
		}
		if r.ourJob(j) && j.id > last.id {
			last = j
		}
	}
	if last.result != "FAIL" {
		return nil
	}
	pending, err := r.takeBack(ctx)
	if err != nil {
		return err
	}
	if !pending {
		return nil
	}
	r.proof["job"] = fmt.Sprint(last.id)
	return failed(fmt.Sprintf("Commit job %d failed. The firewall inspects with the certificates it had before.", last.id),
		"Look at the job on the firewall, clear the cause, then try again.")
}

// takeBack undoes what this phase left uncommitted in the rule, and only that:
// another administrator's uncommitted change stays. It reports whether there was
// anything to take back.
func (r *phaseRun) takeBack(ctx context.Context) (bool, error) {
	read := func(action string) (ruleView, error) {
		entry, err := r.d.c.configEntry(ctx, r.sb, action, r.ruleAt)
		if err != nil {
			return ruleView{}, err
		}
		return viewRule(entry)
	}
	active, err := read("show")
	if err != nil {
		return false, err
	}
	candidate, err := read("get")
	if err != nil {
		return false, err
	}
	want := slices.DeleteFunc(slices.Clone(candidate.certificates), func(name string) bool {
		return slices.Contains(r.adds, name) && !slices.Contains(active.certificates, name)
	})
	for _, name := range r.removes {
		if slices.Contains(active.certificates, name) && !slices.Contains(want, name) {
			want = append(want, name)
		}
	}
	if sameSet(want, candidate.certificates) {
		return false, nil
	}
	if !r.info.holdsSeveral() {
		want = active.certificates
	}
	if err := r.setCertificates(ctx, candidate.certificates, want); err != nil {
		return false, failed("The commit failed, and the change could not be taken back.",
			"Revert the uncommitted changes of "+r.settings.CommitAdmin+" on the firewall.")
	}
	// The certificate that was imported for this step and never committed.
	name := r.proof["object"]
	if slices.Contains(r.adds, name) && !slices.Contains(active.certificates, name) {
		none := func(string) bool { return false }
		running, errRunning := r.d.c.certificateObjects(ctx, r.sb, "show", r.holders, none)
		staged, errStaged := r.d.c.certificateObjects(ctx, r.sb, "get", r.holders, none)
		if _, committed := running[name]; errRunning == nil && errStaged == nil && !committed {
			if object, ok := staged[name]; ok && r.deleteObject(ctx, object) != nil {
				r.proof["kept"] = name
			}
		}
	}
	return true, nil
}

// commit commits the changes of trstctl's account and waits a short while.
func (r *phaseRun) commit(ctx context.Context) error {
	if holders, err := r.d.c.otherLockHolders(ctx, r.sb, r.settings.CommitAdmin); err != nil {
		return err
	} else if len(holders) > 0 {
		return waiting("Another administrator holds a lock on the firewall: "+strings.Join(holders, ", ")+".",
			"trstctl goes on when the lock is released.")
	}
	var b strings.Builder
	b.WriteString("<commit>")
	writeXMLElement(&b, "description", r.description())
	b.WriteString("<partial><admin>")
	writeXMLElement(&b, "member", r.settings.CommitAdmin)
	b.WriteString("</admin></partial></commit>")
	body, err := r.d.c.commitRequest(ctx, r.sb, map[string]string{"type": "commit", "action": "partial", "cmd": b.String()})
	if err != nil {
		// The firewall refused to start a job, or did not answer. A job that
		// did start is found by the next call; a refusal leaves the change
		// pending, which must not wait there for somebody else's commit.
		if held := r.lockedOr(ctx, err); held != err {
			return held
		}
		if jobs, jobsErr := r.d.c.jobs(ctx, r.sb, ""); jobsErr != nil || slices.ContainsFunc(jobs, func(j deviceJob) bool { return r.ourJob(j) && j.running() }) {
			return fmt.Errorf("commit: %w", err)
		}
		if _, err := r.takeBack(ctx); err != nil {
			return err
		}
		return failed("The firewall did not take the commit. The change is taken back.", "Look at the firewall's system log, then try again.")
	}
	id, err := commitJobID(body)
	secret.Wipe(body)
	if err != nil || id == "" {
		return err
	}
	r.proof["job"] = id
	deadline := time.Now().Add(r.d.Wait)
	for {
		jobs, err := r.d.c.jobs(ctx, r.sb, id)
		if err != nil {
			return err
		}
		if len(jobs) != 1 {
			return errors.New("the firewall does not know the commit job")
		}
		job := jobs[0]
		if !job.running() {
			if job.result == "OK" {
				return nil
			}
			if _, err := r.takeBack(ctx); err != nil {
				return err
			}
			return failed("Commit job "+id+" failed. The firewall inspects with the certificates it had before.",
				"Look at the job on the firewall, clear the cause, then try again.")
		}
		if time.Now().After(deadline) {
			return working("Commit job " + id + " runs on the firewall.")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(time.Second, r.d.Wait)):
		}
	}
}

// verify reads the active configuration after a commit. What somebody else left
// uncommitted in the meantime is not in it.
func (r *phaseRun) verify(ctx context.Context, want []string) error {
	entry, err := r.d.c.configEntry(ctx, r.sb, "show", r.ruleAt)
	if err != nil {
		return err
	}
	view, err := viewRule(entry)
	if err != nil {
		return err
	}
	running, err := r.d.c.certificateObjects(ctx, r.sb, "show", r.holders, func(name string) bool {
		return slices.Contains(view.certificates, name)
	})
	if err != nil {
		return err
	}
	r.active = fingerprintsOf(running, view.certificates)
	if !sameSet(view.certificates, want) {
		return failed("The active configuration does not hold the certificates that were committed.",
			"Look at the rule on the firewall, then try again.")
	}
	return nil
}

func (r *phaseRun) deleteObject(ctx context.Context, object certificateObject) error {
	_, err := r.d.c.call(ctx, r.sb, 1<<20, "type", "config", "action", "delete", "xpath", object.xpath)
	return err
}

// retire deletes the certificate objects that trstctl made for a certificate
// that no longer stands in the rule. An object that something else uses stays:
// the firewall refuses to delete it.
func (r *phaseRun) retire(ctx context.Context, s ruleState, fingerprint string) error {
	names := slices.DeleteFunc(namesOf(s.running, fingerprint), func(name string) bool {
		return name != r.objectName(fingerprint)
	})
	pending := false
	for _, name := range names {
		if staged, ok := s.staged[name]; ok {
			if err := r.deleteObject(ctx, staged); err != nil {
				r.proof["kept"] = name
				continue
			}
		}
		pending = true
	}
	// An object that was imported and never committed.
	for _, name := range namesOf(s.staged, fingerprint) {
		if _, active := s.running[name]; !active && name == r.objectName(fingerprint) {
			if err := r.deleteObject(ctx, s.staged[name]); err == nil {
				pending = true
			}
		}
	}
	if !pending {
		return nil
	}
	return r.commit(ctx)
}

// remove takes the old certificate out of the rule, and then its object.
func (r *phaseRun) remove(ctx context.Context) error {
	fingerprint, err := r.newFingerprint()
	if err != nil {
		return err
	}
	old := r.request.Old
	if old == nil || old.Fingerprint == "" || sameFingerprint(old.Fingerprint, fingerprint) {
		return errors.New("paloalto: the request names no old certificate")
	}
	s, err := r.read(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(r.active, func(f string) bool { return sameFingerprint(f, fingerprint) }) {
		return refused("The rule does not hold the new certificate, so the old one stays.", "Run the add step again.")
	}
	gone := namesOf(s.running, old.Fingerprint)
	name := r.objectName(old.Fingerprint)
	r.removes = gone
	if err := r.lastCommit(ctx); err != nil {
		return err
	}
	if err := r.idle(ctx, gone); err != nil {
		return err
	}
	target := without(s.active.certificates, gone)
	if !sameSet(s.candidate.certificates, s.active.certificates) && !sameSet(s.candidate.certificates, target) {
		return r.foreign()
	}
	if !sameSet(s.active.certificates, target) {
		if err := r.write(ctx, s.candidate, target); err != nil {
			return err
		}
		if err := r.commit(ctx); err != nil {
			return err
		}
		if err := r.verify(ctx, target); err != nil {
			return err
		}
		if s, err = r.read(ctx); err != nil {
			return err
		}
	}
	r.proof["object"] = name
	return r.retire(ctx, s, old.Fingerprint)
}

// undo brings the rule back to the old certificate without the new one.
func (r *phaseRun) undo(ctx context.Context) error {
	fingerprint, err := r.newFingerprint()
	if err != nil {
		return err
	}
	old := r.request.Old
	if old == nil || old.Fingerprint == "" {
		return errors.New("paloalto: the request names no old certificate")
	}
	s, err := r.read(ctx)
	if err != nil {
		return err
	}
	name := r.objectName(fingerprint)
	added := namesOf(s.staged, fingerprint)
	oldNames := namesOf(s.staged, old.Fingerprint)
	if len(oldNames) == 0 {
		// Taken out of the rule already, under a name that somebody else chose:
		// look at the certificate of each remaining object.
		if s.staged, err = r.d.c.certificateObjects(ctx, r.sb, "get", r.holders, nil); err != nil {
			return err
		}
		oldNames = namesOf(s.staged, old.Fingerprint)
	}
	if len(oldNames) == 0 {
		return refused("The firewall no longer has the old certificate, so it cannot be put back.",
			"Import the old certificate and key on the firewall by hand, or keep the new one.")
	}
	r.adds, r.removes = oldNames, []string{name}
	if err := r.lastCommit(ctx); err != nil {
		return err
	}
	if err := r.idle(ctx, append([]string{name}, oldNames...)); err != nil {
		return err
	}
	// The object that the rule held before is chosen again where it is known.
	keep := oldNames[0]
	for _, candidate := range slices.Concat(s.active.certificates, s.candidate.certificates) {
		if slices.Contains(oldNames, candidate) {
			keep = candidate
		}
	}
	target := without(s.active.certificates, added)
	if !slices.Contains(target, keep) {
		if !r.several() {
			target = []string{keep}
		} else {
			target = append(target, keep)
		}
	}
	if !sameSet(s.candidate.certificates, s.active.certificates) && !sameSet(s.candidate.certificates, target) &&
		!sameSet(s.candidate.certificates, r.withNew(s.active.certificates, name)) {
		return r.foreign()
	}
	if err := r.write(ctx, s.candidate, target); err != nil {
		return err
	}
	if !sameSet(s.active.certificates, target) {
		if err := r.commit(ctx); err != nil {
			return err
		}
		if err := r.verify(ctx, target); err != nil {
			return err
		}
	}
	if s, err = r.read(ctx); err != nil {
		return err
	}
	r.proof["object"] = name
	return r.retire(ctx, s, fingerprint)
}

// OpenInspection builds the destination from its saved settings and the API key
// that api_key_ref stands for; peerKey is the one of peer_api_key_ref, when the
// destination names one. The caller runs close after the call.
func OpenInspection(config, apiKey []byte, peerKey ...[]byte) (d *Inspection, close func(), err error) {
	settings, err := ParseInspectionSettings(config)
	if err != nil {
		return nil, nil, err
	}
	c := New(settings.Endpoint, apiKey)
	d = NewInspection(c)
	if settings.PeerEndpoint != "" {
		key := apiKey
		if len(peerKey) > 0 && len(peerKey[0]) > 0 {
			key = peerKey[0]
		} else if settings.PeerAPIKeyRef != "" {
			c.Close()
			return nil, nil, errors.New("paloalto: no API key came for peer_api_key_ref")
		}
		d.Peer = New(settings.PeerEndpoint, key)
	}
	return d, func() {
		c.Close()
		if d.Peer != nil {
			d.Peer.Close()
		}
	}, nil
}

// IsInspectionDestination reports whether a destination's settings name an
// inspection rule.
func IsInspectionDestination(config []byte) bool {
	var s InspectionSettings
	return json.Unmarshal(config, &s) == nil && s.Rule != ""
}

// managementAddress accepts https, and plain http to this machine only.
func managementAddress(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())
}

// The configuration log records who set, edited or deleted which part of the
// configuration, with a number that only grows.

func (r *phaseRun) configLog(ctx context.Context, entries string) ([]element, error) {
	return r.searchLog(ctx, "config", "(path contains '"+r.settings.Rule+"')", entries)
}

func (r *phaseRun) newestConfigChange(ctx context.Context) (uint64, error) {
	list, err := r.configLog(ctx, "1")
	if err != nil || len(list) == 0 {
		return 0, err
	}
	seq, err := strconv.ParseUint(list[0].value("seqno"), 10, 64)
	if err != nil {
		return 0, errors.New("the firewall's configuration log could not be read")
	}
	return seq, nil
}

// foreignChange names another administrator who changed the rule since it was
// read.
func (r *phaseRun) foreignChange(ctx context.Context) (who, at string, err error) {
	list, err := r.configLog(ctx, "100")
	if err != nil {
		return "", "", err
	}
	for i := range list {
		seq, err := strconv.ParseUint(list[i].value("seqno"), 10, 64)
		if err == nil && seq > r.configSeq && list[i].value("admin") != r.settings.CommitAdmin &&
			strings.Contains(list[i].value("path"), "decryption") {
			return list[i].value("admin"), list[i].value("time_generated"), nil
		}
	}
	return "", "", nil
}
