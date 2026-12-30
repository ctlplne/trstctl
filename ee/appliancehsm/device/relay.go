// SPDX-License-Identifier: LicenseRef-trstctl-EE

package device

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/pluginhost"
)

// Relay is a relay agent's part of keys in a BIG-IP's HSM.
type Relay struct{}

var _ relay.ApplianceHSM = Relay{}

// deviceLocks lets one job at a time change a device, so that one
// synchronization of a pair carries one change.
var deviceLocks sync.Map // management host -> *sync.Mutex

func lockDevices(units []*f5.Connector) func() {
	hosts := make([]string, 0, len(units))
	for _, u := range units {
		hosts = append(hosts, u.Host())
	}
	slices.Sort(hosts)
	var held []*sync.Mutex
	for _, h := range slices.Compact(hosts) {
		m, _ := deviceLocks.LoadOrStore(h, &sync.Mutex{})
		m.(*sync.Mutex).Lock()
		held = append(held, m.(*sync.Mutex))
	}
	return func() {
		for _, m := range held {
			m.Unlock()
		}
	}
}

// job is one job of one destination.
type job struct {
	units  []*f5.Connector
	plan   connector.HSMPlan
	report *connector.HSMReport

	unlock   func()
	csrSPKI  string
	previous f5.Slot
	maker    string // the name of the unit that made the key
}

var (
	_ connector.ApplianceKeyGenerator = (*job)(nil)
	_ connector.Rollbacker            = (*job)(nil)
)

// Connector implements relay.ApplianceHSM.
func (Relay) Connector(units []*f5.Connector, plan connector.HSMPlan, report *connector.HSMReport) connector.Connector {
	return &job{units: units, plan: plan, report: report}
}

func (j *job) Name() string { return "f5" }

func (j *job) Capabilities() pluginhost.Grant { return grantOf(j.units) }

func grantOf(units []*f5.Connector) pluginhost.Grant {
	g := pluginhost.NewGrant(pluginhost.CapNetDial)
	for _, u := range units {
		g = g.WithPathPrefix(pluginhost.CapNetDial, u.Host())
	}
	return g
}

// Deploy is refused: a key made in the HSM is the only key of such a job.
func (j *job) Deploy(context.Context, connector.Sandbox, connector.Deployment) error {
	return errors.New(connector.SoftwareKeyToHSMRefusal)
}

// Close lets the next job of the device begin.
func (j *job) Close() {
	if j.unlock != nil {
		j.unlock()
		j.unlock = nil
	}
}

func (j *job) hold() {
	if j.unlock == nil {
		j.unlock = lockDevices(j.units)
	}
}

// stop keeps the words of a refusal for the job's report.
func (j *job) stop(err error) error {
	var said refusal
	if errors.As(err, &said) {
		j.report.Refusal = string(said)
	}
	return err
}

// pair is the units of a destination as they are now, the active one first.
type pair []*unit

func open(ctx context.Context, sb connector.Sandbox, units []*f5.Connector, plan connector.HSMPlan, report *connector.HSMReport) (pair, error) {
	var out pair
	for _, c := range units {
		u := &unit{c: c, sb: sb, report: report, bash: plan.DeviceCommands}
		if err := u.identify(ctx); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	if len(out) == 2 {
		if out[0].name == out[1].name || out[0].active == out[1].active || out[0].standby == out[1].standby {
			return nil, refusef("the pair must identify one active unit and one distinct standby. Check %s and %s", out[0].label(), out[1].label())
		}
		if out[1].active {
			out[0], out[1] = out[1], out[0]
		}
	}
	return out, nil
}

func (p pair) byName(name string) *unit {
	for _, u := range p {
		if u.name == name {
			return u
		}
	}
	return nil
}

// requireReady checks both directions before a change. A manual sync carries
// the whole group's changes, including anything else awaiting review.
func (p pair) requireReady(ctx context.Context, group string) (bool, error) {
	var automatic bool
	for i, u := range p {
		auto, err := u.autoSync(ctx, group)
		if err != nil {
			return false, err
		}
		if i > 0 && auto != automatic {
			return false, refusef("the two units disagree about automatic synchronization of %s", group)
		}
		automatic = auto
		if err := u.requireInSync(ctx); err != nil {
			return false, err
		}
	}
	return automatic, nil
}

func sameSlot(a, b f5.Slot) bool {
	return a.Name == b.Name && a.Cert == b.Cert && a.Key == b.Key && a.Chain == b.Chain
}

// Read the selected slot and compare sibling keys without relying on list
// order. A green group status cannot establish which certificate is bound.
func (p pair) readSlot(ctx context.Context) (f5.Slot, error) {
	slot, err := p[0].c.ReadSlot(ctx, p[0].sb)
	if err != nil || len(p) == 1 {
		return slot, err
	}
	peer, err := p[1].c.ReadSlot(ctx, p[1].sb)
	if err != nil {
		return f5.Slot{}, err
	}
	slices.Sort(slot.Others)
	slices.Sort(peer.Others)
	if !sameSlot(slot, peer) || !slices.Equal(slot.Others, peer.Others) {
		return f5.Slot{}, refusef("the Client SSL bindings differ on %s and %s. Check the certificate, key and chain on both units before retrying", p[0].label(), p[1].label())
	}
	return slot, nil
}

// A retry can find a running change whose save or synchronization failed.
// Verify before saving and again afterwards. BindSlot itself already saves
// the active unit when it writes a change and the destination requests it.
func (p pair) confirmBinding(ctx context.Context, slot string, key connector.HSMObjects, changed bool) error {
	want := f5.Slot{Name: slot, Cert: key.Cert, Key: key.Key, Chain: key.Chain}
	check := func() error {
		if len(p) > 1 {
			for _, u := range p {
				if err := u.requireInSync(ctx); err != nil {
					return err
				}
			}
		}
		got, err := p.readSlot(ctx)
		if err != nil {
			return err
		}
		if !sameSlot(got, want) {
			return refusef("the Client SSL slot does not match the requested certificate, key and chain. Check the running profile before retrying")
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	for i, u := range p {
		if changed && i == 0 {
			continue
		}
		if err := u.c.Save(ctx, u.sb); err != nil {
			return err
		}
	}
	if !changed || len(p) > 1 {
		if err := check(); err != nil {
			return err
		}
	}
	for _, u := range p {
		if err := u.confirmKey(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

// qualify checks the table against what the units say, and that the HSM is there.
func qualify(ctx context.Context, units pair, plan connector.HSMPlan) (Row, error) {
	var row Row
	for _, u := range units {
		var err error
		if row, err = Check(settingsOfPlan(plan, len(units) > 1), u.model); err != nil {
			return row, refusal(err.Error())
		}
		if err := u.ready(ctx, row, plan.Partition); err != nil {
			return row, err
		}
	}
	return row, nil
}

// The previous binding is kept on the control plane as the job's reference
// before anything is signed, so that a later attempt still knows it.
const previousForm = "slot-v1"

func encodeSlot(s f5.Slot) string {
	return strings.Join([]string{previousForm, s.Name, s.Cert, s.Key, s.Chain}, "|")
}

func decodeSlot(reference string) (f5.Slot, bool) {
	parts := strings.Split(reference, "|")
	if len(parts) != 5 || parts[0] != previousForm {
		return f5.Slot{}, false
	}
	return f5.Slot{Name: parts[1], Cert: parts[2], Key: parts[3], Chain: parts[4]}, true
}

func keyFamily(keyType string) string {
	if strings.HasPrefix(keyType, "ec") || strings.HasPrefix(keyType, "ecdsa") {
		return "ECDSA"
	}
	if keyType == "" {
		return ""
	}
	return "RSA"
}

// createArguments are the key type and size as F5 names them.
func createArguments(key string) (keyType, field, value string) {
	switch key {
	case "ecdsa-p256":
		return "ec-private", "curveName", "prime256v1"
	case "ecdsa-p384":
		return "ec-private", "curveName", "secp384r1"
	case "ecdsa-p521":
		return "ec-private", "curveName", "secp521r1"
	}
	return "rsa-private", "keySize", strings.TrimPrefix(key, "rsa-")
}

// GenerateApplianceKey has the HSM of the active unit make the job's key, reads
// back that it is there, and returns the certificate request made with it.
// Every step is found again by the job's object name, so that a later attempt
// goes on where an earlier one stopped.
func (j *job) GenerateApplianceKey(ctx context.Context, sb connector.Sandbox, req connector.ApplianceKeyRequest) (connector.ApplianceKey, error) {
	j.hold()
	key, err := j.generate(ctx, sb, req)
	return key, j.stop(err)
}

func (j *job) generate(ctx context.Context, sb connector.Sandbox, req connector.ApplianceKeyRequest) (connector.ApplianceKey, error) {
	var none connector.ApplianceKey
	if !connector.IsApplianceKeyObjectName(req.ObjectName) {
		return none, errors.New("appliancehsm: the job names no key object")
	}
	units, err := open(ctx, sb, j.units, j.plan, j.report)
	if err != nil {
		return none, err
	}
	if _, err := qualify(ctx, units, j.plan); err != nil {
		return none, err
	}
	active := units[0]
	j.report.Unit, j.report.Model, j.report.Version = active.name, active.model, active.version
	object, keyName := req.ObjectName, req.ObjectName+".key"

	maker := active
	_, found, err := active.key(ctx, keyName)
	if err != nil {
		return none, err
	}
	for _, other := range units[1:] {
		if found {
			break
		}
		if _, there, err := other.key(ctx, keyName); err != nil {
			return none, err
		} else if there {
			maker, found = other, true
		}
	}
	// What the slot served before this job. A later attempt has it from the
	// control plane, because the slot may already serve the new key.
	if len(units) > 1 {
		if _, err := units.requireReady(ctx, j.plan.DeviceGroup); err != nil {
			return none, err
		}
	}
	live, err := units.readSlot(ctx)
	if err != nil {
		return none, err
	}
	previous, known := decodeSlot(req.Reference)
	if !known {
		previous = live
	} else if live.Key != keyName && !sameSlot(live, previous) {
		return none, refusef("the Client SSL slot changed since the earlier attempt. Inspect it before retrying")
	}
	j.previous = previous
	if previous.Key != "" {
		current, there, err := active.key(ctx, previous.Key)
		if err != nil {
			return none, err
		}
		new, _, _ := createArguments(j.plan.Key)
		if there && len(live.Others) > 0 && keyFamily(current.KeyType) != "" &&
			keyFamily(current.KeyType) != keyFamily(new) {
			return none, refusef("the slot of this destination serves an %s key and the profile has other slots; a %s key would leave two "+
				"certificates of one kind. Set \"hsm_key_type\" to a key of the same kind", keyFamily(current.KeyType), keyFamily(new))
		}
		record := &connector.HSMObjects{Key: previous.Key, Cert: previous.Cert, Chain: previous.Chain}
		if there {
			switch current.SecurityType {
			case "fips", "nethsm":
				record.Storage = current.SecurityType
				if record.KeyID, record.Partition, err = active.keyDetails(ctx, previous.Key); err != nil {
					return none, err
				}
			default:
				record.Storage = "software"
			}
		}
		j.report.Previous = record
	}
	if !found {
		if err := j.create(ctx, maker, units, req); err != nil {
			return none, err
		}
	}
	j.maker = maker.name
	if err := j.readBack(ctx, maker, units, object); err != nil {
		return none, err
	}
	csr, err := j.request(ctx, maker, req)
	if err != nil {
		j.discard(ctx, units, object, "", "")
		return none, err
	}
	block, _ := pem.Decode(csr)
	if block == nil {
		return none, errors.New("appliancehsm: the device returned no certificate request")
	}
	info, err := crypto.InspectCSR(block.Bytes)
	if err != nil {
		return none, fmt.Errorf("appliancehsm: the certificate request of the device: %w", err)
	}
	j.csrSPKI = info.SPKISHA256
	return connector.ApplianceKey{ObjectName: object, CSRPEM: csr, Reference: encodeSlot(previous)}, nil
}

// create asks for the key: over iControl REST, or on the command line where
// only that can name the partition. An answer that gets lost is found out by
// reading; a key that the device says it did not make leaves nothing behind.
func (j *job) create(ctx context.Context, maker *unit, units pair, req connector.ApplianceKeyRequest) error {
	keyName := req.ObjectName + ".key"
	keyType, field, value := createArguments(j.plan.Key)
	var failure string
	if j.plan.Partition != "" {
		option := "key-size"
		if field == "curveName" {
			option = "curve-name"
		}
		out, err := maker.run(ctx, fmt.Sprintf("tmsh create sys crypto key %s security-type nethsm nethsm-partition-name %s key-type %s %s %s",
			req.ObjectName, j.plan.Partition, keyType, option, value))
		var said refusal
		if errors.As(err, &said) {
			return err
		}
		if err != nil || out != "" {
			failure = "the command did not succeed"
		}
	} else {
		name := strings.TrimSpace(req.CommonName)
		status, err := maker.post(ctx, "/mgmt/tm/sys/crypto/key", map[string]string{
			"name": keyName, "securityType": securityWord(j.plan.Storage), "keyType": keyType, field: value,
			"commonName": name, "subjectAlternativeName": f5.SubjectAltName(req),
		})
		if err != nil || (status/100 != 2 && status != http.StatusConflict) {
			failure = fmt.Sprintf("status %d", status)
		}
	}
	_, there, err := maker.key(ctx, keyName)
	if err != nil {
		return err
	}
	if there {
		return nil
	}
	// A card can keep a key that no object points at.
	if j.plan.Storage == connector.KeyStorageOnboardHSM && j.plan.DeviceCommands {
		if ids, err := maker.card(ctx); err == nil {
			for id, name := range ids {
				if name == keyName {
					if _, err := maker.run(ctx, "tmsh delete sys crypto fips key "+id); err != nil {
						j.report.Kept = append(j.report.Kept, connector.HSMObjects{Key: keyName, KeyID: id, Why: "it could not be removed from the card"})
					}
				}
			}
		}
	}
	if failure == "" {
		failure = "no key object appeared"
	}
	return refusef("%s did not make the key in its HSM (%s). The HSM may be full, unreachable or busy. Nothing was changed; "+
		"set the HSM right and try again", maker.label(), failure)
}

// readBack asks the device where the new key is. A key that is not in the HSM
// is removed and nothing else happens.
func (j *job) readBack(ctx context.Context, maker *unit, units pair, object string) error {
	keyName := object + ".key"
	k, there, err := maker.key(ctx, keyName)
	if err != nil {
		return err
	}
	want := securityWord(j.plan.Storage)
	if !there || k.SecurityType != want {
		j.discard(ctx, units, object, "", "")
		got := k.SecurityType
		if got != "normal" && got != "password" && got != "fips" && got != "nethsm" {
			got = "unknown"
		}
		return refusef("%s made the key, but it is not in the HSM: its security type is %q where %q was asked for. The new key was removed "+
			"and nothing else was changed", maker.label(), got, want)
	}
	id, err := maker.checkKeyDetails(ctx, keyName, "", j.plan.Partition)
	if err != nil {
		return err
	}
	if j.plan.Storage == connector.KeyStorageOnboardHSM && j.plan.DeviceCommands {
		ids, err := maker.card(ctx)
		if err != nil {
			return err
		}
		if ids[id] != keyName {
			j.discard(ctx, units, object, "", "")
			return refusef("the FIPS card of %s does not list the new key. The new key was removed and nothing else was changed", maker.label())
		}
	}
	j.report.Made = &connector.HSMObjects{Key: keyName, KeyID: id, Storage: want, Partition: j.plan.Partition}
	return nil
}

// request makes the certificate request with the key, or reads the one that an
// earlier attempt made.
func (j *job) request(ctx context.Context, maker *unit, req connector.ApplianceKeyRequest) ([]byte, error) {
	object := req.ObjectName
	found, err := maker.get(ctx, "/mgmt/tm/sys/crypto/csr/"+url.PathEscape(object), nil)
	if err != nil {
		return nil, err
	}
	if found {
		if csr, err := maker.c.ReadCSR(ctx, maker.sb, object); err == nil {
			return csr, nil
		}
		if err := maker.remove(ctx, "/mgmt/tm/sys/crypto/csr/"+url.PathEscape(object)); err != nil {
			return nil, err
		}
	}
	name := strings.TrimSpace(req.CommonName)
	for _, n := range append(append([]string(nil), req.DNSNames...), req.IPAddresses...) {
		if name == "" {
			name = strings.TrimSpace(n)
		}
	}
	status, err := maker.post(ctx, "/mgmt/tm/sys/crypto/csr", map[string]string{
		"name": object, "commonName": name, "key": object + ".key", "subjectAlternativeName": f5.SubjectAltName(req),
	})
	if err != nil || status/100 != 2 {
		return nil, refusef("%s did not make the certificate request with the new key (status %d). The new key was removed", maker.label(), status)
	}
	return maker.c.ReadCSR(ctx, maker.sb, object)
}

// discard removes what a job made that no profile serves, and brings the
// removal to the other unit. What cannot be removed is named in the report.
func (j *job) discard(ctx context.Context, units pair, object, certName, chainName string) {
	ctx = context.WithoutCancel(ctx)
	objects := connector.HSMObjects{Key: object + ".key", Cert: certName, Chain: chainName, Storage: securityWord(j.plan.Storage),
		Partition: j.plan.Partition}
	if j.report.Made != nil {
		objects.KeyID = j.report.Made.KeyID
	}
	var kept []string
	shared := false
	for _, u := range units {
		_, there, err := u.key(ctx, objects.Key)
		if err == nil && !there {
			continue
		}
		if err := removeObjects(ctx, u, units, objects); err != nil {
			kept = append(kept, u.label())
			continue
		}
		if len(units) > 1 && !shared {
			// Our removal is the only change that can wait here.
			shared = u.share(ctx, j.plan.DeviceGroup) == nil
		}
	}
	switch {
	case len(kept) > 0:
		objects.Why = "not removed on " + strings.Join(kept, ", ")
		j.report.Kept = append(j.report.Kept, objects)
	case objects.Storage == "nethsm":
		j.report.Remained = append(j.report.Remained, objects)
		j.report.Made = nil
	default:
		j.report.Removed = append(j.report.Removed, objects)
		j.report.Made = nil
	}
}

// removeObjects deletes what a job made under a key. A certificate goes only
// under a name that trstctl gives at this destination, whatever a plan says.
func removeObjects(ctx context.Context, u *unit, units pair, o connector.HSMObjects) error {
	var bases []string
	for _, one := range units {
		bases = append(bases, one.c.ObjectBase())
	}
	if !OwnCertificate(o.Cert, bases...) {
		o.Cert = ""
	}
	if !OwnCertificate(o.Chain, bases...) {
		o.Chain = ""
	}
	for _, path := range []struct{ kind, name string }{
		{"csr", strings.TrimSuffix(o.Key, ".key")}, {"cert", o.Cert}, {"cert", o.Chain}, {"key", o.Key},
	} {
		if path.name == "" {
			continue
		}
		if err := u.remove(ctx, "/mgmt/tm/sys/crypto/"+path.kind+"/"+url.PathEscape(path.name)); err != nil {
			return err
		}
	}
	return nil
}

// InstallWithApplianceKey installs the signed certificate against the key in
// the HSM, lets the other unit of a pair use it, and only then changes the one
// slot of the profile.
func (j *job) InstallWithApplianceKey(ctx context.Context, sb connector.Sandbox, dep connector.Deployment, key connector.ApplianceKey) error {
	j.hold()
	return j.stop(j.install(ctx, sb, dep, key))
}

func (j *job) install(ctx context.Context, sb connector.Sandbox, dep connector.Deployment, key connector.ApplianceKey) error {
	if len(dep.KeyPEM) != 0 {
		return errors.New("appliancehsm: an install against a key in the HSM carries no private key")
	}
	info, err := certinfo.Inspect(dep.CertPEM)
	if err != nil {
		return fmt.Errorf("appliancehsm: the signed certificate: %w", err)
	}
	units, err := open(ctx, sb, j.units, j.plan, j.report)
	if err != nil {
		return err
	}
	maker := units.byName(j.maker)
	if maker == nil {
		return refusef("the unit that made the key could not be identified. Check the pair before retrying")
	}
	object, keyName := key.ObjectName, key.ObjectName+".key"
	if j.report.Made == nil || j.report.Made.Key != keyName {
		return refusef("the device has not confirmed the requested key for this job")
	}
	base := connector.DeployedObjectName(maker.c.ObjectBase(), dep.Fingerprint)
	if info.SPKISHA256 != j.csrSPKI {
		j.discard(ctx, units, object, "", "")
		return refusef("the signed certificate is not for the key that the device made. The new key was removed and the profile is unchanged")
	}
	certName, chainName, err := maker.c.InstallCertificates(ctx, sb, base, dep.CertPEM)
	if err != nil {
		return err
	}
	j.report.Made.Cert, j.report.Made.Chain = certName, chainName
	if len(units) > 1 {
		if err := j.shareKey(ctx, units, maker, keyName, certName); err != nil {
			j.discard(ctx, units, object, certName, chainName)
			return err
		}
		// A failover may have happened while the key was made and shared.
		if units, err = open(ctx, sb, j.units, j.plan, j.report); err != nil {
			return err
		}
	}
	binder := units[0]
	expected := *j.report.Made
	if err := binder.confirmKey(ctx, expected); err != nil {
		// The object may have been replaced. Do not delete it by name.
		return err
	}
	current, err := units.readSlot(ctx)
	if err != nil {
		return err
	}
	slot := j.previous.Name
	if slot == "" {
		slot = base
	}
	// BindSlot preserves an operator-managed chain when there are no new
	// intermediates. It removes a chain made by a previous deployment.
	if chainName == "" && !managedChain(j.previous.Chain, binder.c.ObjectBase()) {
		expected.Chain = j.previous.Chain
	}
	changed := current.Key != keyName
	if changed {
		if len(units) > 1 {
			if _, err := units.requireReady(ctx, j.plan.DeviceGroup); err != nil {
				return err
			}
		}
		err = binder.c.BindSlot(ctx, sb, slot, certName, keyName, chainName, func(now f5.Slot) error {
			if !sameSlot(now, j.previous) {
				return refusef("the profile changed while the key was made. The profile was left as it is now")
			}
			return binder.confirmKey(ctx, expected)
		})
		if err != nil {
			if now, readErr := binder.c.ReadSlot(ctx, sb); readErr == nil && now.Key != keyName && sameSlot(now, j.previous) {
				j.discard(ctx, units, object, certName, chainName)
			}
			return err
		}
		if len(units) > 1 {
			if err := binder.share(ctx, j.plan.DeviceGroup); err != nil {
				return err
			}
		}
	}
	if err := units.confirmBinding(ctx, slot, expected, changed); err != nil {
		return err
	}
	j.report.Bound, j.report.Unit = true, binder.name
	return nil
}

func managedChain(name, base string) bool {
	return strings.HasSuffix(name, ".chain.crt") && OwnCertificate(name, base)
}

// shareKey checks the replicated objects and, for an onboard key, the second
// card's key list. Actual use after failover needs a separate handshake.
func (j *job) shareKey(ctx context.Context, units pair, maker *unit, keyName, certName string) error {
	nshield := j.plan.Vendor == "nshield"
	if nshield {
		for _, line := range []string{"rfs-sync --update", "rfs-sync --commit"} {
			if out, err := maker.run(ctx, line); err != nil || out != "" {
				return refusef("%s on %s did not succeed. The profile is unchanged", line, maker.label())
			}
		}
	}
	if err := maker.share(ctx, j.plan.DeviceGroup); err != nil {
		return err
	}
	for _, u := range units {
		if u == maker {
			continue
		}
		if nshield {
			if out, err := u.run(ctx, "rfs-sync --update"); err != nil || out != "" {
				return refusef("rfs-sync --update on %s did not succeed, so it could not use the key after a failover (%s). "+
					"The profile is unchanged", u.label(), pageNShield)
			}
		}
		k, there, err := u.key(ctx, keyName)
		if err != nil {
			return err
		}
		certThere, err := u.get(ctx, "/mgmt/tm/sys/crypto/cert/"+url.PathEscape(certName), nil)
		if err != nil {
			return err
		}
		if !there || !certThere || k.SecurityType != securityWord(j.plan.Storage) {
			return refusef("the key did not reach the second unit %s. The profile is unchanged", u.label())
		}
		if j.plan.Storage != connector.KeyStorageOnboardHSM {
			if j.plan.Partition != "" {
				if _, err := u.checkKeyDetails(ctx, keyName, "", j.plan.Partition); err != nil {
					return err
				}
			}
			continue
		}
		ids, err := u.card(ctx)
		if err != nil {
			return err
		}
		if j.report.Made == nil || ids[j.report.Made.KeyID] != keyName {
			return refusef("the FIPS card of the second unit %s does not hold the key, so it could not use it after a failover. "+
				"The profile is unchanged. Check that the cards were synchronized at set-up (fips-card-sync, %s)", u.label(), pageSync)
		}
	}
	return nil
}

// Rollback binds the certificate and the key that the slot served before. Only
// a key in the HSM is bound here.
func (j *job) Rollback(ctx context.Context, sb connector.Sandbox, _ connector.Rollback) error {
	j.hold()
	return j.stop(j.rollback(ctx, sb))
}

func (j *job) rollback(ctx context.Context, sb connector.Sandbox) error {
	back := j.plan.Rollback
	if back == nil || back.Key == "" || back.Cert == "" {
		return refusef("trstctl holds no record of the certificate and key that this slot served before. Bind them on the device")
	}
	units, err := open(ctx, sb, j.units, j.plan, j.report)
	if err != nil {
		return err
	}
	active := units[0]
	j.report.Unit, j.report.Model, j.report.Version = active.name, active.model, active.version
	if len(units) > 1 {
		if _, err := units.requireReady(ctx, j.plan.DeviceGroup); err != nil {
			return err
		}
	}
	storage := back.Storage
	partition := back.Partition
	if partition == "" && storage == "nethsm" {
		partition = j.plan.Partition
	}
	for _, u := range units {
		k, there, err := u.key(ctx, back.Key)
		if err != nil {
			return err
		}
		certThere, err := u.get(ctx, "/mgmt/tm/sys/crypto/cert/"+url.PathEscape(back.Cert), nil)
		if err != nil {
			return err
		}
		if !there || !certThere {
			return refusef("the previous certificate or its key is no longer on %s. Nothing was changed", u.label())
		}
		if k.SecurityType != "fips" && k.SecurityType != "nethsm" {
			return refusef("the previous key is not in an HSM, and this way never puts a software key back. Bind it on the device if that is "+
				"what you want (%s)", u.label())
		}
		if storage != "" && storage != k.SecurityType {
			return refusef("%s does not confirm the previous key's recorded security type. Check the HSM", u.label())
		}
		storage = k.SecurityType
		if back.KeyID != "" || partition != "" {
			if _, err := u.checkKeyDetails(ctx, back.Key, back.KeyID, partition); err != nil {
				return err
			}
		}
		if len(units) > 1 && storage == "fips" && back.KeyID != "" {
			ids, err := u.card(ctx)
			if err != nil {
				return err
			}
			if ids[back.KeyID] != back.Key {
				return refusef("the FIPS card of %s no longer holds the previous key. Nothing was changed", u.label())
			}
		}
	}
	current, err := units.readSlot(ctx)
	if err != nil {
		return err
	}
	restored := *back
	restored.Storage, restored.Partition = storage, partition
	changed := current.Key != back.Key
	if back.Chain == "" && current.Chain != "" && !managedChain(current.Chain, active.c.ObjectBase()) {
		return refusef("rollback would leave an unexpected operator-managed certificate chain. Check the profile before retrying")
	}
	if changed {
		err = active.c.BindSlot(ctx, sb, current.Name, back.Cert, back.Key, back.Chain, func(now f5.Slot) error {
			if !sameSlot(now, current) {
				return refusef("the profile changed before rollback. Inspect the binding before retrying")
			}
			return active.confirmKey(ctx, restored)
		})
		if err != nil {
			return err
		}
		if len(units) > 1 {
			if err := active.share(ctx, j.plan.DeviceGroup); err != nil {
				return err
			}
		}
	}
	if err := units.confirmBinding(ctx, current.Name, restored, changed); err != nil {
		return err
	}
	if changed {
		j.report.Previous = &connector.HSMObjects{Key: current.Key, Cert: current.Cert, Chain: current.Chain}
	}
	j.report.Restored = &restored
	return nil
}

// Remove removes the keys whose overlap has ended, each only when the device
// still shows the object that trstctl made and nothing on it names the key.
func (Relay) Remove(ctx context.Context, ops connector.Ops, units []*f5.Connector, plan connector.HSMPlan, report *connector.HSMReport) error {
	unlock := lockDevices(units)
	defer unlock()
	sb := connector.NewSandbox(ctx, &job{units: units}, ops)
	all, err := open(ctx, sb, units, plan, report)
	if err != nil {
		var said refusal
		if errors.As(err, &said) {
			report.Refusal = string(said)
		}
		return err
	}
	for _, o := range plan.Remove {
		why, err := removeOne(ctx, all, plan, o, report)
		if err != nil {
			var said refusal
			if !errors.As(err, &said) {
				return err
			}
			why = string(said)
		}
		if why != "" {
			o.Why = why
			report.Kept = append(report.Kept, o)
		}
	}
	return nil
}

// removeOne returns why a key is kept, or "" once it is gone.
func removeOne(ctx context.Context, units pair, plan connector.HSMPlan, o connector.HSMObjects, report *connector.HSMReport) (string, error) {
	object := strings.TrimSuffix(o.Key, ".key")
	if !connector.IsApplianceKeyObjectName(object) {
		return "trstctl did not make this key", nil
	}
	active := units[0]
	present := false
	for _, u := range units {
		k, there, err := u.key(ctx, o.Key)
		if err != nil {
			return "", err
		}
		if !there {
			continue
		}
		present = true
		by, err := u.referencedBy(ctx, o.Key)
		if err != nil {
			return "", err
		}
		if by != "" {
			return "it is still named by the " + by + " on " + u.label(), nil
		}
		if o.Storage == "" {
			o.Storage = k.SecurityType
		}
		if k.SecurityType != o.Storage || (k.SecurityType != "fips" && k.SecurityType != "nethsm") {
			return "the key's hardware storage could not be confirmed on " + u.label(), nil
		}
		if o.KeyID != "" || o.Partition != "" {
			if _, err := u.checkKeyDetails(ctx, o.Key, o.KeyID, o.Partition); err != nil {
				return "", err
			}
		}
	}
	if present {
		if len(units) > 1 {
			if _, err := units.requireReady(ctx, plan.DeviceGroup); err != nil {
				return "", err
			}
		}
		if err := removeObjects(ctx, active, units, o); err != nil {
			return "", err
		}
		if len(units) > 1 {
			if err := active.share(ctx, plan.DeviceGroup); err != nil {
				return "", err
			}
		}
		for _, u := range units {
			if _, there, err := u.key(ctx, o.Key); err != nil {
				return "", err
			} else if there {
				return "it is still on " + u.label(), nil
			}
		}
	}
	if o.Storage == "nethsm" || (!present && plan.Storage == connector.KeyStorageNetworkHSM) {
		o.Storage = "nethsm"
		report.Remained = append(report.Remained, o)
		return "", nil
	}
	if plan.DeviceCommands && plan.Storage == connector.KeyStorageOnboardHSM {
		for _, u := range units {
			ids, err := u.card(ctx)
			if err != nil {
				return "", err
			}
			for id, name := range ids {
				if name != o.Key {
					continue
				}
				if _, err := u.run(ctx, "tmsh delete sys crypto fips key "+id); err != nil {
					return "", err
				}
			}
		}
	}
	report.Removed = append(report.Removed, o)
	return "", nil
}
