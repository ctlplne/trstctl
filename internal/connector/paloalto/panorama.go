// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// A firewall that a Panorama manages gets its rule from a device group and its
// certificate from a template. A phase changes Panorama's configuration as it
// changes a firewall's, commits it, pushes it to exactly the firewalls of the
// approval, and then asks each firewall itself what its active configuration
// holds: a push that Panorama calls successful is not a confirmation. Every
// request to a firewall goes through Panorama (target=serial).

// defaultRetryPush is how long after a failed push the same push is not tried
// again, so that the failure is told and not only repeated.
const defaultRetryPush = 5 * time.Minute

// member is a firewall that the rule reaches: one virtual system of it.
type member struct {
	serial, vsys, group string
	name, version       string
	connected, multi    bool
	// c reaches this firewall: through Panorama, or directly.
	c *Connector
}

func (m member) id() string {
	if m.multi {
		return m.serial + "/" + m.vsys
	}
	return m.serial
}

func (m member) info() systemInfo { return systemInfo{serial: m.serial, version: m.version} }

// fleet lists the firewalls of the rule's device group and of every group below
// it, with what Panorama knows of each.
func (r *phaseRun) fleet(ctx context.Context) ([]member, error) {
	groups, err := r.groups(ctx)
	if err != nil {
		return nil, err
	}
	devices, err := r.d.c.op(ctx, r.sb, "<show><devices><all></all></devices></show>")
	if err != nil {
		return nil, err
	}
	known := map[string]*element{}
	if list := devices.child("devices"); list != nil {
		for i := range list.Nodes {
			known[list.Nodes[i].name()] = &list.Nodes[i]
		}
	}
	var out []member
	for _, group := range groups {
		base := deviceEntryPath + "/device-group/entry[@name='" + group + "']/devices"
		serials, err := r.d.c.entryNames(ctx, r.sb, "show", base)
		if err != nil {
			return nil, err
		}
		for _, serial := range serials {
			systems, err := r.d.c.entryNames(ctx, r.sb, "show", base+"/entry[@name='"+serial+"']/vsys")
			if err != nil {
				return nil, err
			}
			if len(systems) == 0 {
				systems = []string{"vsys1"}
			}
			device := known[serial]
			for _, vsys := range systems {
				if !vsysName.MatchString(vsys) {
					continue
				}
				out = append(out, member{serial: serial, vsys: vsys, group: group, name: device.value("hostname"),
					version: device.value("sw-version"), connected: device.value("connected") == "yes",
					multi: device.value("multi-vsys") == "yes" || len(systems) > 1, c: r.d.c.via(serial)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id() < out[j].id() })
	return out, nil
}

// groups is the rule's device group and every group below it; for the shared
// rulebase, every group.
func (r *phaseRun) groups(ctx context.Context) ([]string, error) {
	result, err := r.d.c.op(ctx, r.sb, "<show><dg-hierarchy></dg-hierarchy></show>")
	if err != nil {
		return nil, err
	}
	var out []string
	var walk func(e *element, below bool)
	walk = func(e *element, below bool) {
		for i := range e.Nodes {
			group := &e.Nodes[i]
			inside := below || group.name() == r.settings.DeviceGroup
			if inside && panObjectName.MatchString(group.name()) {
				out = append(out, group.name())
			}
			walk(group, inside)
		}
	}
	if hierarchy := result.child("dg-hierarchy"); hierarchy != nil {
		walk(hierarchy, r.settings.DeviceGroup == "shared")
	}
	if len(out) == 0 {
		return nil, refused("Panorama has no device group "+r.settings.DeviceGroup+".", "Check device_group on the destination.")
	}
	return out, nil
}

// place sets where the rule and the certificates are on Panorama.
func (r *phaseRun) place() {
	rules := deviceEntryPath + "/device-group/entry[@name='" + r.settings.DeviceGroup + "']"
	if r.settings.DeviceGroup == "shared" {
		rules = "/config/shared"
	}
	r.ruleAt = rules + "/" + r.settings.Rulebase + "/decryption/rules/entry[@name='" + r.settings.Rule + "']"
	holder := deviceEntryPath + "/template/entry[@name='" + r.settings.Template + "']/config/shared"
	r.into = importTarget{Template: r.settings.Template, TemplateVsys: r.settings.TemplateVsys}
	// The rule's present certificate may be a shared one of the template while
	// the new one goes into a virtual system.
	r.holders = []string{holder}
	if r.settings.TemplateVsys != "" {
		r.holders = append(r.holders, deviceEntryPath+"/template/entry[@name='"+r.settings.Template+
			"']/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='"+r.settings.TemplateVsys+"']")
	}
}

// firewallState is what one firewall's active configuration holds at the rule.
type firewallState struct {
	found        bool
	logSuccess   bool
	certificates []string
	// fingerprints of the rule's certificates, by name, and which of them a
	// local object of the firewall holds in place of the template's.
	fingerprints map[string]string
	local        []string
	// localRules are the firewall's own inbound inspection rules that are
	// evaluated before a rule of the post-rulebase.
	localRules []string
}

func (s firewallState) holds(fingerprint string) bool {
	for _, name := range s.certificates {
		if sameFingerprint(s.fingerprints[name], fingerprint) {
			return true
		}
	}
	return false
}

func (s firewallState) active() []string {
	var out []string
	for _, name := range s.certificates {
		if f := s.fingerprints[name]; f != "" {
			out = append(out, f)
		}
	}
	return out
}

// ask reads a firewall's own active configuration: the rule that Panorama pushed
// and the certificates that it names.
func (r *phaseRun) ask(ctx context.Context, m member) (firewallState, error) {
	firewall := m.c
	out := firewallState{fingerprints: map[string]string{}}
	rule, err := firewall.configEntry(ctx, r.sb, "show", "/config/panorama/vsys/entry[@name='"+m.vsys+"']/"+
		r.settings.Rulebase+"/decryption/rules/entry[@name='"+r.settings.Rule+"']")
	if err != nil {
		return out, err
	}
	if rule == nil {
		return out, nil
	}
	out.found, out.logSuccess = true, rule.value("log-success") == "yes"
	inbound := rule.at("type", "ssl-inbound-inspection")
	if inbound == nil {
		return out, nil
	}
	out.certificates = inbound.child("certificates").members()
	if single := strings.TrimSpace(inbound.Text); single != "" {
		out.certificates = []string{single}
	}
	holders := firewallHolders(m.vsys)
	for _, holder := range holders {
		names, err := firewall.entryNames(ctx, r.sb, "show", holder+"/certificate")
		if err != nil {
			return out, err
		}
		for _, name := range names {
			if !slices.Contains(out.certificates, name) {
				continue
			}
			public, err := firewall.configEntry(ctx, r.sb, "show", holder+"/certificate/entry[@name='"+name+"']/public-key")
			if err != nil {
				return out, err
			}
			if leaf := leafOf(public.value()); leaf != nil {
				out.fingerprints[name] = connector.CertificateFingerprint(leaf)
			}
			// What a template pushed says so; what does not is the
			// firewall's own and hides the template's.
			if public != nil && public.attribute("src") != "tpl" {
				out.local = append(out.local, name)
			}
		}
	}
	if r.settings.Rulebase == "post-rulebase" {
		rules, err := firewall.configEntry(ctx, r.sb, "show", deviceEntryPath+"/vsys/entry[@name='"+m.vsys+"']/rulebase/decryption/rules")
		if err != nil {
			return out, err
		}
		if rules != nil {
			for i := range rules.Nodes {
				if rules.Nodes[i].at("type", "ssl-inbound-inspection") != nil && rules.Nodes[i].value("disabled") != "yes" {
					out.localRules = append(out.localRules, rules.Nodes[i].name())
				}
			}
		}
	}
	return out, nil
}

// hidden explains a firewall that does not hold what was pushed by what it has
// of its own.
func (s firewallState) hidden(m member) error {
	if len(s.local) == 0 {
		return nil
	}
	return refused("The firewall "+cmpOr(m.name, m.serial)+" has its own certificate "+strings.Join(s.local, ", ")+", which hides what Panorama pushes.",
		"Remove or revert that local object on the firewall, then try again.")
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// covered refuses a firewall that the certificate's template does not reach.
func (r *phaseRun) covered(ctx context.Context) (map[string]bool, error) {
	base := deviceEntryPath + "/template-stack"
	stacks, err := r.d.c.entryNames(ctx, r.sb, "show", base)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, stack := range stacks {
		at := base + "/entry[@name='" + stack + "']"
		templates, err := r.d.c.configEntry(ctx, r.sb, "show", at+"/templates")
		if err != nil {
			return nil, err
		}
		if !slices.Contains(templates.members(), r.settings.Template) {
			continue
		}
		serials, err := r.d.c.entryNames(ctx, r.sb, "show", at+"/devices")
		if err != nil {
			return nil, err
		}
		for _, serial := range serials {
			out[serial] = true
		}
	}
	return out, nil
}

// pushScoped reports whether this Panorama can push one administrator's
// changes, which starts with 10.2.
func (r *phaseRun) pushScoped() bool { return r.info.holdsSeveral() }

// runPanorama does one phase for the firewalls behind a Panorama.
func (r *phaseRun) runPanorama(ctx context.Context) (orderedrollout.Answer, error) {
	r.place()
	info, err := r.d.c.systemInfo(ctx, r.sb)
	var members []member
	if err == nil {
		r.info = info
		members, err = r.fleet(ctx)
	}
	if err != nil {
		var state *outcome
		if !errors.As(err, &state) && len(r.request.Units) == 0 {
			return orderedrollout.Answer{}, fmt.Errorf("paloalto: reach Panorama: %w", err)
		}
		if state == nil {
			err = waiting("Panorama does not answer.", "Check that it is on and that the relay reaches its management address.")
		}
		ids := r.request.Units
		if len(ids) == 0 {
			ids = []string{r.settings.DeviceGroup}
		}
		return r.answerAll(ids, err), nil
	}
	// The approval names the firewalls. One that was left out is neither
	// changed nor pushed to; one that left the group is reported.
	var intended []member
	present := map[string]bool{}
	for _, m := range members {
		present[m.id()] = true
		if len(r.request.Units) == 0 || slices.Contains(r.request.Units, m.id()) {
			intended = append(intended, m)
		}
	}
	if len(intended) == 0 {
		return r.answerAll(cmpIDs(r.request.Units, r.settings.DeviceGroup),
			refused("No firewall of the approval is in the device group "+r.settings.DeviceGroup+".", "Check the group, then approve the rollout again.")), nil
	}
	old := 0
	r.oldest = r.info.version
	for _, m := range intended {
		if !m.info().holdsSeveral() {
			old, r.oldest = old+1, m.version
		}
	}
	r.single = !r.info.holdsSeveral() || old == len(intended)
	mixed := old > 0 && old < len(intended) && r.info.holdsSeveral()

	units := make([]orderedrollout.Unit, 0, len(intended))
	for _, m := range intended {
		units = append(units, orderedrollout.Unit{ID: m.id(), Name: m.name, Kind: "firewall", Version: m.version,
			State: orderedrollout.UnitDone, Proof: map[string]string{"rule": r.settings.Rule, "device_group": m.group}})
	}
	for _, id := range r.request.Units {
		if !present[id] {
			u := orderedrollout.Unit{ID: id, Kind: "firewall"}
			applyOutcome(&u, refused("This firewall is no longer in the device group of the rule.", "Put it back, or leave it out of the run."))
			units = append(units, u)
		}
	}

	answer := orderedrollout.Answer{}
	each := func(do func(i int, m member) error) {
		for i, m := range intended {
			if len(r.request.Only) > 0 && !slices.Contains(r.request.Only, m.id()) {
				continue
			}
			err := do(i, m)
			if wait := applyOutcome(&units[i], err); wait > 0 && (answer.Again == 0 || wait < answer.Again) {
				answer.Again = wait
			}
		}
	}
	all := func(err error) { each(func(int, member) error { return err }) }
	refuseMixed := func(m member) error {
		if mixed && !m.info().holdsSeveral() {
			return refused("This firewall runs PAN-OS "+m.version+" and shares its rule with newer firewalls. It keeps only one certificate of a rule, the first by name, so trstctl cannot tell which one it would hold.",
				"Either move the firewalls older than 10.2 into a device group of their own with their own rule, or leave them out of this run. "+
					"A firewall that is left out is not changed: once the server has the new certificate, sessions through it to this server end until you update its rule yourself.")
		}
		return nil
	}

	switch r.request.Phase {
	case orderedrollout.PhaseCheck:
		r.panoramaCheck(ctx, each, all, refuseMixed)
	case orderedrollout.PhaseObserve:
		r.observeFleet(ctx, intended, units, &answer, all)
	default:
		r.deliver(ctx, intended, units, each, all, refuseMixed)
	}
	// Proof that belongs to the Panorama change.
	for i := range units {
		for k, v := range r.proof {
			if units[i].Proof != nil && units[i].Proof[k] == "" {
				units[i].Proof[k] = v
			}
		}
		units[i].At = time.Now().UTC()
	}
	if len(r.request.Only) > 0 {
		units = slices.DeleteFunc(units, func(u orderedrollout.Unit) bool { return !slices.Contains(r.request.Only, u.ID) })
	}
	answer.Units = units
	return answer, nil
}

func cmpIDs(ids []string, fallback string) []string {
	if len(ids) > 0 {
		return ids
	}
	return []string{fallback}
}

func (r *phaseRun) answerAll(ids []string, err error) orderedrollout.Answer {
	answer := orderedrollout.Answer{}
	for _, id := range ids {
		u := orderedrollout.Unit{ID: id, Kind: "firewall", At: time.Now().UTC()}
		answer.Again = applyOutcome(&u, err)
		answer.Units = append(answer.Units, u)
	}
	return answer
}

func (r *phaseRun) panoramaCheck(ctx context.Context, each func(func(int, member) error), all func(error), refuseMixed func(member) error) {
	if err := r.check(ctx); err != nil {
		all(err)
		return
	}
	covered, err := r.covered(ctx)
	if err != nil {
		all(err)
		return
	}
	held, err := r.heldBack(ctx)
	if err != nil {
		all(err)
		return
	}
	each(func(_ int, m member) error {
		if err := refuseMixed(m); err != nil {
			return err
		}
		if !covered[m.serial] {
			return refused("The template "+r.settings.Template+" does not reach this firewall, so the certificate would not arrive.",
				"Add the template to the firewall's template stack, or name a template of that stack.")
		}
		if err := held(m.serial); err != nil {
			return err
		}
		if !m.connected {
			return waiting("The firewall is not connected to Panorama.", "Bring it back, or leave it out of the run.")
		}
		state, err := r.ask(ctx, m)
		if err != nil {
			return waiting("The firewall did not answer through Panorama.", "Check the firewall's connection.")
		}
		if old := r.request.Old; old != nil && !state.holds(old.Fingerprint) && (r.request.New == nil || !state.holds(r.request.New.Fingerprint)) {
			if err := state.hidden(m); err != nil {
				return err
			}
			return refused("The rule on this firewall does not hold the certificate that is being replaced.",
				"Push Panorama's configuration to the firewall, then try again.")
		}
		if len(state.localRules) > 0 {
			return refused("The firewall's own rule "+strings.Join(state.localRules, ", ")+" is evaluated before the rule of the post-rulebase, so it may decide about the sessions.",
				"Remove the local rule, or move the inspection rule to the pre-rulebase.")
		}
		return nil
	})
}

// wanted is what a firewall must hold when the phase is done, and a sentence for
// one that does not hold it.
func (r *phaseRun) wanted(state firewallState) bool {
	fingerprint, old := "", ""
	if r.request.New != nil {
		fingerprint = r.request.New.Fingerprint
	}
	if r.request.Old != nil {
		old = r.request.Old.Fingerprint
	}
	switch r.request.Phase {
	case orderedrollout.PhaseAdd:
		return state.holds(fingerprint)
	case orderedrollout.PhaseRemove:
		return state.holds(fingerprint) && !state.holds(old)
	}
	return state.holds(old) && !state.holds(fingerprint)
}

// deliver changes Panorama, pushes to the firewalls that do not have the change,
// and asks each of them.
func (r *phaseRun) deliver(ctx context.Context, intended []member, units []orderedrollout.Unit, each func(func(int, member) error), all func(error), refuseMixed func(member) error) {
	blocked := map[int]error{}
	if r.request.Phase == orderedrollout.PhaseAdd {
		covered, err := r.covered(ctx)
		if err != nil {
			all(err)
			return
		}
		for i, m := range intended {
			if err := refuseMixed(m); err != nil {
				blocked[i] = err
			} else if !covered[m.serial] {
				blocked[i] = refused("The template "+r.settings.Template+" does not reach this firewall.", "Add the template to its stack.")
			}
		}
		// A firewall that cannot take the change must not get it with the
		// others' push of the same rule: nothing is changed.
		if len(blocked) > 0 {
			each(func(i int, _ member) error {
				if err := blocked[i]; err != nil {
					return err
				}
				return waiting("Another firewall of the group cannot take the change yet.", "See the refused firewall.")
			})
			return
		}
	}
	// A push from before 10.2 sends everything that is committed. Nothing is
	// committed here while a firewall has changes of others waiting.
	if !r.pushScoped() {
		held, err := r.heldBack(ctx)
		if err != nil {
			all(err)
			return
		}
		for i, m := range intended {
			if err := held(m.serial); err != nil {
				blocked[i] = err
			}
		}
		if len(blocked) > 0 {
			each(func(i int, _ member) error {
				if err := blocked[i]; err != nil {
					return err
				}
				return waiting("Another firewall of the group has changes of somebody else waiting, so nothing was changed.", "See the refused firewall.")
			})
			return
		}
	}
	// Panorama's own configuration first: the same steps as on a firewall.
	if err := r.phase(ctx); err != nil {
		all(err)
		return
	}
	states := map[string]firewallState{}
	var missing []member
	outcomes := map[string]error{}
	for _, m := range intended {
		if !m.connected {
			outcomes[m.id()] = waiting("The firewall is not connected to Panorama. The push to it waits until it is back.",
				"Bring it back, or leave it out of the run.")
			continue
		}
		state, err := r.ask(ctx, m)
		if err != nil {
			outcomes[m.id()] = waiting("The firewall did not answer through Panorama.", "Check the firewall's connection.")
			continue
		}
		states[m.id()] = state
		if !r.wanted(state) {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		for id, err := range r.push(ctx, missing) {
			outcomes[id] = err
		}
		for _, m := range missing {
			if outcomes[m.id()] != nil {
				continue
			}
			state, err := r.ask(ctx, m)
			if err != nil {
				outcomes[m.id()] = waiting("The firewall did not answer through Panorama.", "Check the firewall's connection.")
				continue
			}
			states[m.id()] = state
			if !r.wanted(state) {
				if err := state.hidden(m); err != nil {
					outcomes[m.id()] = err
				} else {
					outcomes[m.id()] = failed("Panorama pushed, and the firewall's active configuration does not hold the change.",
						"Look at the rule and certificate on the firewall, then try again.")
				}
			}
		}
	}
	each(func(i int, m member) error {
		units[i].Active = states[m.id()].active()
		return outcomes[m.id()]
	})
}

// push sends the committed change to the firewalls that do not have it, one
// device group at a time, and returns what stands against each that is not done.
func (r *phaseRun) push(ctx context.Context, missing []member) map[string]error {
	out := map[string]error{}
	if now, err := r.firewallNow(ctx); err == nil {
		r.clockOffset = now.Sub(time.Now().UTC())
	}
	every := func(members []member, err error) map[string]error {
		for _, m := range members {
			out[m.id()] = err
		}
		return out
	}
	jobs, err := r.d.c.jobs(ctx, r.sb, "")
	if err != nil {
		return every(missing, err)
	}
	var ours []deviceJob
	for _, j := range jobs {
		if j.kind == "CommitAll" && j.running() {
			r.proof["push_job"] = strconv.Itoa(j.id)
			return every(missing, working("A push runs on Panorama."))
		}
		if j.kind == "CommitAll" && j.user == r.settings.CommitAdmin && j.describe == r.description() {
			ours = append(ours, j)
		}
	}
	// A push that failed moments ago is told, not repeated.
	var due []member
	for _, m := range missing {
		var last *deviceJob
		for i := range ours {
			if _, listed := ours[i].devices[m.serial]; listed && (last == nil || ours[i].id > last.id) {
				last = &ours[i]
			}
		}
		if last != nil && last.devices[m.serial] != "OK" && time.Since(last.seenEnd(r.clockOffset)) < r.d.RetryPush {
			out[m.id()] = failed(fmt.Sprintf("Push job %d failed on this firewall.", last.id), "Look at the job on Panorama; trstctl pushes again after a while.")
			continue
		}
		due = append(due, m)
	}
	groups := map[string][]member{}
	for _, m := range due {
		groups[m.group] = append(groups[m.group], m)
	}
	names := make([]string, 0, len(groups))
	for group := range groups {
		names = append(names, group)
	}
	sort.Strings(names)
	for _, group := range names {
		send := groups[group]
		if !r.pushScoped() {
			// Asked again directly before each push.
			held, err := r.heldBack(ctx)
			if err != nil {
				every(send, err)
				continue
			}
			send = slices.DeleteFunc(slices.Clone(send), func(m member) bool {
				err := held(m.serial)
				if err != nil {
					out[m.id()] = err
				}
				return err != nil
			})
		}
		if len(send) > 0 {
			r.pushGroup(ctx, group, send, out)
		}
	}
	return out
}

func (r *phaseRun) pushGroup(ctx context.Context, group string, members []member, out map[string]error) {
	set := func(err error) {
		for _, m := range members {
			out[m.id()] = err
		}
	}
	var b strings.Builder
	b.WriteString("<commit-all><shared-policy><device-group><entry name=\"" + group + "\"><devices>")
	listed := map[string]bool{}
	for _, m := range members {
		if !listed[m.serial] {
			listed[m.serial] = true
			b.WriteString("<entry name=\"" + m.serial + "\"/>")
		}
	}
	b.WriteString("</devices></entry></device-group>")
	writeXMLElement(&b, "description", r.description())
	if r.pushScoped() {
		writeXMLMembers(&b, "admin", []string{r.settings.CommitAdmin})
	}
	b.WriteString("<include-template>yes</include-template></shared-policy></commit-all>")
	body, err := r.d.c.commitRequest(ctx, r.sb, map[string]string{"type": "commit", "action": "all", "cmd": b.String()})
	if err != nil {
		set(r.lockedOr(ctx, fmt.Errorf("push: %w", err)))
		return
	}
	id, err := commitJobID(body)
	if err != nil || id == "" {
		set(cmpErr(err, errors.New("Panorama started no push")))
		return
	}
	r.proof["push_job"] = id
	deadline := time.Now().Add(r.d.Wait)
	for {
		jobs, err := r.d.c.jobs(ctx, r.sb, id)
		if err != nil || len(jobs) != 1 {
			set(cmpErr(err, errors.New("Panorama does not know the push job")))
			return
		}
		job := jobs[0]
		if !job.running() {
			for _, m := range members {
				if job.devices[m.serial] != "OK" {
					out[m.id()] = failed("Push job "+id+" failed on this firewall.", "Look at the job on Panorama, clear the cause, then try again.")
				}
			}
			return
		}
		if time.Now().After(deadline) {
			set(working("Push job " + id + " runs on Panorama."))
			return
		}
		select {
		case <-ctx.Done():
			set(ctx.Err())
			return
		case <-time.After(min(time.Second, r.d.Wait)):
		}
	}
}

func cmpErr(err, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}

// heldBack reads what a Panorama that can only push everything says about its
// firewalls, and returns the question whether a push to one of them would send
// along what another administrator committed and did not push. A Panorama from
// 10.2 pushes one administrator's changes, and nothing is asked.
//
// The job list shows the commits since the last successful push to a firewall.
// A push can carry the templates alone, and the job does not say what it
// carried; so where trstctl has nothing of its own waiting, the firewall must
// also be in sync with the shared policy. What trstctl itself committed and did
// not push leaves it out of sync by trstctl's doing, and the job list decides
// alone. No status is read for templates.
func (r *phaseRun) heldBack(ctx context.Context) (func(serial string) error, error) {
	if r.pushScoped() {
		return func(string) error { return nil }, nil
	}
	jobs, err := r.d.c.jobs(ctx, r.sb, "")
	if err != nil {
		return nil, err
	}
	behind, err := r.behind(ctx)
	if err != nil {
		return nil, err
	}
	return func(serial string) error {
		pushed := 0
		for _, j := range jobs {
			if j.kind == "CommitAll" && !j.running() && j.devices[serial] == "OK" {
				pushed = max(pushed, j.id)
			}
		}
		if pushed == 0 {
			return refused("Panorama's job list shows no push to this firewall, so trstctl cannot tell what a push from this Panorama version would send along.",
				"Push to the firewall once by hand, then try again.")
		}
		ours := false
		for _, j := range jobs {
			if j.kind != "Commit" || j.id <= pushed || j.result == "FAIL" {
				continue
			}
			if j.user != r.settings.CommitAdmin {
				return refused("This firewall is behind Panorama: "+j.user+" committed changes that were not pushed to it, and a push from this Panorama version would send them.",
					"Push those changes when they may go, then try again.")
			}
			ours = true
		}
		if behind[serial] && !ours {
			return refused("This firewall is behind Panorama: it did not get policy changes that others committed, and a push from this Panorama version would send them.",
				"Push those changes when they may go, then try again.")
		}
		return nil
	}, nil
}

// behind names the firewalls that do not have all of the shared policy.
func (r *phaseRun) behind(ctx context.Context) (map[string]bool, error) {
	result, err := r.d.c.op(ctx, r.sb, "<show><devicegroups></devicegroups></show>")
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	if groups := result.child("devicegroups"); groups != nil {
		for i := range groups.Nodes {
			devices := groups.Nodes[i].child("devices")
			if devices == nil {
				continue
			}
			for j := range devices.Nodes {
				if status := devices.Nodes[j].value("shared-policy-status"); status != "" && status != "In Sync" {
					out[devices.Nodes[j].name()] = true
				}
			}
		}
	}
	return out, nil
}

// observeFleet looks for each connection in the logs of the firewalls that the
// rule reaches. A connection passes one of them.
func (r *phaseRun) observeFleet(ctx context.Context, intended []member, units []orderedrollout.Unit, answer *orderedrollout.Answer, all func(error)) {
	if _, err := r.read(ctx); err != nil {
		all(err)
		return
	}
	probes, info, fingerprint, err := r.freshProbes()
	if err != nil {
		all(err)
		return
	}
	found := make([]int, len(probes))
	for i := range found {
		found[i] = -1
	}
	outcomes := make([]error, len(intended))
	taken := map[string]bool{}
	for i, m := range intended {
		if !m.connected {
			outcomes[i] = waiting("The firewall is not connected to Panorama.", "Bring it back, or leave it out of the run.")
			continue
		}
		at := *r
		d := *r.d
		d.c = m.c
		at.d, at.info = &d, m.info()
		at.proof = units[i].Proof
		seen, err := at.entries(ctx, probes, found, i, info.SerialNumber, fingerprint, taken, m.serial)
		if err != nil {
			outcomes[i] = err
			continue
		}
		if seen == 0 {
			units[i].Why = "Active configuration confirmed; no connection of ours went through this firewall."
			units[i].Proof["traffic"] = "active configuration confirmed; no connection of ours went through this firewall"
		}
	}
	var missing error
	for p, unit := range found {
		if unit < 0 {
			missing = waiting("No firewall's log has an entry for the connection to "+probes[p].To+" yet. The connection was made, but nothing shows that it was inspected.",
				"If this stays, check which firewall the traffic passes and that the rule matches it.")
		}
	}
	for i := range intended {
		err := outcomes[i]
		if err == nil {
			err = missing
		}
		why := units[i].Why
		wait := applyOutcome(&units[i], err)
		if err == nil {
			units[i].Why = why
		}
		if wait > 0 && (answer.Again == 0 || wait < answer.Again) {
			answer.Again = wait
		}
	}
}
