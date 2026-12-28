// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
)

// The kinds of records.
const (
	kindRelease   = "release"
	kindSite      = "site"
	kindRollout   = "rollout"
	kindCenter    = "center"
	kindExemption = "exemption"
)

// record is one kept thing. mentions lists the places that hold a person or free
// text; they are stored apart, in this order.
type entity interface {
	kind() string
	id() string
	mentions() []*string
}

// The states of a release.
const (
	ReleaseDraft     = "draft"
	ReleasePublished = "published"
)

// Release is a named set of settings. Once published it never changes.
type Release struct {
	ID          string        `json:"id"`
	Number      int           `json:"number"`
	Name        string        `json:"name"`
	Description string        `json:"description,omitempty"`
	State       string        `json:"state"`
	CreatedBy   string        `json:"created_by"`
	CreatedAt   time.Time     `json:"created_at"`
	ApprovedBy  string        `json:"approved_by,omitempty"`
	ApprovedAt  *time.Time    `json:"approved_at,omitempty"`
	Kinds       []string      `json:"kinds"`
	Digest      string        `json:"digest"`
	ChangeSet   api.ChangeSet `json:"change_set"`
}

func (r *Release) kind() string { return kindRelease }
func (r *Release) id() string   { return r.ID }
func (r *Release) mentions() []*string {
	return append([]*string{&r.Name, &r.Description, &r.CreatedBy, &r.ApprovedBy}, changeSetMentions(&r.ChangeSet)...)
}

// changeSetMentions are the places of a change set that can name a person.
func changeSetMentions(cs *api.ChangeSet) []*string {
	var out []*string
	for i := range cs.Members {
		m := &cs.Members[i]
		out = append(out, &m.Subject, &m.DisplayName, &m.Email)
	}
	for i := range cs.Owners {
		o := &cs.Owners[i]
		out = append(out, &o.Name, &o.Email)
		for j := range o.EscalationChain {
			out = append(out, &o.EscalationChain[j])
		}
	}
	for i := range cs.SecretProjects {
		for j := range cs.SecretProjects[i].Members {
			out = append(out, &cs.SecretProjects[i].Members[j].Subject)
		}
	}
	return out
}

// The kinds of settings that a release can hold, as a change set names them.
var allKinds = []string{"profiles", "policy", "issuers", "deployment_targets", "notification_channels",
	"report_schedules", "members", "owners", "agent_roles", "secret_projects"}

// kindsOf lists the kinds that a change set holds.
func kindsOf(cs api.ChangeSet) []string {
	present := map[string]bool{"profiles": len(cs.Profiles) > 0, "policy": cs.Policy != nil, "issuers": len(cs.Issuers) > 0,
		"deployment_targets": len(cs.DeploymentTargets) > 0, "notification_channels": len(cs.NotificationChannels) > 0,
		"report_schedules": len(cs.ReportSchedules) > 0, "members": len(cs.Members) > 0, "owners": len(cs.Owners) > 0,
		"agent_roles": len(cs.AgentRoles) > 0, "secret_projects": len(cs.SecretProjects) > 0}
	out := []string{}
	for _, k := range allKinds {
		if present[k] {
			out = append(out, k)
		}
	}
	return out
}

// Ref names one object of a change set, as a plan names it.
type Ref struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

// The names that a plan gives the objects of each list.
const (
	objProfile  = "profile"
	objPolicy   = "policy"
	objIssuer   = "issuer"
	objTarget   = "deployment_target"
	objChannel  = "notification_channel"
	objSchedule = "report_schedule"
	objMember   = "member"
	objOwner    = "owner"
	objAgent    = "agent_roles"
	objProject  = "secret_project"
)

// filter keeps the entries of list whose ref keep accepts.
func filter[T any](list []T, kind string, key func(T) string, keep func(Ref) bool) []T {
	var out []T
	for _, x := range list {
		if keep(Ref{Kind: kind, Key: strings.TrimSpace(key(x))}) {
			out = append(out, x)
		}
	}
	return out
}

// only keeps the objects of cs that keep accepts.
func only(cs api.ChangeSet, keep func(Ref) bool) api.ChangeSet {
	out := api.ChangeSet{Name: cs.Name, Description: cs.Description}
	out.Profiles = filter(cs.Profiles, objProfile, func(x api.BaselineProfile) string { return x.Name }, keep)
	out.Issuers = filter(cs.Issuers, objIssuer, func(x api.BaselineIssuer) string { return x.Key }, keep)
	out.DeploymentTargets = filter(cs.DeploymentTargets, objTarget, func(x api.BaselineDeploymentTarget) string { return x.Key }, keep)
	out.NotificationChannels = filter(cs.NotificationChannels, objChannel, func(x api.BaselineNotificationChannel) string { return x.ChannelType }, keep)
	out.ReportSchedules = filter(cs.ReportSchedules, objSchedule, func(x api.BaselineReportSchedule) string { return x.Key }, keep)
	out.Members = filter(cs.Members, objMember, func(x api.BaselineMember) string { return x.Subject }, keep)
	out.Owners = filter(cs.Owners, objOwner, func(x api.ChangeOwner) string { return x.Key }, keep)
	out.AgentRoles = filter(cs.AgentRoles, objAgent, func(x api.ChangeAgentRoles) string { return x.AgentID }, keep)
	out.SecretProjects = filter(cs.SecretProjects, objProject, func(x api.ChangeSecretProject) string { return x.Slug }, keep)
	if cs.Policy != nil && keep(Ref{Kind: objPolicy, Key: ""}) {
		out.Policy = cs.Policy
	}
	return out
}

// refsOf lists the objects of a change set.
func refsOf(cs api.ChangeSet) []Ref {
	out := []Ref{}
	only(cs, func(r Ref) bool { out = append(out, r); return false })
	return out
}

// refOfState maps the object that a plan names to its ref. The policy is one
// object and has no key of its own in a change set.
func refOfState(kind, key string) Ref {
	if kind == objPolicy {
		key = ""
	}
	return Ref{Kind: kind, Key: key}
}

// merge adds to kept the objects of more that kept does not hold, so that the value
// recorded first, from before the first attempt, is the one that is put back.
func merge(kept, more api.ChangeSet) api.ChangeSet {
	held := map[Ref]bool{}
	for _, r := range refsOf(kept) {
		held[r] = true
	}
	fresh := only(more, func(r Ref) bool { return !held[r] })
	out := kept
	out.Profiles = append(slices.Clone(kept.Profiles), fresh.Profiles...)
	out.Issuers = append(slices.Clone(kept.Issuers), fresh.Issuers...)
	out.DeploymentTargets = append(slices.Clone(kept.DeploymentTargets), fresh.DeploymentTargets...)
	out.NotificationChannels = append(slices.Clone(kept.NotificationChannels), fresh.NotificationChannels...)
	out.ReportSchedules = append(slices.Clone(kept.ReportSchedules), fresh.ReportSchedules...)
	out.Members = append(slices.Clone(kept.Members), fresh.Members...)
	out.Owners = append(slices.Clone(kept.Owners), fresh.Owners...)
	out.AgentRoles = append(slices.Clone(kept.AgentRoles), fresh.AgentRoles...)
	out.SecretProjects = append(slices.Clone(kept.SecretProjects), fresh.SecretProjects...)
	if out.Policy == nil {
		out.Policy = fresh.Policy
	}
	return out
}

// What the center asks a site to do.
const (
	ActionNone     = "none"
	ActionFollow   = "follow"
	ActionTakeBack = "take_back"
	// ActionHold says that the rollout is paused or halted: nothing new is applied.
	ActionHold = "hold"
)

// Ask is what the center asks of one site now.
type Ask struct {
	Action    string `json:"action"`
	RolloutID string `json:"rollout_id,omitempty"`
	ReleaseID string `json:"release_id,omitempty"`
}

// Site is one installation that the center offers releases to.
type Site struct {
	ID string `json:"id"` // the installation of the estate register
	// EnrollmentID names the site in the documents that travel.
	EnrollmentID string `json:"enrollment_id"`
	Name         string `json:"name"`
	// CenterName is what the site is told this center is called.
	CenterName string    `json:"center_name"`
	Reader     string    `json:"reader"`
	EnrolledBy string    `json:"created_by"`
	EnrolledAt time.Time `json:"enrolled_at"`
	Removed    bool      `json:"removed,omitempty"`
	Offer      Ask       `json:"offer"`
	// OfferSequence grows with every change of what is asked, so that a site can
	// refuse an offer that is older than one it has seen.
	OfferSequence int64      `json:"offer_sequence"`
	Report        *Report    `json:"report,omitempty"`
	HeardAt       *time.Time `json:"heard_at,omitempty"`
}

func (s *Site) kind() string { return kindSite }
func (s *Site) id() string   { return s.ID }
func (s *Site) mentions() []*string {
	out := []*string{&s.Name, &s.CenterName, &s.Reader, &s.EnrolledBy}
	if s.Report != nil {
		out = append(out, s.Report.mentions()...)
	}
	return out
}

// The states of a rollout.
const (
	RolloutRunning   = "running"
	RolloutPaused    = "paused"
	RolloutHalted    = "halted"
	RolloutCompleted = "completed"
	RolloutWithdrawn = "taken_back"
)

// LeftOut records that a site is not waited for, and why.
type LeftOut struct {
	SiteID    string    `json:"site_id"`
	Reason    string    `json:"reason"`
	DecidedBy string    `json:"decided_by"`
	At        time.Time `json:"at"`
}

// Rollout offers one release stage by stage.
type Rollout struct {
	ID        string     `json:"id"`
	ReleaseID string     `json:"release_id"`
	Stages    [][]string `json:"stages"`
	// Open is the number of the stages whose sites are offered the release.
	Open  int    `json:"open_stages"`
	State string `json:"state"`
	Why   string `json:"why,omitempty"`
	// Stops counts the pauses and halts, so that each one is resumed by its own decision.
	Stops     int       `json:"stops,omitempty"`
	StartedBy string    `json:"started_by"`
	StartedAt time.Time `json:"started_at"`
	LeftOut   []LeftOut `json:"left_out,omitempty"`
	TakenBack []string  `json:"taken_back,omitempty"`
}

func (r *Rollout) kind() string { return kindRollout }
func (r *Rollout) id() string   { return r.ID }
func (r *Rollout) mentions() []*string {
	out := []*string{&r.Why, &r.StartedBy}
	for i := range r.LeftOut {
		out = append(out, &r.LeftOut[i].Reason, &r.LeftOut[i].DecidedBy)
	}
	return out
}

func (r *Rollout) leftOut(site string) bool {
	return slices.ContainsFunc(r.LeftOut, func(l LeftOut) bool { return l.SiteID == site })
}

// stageOf is the number of the stage that holds the site, from 1, or 0.
func (r *Rollout) stageOf(site string) int {
	for i, stage := range r.Stages {
		if slices.Contains(stage, site) {
			return i + 1
		}
	}
	return 0
}

// The states of a site for one release.
const (
	StateNone      = "none"
	StateOffered   = "offered"
	StateApplying  = "applying"
	StatePending   = "awaiting_approval"
	StatePartial   = "partial"
	StateFailed    = "failed"
	StateApplied   = "applied"
	StateRefused   = "refused"
	StateTakenBack = "taken_back"
)

// Applied keeps what one applied release replaced.
type Applied struct {
	ReleaseID   string                  `json:"release_id"`
	Number      int                     `json:"number"`
	Name        string                  `json:"name"`
	ChangeSet   api.ChangeSet           `json:"change_set"`
	Undo        api.ChangeSet           `json:"undo"`
	NotRestored []api.ChangeNotRestored `json:"not_restored,omitempty"`
	At          time.Time               `json:"at"`
	By          string                  `json:"by"`
}

// Item says how applying one object went.
type Item struct {
	Kind    string `json:"kind"`
	Key     string `json:"key"`
	Outcome string `json:"outcome"`
	Error   string `json:"error,omitempty"`
}

// Offered is the release that the newest offer of a center names.
type Offered struct {
	Action     string    `json:"action"`
	Sequence   int64     `json:"sequence"`
	ReceivedAt time.Time `json:"received_at"`
	RolloutID  string    `json:"rollout_id,omitempty"`
	Release    *Release  `json:"release,omitempty"`
}

// Center is one center that this installation takes part with, and where it stands.
type Center struct {
	ID          string     `json:"id"` // the enrollment
	Name        string     `json:"name"`
	PublicJWKS  string     `json:"public_jwks"`
	Fingerprint string     `json:"key_fingerprint"`
	Kinds       []string   `json:"kinds"`
	URL         string     `json:"url,omitempty"`
	CAPEM       string     `json:"ca_pem,omitempty"`
	Egress      []string   `json:"private_egress_cidrs,omitempty"`
	AcceptedBy  string     `json:"agreed_by"`
	AcceptedAt  time.Time  `json:"accepted_at"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	Offer       *Offered   `json:"offer,omitempty"`
	// State and Why say how the offered release stands here.
	State string `json:"state"`
	Why   string `json:"why,omitempty"`
	Items []Item `json:"items,omitempty"`
	// History is what was applied, newest last; a take back removes the newest.
	History        []Applied  `json:"history,omitempty"`
	Drift          []Ref      `json:"drift,omitempty"`
	DriftCheckedAt *time.Time `json:"drift_checked_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
}

func (c *Center) kind() string { return kindCenter }
func (c *Center) id() string   { return c.ID }
func (c *Center) mentions() []*string {
	out := []*string{&c.Name, &c.AcceptedBy, &c.Why}
	if c.Offer != nil && c.Offer.Release != nil {
		out = append(out, c.Offer.Release.mentions()...)
	}
	for i := range c.Items {
		out = append(out, &c.Items[i].Key, &c.Items[i].Error)
	}
	for i := range c.Drift {
		out = append(out, &c.Drift[i].Key)
	}
	for i := range c.History {
		h := &c.History[i]
		out = append(out, &h.By)
		out = append(out, changeSetMentions(&h.ChangeSet)...)
		out = append(out, changeSetMentions(&h.Undo)...)
		for j := range h.NotRestored {
			out = append(out, &h.NotRestored[j].Key)
		}
	}
	return out
}

func (c *Center) applied() *Applied {
	if len(c.History) == 0 {
		return nil
	}
	return &c.History[len(c.History)-1]
}

// Exemption is a local setting that stays different from a release for a time.
type Exemption struct {
	ID       string `json:"id"`
	CenterID string `json:"center_id"`
	Object   Ref    `json:"object"`
	// The accountable person, why, what protects instead and until when.
	AccountableOwner    string     `json:"accountable_owner"`
	Reason              string     `json:"reason"`
	CompensatingControl string     `json:"compensating_control"`
	EndsAt              time.Time  `json:"ends_at"`
	GrantedBy           string     `json:"granted_by"`
	GrantedAt           time.Time  `json:"granted_at"`
	ClosedBy            string     `json:"closed_by,omitempty"`
	ClosedAt            *time.Time `json:"closed_at,omitempty"`
	ClosureEvidence     string     `json:"closure_evidence,omitempty"`
	// ExpiryTold says that the end of an open exemption was announced.
	ExpiryTold bool `json:"expiry_told,omitempty"`
}

func (e *Exemption) kind() string { return kindExemption }
func (e *Exemption) id() string   { return e.ID }
func (e *Exemption) mentions() []*string {
	return []*string{&e.Object.Key, &e.AccountableOwner, &e.Reason, &e.CompensatingControl, &e.GrantedBy, &e.ClosedBy, &e.ClosureEvidence}
}

// open says whether the exemption still excuses the difference.
func (e *Exemption) open(now time.Time) bool { return e.ClosedAt == nil && e.EndsAt.After(now) }

func newEntity(kind string) entity {
	switch kind {
	case kindRelease:
		return &Release{}
	case kindSite:
		return &Site{}
	case kindRollout:
		return &Rollout{}
	case kindCenter:
		return &Center{}
	case kindExemption:
		return &Exemption{}
	}
	return nil
}

// split takes the people and free text out of a record and returns both.
func split(e entity) (body []byte, mentions []string, err error) {
	whole, err := json.Marshal(e)
	if err != nil {
		return nil, nil, err
	}
	// Work on a copy, so that the caller's record keeps its values.
	blank := newEntity(e.kind())
	if err := json.Unmarshal(whole, blank); err != nil {
		return nil, nil, err
	}
	for _, p := range blank.mentions() {
		mentions = append(mentions, *p)
		*p = ""
	}
	body, err = json.Marshal(blank)
	return body, mentions, err
}

// join puts the people and free text back.
func join(kind string, body []byte, mentions map[int]string) (entity, error) {
	e := newEntity(kind)
	if err := json.Unmarshal(body, e); err != nil {
		return nil, err
	}
	for i, p := range e.mentions() {
		*p = mentions[i]
	}
	return e, nil
}
