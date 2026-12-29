// SPDX-License-Identifier: LicenseRef-trstctl-EE

package adcsforests

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
)

// Moves are the ordinary moves between authorities, which the free product runs.
// *api.API is the implementation: every method holds the person to the rights of
// the move's own pages.
type Moves interface {
	MoveSitesOfIssuer(ctx context.Context, tenantID, issuer string) ([]api.MoveSite, error)
	PlanIssuerMove(r *http.Request, tenantID string, req api.MoveRequest) (api.MovePlan, error)
	StartPlannedIssuerMove(ctx context.Context, r *http.Request, tenantID string, req api.MoveRequest) (api.MoveStatus, error)
	IssuerMoveStatus(ctx context.Context, tenantID, id string) (api.MoveStatus, bool, error)
	ContinueIssuerMoveAs(ctx context.Context, tenantID, id string) (api.MoveStatus, error)
	RollbackIssuerMoveAs(ctx context.Context, tenantID, id, key, reason string) (api.MoveStatus, error)
}

const (
	maxPrograms = 100
	maxGroups   = 200
	// A move names at most this many sites; the rest go with the next start.
	movePage = 100
)

// Program is a migration plan and who made it.
type Program struct {
	ID        string
	Name      string
	Plan      Plan
	CreatedBy string
	CreatedAt time.Time
}

// GroupMove is one move that a group started.
type GroupMove struct {
	ID         string    `json:"id"`
	Sites      []SiteRef `json:"sites"`
	StartedBy  string    `json:"started_by"`
	StartedAt  time.Time `json:"started_at"`
	RolledBack bool      `json:"rolled_back,omitempty"`
}

// groupRecord is what happened to one group.
type groupRecord struct {
	Decision, DecidedBy, Reason, PlanDigest, Outcome, Detail string
	DecidedAt                                                *time.Time
	Approved                                                 []byte
	Moves                                                    []GroupMove
}

// Programs lists the tenant's programs by name.
func (s *Service) Programs(ctx context.Context, tenantID string) ([]Program, error) {
	out := []Program{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT program_id::text, name, plan, created_by, created_at FROM adcs_programs
			WHERE tenant_id = $1 AND removed_at IS NULL ORDER BY name, program_id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Program
			var plan []byte
			if err := rows.Scan(&p.ID, &p.Name, &plan, &p.CreatedBy, &p.CreatedAt); err != nil {
				return err
			}
			if err := json.Unmarshal(plan, &p.Plan); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Service) program(ctx context.Context, tenantID, id string) (Program, error) {
	all, err := s.Programs(ctx, tenantID)
	for _, p := range all {
		if p.ID == id {
			return p, nil
		}
	}
	if err == nil {
		err = ErrNotFound
	}
	return Program{}, err
}

func (s *Service) groups(ctx context.Context, tenantID, programID string) (map[string]groupRecord, error) {
	out := map[string]groupRecord{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT group_id::text, decision, decided_by, reason, plan_digest, outcome, detail, decided_at, approved, moves
			FROM adcs_groups WHERE tenant_id = $1 AND program_id = $2`, tenantID, programID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var g groupRecord
			var approved, moves []byte
			if err := rows.Scan(&id, &g.Decision, &g.DecidedBy, &g.Reason, &g.PlanDigest, &g.Outcome, &g.Detail, &g.DecidedAt, &approved, &moves); err != nil {
				return err
			}
			if err := errors.Join(json.Unmarshal(approved, &g.Approved), json.Unmarshal(moves, &g.Moves)); err != nil {
				return err
			}
			out[id] = g
		}
		return rows.Err()
	})
	return out, err
}

// ProgramRequest creates a program, or replaces its plan.
type ProgramRequest struct {
	ProgramID string   `json:"program_id,omitempty"`
	Name      string   `json:"name"`
	Groups    []Group  `json:"groups"`
	Windows   []Window `json:"windows"`
}

// SaveProgram records a program. A group keeps its identifier by its forest and
// authority, so changing the plan keeps what the group already did.
func (s *Service) SaveProgram(ctx context.Context, tenantID, newID, command string, req ProgramRequest, rights func(context.Context, string) (func(authz.Permission) bool, error)) (string, error) {
	if err := s.writable(); err != nil {
		return "", err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		return "", invalid("Name the program.")
	}
	if len(req.Groups) == 0 || len(req.Groups) > maxGroups {
		return "", invalid("A program has 1 to 200 groups.")
	}
	id := newID
	all, err := s.Programs(ctx, tenantID)
	if err != nil {
		return "", err
	}
	var previous Plan
	if req.ProgramID != "" {
		p, err := s.program(ctx, tenantID, req.ProgramID)
		if err != nil {
			return "", err
		}
		id, previous = p.ID, p.Plan
	} else if len(all) >= maxPrograms {
		return "", refuse("This organization has 100 programs, the most that one holds.")
	}
	for _, p := range all {
		if p.ID != id && strings.EqualFold(p.Name, name) {
			return "", refuse("A program has this name already.")
		}
	}
	forests, err := s.Forests(ctx, tenantID)
	if err != nil {
		return "", err
	}
	windows := map[int]bool{}
	for _, w := range req.Windows {
		if w.Wave < 1 || windows[w.Wave] || !w.Until.After(w.From) {
			return "", invalid("Each wave has one time window that ends after it starts.")
		}
		windows[w.Wave] = true
	}
	plan := Plan{Windows: req.Windows, Groups: []Group{}, Writers: map[string][]string{}}
	writer, _ := events.ActorFromContext(ctx)
	seen := map[string]bool{}
	for _, g := range req.Groups {
		g.Name, g.Approver, g.CAConfig = strings.TrimSpace(g.Name), strings.TrimSpace(g.Approver), strings.TrimSpace(g.CAConfig)
		i := slices.IndexFunc(forests, func(f Forest) bool { return f.ID == g.ForestID })
		if i < 0 {
			return "", invalid("A group names a forest that does not exist.")
		}
		forest := forests[i]
		if !slices.Contains(forest.CAConfigs, g.CAConfig) {
			return "", invalid(forest.Name + " has no authority " + g.CAConfig + ".")
		}
		key := g.ForestID + "\x00" + strings.ToLower(g.CAConfig)
		if seen[key] {
			return "", invalid("The plan names " + g.CAConfig + " of " + forest.Name + " twice. One group moves one authority.")
		}
		seen[key] = true
		for name, address := range g.VerifyAddresses {
			if _, _, err := net.SplitHostPort(address); err != nil || name == "" {
				return "", invalid("Write each listener address as HOST:PORT, with the site's name, in the group " + g.Name + ".")
			}
		}
		if g.Name == "" {
			g.Name = forest.Name + ": " + caName(g.CAConfig)
		}
		if g.IssuerSource == "" || g.IssuerID == "" {
			return "", invalid("Choose the issuer of the group " + g.Name + ".")
		}
		if g.Wave < 1 || !windows[g.Wave] {
			return "", invalid("Put the group " + g.Name + " in a wave that has a time window.")
		}
		if g.Approver == "" {
			return "", invalid("Name the approver of the group " + g.Name + ".")
		}
		holds, err := rights(ctx, g.Approver)
		if err != nil {
			return "", err
		}
		if !holds(authz.CertsIssue) {
			return "", invalid(g.Approver + " cannot approve: give them the right to issue certificates, or name someone who has it.")
		}
		g.ID = uuid.NewSHA1(idSpace, []byte(id+"\x00"+key)).String()
		changed := true
		if j := slices.IndexFunc(previous.Groups, func(old Group) bool {
			return old.ForestID == g.ForestID && strings.EqualFold(old.CAConfig, g.CAConfig)
		}); j >= 0 {
			g.ID = previous.Groups[j].ID
			changed = settingsDigest(previous.Groups[j]) != settingsDigest(g)
		}
		plan.Writers[g.ID] = previous.Writers[g.ID]
		if changed && writer.Subject != "" && !slices.Contains(plan.Writers[g.ID], writer.Subject) {
			plan.Writers[g.ID] = append(plan.Writers[g.ID], writer.Subject)
		}
		plan.Groups = append(plan.Groups, g)
	}
	sort.SliceStable(plan.Groups, func(i, j int) bool { return plan.Groups[i].Wave < plan.Groups[j].Wave })
	err = record(ctx, s.Store, s.Log, tenantID, command, EventProgramSaved, ProgramSaved{ProgramID: id, Name: name, Plan: plan}, nil)
	return id, err
}

// RemoveProgram forgets a program. Its moves stay.
func (s *Service) RemoveProgram(ctx context.Context, tenantID, id string) error {
	if _, err := s.program(ctx, tenantID, id); err != nil {
		return err
	}
	return record(ctx, s.Store, s.Log, tenantID, id, EventProgramRemoved, ProgramRef{ProgramID: id}, nil)
}

// SiteView is one site of a group.
type SiteView struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	Place  string `json:"place"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	MoveID string `json:"move_id,omitempty"`
}

// GroupView is one group with where it stands.
type GroupView struct {
	Group
	Forest string `json:"forest"`
	Reach  Reach  `json:"reach"`
	// State is waiting_approval, approved, refused, moving, needs_attention,
	// moved, rolling_back, rolled_back or nothing_to_move.
	State     string     `json:"state"`
	Why       string     `json:"why,omitempty"`
	DecidedBy string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	// Digest is what an approval approves: the plan of the group and the sites it moves now.
	Digest   string     `json:"digest"`
	Pending  []SiteView `json:"to_move"`
	Cannot   []SiteView `json:"cannot_move"`
	Moved    []SiteView `json:"moved"`
	Unplaced int        `json:"unplaced"`
	// Held is how many of the pending sites wait for a later start, because one move takes
	// 100 sites of one issuer name.
	Held int `json:"held,omitempty"`
}

// ProgramView is a program and its groups.
type ProgramView struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	CreatedBy string      `json:"created_by"`
	CreatedAt time.Time   `json:"created_at"`
	Windows   []Window    `json:"windows"`
	Groups    []GroupView `json:"groups"`
}

// groupState is what one group looks like now, with what a start needs.
type groupState struct {
	view   GroupView
	record groupRecord
	// issuers holds the pending sites by the issuer name their certificates carry.
	issuers      map[string][]api.MoveSite
	pending      []SiteRef
	planDigest   string
	certificates []found
}

// settingsDigest names how a group is moved. Its name and its wave say nothing about that.
func settingsDigest(g Group) string {
	g.Name, g.Wave = "", 0
	return digestOf(g)
}

func digestOf(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return "sha256:" + crypto.SHA256Hex(raw)
}

func (s *Service) state(ctx context.Context, moves Moves, tenantID string, g Group, rec groupRecord) (groupState, error) {
	out := groupState{record: rec, issuers: map[string][]api.MoveSite{}, view: GroupView{Group: g, Pending: []SiteView{}, Cannot: []SiteView{}, Moved: []SiteView{},
		DecidedBy: rec.DecidedBy, DecidedAt: rec.DecidedAt, Reason: rec.Reason}}
	f, err := s.Forest(ctx, tenantID, g.ForestID)
	if err != nil {
		return out, err
	}
	out.view.Forest = f.Name
	if out.view.Reach, err = s.reachOf(ctx, tenantID, f); err != nil {
		return out, err
	}
	// What the group's moves did, and which certificates they took.
	taken := map[string]bool{}
	blocked := map[string]bool{}
	rolledBack, restoring, unfinished, attention, active := 0, 0, 0, 0, 0
	for _, move := range rec.Moves {
		status, started, err := moves.IssuerMoveStatus(ctx, tenantID, move.ID)
		if err != nil {
			return out, err
		}
		if move.RolledBack {
			rolledBack++
		}
		if !started {
			continue
		}
		if !move.RolledBack {
			active++
		}
		fingerprints := map[string]string{}
		for _, site := range move.Sites {
			fingerprints[site.Key] = strings.ToLower(site.Fingerprint)
		}
		for _, site := range status.Sites {
			// A site that the move could not take stays where it was, to be moved later.
			if site.State == "cannot_move" {
				blocked[site.Key] = true
				continue
			}
			if !move.RolledBack {
				taken[fingerprints[site.Key]] = true
				switch site.State {
				case "served", "installed":
				case "failed", "waiting_approval", "not_started":
					attention++
				default:
					unfinished++
				}
			}
			if move.RolledBack && site.State != "rolled_back" {
				restoring++
			}
			out.view.Moved = append(out.view.Moved, SiteView{Key: site.Key, Name: site.Name, Place: site.Place, State: site.State, Detail: site.Detail, MoveID: move.ID})
		}
	}
	certs, err := s.place(ctx, moves, tenantID, g.ForestID, g.CAConfig)
	if err != nil {
		return out, err
	}
	out.certificates = certs
	seen := map[string]bool{}
	for _, c := range certs {
		if taken[strings.ToLower(c.Fingerprint)] {
			continue
		}
		if len(c.placed()) == 0 {
			out.view.Unplaced++
			continue
		}
		for _, site := range c.placed() {
			view := SiteView{Key: site.Key, Name: site.Name, Place: site.Place}
			if site.Kind == siteRolledBack || site.Kind == "cannot_move" {
				view.State, view.Detail = "cannot_move", site.Reason
				if site.Kind == siteRolledBack {
					view.Detail = "Taken back. It can move again once the host has put the old certificate back."
				}
				out.view.Cannot = append(out.view.Cannot, view)
				continue
			}
			if seen[site.Key] {
				continue
			}
			seen[site.Key] = true
			view.State = "to_move"
			out.view.Pending = append(out.view.Pending, view)
			out.issuers[c.Issuer] = append(out.issuers[c.Issuer], site)
			out.pending = append(out.pending, SiteRef{Key: site.Key, Fingerprint: strings.ToLower(site.Fingerprint)})
		}
	}
	sort.Slice(out.pending, func(i, j int) bool { return out.pending[i].Key < out.pending[j].Key })
	for _, sites := range out.issuers {
		// Sites that a move could not take go last, so that they do not keep the others waiting.
		slices.SortStableFunc(sites, func(a, b api.MoveSite) int { return boolOrder(blocked[a.Key]) - boolOrder(blocked[b.Key]) })
		out.view.Held += max(0, len(sites)-movePage)
	}
	out.planDigest = settingsDigest(g)
	out.view.Digest = digestOf(struct {
		Plan  string
		Sites []SiteRef
	}{out.planDigest, out.pending})

	view := &out.view
	switch {
	case rec.Decision == "refused" && rec.PlanDigest == out.planDigest:
		view.State, view.Why = "refused", "The approver refused: "+rec.Reason
	case restoring > 0:
		view.State, view.Why = "rolling_back", "The hosts are putting the old certificates back. A site that stays in this state shows why next to it."
	case attention > 0:
		view.State, view.Why = "needs_attention", "A site failed or waits for an approval. Fix its cause and choose Continue, or take the group back."
	case unfinished > 0:
		view.State = "moving"
	case len(out.pending) == 0 && active > 0:
		view.State = "moved"
		if slices.ContainsFunc(view.Moved, func(s SiteView) bool { return s.State == "installed" }) {
			view.Why = "Installed, and not checked at the listener. Add the listener's address for those sites to the group, or check them yourself."
		}
	case len(out.pending) == 0 && rolledBack > 0 && rolledBack == len(rec.Moves):
		view.State, view.Why = "rolled_back", "Taken back. The hosts are not listed as sites that can move yet."
	case len(out.pending) == 0:
		view.State, view.Why = "nothing_to_move", "No certificate of this authority is installed where it can be moved."
	case rec.Decision != "approved":
		view.State, view.Why = "waiting_approval", g.Approver+" has not approved this group."
	case rec.PlanDigest != out.planDigest:
		view.State, view.Why = "waiting_approval", "The plan of this group changed after it was approved."
	case !covered(out.pending, rec.Approved):
		view.State, view.Why = "waiting_approval", "Certificates appeared after the approval. "+g.Approver+" approves the group again."
	case rolledBack > 0 && rolledBack == len(rec.Moves):
		view.State, view.Why = "rolled_back", "Taken back. It can start again."
	default:
		view.State = "approved"
	}
	if view.State != "refused" && rec.Outcome == OutcomeFailed {
		view.Why = "The last start failed: " + rec.Detail
	}
	return out, nil
}

func boolOrder(b bool) int {
	if b {
		return 1
	}
	return 0
}

// coverBytes is as much of a site's hash as an approval keeps.
const coverBytes = 16

func siteCover(site SiteRef) [coverBytes]byte {
	var out [coverBytes]byte
	_, _ = hex.Decode(out[:], []byte(crypto.SHA256Hex([]byte(site.Key + "\x00" + site.Fingerprint))[:2*coverBytes]))
	return out
}

// coverOf is what an approval keeps of the sites that it was given on.
func coverOf(sites []SiteRef) []byte {
	out := make([]byte, 0, len(sites)*coverBytes)
	for _, site := range sites {
		cover := siteCover(site)
		out = append(out, cover[:]...)
	}
	return out
}

// covered says whether every pending certificate was among those approved.
func covered(pending []SiteRef, approved []byte) bool {
	among := make(map[[coverBytes]byte]bool, len(approved)/coverBytes)
	for ; len(approved) >= coverBytes; approved = approved[coverBytes:] {
		among[[coverBytes]byte(approved[:coverBytes])] = true
	}
	for _, p := range pending {
		if !among[siteCover(p)] {
			return false
		}
	}
	return true
}

func (s *Service) states(ctx context.Context, moves Moves, tenantID string, p Program) ([]groupState, error) {
	records, err := s.groups(ctx, tenantID, p.ID)
	if err != nil {
		return nil, err
	}
	out := []groupState{}
	for _, g := range p.Plan.Groups {
		state, err := s.state(ctx, moves, tenantID, g, records[g.ID])
		if err != nil {
			return nil, err
		}
		out = append(out, state)
	}
	return out, nil
}

// Program reads a program with where each group stands.
func (s *Service) Program(ctx context.Context, moves Moves, tenantID, id string) (ProgramView, error) {
	p, err := s.program(ctx, tenantID, id)
	if err != nil {
		return ProgramView{}, err
	}
	states, err := s.states(ctx, moves, tenantID, p)
	if err != nil {
		return ProgramView{}, err
	}
	out := ProgramView{ID: p.ID, Name: p.Name, CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt, Windows: nonNil(p.Plan.Windows), Groups: []GroupView{}}
	for _, state := range states {
		out.Groups = append(out.Groups, state.view)
	}
	return out, nil
}

// PlanSite is what a start would do at one site.
type PlanSite struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Place   string `json:"place"`
	Movable bool   `json:"movable"`
	Reason  string `json:"reason,omitempty"`
}

// GroupPreview is what a start of one group would do.
type GroupPreview struct {
	GroupView
	// CanStart is false with a reason in Why when the group would not start now.
	CanStart bool       `json:"can_start"`
	Planned  []PlanSite `json:"planned"`
	// PlanNote says why the sites were not planned, when they were not.
	PlanNote string `json:"plan_note,omitempty"`
	// SharedNames says which servers of other forests share a DNS name with the group's,
	// which of them moves, and what the others need.
	SharedNames []string `json:"shared_names,omitempty"`
}

// ProgramPreview is what starting each wave would do now.
type ProgramPreview struct {
	Windows []Window       `json:"windows"`
	Groups  []GroupPreview `json:"groups"`
}

// waits says why a group of a forest cannot start now, or "".
func waits(view GroupView) string {
	if view.Reach.Known {
		return ""
	}
	since := ""
	if view.Reach.Since != nil {
		since = " since " + view.Reach.Since.UTC().Format("2006-01-02 15:04 UTC")
	}
	return "The forest " + view.Forest + " is unknown" + since + ". " + view.Reach.Why
}

func (s *Service) request(g Group, issuer string, sites []api.MoveSite) api.MoveRequest {
	req := api.MoveRequest{Issuer: issuer, ToSource: g.IssuerSource, ToID: g.IssuerID, ProfileName: g.ProfileName, OwnerID: g.OwnerID,
		Connector: g.Connector, HostProfile: g.HostProfile, Reason: "forest migration: " + g.Name}
	for _, site := range sites[:min(len(sites), movePage)] {
		req.Sites = append(req.Sites, api.MoveChoice{Key: site.Key, Confirmed: g.ConfirmSites, VerifyAddress: g.VerifyAddresses[site.Name]})
	}
	return req
}

func sortedKeys(m map[string][]api.MoveSite) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// nameSite is one server of a DNS name in a group of a program.
type nameSite struct {
	group          int
	key, place     string
	moved, managed bool
}

// nameNotes says what has to be known before anything starts about the DNS names that servers
// of several forests share. A server that trstctl already manages moves on its own. Of the
// others only one can: one managed identity carries a DNS name, so the first to move takes it.
// The result holds the notes of each group, and for the servers that cannot move from the
// program the step that they need, by site.
func nameNotes(states []groupState) (map[int][]string, map[string]string) {
	names := map[string][]nameSite{}
	order := []string{}
	for i, state := range states {
		add := func(s SiteView, moved bool) {
			name := strings.ToLower(s.Name)
			if name == "" {
				return
			}
			if names[name] == nil {
				order = append(order, name)
			}
			names[name] = append(names[name], nameSite{group: i, key: s.Key, place: s.Place, moved: moved, managed: strings.HasPrefix(s.Key, "identity:")})
		}
		for _, s := range state.view.Moved {
			if s.State != "rolled_back" {
				add(s, true)
			}
		}
		for _, s := range state.view.Pending {
			add(s, false)
		}
	}
	notes, steps := map[int][]string{}, map[string]string{}
	for _, name := range order {
		sites := names[name]
		forest := func(s nameSite) string { return states[s.group].view.Forest }
		if !slices.ContainsFunc(sites, func(s nameSite) bool { return forest(s) != forest(sites[0]) }) {
			continue
		}
		taker := max(0, slices.IndexFunc(sites, func(s nameSite) bool { return s.moved }))
		if !sites[taker].moved {
			taker = max(0, slices.IndexFunc(sites, func(s nameSite) bool { return s.managed }))
		}
		first := sites[taker]
		verb := " moves"
		if first.moved {
			verb = " has moved"
		}
		for i, other := range sites {
			if i == taker || other.moved || other.managed {
				continue
			}
			step := name + ": " + other.place + " in " + forest(other) + " cannot move from this program. One managed certificate carries a DNS name, and " +
				first.place + " in " + forest(first) + " takes it. After that one has moved, open Destinations, add the certificate and key files of " +
				other.place + ", choose Add another server, pick " + first.place + " as the first server and confirm the certificate that is there now. "
			mine, theirs := states[other.group].view.Group, states[first.group].view.Group
			if mine.IssuerSource == theirs.IssuerSource && mine.IssuerID == theirs.IssuerID {
				step += "It then gets the same new authority. Then accept its old certificate under Retirement."
			} else {
				step += "It would get the authority of " + forest(first) + "'s group, not the one that this group names. If it needs this one, give it a DNS name of its own."
			}
			steps[other.key] = step
			notes[other.group] = append(notes[other.group], step)
			if other.group != first.group {
				notes[first.group] = append(notes[first.group], name+": "+first.place+" in "+forest(first)+verb+". The server "+
					other.place+" in "+forest(other)+" needs a step by hand, which its group names.")
			}
		}
	}
	return notes, steps
}

// Preview says what starting each group would do now. It changes nothing.
func (s *Service) Preview(moves Moves, r *http.Request, tenantID, id string) (ProgramPreview, error) {
	ctx := r.Context()
	p, err := s.program(ctx, tenantID, id)
	if err != nil {
		return ProgramPreview{}, err
	}
	states, err := s.states(ctx, moves, tenantID, p)
	if err != nil {
		return ProgramPreview{}, err
	}
	out := ProgramPreview{Windows: nonNil(p.Plan.Windows), Groups: []GroupPreview{}}
	notes, steps := nameNotes(states)
	for i, state := range states {
		g := GroupPreview{GroupView: state.view, Planned: []PlanSite{}, SharedNames: notes[i]}
		for _, issuer := range sortedKeys(state.issuers) {
			plan, err := moves.PlanIssuerMove(r, tenantID, s.request(state.view.Group, issuer, state.issuers[issuer]))
			if err != nil {
				g.PlanNote = api.ErrorDetail(err)
				if g.PlanNote == "" {
					return out, err
				}
				continue
			}
			for _, site := range plan.Sites {
				planned := PlanSite{Key: site.Key, Name: site.Name, Place: site.Place, Movable: site.Movable, Reason: site.Reason}
				if step := steps[site.Key]; step != "" {
					planned.Movable, planned.Reason = false, step
				}
				g.Planned = append(g.Planned, planned)
			}
		}
		g.CanStart = (state.view.State == "approved" || state.view.State == "rolled_back") && len(state.pending) > 0
		if why := waits(state.view); why != "" {
			g.CanStart, g.Why = false, why
		}
		out.Groups = append(out.Groups, g)
	}
	return out, nil
}

// DecisionRequest is the approver's answer.
type DecisionRequest struct {
	Approve bool   `json:"approve"`
	Reason  string `json:"reason"`
	Digest  string `json:"digest"`
}

func findGroup(p Program, groupID string) (Group, error) {
	for _, g := range p.Plan.Groups {
		if g.ID == groupID {
			return g, nil
		}
	}
	return Group{}, ErrNotFound
}

// wrote reports whether subject made the program or set how this group is moved.
func wrote(p Program, g Group, subject string) bool {
	return subject == p.CreatedBy || slices.Contains(p.Plan.Writers[g.ID], subject)
}

// Decide records the named approver's answer for one group. A person who made the program
// or set how the group is moved approves it only where the installation lets one person do
// both.
func (s *Service) Decide(ctx context.Context, moves Moves, tenantID, programID, groupID, subject, command string, req DecisionRequest) error {
	if err := s.writable(); err != nil {
		return err
	}
	p, err := s.program(ctx, tenantID, programID)
	if err != nil {
		return err
	}
	g, err := findGroup(p, groupID)
	if err != nil {
		return err
	}
	if subject != g.Approver {
		return forbid("Only " + g.Approver + ", the named approver of this group, can decide it.")
	}
	if wrote(p, g, subject) {
		var alone bool
		if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			var err error
			alone, err = s.Store.SingleOperatorStandingTx(ctx, tx, tenantID, subject, authz.ApprovalCertificates)
			return err
		}); err != nil {
			return err
		}
		if !alone {
			return forbid("You made this plan, so another person approves it. Name another approver, or turn on single-operator mode if you are the only one.")
		}
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if len(req.Reason) > 500 || (!req.Approve && req.Reason == "") {
		return invalid("Give a reason of at most 500 characters when you refuse.")
	}
	records, err := s.groups(ctx, tenantID, programID)
	if err != nil {
		return err
	}
	state, err := s.state(ctx, moves, tenantID, g, records[groupID])
	if err != nil {
		return err
	}
	if why := waits(state.view); why != "" && req.Approve {
		return refuse(why + " What would be moved is not known now.")
	}
	if req.Digest != state.view.Digest {
		return refuse("The group changed since you read it. Read it again, then decide.")
	}
	return record(ctx, s.Store, s.Log, tenantID, command, EventGroupDecided, GroupDecided{ProgramID: programID, GroupID: groupID,
		Approved: req.Approve, Reason: req.Reason, Digest: state.planDigest, Covers: coverOf(state.pending)}, nil)
}

// GroupResult is what a start did with one group.
type GroupResult struct {
	GroupID string `json:"group_id"`
	Group   string `json:"group"`
	Forest  string `json:"forest"`
	Started bool   `json:"started"`
	Sites   int    `json:"sites"`
	Detail  string `json:"detail,omitempty"`
}

// WaveResult is what a start of a wave did, group by group.
type WaveResult struct {
	Wave   int           `json:"wave"`
	Groups []GroupResult `json:"groups"`
}

// StartWave starts every approved group of a wave that can start. A group that
// cannot says why, and does not stop the others.
func (s *Service) StartWave(moves Moves, r *http.Request, tenantID, programID, subject string, wave int) (WaveResult, error) {
	ctx := r.Context()
	out := WaveResult{Wave: wave, Groups: []GroupResult{}}
	if err := s.writable(); err != nil {
		return out, err
	}
	p, err := s.program(ctx, tenantID, programID)
	if err != nil {
		return out, err
	}
	i := slices.IndexFunc(p.Plan.Windows, func(w Window) bool { return w.Wave == wave })
	if i < 0 {
		return out, ErrNotFound
	}
	window, now := p.Plan.Windows[i], s.now()
	if now.Before(window.From) || !now.Before(window.Until) {
		return out, refuse("Wave " + itoa(wave) + " starts between " + window.From.UTC().Format("2006-01-02 15:04 UTC") +
			" and " + window.Until.UTC().Format("2006-01-02 15:04 UTC") + ".")
	}
	records, err := s.groups(ctx, tenantID, programID)
	if err != nil {
		return out, err
	}
	for _, g := range p.Plan.Groups {
		if g.Wave != wave {
			continue
		}
		result := GroupResult{GroupID: g.ID, Group: g.Name}
		state, err := s.state(ctx, moves, tenantID, g, records[g.ID])
		if err != nil {
			result.Detail = publicReason(err)
			out.Groups = append(out.Groups, result)
			continue
		}
		result.Forest = state.view.Forest
		switch {
		case waits(state.view) != "":
			result.Detail = waits(state.view)
		case state.view.State != "approved" && state.view.State != "rolled_back" || len(state.pending) == 0:
			result.Detail = firstOf(state.view.Why, "Nothing is left to start.")
		case !covered(state.pending, state.record.Approved) || state.record.Decision != "approved" || state.record.PlanDigest != state.planDigest:
			result.Detail = g.Approver + " approves the group again first."
		default:
			s.startGroup(ctx, moves, r, tenantID, programID, subject, state, &result)
		}
		out.Groups = append(out.Groups, result)
	}
	return out, nil
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// publicReason is what a person may read of a failure.
func publicReason(err error) string {
	var said refusal
	if errors.As(err, &said) {
		return said.sentence
	}
	if detail := api.ErrorDetail(err); detail != "" {
		return detail
	}
	return "The control plane could not finish this group. Try again; if it fails again, read the server log."
}

// startGroup starts one move for each issuer name among the group's pending
// certificates. The move is named before it starts, so that a stop in the
// middle continues it instead of making another.
func (s *Service) startGroup(ctx context.Context, moves Moves, r *http.Request, tenantID, programID, subject string, state groupState, result *GroupResult) {
	g := state.view.Group
	fail := func(moveID string, err error) {
		result.Detail = publicReason(err)
		if s.Logger != nil && api.ErrorDetail(err) == "" {
			s.Logger.Warn("a forest migration group could not start", "error", err.Error())
		}
		if err := record(ctx, s.Store, s.Log, tenantID, "", EventGroupOutcome,
			GroupOutcome{ProgramID: programID, GroupID: g.ID, MoveID: moveID, Outcome: OutcomeFailed, Detail: result.Detail}, nil); err != nil {
			result.Detail += " The result could not be recorded."
		}
	}
	for _, issuer := range sortedKeys(state.issuers) {
		req := s.request(g, issuer, state.issuers[issuer])
		plan, err := moves.PlanIssuerMove(r.WithContext(ctx), tenantID, req)
		if err != nil {
			fail("", err)
			return
		}
		if plan.Movable == 0 {
			reasons := []string{}
			for _, site := range plan.Sites {
				reasons = append(reasons, site.Name+": "+site.Reason)
			}
			fail("", refuse("No site can be moved. "+strings.Join(reasons, " ")))
			return
		}
		req.PreviewDigest = plan.Digest
		moveID := orchestrator.IssuerMoveID(tenantID, subject, plan.Digest)
		var sites []SiteRef
		for _, planned := range plan.Sites {
			for _, site := range state.issuers[issuer] {
				if site.Key == planned.Key {
					sites = append(sites, SiteRef{Key: site.Key, Fingerprint: strings.ToLower(site.Fingerprint)})
				}
			}
		}
		if err := record(ctx, s.Store, s.Log, tenantID, g.ID+":"+moveID, EventGroupStarting,
			GroupStarting{ProgramID: programID, GroupID: g.ID, MoveID: moveID, Sites: sites}, nil); err != nil {
			result.Detail = publicReason(err)
			return
		}
		status, err := moves.StartPlannedIssuerMove(ctx, r, tenantID, req)
		if err != nil {
			fail(moveID, err)
			return
		}
		result.Started, result.Sites = true, result.Sites+len(status.Sites)
		if err := record(ctx, s.Store, s.Log, tenantID, "", EventGroupOutcome,
			GroupOutcome{ProgramID: programID, GroupID: g.ID, MoveID: moveID, Outcome: OutcomeStarted}, nil); err != nil {
			result.Detail = publicReason(err)
		}
	}
}

// Continue retries what failed in a group's moves and carries on what was
// approved. It finishes what was started, also after a license has ended.
func (s *Service) Continue(ctx context.Context, moves Moves, tenantID, programID, groupID string) error {
	p, err := s.program(ctx, tenantID, programID)
	if err != nil {
		return err
	}
	if _, err := findGroup(p, groupID); err != nil {
		return err
	}
	records, err := s.groups(ctx, tenantID, programID)
	if err != nil {
		return err
	}
	ran := false
	for _, move := range records[groupID].Moves {
		if move.RolledBack {
			continue
		}
		if _, started, err := moves.IssuerMoveStatus(ctx, tenantID, move.ID); err != nil {
			return err
		} else if !started {
			continue
		}
		if _, err := moves.ContinueIssuerMoveAs(ctx, tenantID, move.ID); err != nil {
			return err
		}
		ran = true
	}
	if !ran {
		return refuse("This group has no move to continue. Start its wave.")
	}
	return nil
}

// RollbackRequest says why a group is taken back.
type RollbackRequest struct {
	Reason string `json:"reason"`
}

// Rollback puts back the certificates that a group's moves installed.
func (s *Service) Rollback(ctx context.Context, moves Moves, tenantID, programID, groupID, command string, req RollbackRequest) error {
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" || len(req.Reason) > 200 {
		return invalid("Say why the group is taken back, in at most 200 characters.")
	}
	p, err := s.program(ctx, tenantID, programID)
	if err != nil {
		return err
	}
	if _, err := findGroup(p, groupID); err != nil {
		return err
	}
	records, err := s.groups(ctx, tenantID, programID)
	if err != nil {
		return err
	}
	var failures []error
	done := 0
	for _, move := range records[groupID].Moves {
		if move.RolledBack {
			continue
		}
		if _, started, err := moves.IssuerMoveStatus(ctx, tenantID, move.ID); err != nil {
			return err
		} else if !started {
			continue
		}
		if _, err := moves.RollbackIssuerMoveAs(ctx, tenantID, move.ID, command+":"+move.ID, req.Reason); err != nil {
			failures = append(failures, err)
			continue
		}
		done++
		if err := record(ctx, s.Store, s.Log, tenantID, "", EventGroupOutcome,
			GroupOutcome{ProgramID: programID, GroupID: groupID, MoveID: move.ID, Outcome: OutcomeRolledBack, Detail: req.Reason}, nil); err != nil {
			return err
		}
	}
	switch {
	case done > 0:
		return nil
	case len(failures) > 0:
		return refuse(publicReason(failures[0]))
	}
	return refuse("This group has no installed certificate to take back.")
}
