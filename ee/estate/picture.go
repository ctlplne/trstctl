// SPDX-License-Identifier: LicenseRef-trstctl-EE

package estate

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Viewer is what one person may see at this moment.
type Viewer struct {
	All    bool
	Units  []string
	Owners bool
}

// Seen is the installations a viewer may see. Every count, list and export is
// made from these alone, so nothing tells how much there is beside them.
func (s *Service) Seen(ctx context.Context, tenantID string, v Viewer) ([]Installation, error) {
	all, err := (Register{s.Store}).Installations(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(i Installation) bool { return !v.All && !slices.Contains(v.Units, i.BusinessUnit) }), nil
}

// UnitsOf returns the business units a reader was given.
func (s *Service) UnitsOf(ctx context.Context, tenantID, subject string) ([]string, error) {
	var units []string
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT business_units FROM estate_viewers WHERE tenant_id = $1 AND subject = $2`, tenantID, subject).Scan(&units)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return units, err
}

// InstallationView is an installation as a person reads it.
type InstallationView struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	BusinessUnit string `json:"business_unit"`
	Method       string `json:"method"`
	URL          string `json:"url,omitempty"`
	ShareID      string `json:"share_id"`
	// KeyFingerprint is for comparing with what the installation shows.
	KeyFingerprint string     `json:"key_fingerprint"`
	Import         *Upload    `json:"import,omitempty"`
	RegisteredAt   time.Time  `json:"registered_at"`
	RemovedAt      *time.Time `json:"removed_at,omitempty"`
	DataTakenAt    *time.Time `json:"data_taken_at,omitempty"`
	ReceivedAt     *time.Time `json:"received_at,omitempty"`
	AgeSeconds     int64      `json:"age_seconds,omitempty"`
	Stale          bool       `json:"stale"`
	Items          int        `json:"items"`
	Missing        []string   `json:"missing"`
	Why            string     `json:"why"`
	LastAttemptAt  *time.Time `json:"last_attempt_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	NextCollectAt  *time.Time `json:"next_collect_at,omitempty"`
}

// view says how current an installation's data is, and why.
func (s *Service) view(i Installation) InstallationView {
	v := InstallationView{ID: i.ID, Name: i.Name, BusinessUnit: i.BusinessUnit, Method: i.Method, URL: i.URL, ShareID: i.ShareID,
		KeyFingerprint: i.KeyFingerprint(),
		RegisteredAt:   i.RegisteredAt, RemovedAt: i.RemovedAt, DataTakenAt: i.TakenAt, ReceivedAt: i.ReceivedAt, Items: i.Items,
		Missing: nonNil(i.Missing), LastAttemptAt: i.LastAttemptAt, LastError: i.LastError, NextCollectAt: i.NextCollectAt}
	limit := 30 * 24 * time.Hour
	if i.Method == MethodNetwork {
		limit = max(2*i.Interval, 48*time.Hour)
	}
	switch i.TakenAt {
	case nil:
		v.Stale = true
		v.Why = "No data has arrived yet."
		if i.Method == MethodFile {
			v.Why += " Carry its export here and import it."
		}
	default:
		age := s.now().Sub(*i.TakenAt)
		v.AgeSeconds, v.Stale = int64(age.Seconds()), age > limit
		if v.Stale {
			v.Why = fmt.Sprintf("The data is %d days old.", int(age.Hours()/24))
		}
	}
	if i.LastError != "" {
		v.Why = strings.TrimSpace(v.Why + " The last collection failed: " + i.LastError)
	}
	if s.writable() != nil {
		v.Why = strings.TrimSpace(v.Why + " Nothing new is collected or imported because the license is not in force now.")
	}
	return v
}

// The attributes that installations can disagree on.
var attributes = []string{"algorithm", "application", "business_unit", "issuer", "key_bits", "not_after", "owner", "status", "subject"}

// The text of each attribute of a fact, empty when unknown.
var attributeSQL = map[string]string{
	"algorithm": "f.algorithm", "application": "f.application", "business_unit": "f.business_unit", "issuer": "f.issuer",
	"key_bits": "coalesce(nullif(f.key_bits, 0)::text, '')", "owner": "f.owner", "status": "f.status", "subject": "f.subject",
	"not_after": `coalesce(to_char(f.not_after AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), '')`,
}

// ownerFact says whether an attribute comes from an owner record, which needs its
// own permission. The business unit of the business_unit view is the center's own.
func ownerFact(attribute string) bool { return attribute == "owner" || attribute == "application" }

func valuesOf(attribute string) string {
	x := attributeSQL[attribute]
	return `coalesce(array_agg(DISTINCT ` + x + `) FILTER (WHERE ` + x + ` <> ''), '{}')`
}

// seenFacts is the facts of the installations $2 of tenant $1.
const seenFacts = `estate_facts f WHERE f.tenant_id = $1 AND f.installation_id = ANY($2::uuid[])`

// merged is one row per certificate, key or use; $3 is the current instant.
func merged(extra string) string {
	return `SELECT f.identity, min(f.class) AS class, coalesce(max(nullif(f.name, '')), '') AS name,
		CASE WHEN bool_or(f.strength = 'weak') THEN 'weak' WHEN bool_or(f.strength = 'acceptable') THEN 'acceptable' ELSE coalesce(max(f.strength), '') END AS strength,
		bool_or(f.quantum_vulnerable) AS quantum_vulnerable, bool_or(f.out_of_policy) AS out_of_policy,
		bool_and(f.unknown_algorithm) AS unknown_algorithm, bool_or(` + atRisk("f", "$3") + `) AS at_risk,
		coalesce(max(f.migration_target), '') AS migration_target, count(*) AS places` + extra + `
		FROM ` + seenFacts + ` GROUP BY f.identity`
}

// Views of the estate.
var views = []string{"algorithm", "issuer", "owner", "application", "business_unit", "readiness"}

// grouped is one row per item and group value of a view, with the item's verdicts.
func grouped(view string) string {
	switch view {
	case "business_unit":
		// The unit is the one the center registered the installation under.
		return `SELECT m.*, u.value FROM (` + merged("") + `) m JOIN (
			SELECT DISTINCT f.identity, i.business_unit AS value FROM estate_facts f
			  JOIN estate_installations i ON i.tenant_id = $1 AND i.installation_id = f.installation_id
			 WHERE f.tenant_id = $1 AND f.installation_id = ANY($2::uuid[])) u ON u.identity = m.identity`
	case "readiness":
		return `SELECT m.*, CASE WHEN m.unknown_algorithm THEN 'unknown' WHEN NOT m.quantum_vulnerable THEN 'ready'
			WHEN m.migration_target <> '' THEN 'replacement known' ELSE 'no replacement yet' END AS value FROM (` + merged("") + `) m`
	default:
		// A disagreement counts as decided only while the decision covers every value
		// that this viewer sees.
		return `SELECT m.*, CASE cardinality(m.seen) WHEN 0 THEN 'unknown' WHEN 1 THEN m.seen[1] ELSE coalesce(d.value, 'conflicting') END AS value
			FROM (` + merged(", "+valuesOf(view)+" AS seen") + `) m
			LEFT JOIN estate_decisions d ON d.tenant_id = $1 AND d.identity = m.identity AND d.attribute = '` + view + `'
			  AND m.seen <@ d.considered AND d.value = ANY(m.seen)`
	}
}

// Counts are the totals of what a viewer sees.
type Counts struct {
	Items             int `json:"items"`
	Certificates      int `json:"certificates"`
	Keys              int `json:"keys"`
	AtRisk            int `json:"at_risk"`
	QuantumVulnerable int `json:"quantum_vulnerable"`
	UnknownAlgorithm  int `json:"unknown_algorithm"`
	Conflicts         int `json:"conflicts"`
}

// Group is the counts of one value of a view.
type Group struct {
	Value             string `json:"value"`
	Items             int    `json:"items"`
	AtRisk            int    `json:"at_risk"`
	QuantumVulnerable int    `json:"quantum_vulnerable"`
}

// Picture is one view of the estate.
type Picture struct {
	View          string             `json:"view"`
	Risk          bool               `json:"risk"`
	Total         Counts             `json:"total"`
	Groups        []Group            `json:"groups"`
	Truncated     bool               `json:"truncated"`
	Installations []InstallationView `json:"installations"`
	NotCovered    []string           `json:"not_covered"`
}

const maxGroups = 200

func ids(installations []Installation) []string {
	out := make([]string, 0, len(installations))
	for _, i := range installations {
		out = append(out, i.ID)
	}
	return out
}

func checkView(view string, v Viewer) (string, error) {
	if view == "" {
		view = "algorithm"
	}
	if !slices.Contains(views, view) {
		return "", refuse("view must be one of %s.", strings.Join(views, ", "))
	}
	if !v.Owners && ownerFact(view) {
		return "", refuseAs(http.StatusForbidden, "Seeing owners and applications needs the permission owners:read.")
	}
	return view, nil
}

// notCovered says what a report of these installations leaves out.
func (s *Service) notCovered(seen []Installation) []string {
	out := []string{"Only what each installation observed is covered. Something that is not listed is not known to be absent."}
	for _, i := range seen {
		v := s.view(i)
		if v.Stale || v.LastError != "" {
			out = append(out, i.Name+": "+v.Why)
		}
		for _, m := range i.Missing {
			out = append(out, i.Name+": "+m)
		}
	}
	return out
}

// Picture counts the estate by one view.
func (s *Service) Picture(ctx context.Context, tenantID string, v Viewer, view string, risk bool) (Picture, error) {
	out := Picture{Risk: risk, Groups: []Group{}, Installations: []InstallationView{}}
	view, err := checkView(view, v)
	if err != nil {
		return out, err
	}
	out.View = view
	seen, err := s.Seen(ctx, tenantID, v)
	if err != nil {
		return out, err
	}
	for _, i := range seen {
		out.Installations = append(out.Installations, s.view(i))
	}
	out.NotCovered = s.notCovered(seen)
	args := []any{tenantID, ids(seen), s.now(), risk}
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE class = 'certificate'), count(*) FILTER (WHERE class = 'key'),
				count(*) FILTER (WHERE at_risk), count(*) FILTER (WHERE quantum_vulnerable), count(*) FILTER (WHERE unknown_algorithm)
			FROM (`+merged("")+`) m WHERE NOT $4 OR m.at_risk`, args...).Scan(&out.Total.Items, &out.Total.Certificates, &out.Total.Keys,
			&out.Total.AtRisk, &out.Total.QuantumVulnerable, &out.Total.UnknownAlgorithm); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT value, count(*), count(*) FILTER (WHERE at_risk), count(*) FILTER (WHERE quantum_vulnerable)
			FROM (`+grouped(view)+`) g WHERE NOT $4 OR g.at_risk GROUP BY value ORDER BY 3 DESC, 2 DESC, value LIMIT `+strconv.Itoa(maxGroups+1), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g Group
			if err := rows.Scan(&g.Value, &g.Items, &g.AtRisk, &g.QuantumVulnerable); err != nil {
				return err
			}
			out.Groups = append(out.Groups, g)
		}
		return rows.Err()
	})
	if err != nil {
		return out, err
	}
	if len(out.Groups) > maxGroups {
		out.Groups, out.Truncated = out.Groups[:maxGroups], true
	}
	conflicts, err := s.conflicts(ctx, tenantID, seen, v, "", 0)
	for _, c := range conflicts {
		if c.Open {
			out.Total.Conflicts++
		}
	}
	return out, err
}

// ConflictValue is what one installation says.
type ConflictValue struct {
	Value          string     `json:"value"`
	InstallationID string     `json:"installation_id"`
	Installation   string     `json:"installation"`
	ObservedAt     *time.Time `json:"observed_at,omitempty"`
}

// Decision is what a person chose, and why.
type Decision struct {
	Value  string    `json:"value"`
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// Conflict is one attribute of one certificate or key on which installations disagree.
type Conflict struct {
	Identity  string          `json:"identity"`
	Attribute string          `json:"attribute"`
	Name      string          `json:"name,omitempty"`
	Values    []ConflictValue `json:"values"`
	Open      bool            `json:"open"`
	Decision  *Decision       `json:"decision,omitempty"`
}

// conflicts lists disagreements among the seen installations, ordered by item and
// attribute: all of them, or one item's, or the page after a cursor.
func (s *Service) conflicts(ctx context.Context, tenantID string, seen []Installation, v Viewer, identity string, limit int) ([]Conflict, error) {
	var pairs, differ []string
	for _, a := range attributes {
		if !v.Owners && ownerFact(a) {
			continue
		}
		pairs = append(pairs, "('"+a+"', "+attributeSQL[a]+")")
		// The smallest and largest differ exactly when two values are reported,
		// which is found without sorting every sighting.
		value := "nullif(" + attributeSQL[a] + ", '')"
		differ = append(differ, "min("+value+") <> max("+value+")")
	}
	// Only what two installations saw can disagree; a use of one place never does.
	query := `WITH shared AS (SELECT f.identity FROM ` + seenFacts + ` AND f.identity NOT LIKE 'local:%'
			AND ($3 = '' OR f.identity = $3) GROUP BY f.identity HAVING count(*) > 1 AND (` + strings.Join(differ, " OR ") + `)),
		said AS (SELECT f.identity, v.attribute, v.value, f.installation_id, f.observed_at, f.name FROM estate_facts f
			CROSS JOIN LATERAL (VALUES ` + strings.Join(pairs, ", ") + `) v(attribute, value)
			WHERE f.tenant_id = $1 AND f.installation_id = ANY($2::uuid[]) AND f.identity = ANY(ARRAY(SELECT identity FROM shared)) AND v.value <> ''),
		differing AS (SELECT identity, attribute FROM said GROUP BY identity, attribute HAVING count(DISTINCT value) > 1
			AND ($3 = '' OR identity = $3) ORDER BY identity, attribute`
	if limit > 0 {
		query += " LIMIT " + strconv.Itoa(limit)
	}
	query += `)
		SELECT s.identity, s.attribute, s.value, s.installation_id::text, s.observed_at, s.name, d.value, d.reason, d.decided_by, d.decided_at, d.considered
		  FROM said s JOIN differing x ON x.identity = s.identity AND x.attribute = s.attribute
		  LEFT JOIN estate_decisions d ON d.tenant_id = $1 AND d.identity = s.identity AND d.attribute = s.attribute
		 ORDER BY s.identity, s.attribute, s.installation_id`
	names := map[string]string{}
	for _, i := range seen {
		names[i.ID] = i.Name
	}
	out := []Conflict{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, tenantID, ids(seen), identity)
		if err != nil {
			return err
		}
		defer rows.Close()
		var considered []string
		var decision *Decision
		finish := func() {
			if len(out) == 0 || decision == nil {
				return
			}
			c := &out[len(out)-1]
			// A decision made on values that this viewer does not all see, or before a
			// new value arrived, does not answer the disagreement the viewer sees.
			present := false
			for _, v := range c.Values {
				if !slices.Contains(considered, v.Value) {
					return
				}
				present = present || v.Value == decision.Value
			}
			if present {
				c.Decision, c.Open = decision, false
			}
		}
		for rows.Next() {
			var id, attribute, value, installation, name string
			var observed, at *time.Time
			var chosen, reason, by *string
			var among []string
			if err := rows.Scan(&id, &attribute, &value, &installation, &observed, &name, &chosen, &reason, &by, &at, &among); err != nil {
				return err
			}
			if n := len(out); n == 0 || out[n-1].Identity != id || out[n-1].Attribute != attribute {
				finish()
				out = append(out, Conflict{Identity: id, Attribute: attribute, Name: name, Values: []ConflictValue{}, Open: true})
				decision, considered = nil, among
				if chosen != nil {
					decision = &Decision{Value: *chosen, Reason: *reason, By: *by, At: *at}
				}
			}
			c := &out[len(out)-1]
			c.Values = append(c.Values, ConflictValue{Value: value, InstallationID: installation, Installation: names[installation], ObservedAt: observed})
		}
		finish()
		return rows.Err()
	})
	return out, err
}

// Page is a part of a longer list.
type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

func openCursor(cursor string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", refuse("cursor is not one this list returned.")
	}
	return string(raw), nil
}

func sealCursor(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// Conflicts returns one page of disagreements.
func (s *Service) Conflicts(ctx context.Context, tenantID string, v Viewer, limit int, cursor string) (Page[Conflict], error) {
	out := Page[Conflict]{Items: []Conflict{}}
	after, err := openCursor(cursor)
	if err != nil {
		return out, err
	}
	seen, err := s.Seen(ctx, tenantID, v)
	if err != nil {
		return out, err
	}
	all, err := s.conflicts(ctx, tenantID, seen, v, "", 0)
	if err != nil {
		return out, err
	}
	start := sort.Search(len(all), func(i int) bool { return after == "" || all[i].Identity+"\x00"+all[i].Attribute > after })
	end := min(start+limit, len(all))
	out.Items = append(out.Items, all[start:end]...)
	if end < len(all) {
		out.NextCursor = sealCursor(all[end-1].Identity + "\x00" + all[end-1].Attribute)
	}
	return out, nil
}

// Decide records which value holds, and why. The installations' own data stays.
func (s *Service) Decide(ctx context.Context, tenantID string, v Viewer, identity, attribute, value, reason string) (Conflict, error) {
	var none Conflict
	if err := s.writable(); err != nil {
		return none, err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) < 3 || len(reason) > 500 {
		return none, refuse("Say why, in 3 to 500 characters.")
	}
	seen, err := s.Seen(ctx, tenantID, v)
	if err != nil {
		return none, err
	}
	current := func() (Conflict, error) {
		found, err := s.conflicts(ctx, tenantID, seen, v, identity, 0)
		for _, c := range found {
			if c.Attribute == attribute {
				return c, err
			}
		}
		if err == nil {
			err = refuseAs(http.StatusNotFound, "Installations do not disagree on this any more.")
		}
		return none, err
	}
	c, err := current()
	if err != nil {
		return none, err
	}
	var considered []string
	for _, said := range c.Values {
		considered = append(considered, said.Value)
	}
	sort.Strings(considered)
	considered = slices.Compact(considered)
	if !slices.Contains(considered, value) {
		return none, refuse("Choose one of the values that an installation reports.")
	}
	if err := s.record(ctx, tenantID, EventConflictDecided, ConflictDecided{Identity: identity, Attribute: attribute, Value: value,
		Reason: reason, Considered: considered}); err != nil {
		return none, err
	}
	return current()
}

// Place is one installation's sighting of an item.
type Place struct {
	InstallationID string     `json:"installation_id"`
	Installation   string     `json:"installation"`
	Locations      []string   `json:"locations"`
	ObservedAt     *time.Time `json:"observed_at,omitempty"`
	DataTakenAt    time.Time  `json:"data_taken_at"`
	Evidence       string     `json:"evidence"`
}

// Item is one certificate, key or use across the estate. An attribute on which
// installations disagree is empty until somebody decides, and is named in
// Conflicts either way.
type Item struct {
	Identity          string     `json:"identity"`
	Class             string     `json:"class"`
	Name              string     `json:"name"`
	Algorithm         string     `json:"algorithm,omitempty"`
	KeyBits           int        `json:"key_bits,omitempty"`
	Issuer            string     `json:"issuer,omitempty"`
	Subject           string     `json:"subject,omitempty"`
	NotAfter          *time.Time `json:"not_after,omitempty"`
	Owner             string     `json:"owner,omitempty"`
	Application       string     `json:"application,omitempty"`
	BusinessUnit      string     `json:"business_unit,omitempty"`
	Strength          string     `json:"strength,omitempty"`
	QuantumVulnerable bool       `json:"quantum_vulnerable"`
	OutOfPolicy       bool       `json:"out_of_policy"`
	AtRisk            bool       `json:"at_risk"`
	MigrationTarget   string     `json:"migration_target,omitempty"`
	Places            []Place    `json:"places"`
	Conflicts         []string   `json:"conflicts"`
}

// ItemFilter narrows the items to one group of a view, or to what is at risk.
type ItemFilter struct {
	View, Value string
	Risk        bool
	Limit       int
	Cursor      string
}

// Items lists the estate with what must move first at the top: at risk before
// the rest, then exposed to a quantum computer, then seen in more than one place.
func (s *Service) Items(ctx context.Context, tenantID string, v Viewer, f ItemFilter) (Page[Item], error) {
	out := Page[Item]{Items: []Item{}}
	seen, err := s.Seen(ctx, tenantID, v)
	if err != nil {
		return out, err
	}
	source := `SELECT m.*, '' AS value FROM (` + merged("") + `) m`
	if f.View != "" {
		if f.View, err = checkView(f.View, v); err != nil {
			return out, err
		}
		source = grouped(f.View)
	}
	after, err := openCursor(f.Cursor)
	if err != nil {
		return out, err
	}
	afterScore, afterID := 8, ""
	if after != "" {
		score, id, ok := strings.Cut(after, " ")
		n, err := strconv.Atoi(score)
		if !ok || err != nil {
			return out, refuse("cursor is not one this list returned.")
		}
		afterScore, afterID = n, id
	}
	const score = `(CASE WHEN at_risk THEN 4 ELSE 0 END + CASE WHEN quantum_vulnerable THEN 2 ELSE 0 END + CASE WHEN places > 1 THEN 1 ELSE 0 END)`
	var identities []string
	var scores []int
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT identity, `+score+` FROM (`+source+`) g
			WHERE (NOT $4 OR at_risk) AND ($5 = '' OR value = $6)
			  AND (`+score+` < $7 OR (`+score+` = $7 AND identity > $8))
			ORDER BY 2 DESC, identity LIMIT $9`, tenantID, ids(seen), s.now(), f.Risk, f.View, f.Value, afterScore, afterID, f.Limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				return err
			}
			identities, scores = append(identities, id), append(scores, n)
		}
		return rows.Err()
	})
	if err != nil {
		return out, err
	}
	if len(identities) > f.Limit {
		identities = identities[:f.Limit]
		out.NextCursor = sealCursor(strconv.Itoa(scores[f.Limit-1]) + " " + identities[f.Limit-1])
	}
	facts, err := s.sightings(ctx, tenantID, seen, identities)
	if err != nil {
		return out, err
	}
	decided, err := s.decisions(ctx, tenantID, identities)
	if err != nil {
		return out, err
	}
	byID := map[string]*Item{}
	out.Items = make([]Item, len(identities))
	for i, id := range identities {
		out.Items[i] = Item{Identity: id, Places: []Place{}, Conflicts: []string{}}
		byID[id] = &out.Items[i]
	}
	grouped := map[string][]sighting{}
	for _, f := range facts {
		grouped[f.Identity] = append(grouped[f.Identity], f)
	}
	for id, all := range grouped {
		s.fill(byID[id], all, decided, v)
	}
	return out, nil
}

// sighting is a fact with the installation it came from.
type sighting struct {
	Fact
	installation Installation
}

// sightings reads the facts of the given items, or every seen fact when
// identities is nil, ordered by item and installation.
func (s *Service) sightings(ctx context.Context, tenantID string, seen []Installation, identities []string) ([]sighting, error) {
	byID := map[string]Installation{}
	for _, i := range seen {
		byID[i.ID] = i
	}
	var out []sighting
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT f.installation_id::text, `+factColumns+` FROM `+seenFacts+`
			AND ($3::text[] IS NULL OR f.identity = ANY($3::text[])) ORDER BY f.identity, f.installation_id`, tenantID, ids(seen), identities)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f sighting
			var installation string
			if err := rows.Scan(&installation, &f.Identity, &f.Class, &f.Name, &f.Algorithm, &f.KeyBits, &f.Issuer, &f.Subject, &f.NotAfter,
				&f.Owner, &f.Application, &f.BusinessUnit, &f.Status, &f.Strength, &f.QuantumVulnerable, &f.OutOfPolicy, &f.UnknownAlgorithm,
				&f.MigrationTarget, &f.Locations, &f.ObservedAt, &f.Evidence, &f.Digest); err != nil {
				return err
			}
			f.installation = byID[installation]
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

type decided struct {
	value      string
	considered []string
}

func (s *Service) decisions(ctx context.Context, tenantID string, identities []string) (map[string]decided, error) {
	out := map[string]decided{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT identity, attribute, value, considered FROM estate_decisions
			WHERE tenant_id = $1 AND ($2::text[] IS NULL OR identity = ANY($2::text[]))`, tenantID, identities)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var identity, attribute string
			var d decided
			if err := rows.Scan(&identity, &attribute, &d.value, &d.considered); err != nil {
				return err
			}
			out[identity+"\x00"+attribute] = d
		}
		return rows.Err()
	})
	return out, err
}

func textOf(f Fact, attribute string) string {
	switch attribute {
	case "algorithm":
		return f.Algorithm
	case "application":
		return f.Application
	case "business_unit":
		return f.BusinessUnit
	case "issuer":
		return f.Issuer
	case "owner":
		return f.Owner
	case "status":
		return f.Status
	case "subject":
		return f.Subject
	case "key_bits":
		if f.KeyBits > 0 {
			return strconv.Itoa(f.KeyBits)
		}
	case "not_after":
		if f.NotAfter != nil {
			return f.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

// fill builds one item from what each installation says about it.
func (s *Service) fill(item *Item, all []sighting, decisions map[string]decided, v Viewer) {
	soon := s.now().Add(30 * 24 * time.Hour)
	for _, f := range all {
		item.Class, item.Name = f.Class, pickName(item.Name, f.Name)
		item.QuantumVulnerable, item.OutOfPolicy = item.QuantumVulnerable || f.QuantumVulnerable, item.OutOfPolicy || f.OutOfPolicy
		item.AtRisk = item.AtRisk || f.Strength == "weak" || f.OutOfPolicy || (f.NotAfter != nil && f.NotAfter.Before(soon))
		if weight[f.Strength] > weight[item.Strength] {
			item.Strength = f.Strength
		}
		item.MigrationTarget = pickName(item.MigrationTarget, f.MigrationTarget)
		place := Place{InstallationID: f.installation.ID, Installation: f.installation.Name, Locations: nonNil(f.Locations),
			ObservedAt: f.ObservedAt, Evidence: f.Evidence}
		if f.installation.TakenAt != nil {
			place.DataTakenAt = *f.installation.TakenAt
		}
		item.Places = append(item.Places, place)
	}
	for _, attribute := range attributes {
		if !v.Owners && ownerFact(attribute) {
			continue
		}
		var said []string
		for _, f := range all {
			if value := textOf(f.Fact, attribute); value != "" && !slices.Contains(said, value) {
				said = append(said, value)
			}
		}
		value := ""
		if len(said) == 1 {
			value = said[0]
		} else if len(said) > 1 {
			item.Conflicts = append(item.Conflicts, attribute)
			d, ok := decisions[item.Identity+"\x00"+attribute]
			if ok && slices.Contains(said, d.value) && !slices.ContainsFunc(said, func(x string) bool { return !slices.Contains(d.considered, x) }) {
				value = d.value
			}
		}
		switch attribute {
		case "algorithm":
			item.Algorithm = value
		case "application":
			item.Application = value
		case "business_unit":
			item.BusinessUnit = value
		case "issuer":
			item.Issuer = value
		case "owner":
			item.Owner = value
		case "subject":
			item.Subject = value
		case "key_bits":
			item.KeyBits, _ = strconv.Atoi(value)
		case "not_after":
			item.NotAfter = instant(value)
		}
	}
}

func pickName(a, b string) string {
	if b > a {
		return b
	}
	return a
}

// Point is the counts of the seen installations at one moment.
type Point struct {
	At                time.Time `json:"at"`
	Items             int       `json:"items"`
	AtRisk            int       `json:"at_risk"`
	QuantumVulnerable int       `json:"quantum_vulnerable"`
	UnknownAlgorithm  int       `json:"unknown_algorithm"`
	Installations     int       `json:"installations"`
}

const maxPoints = 500

// Progress is the line over time: at each arrival of data, the sum of what each
// seen installation last reported. Something two installations hold counts in both.
func (s *Service) Progress(ctx context.Context, tenantID string, v Viewer) ([]Point, error) {
	seen, err := s.Seen(ctx, tenantID, v)
	if err != nil {
		return nil, err
	}
	out := []Point{}
	latest := map[string]Point{}
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT installation_id::text, at, items, at_risk, quantum_vulnerable, unknown_algorithm
			FROM estate_history WHERE tenant_id = $1 AND installation_id = ANY($2::uuid[]) ORDER BY at, installation_id`, tenantID, ids(seen))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var p Point
			if err := rows.Scan(&id, &p.At, &p.Items, &p.AtRisk, &p.QuantumVulnerable, &p.UnknownAlgorithm); err != nil {
				return err
			}
			latest[id] = p
			sum := Point{At: p.At, Installations: len(latest)}
			for _, each := range latest {
				sum.Items, sum.AtRisk = sum.Items+each.Items, sum.AtRisk+each.AtRisk
				sum.QuantumVulnerable, sum.UnknownAlgorithm = sum.QuantumVulnerable+each.QuantumVulnerable, sum.UnknownAlgorithm+each.UnknownAlgorithm
			}
			out = append(out, sum)
		}
		return rows.Err()
	})
	if len(out) > maxPoints {
		out = out[len(out)-maxPoints:]
	}
	return out, err
}

// ViewerGrant is the business units a reader may see.
type ViewerGrant struct {
	Subject       string   `json:"subject"`
	BusinessUnits []string `json:"business_units"`
}

// Viewers lists the readers that have business units.
func (s *Service) Viewers(ctx context.Context, tenantID string) ([]ViewerGrant, error) {
	out := []ViewerGrant{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT subject, business_units FROM estate_viewers
			WHERE tenant_id = $1 AND cardinality(business_units) > 0 ORDER BY subject LIMIT 1000`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g ViewerGrant
			if err := rows.Scan(&g.Subject, &g.BusinessUnits); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// SetViewer replaces a reader's business units. Taking them all away needs no license.
func (s *Service) SetViewer(ctx context.Context, tenantID string, g ViewerGrant) (ViewerGrant, error) {
	g.Subject = strings.TrimSpace(g.Subject)
	if g.Subject == "" || len(g.Subject) > 200 || len(g.BusinessUnits) > 100 {
		return g, refuse("Name the reader, and at most 100 business units.")
	}
	units := []string{}
	for _, u := range g.BusinessUnits {
		if u = strings.TrimSpace(u); u != "" && len(u) <= 100 {
			units = append(units, u)
		}
	}
	sort.Strings(units)
	g.BusinessUnits = slices.Compact(units)
	if len(g.BusinessUnits) > 0 {
		if err := s.writable(); err != nil {
			return g, err
		}
	}
	return g, s.record(ctx, tenantID, EventViewerSet, ViewerSet(g))
}
