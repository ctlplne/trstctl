// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/migration"
)

var errMCPAssessment = errors.New("inconsistent migration assessment")

// The JSON decoder normally keeps the last count or members array when
// a key repeats. Reject ambiguous evidence and ambiguous requests alike.
func mcpAssessmentUniqueKeys(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	// The deepest supported structure is waves -> members -> identity.
	// Keep recursion bounded even for unknown fields in future responses.
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 8 {
			return false
		}
		tok, err := d.Token()
		if err != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				key, e := d.Token()
				k, ok := key.(string)
				// Field names are ASCII. Require that before folding case.
				if strings.IndexFunc(k, func(r rune) bool { return r > 127 }) >= 0 {
					return false
				}
				k = strings.ToLower(k)
				if e != nil || !ok || seen[k] {
					return false
				}
				seen[k] = true
				if !value(depth + 1) {
					return false
				}
			}
		case json.Delim('['):
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
		default:
			return true
		}
		_, err = d.Token()
		return err == nil
	}
	if !value(0) {
		return false
	}
	_, err := d.Token()
	return errors.Is(err, io.EOF)
}

func mcpAssessmentRequest(raw json.RawMessage) (migration.Plan, bool, error) {
	var draft migrationAssessRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&draft) != nil || !mcpAssessmentUniqueKeys(raw) {
		return migration.Plan{}, false, errMCPAssessment
	}
	plan, err := draft.validatedPlan()
	return plan, draft.RevokePredecessors, err
}

func mcpAssessmentBody(raw json.RawMessage) error {
	if _, _, err := mcpAssessmentRequest(raw); err != nil {
		return errStatus(http.StatusBadRequest, "provide a migration plan with unique wave ordinals, canonical member IDs and a trust requirement")
	}
	return nil
}

// Presence matters: the native assessment emits null for an empty wave's
// member list and for zero blocked members. A missing list is not equivalent.
type mcpAssessmentWire struct {
	PlanID     *string `json:"plan_id"`
	Members    *int    `json:"members"`
	Migratable *int    `json:"migratable"`
	Revoke     *bool   `json:"revoke_predecessors"`
	Waves      []struct {
		ID      *string         `json:"id"`
		Ordinal *int            `json:"ordinal"`
		Members json.RawMessage `json:"members"`
		Blocked json.RawMessage `json:"blocked"`
	} `json:"waves"`
	Unknowns     []migration.Unknown `json:"unknowns"`
	Predecessors []struct {
		Member    string `json:"member"`
		Revocable *bool  `json:"revocable"`
		Problem   string `json:"problem"`
	} `json:"predecessors"`
}

// Validate every row before applying the output limit. Neither caller labels
// nor free-form guidance, certificate fields or issuer names are model input.
func mcpMigrationAssessment(tool string, req mcpCallRequest, raw []byte) (mcpCallResponse, error) {
	var result mcpAssessmentWire
	var empty mcpCallResponse
	plan, switching, err := mcpAssessmentRequest(req.Body)
	if err != nil || json.Unmarshal(raw, &result) != nil || !mcpAssessmentUniqueKeys(raw) ||
		result.PlanID == nil || *result.PlanID != plan.ID || result.Members == nil || result.Migratable == nil ||
		result.Revoke == nil || *result.Revoke != switching || result.Unknowns == nil || len(result.Waves) != len(plan.Waves) {
		return empty, errMCPAssessment
	}
	sort.Slice(plan.Waves, func(i, j int) bool { return plan.Waves[i].Ordinal < plan.Waves[j].Ordinal })
	reasons := make(map[string][]string)
	for _, wave := range plan.Waves {
		for _, member := range wave.Members {
			reasons[member] = nil
		}
	}
	if *result.Members != len(reasons) || switching && len(result.Predecessors) != len(reasons) || !switching && len(result.Predecessors) != 0 {
		return empty, errMCPAssessment
	}
	counts := map[string]int{
		migration.UnknownNoTrustStore:          0,
		migration.UnknownNoDeploymentTarget:    0,
		migration.UnknownNoVerificationAddress: 0,
	}
	if switching {
		counts[migration.UnknownPredecessorNotRevocable] = 0
	}
	for _, u := range result.Unknowns {
		prev, member := reasons[u.Member]
		if _, known := counts[u.Kind]; !member || !known || slices.Contains(prev, u.Kind) {
			return empty, errMCPAssessment
		}
		counts[u.Kind]++
		reasons[u.Member] = append(prev, u.Kind)
	}
	const source = "migration_assessment"
	const summary = "Read-only assessment. Any unresolved member blocks the migration. No changes were made."
	ev := mcpEvidence{text: summary}
	add := func(f mcpserver.Finding) {
		ev.findings = append(ev.findings, f)
		ev.citations = append(ev.citations, f.EvidenceIDs...)
	}
	blocked := 0
	for _, why := range reasons {
		if len(why) > 0 {
			blocked++
		}
	}
	if *result.Migratable != len(reasons)-blocked {
		return empty, errMCPAssessment
	}
	totals := map[string]string{
		"members": strconv.Itoa(len(reasons)), "blocked": strconv.Itoa(blocked),
		"migratable": strconv.Itoa(*result.Migratable), "waves": strconv.Itoa(len(plan.Waves)),
		"unknowns": strconv.Itoa(len(result.Unknowns)), "revoke_predecessors": strconv.FormatBool(switching),
	}
	for kind, n := range counts {
		totals[kind] = strconv.Itoa(n)
	}
	add(mcpInventoryRecord("migration_assessment", "summary", source, summary, time.Time{}, totals))
	checked := 0
	for i, w := range plan.Waves {
		reported := result.Waves[i]
		var members, denied, expected []string
		if reported.ID == nil || *reported.ID != w.ID || reported.Ordinal == nil || *reported.Ordinal != w.Ordinal ||
			json.Unmarshal(reported.Members, &members) != nil || !slices.Equal(w.Members, members) || json.Unmarshal(reported.Blocked, &denied) != nil {
			return empty, errMCPAssessment
		}
		for _, member := range members {
			why := reasons[member]
			if len(why) > 0 {
				expected = append(expected, member)
			}
			revocable := !slices.Contains(why, migration.UnknownPredecessorNotRevocable)
			if switching {
				p := result.Predecessors[checked]
				if p.Member != member || p.Revocable == nil || *p.Revocable != revocable || revocable != (p.Problem == "") {
					return empty, errMCPAssessment
				}
			}
			checked++
			if len(ev.findings) >= mcpEvidenceFindingLimit {
				ev.truncated = true
				continue
			}
			attrs := map[string]string{
				"identity_id": member, "wave_ordinal": strconv.Itoa(w.Ordinal),
				"blocked": strconv.FormatBool(len(why) > 0), "blockers": strings.Join(why, ","),
			}
			if switching {
				attrs["predecessor_revocable"] = strconv.FormatBool(revocable)
			}
			add(mcpInventoryRecord("migration_member", member, source, "Member observations for this assessment.", time.Time{}, attrs))
		}
		if !slices.Equal(expected, denied) {
			return empty, errMCPAssessment
		}
	}
	if ev.truncated {
		ev.notes = []string{"Totals cover the whole plan. Assess smaller groups to see every member."}
	}
	return ev.result(tool), nil
}
