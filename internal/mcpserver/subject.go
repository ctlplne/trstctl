// SPDX-License-Identifier: BUSL-1.1

package mcpserver

import (
	"context"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/rca"
)

// subjectTools are the investigation tools whose answer is about one object.
var subjectTools = map[string]bool{"get_blast_radius": true, "explain_incident": true}

// maxSubjectCandidates bounds the candidates an ambiguous subject lists.
const maxSubjectCandidates = 10

// SubjectMatch is one object of the tenant that a subject can mean. Name is text
// somebody chose; the caller of the resolver has already cleaned it.
type SubjectMatch struct {
	ID   string
	Kind string
	Name string
}

// SubjectResolution is what the subject of a call resolved to. One match is the
// object the tool answers about, with the evidence the resolver gathered about
// it. No match means nothing by that name is known to the caller; several mean
// the subject is ambiguous. Note replaces the standard sentence when the tool
// cannot say anything, for instance because the caller may not read the records.
type SubjectResolution struct {
	Matches  []SubjectMatch
	Evidence []rca.EvidenceItem
	Note     string
}

// SubjectResolver resolves the subject text of a call within the caller's tenant
// and permissions.
type SubjectResolver func(ctx context.Context, tool, subject string) (SubjectResolution, error)

// callResolved answers a subject tool from the object its subject resolved to.
// An unknown or ambiguous subject gets an honest empty answer that says how to
// find the right one, never records of other objects.
func (s *Server) callResolved(ctx context.Context, caller, tool, question, subject string) (ToolResult, error) {
	res, err := s.subjects(ctx, tool, subject)
	if err != nil {
		return ToolResult{}, err
	}
	out := ToolResult{Tool: tool}
	outcome := "ok"
	switch len(res.Matches) {
	case 0:
		out = s.unknownSubject(tool, res.Note)
		outcome = "unknown_subject"
	case 1:
		if out, err = s.resolvedSubject(ctx, tool, question, res); err != nil {
			return ToolResult{}, err
		}
	default:
		out = s.ambiguousSubject(tool, res.Matches)
		outcome = "ambiguous_subject"
	}
	if err := auditsink.Emit(ctx, s.audit, nil, "mcp.tool.call", s.tenantID,
		[]byte(fmt.Sprintf(`{"caller":%q,"tool":%q,"scope":%q,"citations":%d,"outcome":%q}`, caller, tool, s.tenantID, len(out.Citations), outcome))); err != nil {
		return ToolResult{}, fmt.Errorf("%w: %w", ErrAuditUnavailable, err)
	}
	return out, nil
}

func (s *Server) unknownSubject(tool, note string) ToolResult {
	text := note
	if text == "" {
		text = "Nothing by that name is known in this tenant, so no records are returned. " +
			"Find the name with rest_list_certificates (query.q) or query_credentials, then call " + tool +
			" again with a certificate ID, identity ID, DNS name, serial number or graph node ID."
	}
	return ToolResult{Tool: tool, Text: text, Sufficient: false, Findings: []Finding{{
		FindingID: "subject_unknown:" + tool, Kind: "subject_unknown", Summary: "No object matches the subject.",
		EvidenceIDs: []string{"tool:" + tool}, Source: "mcp", ObservedAt: At(time.Now()), Confidence: ConfidenceRecorded,
		Attributes: map[string]string{"find_with": "rest_list_certificates, query_credentials"},
	}}}
}

func (s *Server) ambiguousSubject(tool string, matches []SubjectMatch) ToolResult {
	shown := matches[:min(len(matches), maxSubjectCandidates)]
	findings := make([]Finding, 0, len(shown))
	cites := make([]string, 0, len(shown))
	for _, m := range shown {
		cites = append(cites, "graph#"+m.ID)
		findings = append(findings, Finding{
			FindingID: "subject_candidate:" + m.ID, Kind: "subject_candidate", Summary: "A graph node the subject can mean.",
			EvidenceIDs: []string{"graph#" + m.ID}, Source: "graph", ObservedAt: At(time.Now()), Confidence: ConfidenceInferred,
			Attributes: map[string]string{"node_id": m.ID, "node_kind": m.Kind, "name": m.Name, "quoted_fields": "name"},
		})
	}
	text := fmt.Sprintf("%d objects match the subject. Call %s again with the node_id of one of the first %d candidates below.", len(matches), tool, len(shown))
	return ToolResult{Tool: tool, Citations: cites, Text: text, Sufficient: false, Findings: findings}
}

func (s *Server) resolvedSubject(ctx context.Context, tool, question string, res SubjectResolution) (ToolResult, error) {
	match := res.Matches[0]
	ev := rca.Evidence{Question: question + " " + match.ID, Subject: match.ID, Items: res.Evidence}
	ans, err := s.synth.Answer(ctx, ev)
	if err != nil {
		return ToolResult{}, err
	}
	text := "The subject resolved to graph node " + match.ID + " (kind " + strings.TrimSpace(match.Kind) + "); its name is in the finding's name field.\n" + ans.Text
	if res.Note != "" {
		text += "\n" + res.Note
	}
	resolved := Finding{
		FindingID: "subject_resolved:" + match.ID, Kind: "subject_resolved", Summary: "The subject resolved to this graph node.",
		EvidenceIDs: []string{"graph#" + match.ID}, Source: "graph", ObservedAt: At(time.Now()), Confidence: ConfidenceRecorded,
		Attributes: map[string]string{"node_id": match.ID, "node_kind": match.Kind, "name": match.Name, "quoted_fields": "name"},
	}
	return ToolResult{Tool: tool, Citations: ans.Citations, Text: text, Sufficient: ans.Sufficient,
		Findings: append([]Finding{resolved}, evidenceFindings(ev)...)}, nil
}
