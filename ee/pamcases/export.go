// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

const exportFormat = "trstctl.pam-case-export/v1"

// Manifest is what the signature of an export covers.
type Manifest struct {
	Format         string   `json:"format"`
	CaseID         string   `json:"case_id"`
	State          string   `json:"state"`
	Revision       int64    `json:"revision"`
	MadeAt         string   `json:"made_at"`
	MadeBy         string   `json:"made_by"`
	Recipient      string   `json:"recipient"`
	DocumentSHA256 string   `json:"document_sha256"`
	LeftOut        []string `json:"left_out"`
}

type document struct {
	Case     exportCase                `json:"case"`
	People   []api.PAMCasePerson       `json:"people"`
	Sessions []api.PAMCaseSession      `json:"sessions"`
	Evidence []api.PAMCaseEvidence     `json:"evidence"`
	Holds    []api.PAMCaseHold         `json:"holds"`
	Timeline []api.PAMCaseTimelineItem `json:"timeline"`
	Notes    []api.PAMCaseNote         `json:"notes"`
	LeftOut  []string                  `json:"left_out"`
	// Recordings ties the case to the recordings it names: an export of one is checked to
	// have this digest, so it is the recording of the case and no other.
	Recordings []exportRecording `json:"recordings"`
}

type exportRecording struct {
	SessionID      string `json:"session_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// recordingDigests names each sealed recording of the sessions by the digest of its signed
// manifest.
func (s *Service) recordingDigests(ctx context.Context, tenantID string, sessions []api.PAMCaseSession) ([]exportRecording, error) {
	ids := make([]string, 0, len(sessions))
	for _, session := range sessions {
		ids = append(ids, session.ID)
	}
	out := []exportRecording{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT session_id::text, manifest_sha256 FROM pam_session_recordings
			WHERE tenant_id = $1 AND session_id::text = ANY($2) AND manifest_sha256 <> '' ORDER BY session_id`, tenantID, ids)
		if err != nil {
			return err
		}
		out, err = pgx.AppendRows(out, rows, pgx.RowToStructByPos[exportRecording])
		return err
	})
	return out, err
}

type exportCase struct {
	ID            string     `json:"id"`
	Title         string     `json:"title"`
	Reason        string     `json:"reason"`
	State         string     `json:"state"`
	Finding       string     `json:"finding"`
	Done          string     `json:"done"`
	OpenItems     string     `json:"open_items"`
	ReviewComment string     `json:"review_comment"`
	ReopenReason  string     `json:"reopen_reason"`
	ReviewedBy    string     `json:"reviewed_by"`
	ReviewedAlone bool       `json:"single_operator_review"`
	OpenedBy      string     `json:"opened_by"`
	OpenedAt      time.Time  `json:"opened_at"`
	ClosedAt      *time.Time `json:"closed_at,omitempty"`
}

// Export writes the case for one recipient, signed, with what was left out and
// why. It holds what both the caller and the recipient may read.
func (s *Service) Export(ctx context.Context, who Caller, caseID, recipient string) (api.PAMCaseExport, error) {
	var out api.PAMCaseExport
	recipient, err := text(recipient, "who the export is for", 320, true)
	if err != nil {
		return out, err
	}
	if s.Signer == nil {
		return out, refuseAs(503, "This installation has no signing key for evidence. Start it with its signer and try again.")
	}
	c, err := s.readAsMember(ctx, who, caseID)
	if err != nil {
		return out, err
	}
	if c.about(recipient) {
		return out, conflict("%s is a subject of this case. A case is not exported to the person it looks into.", recipient)
	}
	g, err := s.gather(ctx, who, c, gatherOptions{export: true})
	if err != nil {
		return out, err
	}
	doc := document{Case: exportCase{ID: c.ID, Title: c.Title, Reason: c.Reason, State: c.State, Finding: c.Finding, Done: c.Done,
		OpenItems: c.OpenItems, ReviewComment: c.ReviewComment, ReopenReason: c.ReopenReason, ReviewedBy: c.ReviewedBy,
		ReviewedAlone: c.ReviewedAlone, OpenedBy: c.OpenedBy, OpenedAt: c.OpenedAt.UTC(), ClosedAt: utc(c.ClosedAt)},
		People: []api.PAMCasePerson{}, Sessions: g.sessions, Evidence: []api.PAMCaseEvidence{}, Timeline: g.items,
		Notes: []api.PAMCaseNote{}}
	for _, p := range c.people {
		if !p.removed {
			doc.People = append(doc.People, api.PAMCasePerson{Subject: p.Subject, Role: p.Role, AddedBy: p.AddedBy, AddedAt: p.AddedAt.UTC()})
		}
	}
	evidence, err := s.evidence(ctx, who.Tenant, caseID)
	if err != nil {
		return out, err
	}
	for _, e := range evidence {
		doc.Evidence = append(doc.Evidence, e.PAMCaseEvidence)
	}
	holds, err := s.Holds(ctx, who, caseID)
	if err != nil {
		return out, err
	}
	doc.Holds = holds.Items
	notes, err := s.allNotes(ctx, who.Tenant, caseID)
	if err != nil {
		return out, err
	}
	more := len(notes) > maxNotes
	if more {
		notes = notes[:maxNotes]
	}
	withheld := 0
	for _, n := range notes {
		if inCircle(c, n, who.Subject) && inCircle(c, n, recipient) {
			doc.Notes = append(doc.Notes, n)
		} else {
			withheld++
		}
	}
	leftOut := slices.Clone(g.leftOut)
	if c.State == stateClosed {
		for _, part := range c.ReviewUnseen {
			leftOut = append(leftOut, "The reviewer "+c.ReviewedBy+" could not read "+part+" when they closed the case.")
		}
	}
	if withheld > 0 {
		leftOut = append(leftOut, fmt.Sprintf("%d note(s): their circle of readers does not hold both the person who exported and the recipient.", withheld))
	}
	if more {
		leftOut = append(leftOut, fmt.Sprintf("Notes after the first %d, the limit of this list.", maxNotes))
	}
	leftOut = append(leftOut, "Recordings themselves: export each one from its session; the case names what it holds.",
		"What the terminal printed and what was typed at a prompt: replay the recording.")
	if g.truncated {
		leftOut = append(leftOut, "Some lines: the timeline reached its size limit.")
	}
	doc.LeftOut = leftOut
	if doc.Recordings, err = s.recordingDigests(ctx, who.Tenant, g.sessions); err != nil {
		return out, err
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return out, err
	}
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	if _, err := zw.Write(raw); err != nil {
		return out, err
	}
	if err := zw.Close(); err != nil {
		return out, err
	}
	manifest := Manifest{Format: exportFormat, CaseID: c.ID, State: c.State, Revision: c.Revision, MadeAt: s.now().Format(time.RFC3339),
		MadeBy: who.Subject, Recipient: recipient, DocumentSHA256: crypto.SHA256Hex(packed.Bytes()), LeftOut: nonNil(leftOut)}
	// The signer takes a bounded document; a long list of what was left out stays in the document.
	if len(manifest.LeftOut) > 50 {
		manifest.LeftOut = append(manifest.LeftOut[:50], fmt.Sprintf("and %d more, listed in the document", len(leftOut)-50))
	}
	signedBytes, err := json.Marshal(manifest)
	if err != nil {
		return out, err
	}
	signed, err := s.Signer.SignArtifact(jose.ArtifactPAMCaseExport, signedBytes)
	if err != nil {
		return out, err
	}
	if err := s.look(ctx, who, caseID, "export "+uuid.NewString()[:8], g.read, g.refused); err != nil {
		return out, err
	}
	return api.PAMCaseExport{Format: exportFormat, Signed: signed, Document: base64.StdEncoding.EncodeToString(packed.Bytes()),
		LeftOut: nonNil(leftOut)}, nil
}
