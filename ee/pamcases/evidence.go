// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/ee/estate"
	"trstctl.com/trstctl/ee/pamsearch"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

const maxEvidenceLines = 500

type recordingManifest struct {
	SessionID      string    `json:"session_id"`
	GatewayAgentID string    `json:"gateway_agent_id"`
	StartedAt      time.Time `json:"started_at"`
	SealedAt       time.Time `json:"sealed_at"`
	Bytes          int64     `json:"bytes"`
	Chunks         []struct {
		SHA256 string `json:"sha256"`
		Size   int    `json:"size"`
	} `json:"chunks"`
}

// matchChunks checks that the frames of an export are the bytes whose digests
// the signed manifest names, chunk by chunk. A browser that reads and writes the
// file again keeps the order of the names and writes <, > and & as they are, so
// the recorder's escaping of them is put back before the comparison.
func matchChunks(m recordingManifest, frames []json.RawMessage) error {
	changed := refuse("The recording does not hold what its signature covers: it was changed or cut.")
	next := 0
	for _, chunk := range m.Chunks {
		var got []byte
		for len(got) < chunk.Size && next < len(frames) {
			var compact, line bytes.Buffer
			if err := json.Compact(&compact, frames[next]); err != nil {
				return changed
			}
			json.HTMLEscape(&line, compact.Bytes())
			got = append(append(got, line.Bytes()...), '\n')
			next++
		}
		if len(got) != chunk.Size || hex.EncodeToString(crypto.SHA256Sum(got)) != chunk.SHA256 {
			return changed
		}
	}
	if next != len(frames) {
		return changed
	}
	return nil
}

// AddEvidence links a session of another installation: a recording exported
// there, checked against the keys that the installation registered here.
func (s *Service) AddEvidence(ctx context.Context, who Caller, caseID, commandID string, in api.PAMCaseEvidenceRequest) error {
	if err := s.writable(); err != nil {
		return err
	}
	c, err := s.readAsMember(ctx, who, caseID)
	if err != nil {
		return err
	}
	if !c.works(who.Subject) {
		return forbid("Only the lead and the investigators of this case change it.")
	}
	installationID, err := uuid.Parse(in.InstallationID)
	if err != nil {
		return refuse("Choose the registered installation that the recording comes from.")
	}
	installation, err := (estate.Register{Store: s.Store}).Installation(ctx, who.Tenant, installationID.String())
	if errors.Is(err, estate.ErrNotFound) {
		return refuseAs(http.StatusNotFound, "That installation is not registered here. Register it under several installations first.")
	}
	if err != nil {
		return err
	}
	payload, err := installation.Verify(in.ManifestSignature, jose.ArtifactPAMRecordingManifest)
	if err != nil {
		return refuse("The signature does not verify with the keys of %s. Export the recording there again.", installation.Name)
	}
	var m recordingManifest
	if err := json.Unmarshal(payload, &m); err != nil || m.SessionID == "" || len(m.Chunks) == 0 {
		return refuse("This is not the export of a recording.")
	}
	if err := matchChunks(m, in.Frames); err != nil {
		return err
	}
	added := EvidenceAdded{Head: Head{caseID, commandID, who.Subject},
		EvidenceID: uuid.NewSHA1(idSpace, []byte(caseID+"\x00"+installation.ID+"\x00"+m.SessionID)).String(), InstallationID: installation.ID,
		Installation: installation.Name, SessionID: m.SessionID, ManifestSHA256: crypto.SHA256Hex(payload), GatewayID: m.GatewayAgentID,
		StartedAt: m.StartedAt.UTC(), SealedAt: m.SealedAt.UTC(), Bytes: m.Bytes, Chunks: len(m.Chunks), Lines: []EvidenceLine{}}
	lines, emit := pamsearch.Lines{}, func(l pamsearch.Line) bool {
		if l.Source == "output" || l.Source == "result" {
			return true
		}
		if len(added.Lines) >= maxEvidenceLines {
			added.Truncated = true
			return false
		}
		added.Lines = append(added.Lines, EvidenceLine{AtMillis: l.AtMillis, Source: l.Source, Text: l.Text})
		return true
	}
	if lines.Read(in.Frames, emit) {
		lines.Flush(emit)
	}
	return s.change(ctx, who.Tenant, caseID, commandID, func(tx pgx.Tx, c *Case) (string, any, error) {
		if err := working(c, who); err != nil {
			return "", nil, err
		}
		var have, count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE evidence_id = $3), count(*) FROM pam_case_evidence
			WHERE tenant_id = $1 AND case_id = $2`, who.Tenant, caseID, added.EvidenceID).Scan(&have, &count); err != nil || have > 0 {
			return "", nil, err
		}
		if count >= maxSessions {
			return "", nil, refuse("A case takes at most %d recordings from elsewhere.", maxSessions)
		}
		return EventEvidenceAdded, added, nil
	})
}
