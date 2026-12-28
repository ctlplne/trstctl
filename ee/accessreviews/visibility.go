// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"fmt"
	"slices"
	"strings"
)

// A round is readable with access:read, which every viewer has. Who reads it
// still sees of each row no more than they may read where the access lives.

// audience is who one reader is for the rows of one round.
type audience struct {
	reader Reader
	// forWhom are the reviewers whose rows the reader decides now.
	forWhom   []string
	escalated bool
	// named says the review names the reader: who set it up, or who it escalates to.
	named bool
}

func (s *Service) audience(reader Reader, c Campaign, round Round, delegations []Delegation) audience {
	a := audience{reader: reader, forWhom: []string{reader.Subject},
		escalated: round.EscalatedAt != nil && reader.Subject == c.Definition.EscalateTo,
		named:     reader.Subject == c.Definition.EscalateTo || reader.Subject == c.RequestedBy}
	for _, d := range delegations {
		if d.Delegate == reader.Subject && d.Active(s.now()) {
			a.forWhom = append(a.forWhom, d.Reviewer)
		}
	}
	return a
}

// decides reports whether the row is the reader's to decide, or was.
func (a audience) decides(row Row) bool {
	return a.escalated || slices.Contains(a.forWhom, row.Reviewer) || row.DecidedBy == a.reader.Subject
}

// sees reports whether the reader may know of the row at all. A row about a
// secrets project is for who may read that project, for who decides the row and
// for access administrators.
func (a audience) sees(kind, ref string, decides bool) bool {
	if kind != KindProject || a.reader.Manages || decides {
		return true
	}
	rest, _ := strings.CutPrefix(ref, "secret-member:")
	project, subject, _ := strings.Cut(rest, ":")
	return subject == a.reader.Subject || (a.reader.Project != nil && a.reader.Project(project))
}

// facts reports whether the reader is told why and when about a row: who used
// the access, when they signed in and what the reviewer wrote.
func (a audience) facts(row Row) bool {
	return a.reader.Manages || a.reader.Audits || a.named || row.Holder == a.reader.Subject || a.decides(row)
}

// rows gives the rows as this reader may see them, and how many are left out.
func (a audience) rows(rows []Row, d *directory) (out []ItemView, leftOut int) {
	out = []ItemView{}
	for _, row := range rows {
		if !a.sees(row.Kind, row.Ref, a.decides(row)) {
			leftOut++
			continue
		}
		view := itemView(row, d, a.reader)
		if !a.facts(row) {
			view.Facts, view.Reason, view.Previous, view.Detail, view.LastUsedAt = []string{}, "", "", "", nil
		}
		out = append(out, view)
	}
	return out, leftOut
}

func leftOutSentence(rows int) string {
	return fmt.Sprintf("%d rows about secrets projects are left out: you may not read those projects.", rows)
}
