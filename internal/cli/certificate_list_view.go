// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

type certificateListView struct {
	table          bool
	relativeCutoff string
}

// A relative window is resolved once for this request. Print its exact cutoff
// with the next cursor so subsequent pages see the same upper bound.
func prepareCertificateList(query url.Values, now time.Time) (certificateListView, error) {
	var view certificateListView
	if query.Has("output") {
		switch query.Get("output") {
		case "table":
			view.table = true
		case "json":
		default:
			return view, errors.New("--output must be json or table")
		}
		query.Del("output")
	}
	if !query.Has("expiring_in") {
		return view, nil
	}
	if query.Has("expiring_before") {
		return view, errors.New("choose one expiry window: --expiring-in or --expiring-before")
	}
	raw := query.Get("expiring_in")
	if days, ok := strings.CutSuffix(raw, "d"); ok {
		count, err := strconv.ParseUint(days, 10, 32)
		if err != nil {
			return view, errors.New("--expiring-in needs a positive duration such as 30d or 48h")
		}
		raw = strconv.FormatUint(count*24, 10) + "h"
	}
	window, err := time.ParseDuration(raw)
	if err != nil || window <= 0 {
		return view, errors.New("--expiring-in needs a positive duration such as 30d or 48h")
	}
	query.Del("expiring_in")
	view.relativeCutoff = now.Add(window).UTC().Format(time.RFC3339)
	query.Set("expiring_before", view.relativeCutoff)
	return view, nil
}

func certificateTableCell(value string) string {
	if value == "" {
		return "-"
	}
	// Keep names from certificate metadata inside their terminal cell.
	quoted := strconv.QuoteToGraphic(value)
	return quoted[1 : len(quoted)-1]
}

func (v certificateListView) writePage(stdout, stderr io.Writer, body []byte) error {
	var page struct {
		Items []struct {
			ID       string   `json:"id"`
			Subject  string   `json:"subject"`
			SANs     []string `json:"sans"`
			Status   string   `json:"status"`
			Pending  bool     `json:"revocation_pending"`
			NotAfter string   `json:"not_after"`
			Owner    string   `json:"owner_id"`
		} `json:"items"`
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return fmt.Errorf("read certificate list: %w", err)
	}
	if page.Items == nil {
		return errors.New("certificate list response is missing its items array")
	}
	switch {
	case !v.table:
		writeJSON(stdout, body)
	case len(page.Items) == 0:
		if _, err := fmt.Fprintln(stdout, "No certificates matched."); err != nil {
			return err
		}
	default:
		w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "ID\tSUBJECT OR SAN\tSTATUS\tEXPIRES\tOWNER")
		for _, c := range page.Items {
			if c.Subject == "" && len(c.SANs) > 0 {
				c.Subject = c.SANs[0]
			}
			if c.Pending {
				c.Status = "revocation pending"
			}
			_, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
				certificateTableCell(c.ID), certificateTableCell(c.Subject),
				certificateTableCell(c.Status), certificateTableCell(c.NotAfter), certificateTableCell(c.Owner))
			if err != nil {
				return err
			}
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stderr, "Next page cursor: %s\n", certificateTableCell(page.NextCursor))
		if v.relativeCutoff != "" {
			_, _ = fmt.Fprintf(stderr, "Keep the same search and use --expiring-before %s with this cursor.\n", v.relativeCutoff)
		}
	}
	return nil
}
