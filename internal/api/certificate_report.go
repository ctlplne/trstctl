// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/csv"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// reportCheckAge is how old the last check of a site may be for the report to call the site served.
const reportCheckAge = 48 * time.Hour

type certificateReportRow struct {
	Name        string     `json:"name"`
	Owner       string     `json:"owner"`
	State       string     `json:"state"`
	Issuer      string     `json:"issuer"`
	Serial      string     `json:"serial"`
	Ends        *time.Time `json:"ends"`
	LastRenewal *time.Time `json:"last_renewal"`
	Places      []string   `json:"places"`
}

type certificateReportResponse struct {
	Items []certificateReportRow `json:"items"`
}

// getCertificateReport lists the certificates in use for an auditor: one row for each
// certificate, with its owner, end, last renewal and places. It writes CSV on request.
func (a *API) getCertificateReport(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	format := r.URL.Query().Get("format")
	if format != "" && format != "json" && format != "csv" {
		a.writeError(w, errStatus(http.StatusBadRequest, "format must be json or csv"))
		return
	}
	if !applicationSectionAllowed(r.Context(), tenantID, authz.OwnersRead) {
		a.writeError(w, errStatus(http.StatusForbidden, "the list names the owner of each certificate, so it also needs "+string(authz.OwnersRead)))
		return
	}
	rows, err := a.store.CertificateReport(r.Context(), tenantID, time.Now(), reportCheckAge)
	if errors.Is(err, store.ErrCertificateReportTooLarge) {
		a.writeError(w, errWithStatus(http.StatusRequestEntityTooLarge, err))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	if format == "csv" {
		writeCertificateReportCSV(w, rows)
		return
	}
	out := certificateReportResponse{Items: make([]certificateReportRow, 0, len(rows))}
	for _, row := range rows {
		places := row.Places
		if places == nil {
			places = []string{}
		}
		out.Items = append(out.Items, certificateReportRow{Name: row.Name, Owner: row.Owner, State: row.State, Issuer: row.Issuer,
			Serial: store.DisplaySerial(row.Serial), Ends: row.Ends, LastRenewal: row.LastRenewal, Places: places})
	}
	a.writeJSON(w, http.StatusOK, out)
}

func writeCertificateReportCSV(w http.ResponseWriter, rows []store.CertificateReportRow) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	out := csv.NewWriter(w)
	_ = out.Write([]string{"name", "owner", "state", "issuer", "serial", "ends", "last renewal", "places"})
	at := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	for _, row := range rows {
		_ = out.Write([]string{spreadsheetSafe(row.Name), spreadsheetSafe(row.Owner), row.State, spreadsheetSafe(row.Issuer),
			store.DisplaySerial(row.Serial), at(row.Ends), at(row.LastRenewal), spreadsheetSafe(strings.Join(row.Places, "; "))})
	}
	out.Flush()
}

// spreadsheetSafe keeps a name that begins like a formula from running in a spreadsheet.
func spreadsheetSafe(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}
