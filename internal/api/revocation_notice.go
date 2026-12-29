// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"strings"
)

// WithRevocationNotices gives the API the sentences that say which certificates
// carry no revocation address and what to set. They come from the configuration,
// which is the only place that knows.
func WithRevocationNotices(notices []string) Option {
	return func(c *config) { c.revocationNotices = notices }
}

type revocationNoticesResponse struct {
	Notices []string `json:"notices"`
}

func (a *API) listRevocationNotices(w http.ResponseWriter, _ *http.Request) {
	notices := a.revocationNotices
	if notices == nil {
		notices = []string{}
	}
	a.writeJSON(w, http.StatusOK, revocationNoticesResponse{Notices: notices})
}

// noteRevocationGap adds a note to the answer of a request that issues a
// certificate, so a command line client can say it beside the result.
func (a *API) noteRevocationGap(w http.ResponseWriter, r *http.Request) {
	if len(a.revocationNotices) == 0 || r.Method != http.MethodPost {
		return
	}
	if !issuesCertificates(r.URL.Path) {
		return
	}
	w.Header().Set("Trstctl-Notice", strings.Join(a.revocationNotices, " "))
}

func issuesCertificates(path string) bool {
	switch path {
	case "/api/v1/identities", "/api/v1/broker/agent-identities", "/api/v1/workloads/attested-issuance", "/api/v1/ephemeral":
		return true
	}
	return strings.HasSuffix(path, "/issue")
}

// WithRecordingNotices gives the API the sentences that say which privileged
// sessions cannot be recorded, and which setting records them. System health
// and the setup page show them before the first session.
func WithRecordingNotices(notices []string) Option {
	return func(c *config) { c.recordingNotices = notices }
}
