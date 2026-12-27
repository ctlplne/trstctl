// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"trstctl.com/trstctl/internal/store"

	"trstctl.com/trstctl/internal/authz"
)

func TestUpgradeBrowserRequiresMatchingOperatorAndCampaignReview(t *testing.T) {
	a := New(nil, nil, nil)
	const tenant = "11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		review  bool
	}{
		{"open", a.openUpgradeCampaign, false}, {"assign", a.assignAgentRing, false}, {"automatic", a.autoAssignAgentRings, false},
		{"pause", a.campaignControl("pause"), true}, {"resume", a.campaignControl("resume"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, subject := range []string{"", "previous", "current"} {
				if subject == "current" && !tc.review {
					continue
				}
				r := httptest.NewRequest(http.MethodPost, "/api/v1/agents/upgrade-campaign", nil)
				r = r.WithContext(context.WithValue(r.Context(), principalCtxKey, authz.Principal{Subject: "current", TenantID: tenant}))
				r.AddCookie(&http.Cookie{Name: a.browserSessionCookieName(), Value: "synthetic-session", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				if subject != "" {
					r.Header.Set("X-Tenant-ID", tenant)
					r.Header.Set("X-Trstctl-Expected-Subject", subject)
				}
				w := httptest.NewRecorder()
				tc.handler(w, r)
				if w.Code != http.StatusConflict {
					t.Fatalf("operator %q without matching review = %d, want 409 before recorder", subject, w.Code)
				}
			}
		})
	}
}

type unavailableUpgradeMetric string

func (m unavailableUpgradeMetric) failure(label string) error {
	if string(m) == label {
		return errors.New("internal fixture failure")
	}
	return nil
}
func (m unavailableUpgradeMetric) AgentRingCounts(context.Context, string) (map[string]int, error) {
	return map[string]int{}, m.failure("ring counts")
}
func (m unavailableUpgradeMetric) AgentVersionHistogram(context.Context, string) (map[string]int, error) {
	return map[string]int{}, m.failure("version counts")
}
func (m unavailableUpgradeMetric) LatestAgentUpgradeCampaign(context.Context, string) (store.AgentUpgradeCampaign, bool, error) {
	return store.AgentUpgradeCampaign{ID: "test", Status: "running"}, true, nil
}
func (m unavailableUpgradeMetric) AgentSelfCheckSummaryByPrefix(context.Context, string, string) (store.AgentSelfCheckSummary, error) {
	return store.AgentSelfCheckSummary{}, m.failure("functional checks")
}

func (m unavailableUpgradeMetric) AgentUpgradeMachines(context.Context, string, string) ([]store.UpgradeMachine, error) {
	return nil, m.failure("machine states")
}

func TestUpgradeReviewRejectsPartialReads(t *testing.T) {
	a := New(nil, nil, nil)
	for _, failure := range []string{"ring counts", "version counts", "machine states", "functional checks"} {
		w := httptest.NewRecorder()
		a.serveUpgradeReview(w, t.Context(), "fixture", unavailableUpgradeMetric(failure), holdingPage{limit: maxHeldMachines})
		body := w.Body.String()
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(body, failure) || strings.Contains(body, "review_revision") || strings.Contains(body, "internal fixture failure") {
			t.Fatalf("partial %s returned HTTP %d %s", failure, w.Code, body)
		}
	}
}
