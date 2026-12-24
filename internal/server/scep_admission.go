// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/netsec"
)

const (
	scepSourceRequestsPerMinute = 300
	scepTenantRequestsPerMinute = 1200
)

// scepSourceAdmission bounds public enrollment work and retained event volume
// with PostgreSQL token buckets shared by every control-plane replica.
func (sp *servedProtocols) scepSourceAdmission(next http.Handler) http.Handler {
	return sp.scepSourceAdmissionWithLimits(next, scepSourceRequestsPerMinute, scepTenantRequestsPerMinute)
}

func (sp *servedProtocols) scepSourceAdmissionWithLimits(next http.Handler, sourceLimit, tenantLimit int) http.Handler {
	if sp.scepRateStore == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("operation") != "PKIOperation" {
			next.ServeHTTP(w, r)
			return
		}
		allowed, wait, err := sp.scepRateStore.RateLimitTake(r.Context(), sp.scepTenant,
			"scep:pki-tenant", float64(tenantLimit), float64(tenantLimit)/60)
		if err != nil {
			_ = problem.New(http.StatusServiceUnavailable, "SCEP request admission unavailable").Write(w)
			return
		}
		if !allowed {
			writeSCEPRateLimit(w, wait)
			return
		}
		source := crypto.SHA256Hex([]byte(netsec.ClientLimiterKey(r)))
		allowed, wait, err = sp.scepRateStore.RateLimitTakeSCEPSource(r.Context(), sp.scepTenant,
			source, sourceLimit, time.Minute)
		if err != nil {
			_ = problem.New(http.StatusServiceUnavailable, "SCEP request admission unavailable").Write(w)
			return
		}
		if !allowed {
			writeSCEPRateLimit(w, wait)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeSCEPRateLimit(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
	_ = problem.New(http.StatusTooManyRequests, "SCEP request rate exceeded").Write(w)
}
