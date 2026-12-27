// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type workloadRaceHost struct {
	*agentChannelHarness
	t   *testing.T
	key []byte
}

func newWorkloadRaceHost(t *testing.T, names int) *workloadRaceHost {
	t.Helper()
	entries := make([]config.SPIFFEEntry, 0, names)
	for i := range names {
		entries = append(entries, config.SPIFFEEntry{SPIFFEID: fmt.Sprintf("spiffe://served.test/orders-%d", i),
			Selectors: []string{fmt.Sprintf("unix:uid:%d", 1000+i)}, Agent: "job-agent-1"})
	}
	h := newAgentChannelHarnessWithProtocols(t, config.Protocols{SPIFFE: config.SPIFFEProtocol{
		Enabled: true, TenantID: servedTestTenant, TrustDomain: "served.test",
		SocketPath: filepath.Join(t.TempDir(), "cp.sock"), X509SVIDTTL: "24h", Entries: entries,
	}}, func(d *Deps) { d.PublicationBaseURL = "http://pki.example.test" })
	if _, err := h.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: "job-agent-1", Version: "test", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return &workloadRaceHost{agentChannelHarness: h, t: t, key: key.Public().DER}
}

// fetch is one certificate of the identity with this number, as the host's agent asks for it.
func (w *workloadRaceHost) fetch(number int) (string, error) {
	resp, err := w.client.FetchWorkloadSVID(context.Background(), &transport.FetchWorkloadSVIDRequest{
		PublicKeyDER: w.key, Selectors: []string{"unix", fmt.Sprintf("unix:uid:%d", 1000+number)}})
	if err != nil {
		return "", err
	}
	info, err := certinfo.Inspect(resp.X509SVIDs[0].CertChainDER[0])
	return info.SerialNumber, err
}

func (w *workloadRaceHost) listed() []string {
	w.t.Helper()
	code, der := secretsReq(w.t, w.servedHarness, http.MethodGet, "/crl/"+w.tenant+"/spiffe.crl", "", nil)
	if code != http.StatusOK {
		w.t.Fatalf("Workload API list: HTTP %d", code)
	}
	crl, err := crypto.ParseCRL(der, w.srv.spiffeRevoc.caCertDER)
	if err != nil {
		w.t.Fatal(err)
	}
	return crl.RevokedSerials
}

// The event of a whole revocation names no serial number: what is live is read where the hold is
// set, so a certificate handed out after the person looked is revoked as well.
func TestServedWorkloadRevocationCoversBetweenPlanAndRevocation(t *testing.T) {
	w := newWorkloadRaceHost(t, 1)
	ctx := t.Context()
	const spiffeID = "spiffe://served.test/orders-0"
	early, err := w.fetch(0)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := w.srv.PlanWorkloadRevocation(ctx, w.tenant, spiffeID, "")
	if err != nil {
		t.Fatal(err)
	}
	late, err := w.fetch(0) // an intruder's copy of the workload asks again
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Certificates) != 1 {
		t.Fatalf("setup: the plan names %+v", plan.Certificates)
	}
	if err := w.srv.orch.RecordWorkloadIdentityRevoked(ctx, w.tenant, projections.WorkloadIdentityRevoked{CAID: spiffeCAID(w.tenant),
		SPIFFEID: spiffeID, Serials: []string{}, ReasonCode: 1, Reason: "keyCompromise", RevokedBy: "rita@example.test"}); err != nil {
		t.Fatal(err)
	}
	if err := w.srv.spiffeRevoc.publishDueCRL(ctx, w.tenant); err != nil {
		t.Fatal(err)
	}
	listed := w.listed()
	if !slices.Contains(listed, early) {
		t.Fatalf("setup: the first certificate is not on the list: %v", listed)
	}
	if !slices.Contains(listed, late) {
		answer, found, err := spiffeStatus{Store: w.store, tenantID: w.tenant}.LookupIssuedCert(ctx, w.tenant, spiffeCAID(w.tenant), late)
		if err != nil {
			t.Fatal(err)
		}
		t.Errorf("the identity is revoked and held, and its certificate %s (valid for a day) is on no list; "+
			"the status responder knows it=%v revoked=%v", late, found, answer.Revoked())
	}
}

// The same with the real command, while the holder of the identity goes on asking. A few hundred
// other identities of the organization make the read before the revocation as slow as it is there.
func TestServedWorkloadRevocationCoversWhileTheRevocationRuns(t *testing.T) {
	const rounds, neighbors = 6, 300
	w := newWorkloadRaceHost(t, rounds)
	ctx := t.Context()
	token := seedScopedToken(t, w.store, w.tenant, "certs:read", "certs:revoke")
	now := time.Now().UTC()
	if err := w.store.WithTenant(ctx, w.tenant, func(tx pgx.Tx) error {
		for i := range neighbors {
			if err := w.store.RecordWorkloadIssuedTx(ctx, tx, w.tenant, spiffeCAID(w.tenant), fmt.Sprintf("spiffe://served.test/neighbor-%d", i),
				"job-agent-1", "digest", store.WorkloadSerial{Serial: fmt.Sprintf("abc%06d", i), NotAfter: now.Add(time.Hour)}, now, uint64(i+1)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := w.fetch(0); err != nil {
		t.Fatal(err)
	}
	fetchTook := time.Since(began)
	began = time.Now()
	if _, err := w.srv.PlanWorkloadRevocation(ctx, w.tenant, "spiffe://served.test/orders-0", ""); err != nil {
		t.Fatal(err)
	}
	t.Logf("one certificate takes %v, the read before a revocation %v with %d identities", fetchTook, time.Since(began), neighbors+1)

	missed := 0
	for round := range rounds {
		if round > 0 {
			if _, err := w.fetch(round); err != nil {
				t.Fatal(err)
			}
		}
		var mu sync.Mutex
		var got []string
		var asking sync.WaitGroup
		stop := make(chan struct{})
		for range 2 {
			asking.Go(func() {
				for range 20 {
					select {
					case <-stop:
						return
					default:
					}
					serial, err := w.fetch(round)
					if err != nil {
						return
					}
					mu.Lock()
					got = append(got, serial)
					mu.Unlock()
				}
			})
		}
		status, body := secretsReqKey(t, w.servedHarness, http.MethodPost, "/api/v1/workloads/identities/revoke", token,
			fmt.Sprintf("sr-workload-revoke-%d", round), map[string]any{"spiffe_id": fmt.Sprintf("spiffe://served.test/orders-%d", round), "reason": "keyCompromise"})
		close(stop)
		asking.Wait()
		if status != http.StatusOK {
			t.Fatalf("round %d: %d %s", round, status, body)
		}
		if err := w.srv.spiffeRevoc.publishDueCRL(ctx, w.tenant); err != nil {
			t.Fatal(err)
		}
		listed := w.listed()
		for _, serial := range got {
			if !slices.Contains(listed, serial) {
				missed++
				t.Logf("round %d: certificate %s was handed out during the revocation and is on no list", round, serial)
			}
		}
	}
	if missed > 0 {
		t.Errorf("%d certificates of revoked identities are good for receivers that check the list", missed)
	}
}

// The read before a revocation takes the first ten thousand rows of the organization, in the order
// of the names. An identity that comes later is revoked with none of its certificates.
func TestServedWorkloadRevocationCoversBeyondTheList(t *testing.T) {
	w := newWorkloadRaceHost(t, 1)
	ctx := t.Context()
	token := seedScopedToken(t, w.store, w.tenant, "certs:read", "certs:revoke")
	leaked, err := w.fetch(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.SystemPool().Exec(ctx, `INSERT INTO workload_identities (tenant_id, kind, spiffe_id, host, updated_at, event_sequence)
		SELECT $1, 'identity', 'spiffe://served.test/a' || i % 10, 'host-' || i, now(), 1 FROM generate_series(1, 10000) i`, w.tenant); err != nil {
		t.Fatal(err)
	}
	status, body := secretsReqKey(t, w.servedHarness, http.MethodPost, "/api/v1/workloads/identities/revoke", token, "sr-workload-beyond",
		map[string]any{"spiffe_id": "spiffe://served.test/orders-0", "reason": "keyCompromise"})
	t.Logf("the answer to the revocation: %d %s", status, body)
	if status == http.StatusOK && !slices.Contains(w.listed(), leaked) {
		t.Errorf("the revocation answered 200, and the certificate %s is on no list", leaked)
	}
}
