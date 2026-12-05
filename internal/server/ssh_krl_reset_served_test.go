// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/sshkrl"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	sshca "trstctl.com/trstctl/internal/protocols/ssh"
)

func krlResetKey(t *testing.T) (*crypto.LockedSigner, []byte) {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return key, crypto.MarshalPublicKeyPEM(key.Public().DER)
}

func signKRLReset(t *testing.T, key *crypto.LockedSigner, tenant, releaseSHA string, lifetime time.Duration) string {
	t.Helper()
	sum, err := hex.DecodeString(releaseSHA)
	if err != nil {
		t.Fatal(err)
	}
	reset, err := crypto.SignSSHKRLReset(key, tenant, sum, time.Now().Add(lifetime))
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(reset)
}

// servedKRLResets reads the public resets as a host's watcher does.
func servedKRLResets(t *testing.T, h *servedHarness) []sshkrl.Reset {
	t.Helper()
	resp, err := h.ts.Client().Get(h.ts.URL + "/ssh/krl/resets")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var body struct {
		Resets []struct {
			Reset   []byte `json:"reset"`
			Release []byte `json:"release"`
		} `json:"resets"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &body) != nil {
		t.Fatalf("GET /ssh/krl/resets = %d %s", resp.StatusCode, raw)
	}
	out := make([]sshkrl.Reset, 0, len(body.Resets))
	for _, reset := range body.Resets {
		out = append(out, sshkrl.Reset{Signature: reset.Reset, Release: reset.Release})
	}
	return out
}

// C0463: an adopted list is permanent until a reset signed offline, by a key
// the hosts pin, takes it out. The control plane refuses a reset it cannot
// check; after a valid one the served list drops exactly that adoption, a
// host that pins the key follows, a host that pins none keeps its list, the
// list is not adopted again, and a cold replay serves the same bytes.
func TestC0463ASignedResetTakesOneAdoptedKRLOut(t *testing.T) {
	key, pinned := krlResetKey(t)
	stranger, _ := krlResetKey(t)
	keysFile := filepath.Join(t.TempDir(), "krl-reset-keys.pem")
	if err := os.WriteFile(keysFile, pinned, 0o600); err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{SSH: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}, SSHKRLResetKeysFile: keysFile})
	admin := seedScopedToken(t, h.store, h.tenant, "certs:write", "certs:read", "ssh:krl.adopt", "ssh:krl.reset")
	adopter := seedScopedToken(t, h.store, h.tenant, "certs:write", "certs:read", "ssh:krl.adopt")

	// Own revocation, then an adopted predecessor list that mistakenly
	// revokes a wide serial range.
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/ssh/certificates/revoke", admin, "c0463r-own", map[string]any{"serial": 7}); status != http.StatusOK {
		t.Fatalf("revoke = %d %s", status, body)
	}
	old := sshca.NewKRL()
	old.RevokeSerialRanges([][2]uint64{{1000, 2000}})
	old.RevokeKeyID("predecessor-user")
	predecessor := old.DistributeKRL(30)
	adoptionID := crypto.SHA256Hex(predecessor)
	if status, body := adoptKRL(t, h, admin, "c0463r-adopt", predecessor); status != http.StatusOK {
		t.Fatalf("adopt = %d %s", status, body)
	}
	withAdoption := servedKRL(t, h)
	pinnedHost, plainHost := relyingHost(t, predecessor), relyingHost(t, predecessor)
	pinnedHost.ResetKeysPEM, pinnedHost.TenantID = pinned, h.tenant
	for _, host := range []sshkrl.Config{pinnedHost, plainHost} {
		if _, err := sshkrl.Apply(t.Context(), host, withAdoption, crypto.SHA256Hex(withAdoption)); err != nil {
			t.Fatalf("host did not take the adopting list: %v", err)
		}
	}

	// The record names the release list a reset must sign.
	status, body := secretsReqKey(t, h, http.MethodGet, "/api/v1/ssh/krl/adoptions/"+adoptionID, admin, "", nil)
	var record struct {
		Status        string `json:"status"`
		Entries       int    `json:"entries"`
		ReleaseSHA256 string `json:"release_sha256"`
		Release       []byte `json:"release"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &record) != nil || record.Status != "adopted" || record.Entries != 2 ||
		crypto.SHA256Hex(record.Release) != record.ReleaseSHA256 {
		t.Fatalf("adoption record = %d %s", status, body)
	}
	if released, err := sshkrl.ParseRevocations(record.Release); err != nil || !keepsAll(released, mustParseKRL(t, predecessor)) {
		t.Fatalf("the release list does not hold what the adoption added: %v", err)
	}

	resetPath := "/api/v1/ssh/krl/adoptions/" + adoptionID + "/reset"
	good := signKRLReset(t, key, h.tenant, record.ReleaseSHA256, time.Hour)
	for name, tc := range map[string]struct {
		token, reset string
		want         int
	}{
		"holder of ssh:krl.adopt only": {adopter, good, http.StatusForbidden},
		"signed by an unpinned key":    {admin, signKRLReset(t, stranger, h.tenant, record.ReleaseSHA256, time.Hour), http.StatusForbidden},
		"signed for another tenant":    {admin, signKRLReset(t, key, "22222222-2222-4222-8222-222222222222", record.ReleaseSHA256, time.Hour), http.StatusForbidden},
		"signed over another list":     {admin, signKRLReset(t, key, h.tenant, adoptionID, time.Hour), http.StatusForbidden},
		"not a reset":                  {admin, base64.StdEncoding.EncodeToString([]byte("reset please")), http.StatusForbidden},
		"not base64":                   {admin, "***", http.StatusBadRequest},
	} {
		if status, body := secretsReqKey(t, h, http.MethodPost, resetPath, tc.token, "c0463r-bad-"+name, map[string]any{"reset": tc.reset}); status != tc.want {
			t.Fatalf("reset %s = %d %s, want %d", name, status, body, tc.want)
		}
	}
	if h.hasEvent(t, eventSSHKRLAdoptionReset) || !bytes.Equal(servedKRL(t, h), withAdoption) {
		t.Fatal("a refused reset changed the served list")
	}

	status, body = secretsReqKey(t, h, http.MethodPost, resetPath, admin, "c0463r-reset", map[string]any{"reset": good})
	var reset struct {
		ReleaseSHA256 string `json:"release_sha256"`
		ResetBy       string `json:"reset_by"`
		KRL           struct {
			KRLVersion uint64 `json:"krl_version"`
		} `json:"krl"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &reset) != nil || reset.ReleaseSHA256 != record.ReleaseSHA256 || reset.ResetBy == "" {
		t.Fatalf("reset = %d %s", status, body)
	}
	afterReset := servedKRL(t, h)
	served := mustParseKRL(t, afterReset)
	own := sshca.NewKRL()
	own.RevokeSerial(7)
	if !keepsAll(served, mustParseKRL(t, own.DistributeKRL(0))) {
		t.Fatal("the reset dropped this control plane's own revocation")
	}
	if drop := served.Dropped(mustParseKRL(t, predecessor)); drop.Serials == 0 || drop.KeyIDs != 1 {
		t.Fatalf("the adopted entries are still served after the reset: %+v", drop)
	}
	if served.Version != reset.KRL.KRLVersion || served.Version <= mustParseKRL(t, withAdoption).Version {
		t.Fatalf("version %d did not move past the adopting list", served.Version)
	}

	// A host that pins the key takes the narrower list; one that pins none keeps its own.
	resets := servedKRLResets(t, h)
	if len(resets) != 1 {
		t.Fatalf("served %d resets, want 1", len(resets))
	}
	plainHost.Resets = resets
	if _, err := sshkrl.Apply(t.Context(), plainHost, afterReset, crypto.SHA256Hex(afterReset)); !errors.Is(err, sshkrl.ErrDropsRevocations) {
		t.Fatalf("a host with no pinned reset key dropped revocations: %v", err)
	}
	if _, err := sshkrl.Apply(t.Context(), pinnedHost, afterReset, crypto.SHA256Hex(afterReset)); !errors.Is(err, sshkrl.ErrDropsRevocations) {
		t.Fatalf("a pinned host dropped revocations before it read the reset: %v", err)
	}
	pinnedHost.Resets = resets
	result, err := sshkrl.Apply(t.Context(), pinnedHost, afterReset, crypto.SHA256Hex(afterReset))
	if err != nil || !result.Changed || !result.ReleasedByReset {
		t.Fatalf("the pinned host refused a valid reset: %v %+v", err, result)
	}

	// Recorded once; the list does not come back; the record says who reset it.
	if status, body := secretsReqKey(t, h, http.MethodPost, resetPath, admin, "c0463r-reset-again", map[string]any{"reset": good}); status != http.StatusOK {
		t.Fatalf("repeated reset = %d %s", status, body)
	}
	if again := servedKRL(t, h); !bytes.Equal(again, afterReset) {
		t.Fatal("a repeated reset changed the served list")
	}
	// A new reset for the same list, signed with a later expiry, extends it
	// and changes nothing else.
	longer := signKRLReset(t, key, h.tenant, record.ReleaseSHA256, 48*time.Hour)
	if status, body := secretsReqKey(t, h, http.MethodPost, resetPath, admin, "c0463r-reset-longer", map[string]any{"reset": longer}); status != http.StatusOK {
		t.Fatalf("extending reset = %d %s", status, body)
	}
	if extended := h.srv.protocols.ssh.resets(time.Now().Add(24 * time.Hour)); len(extended) != 1 || extended[0].Reset != longer || !bytes.Equal(servedKRL(t, h), afterReset) {
		t.Fatal("a later reset did not extend the first, or changed the served list")
	}
	if status, body := adoptKRL(t, h, admin, "c0463r-readopt", predecessor); status != http.StatusForbidden {
		t.Fatalf("a reset list was adopted again: %d %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodGet, "/api/v1/ssh/krl/adoptions", admin, "", nil)
	var list struct {
		Items []struct {
			ID, Status string
			ResetBy    string `json:"reset_by"`
		} `json:"items"`
		ResetKeysConfigured bool `json:"reset_keys_configured"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &list) != nil || len(list.Items) != 1 || list.Items[0].ID != adoptionID ||
		list.Items[0].Status != "reset" || list.Items[0].ResetBy == "" || !list.ResetKeysConfigured {
		t.Fatalf("adoptions = %d %s", status, body)
	}

	// A cold replay of the log serves the same list and the same reset.
	restored, err := newSSHProtocol(h.srv.protocols.ssh.ca, h.tenant, h.srv.protocols.ssh.guard, h.srv)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.restoreRevocations(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored.KRLBytes(), afterReset) || len(restored.resets(time.Now())) != 1 {
		t.Fatal("a cold replay serves a different list or loses the reset")
	}
}

// With no reset key pinned on the control plane, no reset is accepted.
func TestC0463AResetNeedsAPinnedKeyOnTheControlPlane(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{SSH: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}})
	admin := seedScopedToken(t, h.store, h.tenant, "certs:read", "ssh:krl.adopt", "ssh:krl.reset")
	old := sshca.NewKRL()
	old.RevokeSerial(55)
	predecessor := old.DistributeKRL(3)
	if status, body := adoptKRL(t, h, admin, "c0463r-nokey-adopt", predecessor); status != http.StatusOK {
		t.Fatalf("adopt = %d %s", status, body)
	}
	key, _ := krlResetKey(t)
	release, ok := h.srv.protocols.ssh.release(crypto.SHA256Hex(predecessor))
	if !ok {
		t.Fatal("no release list for the adoption")
	}
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/ssh/krl/adoptions/"+crypto.SHA256Hex(predecessor)+"/reset", admin, "c0463r-nokey",
		map[string]any{"reset": signKRLReset(t, key, h.tenant, crypto.SHA256Hex(release), time.Hour)})
	if status != http.StatusForbidden || !bytes.Contains(body, []byte("ssh_krl_reset_keys_file")) || h.hasEvent(t, eventSSHKRLAdoptionReset) {
		t.Fatalf("reset with no pinned key = %d %s", status, body)
	}
}

func mustParseKRL(t *testing.T, data []byte) sshkrl.Revocations {
	t.Helper()
	parsed, err := sshkrl.ParseRevocations(data)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// keepsAll reports whether list still revokes everything older does.
func keepsAll(list, older sshkrl.Revocations) bool {
	drop := list.Dropped(older)
	return drop.Empty()
}
