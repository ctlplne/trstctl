// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/switchkit"
)

// An export's environment column reaches the owner that the import creates. An
// owner that the file names completely is current as far as the file says, and
// one it names only in part says what is missing.
func TestServedSwitchingImportOwnersCarryTheEnvironment(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "owner-env-admin", "*")
	call := func(path, key string, body any, want int) []byte {
		t.Helper()
		code, out := doBearer(t, h.ts, http.MethodPost, path, admin, key, body)
		if code != want {
			t.Fatalf("POST %s = %d, want %d: %.600s", path, code, want, out)
		}
		return out
	}
	salt := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	notAfter := time.Now().UTC().Add(90 * 24 * time.Hour).Format(time.RFC3339)
	export := "fingerprint_sha256,common_name,not_after,owner_email,application,environment,envirnoment\n" +
		fmt.Sprintf("%s,full.%s.test,%s,full@%s.test,billing,production,x\n", strings.Repeat("a1", 32), salt, notAfter, salt) +
		fmt.Sprintf("%s,partial.%s.test,%s,partial@%s.test,billing,,x\n", strings.Repeat("b2", 32), salt, notAfter, salt)
	request := map[string]any{"name": "owner environment", "export": export}

	var preview struct {
		GapCounts map[string]int         `json:"gap_counts"`
		Owners    []switchkit.OwnerMatch `json:"owners"`
		Digest    string                 `json:"digest"`
	}
	if err := json.Unmarshal(call("/api/v1/switching/imports/preview", "", request, http.StatusOK), &preview); err != nil {
		t.Fatal(err)
	}
	named := false
	for gap := range preview.GapCounts {
		named = named || strings.Contains(gap, `"envirnoment" (closest known column: environment)`)
	}
	if !named {
		t.Fatalf("the preview does not name the unknown column with the closest known one: %v", preview.GapCounts)
	}
	byEmail := map[string]switchkit.OwnerMatch{}
	for _, o := range preview.Owners {
		byEmail[o.Email] = o
	}
	if o := byEmail["full@"+salt+".test"]; o.Environment != "production" || len(o.Missing) != 0 {
		t.Fatalf("complete owner in the preview = %+v", o)
	}
	if o := byEmail["partial@"+salt+".test"]; strings.Join(o.Missing, ",") != "environment" {
		t.Fatalf("incomplete owner in the preview = %+v, want environment missing", o)
	}

	request["preview_digest"] = preview.Digest
	var imp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(call("/api/v1/switching/imports", "owner-env-apply-"+salt, request, http.StatusCreated), &imp); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Minute); ; {
		applySwitchingImportsPass(t, h, ctx)
		got, err := h.store.GetSwitchingImport(ctx, h.tenant, imp.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status == "completed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("import still %s", got.Status)
		}
	}
	owners, err := h.store.ListOwners(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, o := range owners {
		switch o.Email {
		case "full@" + salt + ".test":
			found++
			if o.Environment != "production" || !o.OwnershipCurrent(time.Now(), store.DefaultOwnershipAttestationCadence) {
				t.Fatalf("owner named completely = environment %q, current %v", o.Environment, o.OwnershipCurrent(time.Now(), store.DefaultOwnershipAttestationCadence))
			}
		case "partial@" + salt + ".test":
			found++
			if o.Environment != "" || o.OwnershipAttested() {
				t.Fatalf("owner named in part = environment %q, attested %v", o.Environment, o.OwnershipAttested())
			}
		}
	}
	if found != 2 {
		t.Fatalf("found %d of the 2 imported owners", found)
	}
}
