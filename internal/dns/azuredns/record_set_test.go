// SPDX-License-Identifier: BUSL-1.1

package azuredns_test

import (
	"net/http"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/dns/azuredns"
)

// betweenDoer lets somebody else write a value after the provider read the record set.
type betweenDoer struct {
	next  *http.Client
	other func()
}

func (d *betweenDoer) Do(req *http.Request) (*http.Response, error) {
	resp, err := d.next.Do(req) // #nosec G704 -- the request goes to the fake service of this test (CWE-918)
	if req.Method == http.MethodGet && d.other != nil {
		other := d.other
		d.other = nil
		other()
	}
	return resp, err
}

// The guide says: "trstctl removes only the value that it wrote; other values under the same name
// stay". Another client writes its value between the read and the write of trstctl.
func TestValueOfAnotherClientSurvivesAChange(t *testing.T) {
	const name = "_acme-challenge.shop.example"
	for what, act := range map[string]func(*azuredns.Provider) error{
		"publish": func(p *azuredns.Provider) error { return p.PresentTXT(t.Context(), name, "ours") },
		"removal": func(p *azuredns.Provider) error { return p.CleanupTXT(t.Context(), name, "ours") },
	} {
		t.Run(what, func(t *testing.T) {
			f := newFakeAzure(testToken, testZone)
			t.Cleanup(f.Close)
			rel := f.relativeName(name)
			if what == "removal" {
				f.records[rel] = map[string]bool{"ours": true}
			}
			doer := &betweenDoer{next: f.Client(), other: func() {
				f.mu.Lock()
				defer f.mu.Unlock()
				if f.records[rel] == nil {
					f.records[rel] = map[string]bool{}
				}
				f.records[rel]["of another client"] = true
			}}
			p := azuredns.New(subscriptionID, resourceGroup, testZone, goodCreds(), azuredns.WithEndpoint(f.URL()), azuredns.WithHTTPClient(doer))
			if err := act(p); err != nil {
				t.Fatal(err)
			}
			left, err := f.LookupTXT(t.Context(), name)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(left, "of another client") {
				t.Errorf("after the %s the name holds %v; the value of the other client is gone", what, left)
			}
			if held := slices.Contains(left, "ours"); held != (what == "publish") {
				t.Errorf("after the %s the name holds %v", what, left)
			}
		})
	}
}
