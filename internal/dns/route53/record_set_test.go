// SPDX-License-Identifier: BUSL-1.1

package route53_test

import (
	"net/http"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/dns/route53"
	"trstctl.com/trstctl/internal/dns/route53/r53test"
)

// betweenDoer lets somebody else write after the provider read the record set.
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

// A value that another client writes between the read and the write of trstctl stays: the
// write names the set that was read, is refused, and is made again from the new one.
func TestValueOfAnotherClientSurvivesAChange(t *testing.T) {
	const name = "_acme-challenge.shop.example"
	for _, what := range []string{"publish", "removal", "first publish"} {
		t.Run(what, func(t *testing.T) {
			f := r53test.New("AKIDEXAMPLE", "secret-access-key")
			t.Cleanup(f.Close)
			doer := &betweenDoer{next: f.Client()}
			provider := route53.New("Z1", route53.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: []byte("secret-access-key")},
				route53.WithEndpoint(f.URL()), route53.WithHTTPClient(doer))
			other := route53.New("Z1", route53.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: []byte("secret-access-key")},
				route53.WithEndpoint(f.URL()), route53.WithHTTPClient(f.Client()))
			if what != "first publish" {
				if err := provider.PresentTXT(t.Context(), name, "already there"); err != nil {
					t.Fatal(err)
				}
			}
			if what == "removal" {
				if err := provider.PresentTXT(t.Context(), name, "ours"); err != nil {
					t.Fatal(err)
				}
			}
			doer.other = func() {
				if err := other.PresentTXT(t.Context(), name, "of another client"); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			if what == "removal" {
				err = provider.CleanupTXT(t.Context(), name, "ours")
			} else {
				err = provider.PresentTXT(t.Context(), name, "ours")
			}
			if err != nil {
				t.Fatal(err)
			}
			left := f.Records(name)
			if !slices.Contains(left, "of another client") || slices.Contains(left, "ours") != (what != "removal") {
				t.Errorf("after the %s the name holds %v", what, left)
			}
		})
	}
}
