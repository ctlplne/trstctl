// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/license"
)

// paidAddresses are the addresses that paid code answers, with the feature that brings each.
// A build or an installation without the feature says that it needs a license instead of
// that there is nothing at the address.
var paidAddresses = []struct {
	prefix  string
	feature license.Feature
}{
	{"/api/v1/managed-keys", license.FeatureBYOK},
	{"/api/v1/misuse", license.FeatureGovernance},
	{"/api/v1/provider/usage-evidence", license.FeatureMetering},
	{"/provider", license.FeatureProviderPlane},
	{"/scim/v2", license.FeatureEnterpriseSSO},
	{"/auth/saml", license.FeatureEnterpriseSSO},
	{"/auth/ldap", license.FeatureEnterpriseSSO},
	{"/auth/kerberos", license.FeatureEnterpriseSSO},
	{"/auth/ntlm", license.FeatureEnterpriseSSO},
}

// absentPaidFeature returns the paid feature at path when this program does not have it: it
// was built without the paid code, or the installation has no license for the feature.
func (a *API) absentPaidFeature(path string) (license.Feature, bool) {
	for _, address := range paidAddresses {
		if path == address.prefix || strings.HasPrefix(path, address.prefix+"/") {
			return address.feature, a.lacksPaidFeature(address.feature)
		}
	}
	return "", false
}

func (a *API) lacksPaidFeature(feature license.Feature) bool {
	return !buildinfo.PaidCode || a.licenseManager().Mode(feature) == license.ModeOff
}

// needsLicense is the sentence for a feature that needs a license which is not there.
func needsLicense(feature license.Feature) string {
	name := license.FeatureDisplay(feature)
	tier := "an Enterprise"
	if license.FeatureTier(feature) == license.TierProvider {
		tier = "a Provider"
	}
	return strings.ToUpper(name[:1]) + name[1:] + " needs " + tier + " license."
}

func paidFeatureRefusal(feature license.Feature) *problem.Problem {
	return problem.New(http.StatusForbidden, needsLicense(feature))
}
