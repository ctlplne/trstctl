// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/editionledger"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/testutil/repotree"
)

// The license table (internal/license) says which edition holds which feature.
// These guards find a page that says something else.

func paidFeatures() []license.Feature {
	var out []license.Feature
	for _, f := range license.AllFeatures() {
		if !license.ArtifactOnly(f) {
			out = append(out, f)
		}
	}
	return out
}

// The editions API and the generated Free list share FreeCommitments. Check
// each workflow independently of the generator and the old license payloads.
func TestTransferredWorkflowsStayInFreeCore(t *testing.T) {
	ledger, err := editionledger.Build()
	if err != nil {
		t.Fatal(err)
	}
	free := strings.Join(license.FreeCommitments(), "\n")
	for _, tc := range []struct{ retired, description, guide string }{
		{"estate_cbom", "one consolidated CBOM across several installations", "several-installations"},
		{"adcs_forests", "AD CS migration across multiple Active Directory forests", "adcs-forest-migration"},
		{"cmdb_sync", "continuous ServiceNow CMDB reconciliation", "servicenow-sync"},
	} {
		if !strings.Contains(free, tc.description) {
			t.Errorf("Free edition omits %q", tc.description)
		}
		for _, feature := range ledger.Features {
			if feature.Feature == tc.retired {
				t.Errorf("the ledger still lists %s as paid", tc.retired)
			}
		}
		page := read(t, "features/"+tc.guide+".md")
		if !strings.Contains(page, "Free Core") || strings.Contains(page, "edition-ledger:begin paid-"+tc.retired) {
			t.Errorf("the %s guide must describe this workflow as Free Core", tc.guide)
		}
	}
}

// Every paid feature has a page or a section that begins by saying that it
// needs a license, which edition, and what stays when a license ends.
func TestEveryPaidFeatureSaysSoFirst(t *testing.T) {
	pages, err := editionledger.Pages("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range paidFeatures() {
		if license.FeatureLapse(f) == "" {
			t.Errorf("%s: internal/license does not say what stays when a license ends", f)
			continue
		}
		marker := "<!-- edition-ledger:begin " + editionledger.NoticeBlock(f) + " -->"
		// Directly under a heading: the first thing a reader of the page or section sees.
		opens := regexp.MustCompile(`(?m)^#{1,4} [^\n]*\n\n(?:<!-- edition-ledger:begin paid-[a-z_]+ -->\n(?:>[^\n]*\n)+<!-- edition-ledger:end paid-[a-z_]+ -->\n\n)*` + regexp.QuoteMeta(marker))
		var on []string
		for _, page := range pages {
			content := read(t, filepath.Join("..", page))
			if !strings.Contains(content, marker) {
				continue
			}
			on = append(on, page)
			if !opens.MatchString(content) {
				t.Errorf("%s: the notice of %s does not open its page or section", page, f)
			}
		}
		if len(on) == 0 {
			t.Errorf("%s: no page carries %s; add the block where the feature is described", f, marker)
		}
	}
}

// freeSubjects are the things that need no license, as a sentence would name
// them. Some sentences describe a separate paid feature, such as search
// across recordings. Only those features get an exception.
var freeSubjects = []struct{ name, subject, except string }{
	{"the KMIP server", `KMIP`, ``},
	{"OIDC sign-in", `OIDC`, `SAML|LDAP`},
	{"the CBOM of one or several installations", `CBOMs?`, ``},
	{"AD CS migration within or across forests", `AD CS`, ``},
	{"ServiceNow CMDB reconciliation", `(?:ServiceNow )?CMDB (?:sync|reconciliation)|ServiceNow sync`, ``},
	{"session recordings", `(?:session )?recordings?`, `search|case`},
	{"upgrading agents", `agent (?:upgrade|rollout)`, ``},
	{"custom roles", `custom roles?`, ``},
	{"passkeys and invited accounts", `passkeys?|invited (?:users|accounts)`, ``},
	{"the audit feeds", `Splunk|Sentinel`, ``},
	{"backup and restore", `backups?|restores?`, `HSM|KMS|key store`},
	{"remediation", `remediation|incident response`, ``},
}

// claimsLicense finds "licensed <subject>" and "<subject> needs a license".
func claimsLicense(subject string) *regexp.Regexp {
	need := `(?:needs?|requires?) (?:an? |the )?(?:active |signed )?(?:Enterprise|Provider|commercial|paid)(?:[- ]edition)?(?: license)?`
	return regexp.MustCompile(`(?i)\b(?:licensed|paid|commercial)(?: [\w-]+){0,2} (?:` + subject + `)\b|\b(?:` + subject + `)\b[^.;|]{0,40}\b` + need)
}

func TestNothingFreeIsCalledLicensed(t *testing.T) {
	files := []string{"../README.md", "../ee/README.md", "../internal/featureparity/feature-map-backlog.json", "requirements.normalized.json",
		"../web/src/i18n/messages.ts", "../deploy/demo/README.md", "../deploy/docker/README.md"}
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && strings.HasSuffix(path, ".md") {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Every sentence uses the same set of license claims.
	claims := make([]*regexp.Regexp, len(freeSubjects))
	for i, free := range freeSubjects {
		claims[i] = claimsLicense(free.subject)
	}
	sentences := regexp.MustCompile(`[.!?]["')]?\s+|\n\s*\n|\n[-*|#]|",\n`)
	// A link can use a short label, such as "the continuous sync", that
	// does not name the feature. Check the target and relay job name too.
	paidReference := regexp.MustCompile(`(?i)(?:(?:several-installations|adcs-forest-migration|servicenow-sync)\.md\)|adcs\.forest_read\x60)\s*\((?:Enterprise|Provider)\b`)
	for _, file := range repotree.Trees(t, files...) {
		body := read(t, file)
		if match := paidReference.FindString(body); match != "" {
			t.Errorf("%s gives a paid edition to a Free Core workflow: %q", file, match)
		}
		for _, sentence := range sentences.Split(body, -1) {
			sentence = strings.Join(strings.Fields(sentence), " ")
			for i, free := range freeSubjects {
				claim := claims[i].FindString(sentence)
				if claim == "" || (free.except != "" && regexp.MustCompile(`(?i)`+free.except).MatchString(sentence)) {
					continue
				}
				t.Errorf("%s reads as if %s needed a license (%q): %.300s", file, free.name, claim, sentence)
			}
		}
	}
}

// The guard itself finds the wordings that pages have used.
func TestFreeGuardFindsAContradiction(t *testing.T) {
	for _, wrong := range []string{
		"the licensed tenant-bound KMIP appliance listener is optional",
		"the optional licensed KMIP mTLS listener",
		"Restore needs an Enterprise license",
		"one CBOM across several installations needs an Enterprise license",
		"AD CS migration across several forests requires a commercial license",
		"continuous ServiceNow CMDB reconciliation needs an Enterprise license",
	} {
		found := false
		for _, free := range freeSubjects {
			found = found || claimsLicense(free.subject).MatchString(wrong)
		}
		if !found {
			t.Errorf("the guard misses %q", wrong)
		}
	}
}

// ee/README.md names every paid feature of the table, and lists a folder once.
func TestEEReadmeNamesEveryPaidFeature(t *testing.T) {
	repotree.NeedPaidCode(t)
	body := read(t, "../ee/README.md")
	for _, f := range paidFeatures() {
		if !strings.Contains(body, "`"+string(f)+"`") {
			t.Errorf("ee/README.md does not name the feature %s beside its folder", f)
		}
	}
	listed := map[string]int{}
	for _, m := range eePackageBullet.FindAllStringSubmatch(body, -1) {
		listed[m[1]]++
	}
	for folder, times := range listed {
		if times > 1 {
			t.Errorf("ee/README.md lists ee/%s %d times", folder, times)
		}
	}
}

// The editions are Free, Enterprise and Provider / MSP; there is no
// "Enterprise Provider" plan, and the product writes American English.
func TestEditionNamesAndSpelling(t *testing.T) {
	wrong := regexp.MustCompile(`Enterprise Provider (?:plan|feature|edition|license)|\((?:Enterprise Provider)\)|(?:Enterprise|Provider|commercial) licen[c]e`)
	files := []string{"../README.md", "../internal/api/audit.go", "../internal/server/tenant_auth.go", "../web/src/i18n/messages.ts", "../deploy/demo/lab/README.md"}
	pages, err := filepath.Glob("*/*.md")
	if err != nil {
		t.Fatal(err)
	}
	top, err := filepath.Glob("*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range append(append(files, top...), pages...) {
		if found := wrong.FindString(read(t, file)); found != "" {
			t.Errorf("%s says %q", file, found)
		}
	}
}

// supported-releases.md and the license page keep their promises small and are
// reachable from the pages an operator reads.
func TestSupportAndLicensePagesPromiseNoTimes(t *testing.T) {
	releases := read(t, "supported-releases.md")
	if found := regexp.MustCompile(`(?i)\b\d+[- ](?:business )?(?:hour|day)s?\b|24x7|\bSLA\b`).FindString(releases); found != "" {
		t.Errorf("supported-releases.md promises %q", found)
	}
	for _, word := range []string{"Offered", "Contracted", "Evidenced", "Unavailable"} {
		if !strings.Contains(releases, "| "+word+" |") {
			t.Errorf("supported-releases.md does not explain %q", word)
		}
	}
	for _, page := range []string{"operations.md", "disaster-recovery.md", "migrations.md", "support.md", "runbooks/upgrade-packages.md",
		"runbooks/upgrade-standalone.md", "runbooks/compose-upgrade.md", "runbooks/upgrade-hosts.md", "runbooks/upgrade-rollback.md", "../SECURITY.md"} {
		if !strings.Contains(read(t, page), "supported-releases.md") {
			t.Errorf("%s does not link the supported releases", page)
		}
	}
	for _, state := range []string{"`community`", "`active`", "`grace`", "`read_only`", "`not_yet_valid`", "Unreadable", "Untrusted", "another installation"} {
		if !strings.Contains(read(t, "license-lifecycle.md"), state) {
			t.Errorf("license-lifecycle.md does not explain the state %s", state)
		}
	}
}
