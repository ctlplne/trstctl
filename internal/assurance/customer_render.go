// SPDX-License-Identifier: BUSL-1.1

package assurance

import (
	"bytes"
	"html/template"
	"time"
)

// customerTemplate renders a report as one self-contained HTML page: styles
// inline, the logo embedded, nothing fetched. html/template escapes every
// value the tenant or its inventory supplied. A report in a white-label brand
// shows "Powered by trstctl" beside the brand on its cover and on every
// printed page (MSP-1): the report sits in a one-cell layout table whose
// footer row holds the mark, and browsers repeat a table's footer at the
// bottom of each printed page in space of its own, so the mark never covers a
// row. Fixed trstctl styling (white on #0b2e24, over 14:1, 12px), never the
// brand's accent, printed with its own background. These marks are the only
// places such a report names trstctl; a report in the built-in brand renders
// exactly as before.
var customerTemplate = template.Must(template.New("customer").Funcs(template.FuncMap{
	"day": func(t time.Time) string { return t.UTC().Format("2006-01-02") },
	"dayp": func(t *time.Time) string {
		if t == nil {
			return "no expiry recorded"
		}
		return t.UTC().Format("2006-01-02")
	},
	"stamp":    func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"duration": func(seconds int64) string { return (time.Duration(seconds) * time.Second).String() },
	"incidentKind": func(kind string) string {
		if kind == "issuer_compromise" {
			return "Issuer compromise"
		}
		return "Credential compromise"
	},
	"failureKind": func(kind string) string {
		if kind == "renewal" {
			return "Renewal"
		}
		return "Delivery"
	},
	"short": func(digest string) string {
		if len(digest) > 16 {
			return digest[:16]
		}
		return digest
	},
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.R.Brand.ProductName}} assurance report: {{.R.TenantName}}</title>
<style>
:root { --accent: {{.R.Brand.Accent}}; --ink: #1f2328; --muted: #59636e; --line: #d1d9e0; }
body { margin: 0; background: #ffffff; color: var(--ink); font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
main { max-width: 880px; margin: 0 auto; padding: 32px 16px; }
header { display: flex; align-items: center; gap: 16px; padding-bottom: 16px; border-bottom: 3px solid var(--accent); }
header img { max-height: 48px; max-width: 200px; }
h1 { margin: 0; font-size: 22px; }
h2 { margin: 28px 0 8px; font-size: 17px; color: var(--accent); }
.period { margin: 4px 0 0; color: var(--muted); }
table { width: 100%; border-collapse: collapse; margin: 8px 0; }
th, td { padding: 6px 8px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.muted { color: var(--muted); }
code { font-size: 13px; overflow-wrap: anywhere; }
footer { margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--line); color: var(--muted); font-size: 13px; }
@media print { main { padding: 0; } }
{{if .R.Brand.Custom}}.powered-by, .powered-by-page { display: inline-block !important; padding: 3px 10px; border-radius: 9999px; background: #0b2e24 !important; color: #ffffff !important; font: 600 12px/16px -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif !important; text-decoration: none; white-space: nowrap; visibility: visible !important; opacity: 1 !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
.powered-by { margin-left: auto; }
table.report-frame { margin: 0; }
table.report-frame > tbody > tr > td, table.report-frame > tfoot > tr > td { padding: 0; border: 0; }
.page-foot { max-width: 880px; margin: 0 auto; padding: 6px 16px 16px; text-align: right; }
@media print { .page-foot { padding: 6px 0 0; } }
{{end}}</style>
</head>
<body>
{{if .R.Brand.Custom}}<table class="report-frame" role="presentation"><tbody><tr><td>
{{end}}<main>
<header>
{{if .Logo}}<img src="{{.Logo}}" alt="{{.R.Brand.ProductName}}">{{end}}
<div>
<h1>{{.R.Brand.ProductName}} assurance report</h1>
<p class="period">{{.R.TenantName}} &middot; {{day .R.PeriodFrom}} to {{day .R.PeriodThrough}}</p>
</div>
{{if .R.Brand.Custom}}<a class="powered-by" href="https://trstctl.com">Powered by trstctl</a>
{{end}}</header>

<section>
<h2>Summary</h2>
<ul>{{range .R.Summary}}<li>{{.}}</li>{{end}}</ul>
</section>

<section>
<h2>Inventory and ownership</h2>
<table>
<tr><th>Active certificates</th><td class="num">{{.R.Inventory.ActiveCertificates}}</td></tr>
<tr><th>With a named owner</th><td class="num">{{.R.Inventory.OwnedCertificates}}{{with .R.Inventory.OwnershipCoveragePercent}} ({{.}}%){{end}}</td></tr>
<tr><th>Cryptographic assets</th><td class="num">{{.R.Inventory.CryptoAssets}}</td></tr>
<tr><th>&hellip; with an algorithm that could not be read</th><td class="num">{{.R.Inventory.CryptoAssetsUnknownAlgorithm}}</td></tr>
<tr><th>Discovery inventory records</th><td class="num">{{.R.Inventory.DiscoveryInventoryRows}}</td></tr>
</table>
{{if .R.Inventory.Unowned}}<p>Certificates without an owner, soonest expiry first:</p>
<table><tr><th>Certificate</th><th>Expires</th></tr>
{{range .R.Inventory.Unowned}}<tr><td>{{.Subject}}</td><td>{{dayp .NotAfter}}</td></tr>{{end}}
</table>{{end}}
</section>

<section>
<h2>Expiring, renewed and failed credentials</h2>
<table>
<tr><th>Expiring within {{.R.Credentials.ExpiringWithinDays}} days</th><td class="num">{{.R.Credentials.Expiring}}</td></tr>
<tr><th>Expired but still active</th><td class="num">{{.R.Credentials.ExpiredActive}}</td></tr>
<tr><th>Renewed in the period</th><td class="num">{{.R.Credentials.Renewed}}</td></tr>
<tr><th>Replaced in the period (renewals included)</th><td class="num">{{.R.Credentials.Replaced}}</td></tr>
<tr><th>Added to the inventory in the period</th><td class="num">{{.R.Credentials.Added}}</td></tr>
<tr><th>Revoked in the period</th><td class="num">{{.R.Credentials.Revoked}}</td></tr>
<tr><th>Failed renewals</th><td class="num">{{.R.Credentials.FailedRenewals}}</td></tr>
<tr><th>Failed deliveries</th><td class="num">{{.R.Credentials.FailedDeliveries}}</td></tr>
</table>
{{if .R.Credentials.Replacements}}<p>Replaced, newest first:</p>
<table><tr><th>Where</th><th>Certificate</th><th>From</th><th>To</th><th>When</th></tr>
{{range .R.Credentials.Replacements}}<tr><td>{{if .Site}}{{.Site}}{{else}}<span class="muted">not recorded</span>{{end}}</td><td>{{.Subject}}</td><td>{{.From}}</td><td>{{if .To}}{{.To}}{{else}}<span class="muted">not recorded</span>{{end}}</td><td>{{stamp .At}}</td></tr>{{end}}
</table>{{end}}
{{if .R.Credentials.ExpiringSoonest}}<p>Expiring soonest:</p>
<table><tr><th>Certificate</th><th>Owner</th><th>Expires</th></tr>
{{range .R.Credentials.ExpiringSoonest}}<tr><td>{{.Subject}}</td><td>{{if .Owner}}{{.Owner}}{{else}}<span class="muted">none</span>{{end}}</td><td>{{dayp .NotAfter}}</td></tr>{{end}}
</table>{{end}}
{{if .R.Credentials.Failures}}<p>Failures:</p>
<table><tr><th>What</th><th>Where</th><th>When</th><th>Reason</th></tr>
{{range .R.Credentials.Failures}}<tr><td>{{failureKind .Kind}}{{if .Via}} via {{.Via}}{{end}}</td><td>{{.Subject}}</td><td>{{stamp .At}}</td><td>{{.Reason}}</td></tr>{{end}}
</table>{{end}}
</section>

<section>
<h2>Verification</h2>
<table>
<tr><th>Deliveries verified in the period</th><td class="num">{{.R.Verification.VerifiedDeliveries}}</td></tr>
<tr><th>Endpoints serving the expected certificate</th><td class="num">{{.R.Verification.EndpointsMatching}}</td></tr>
<tr><th>Endpoints serving a different certificate</th><td class="num">{{.R.Verification.EndpointsMismatched}}</td></tr>
<tr><th>Endpoints that could not be reached</th><td class="num">{{.R.Verification.EndpointsUnreachable}}</td></tr>
<tr><th>Endpoints checked in the period</th><td class="num">{{.R.Verification.EndpointsCheckedInPeriod}}</td></tr>
<tr><th>Credentials that changed in the period</th><td class="num">{{.R.Verification.ChangedCredentials}}</td></tr>
<tr><th>&hellip; seen served from outside {{.R.Brand.ProductName}}'s own record</th><td class="num">{{.R.Verification.IndependentlyVerified}}</td></tr>
<tr><th>&hellip; known only from {{.R.Brand.ProductName}}'s own record</th><td class="num">{{.R.Verification.RecordedOnly}}</td></tr>
<tr><th>&hellip; not verified</th><td class="num">{{.R.Verification.NotVerified}}</td></tr>
</table>
{{with .R.Verification.Note}}<p class="muted">{{.}}</p>{{end}}
</section>

<section>
<h2>Incidents</h2>
{{if .R.Incidents.Items}}<table><tr><th>Incident</th><th>Status</th><th>Opened</th><th>Updated</th><th>Evidence</th></tr>
{{range .R.Incidents.Items}}<tr><td>{{incidentKind .Kind}}{{with .Reason}}<br><span class="muted">{{.}}</span>{{end}}</td><td>{{.Status}} ({{.Phase}})</td><td>{{stamp .OpenedAt}}</td><td>{{stamp .UpdatedAt}}</td><td>{{if .EvidenceSHA256}}{{.EvidenceFormat}} <code>sha256:{{short .EvidenceSHA256}}</code>{{else}}<span class="muted">none recorded</span>{{end}}</td></tr>{{end}}
</table>{{else if and (eq .R.Incidents.CompromisedCertificates 0) (eq .R.Incidents.CompromisedAuthorities 0) (not .R.Incidents.Actions)}}<p>No incident was open or active in this period.</p>{{end}}
{{if or .R.Incidents.CompromisedCertificates .R.Incidents.CompromisedAuthorities}}<p>Revoked for compromise in this period: {{.R.Incidents.CompromisedCertificates}} certificates and {{.R.Incidents.CompromisedAuthorities}} certificate authorities.</p>{{end}}
{{if .R.Incidents.Exposure}}<h3>Sites that presented a compromised certificate</h3><table><tr><th>Site</th><th>Declared</th><th>Stopped</th><th>Presented for</th></tr>
{{range .R.Incidents.Exposure}}<tr><td>{{with .Site}}{{.}} at {{end}}{{.Address}}</td><td>{{stamp .DeclaredAt}}</td><td>{{with .StoppedAt}}{{stamp .}}{{else}}<span class="muted">still seen at the last check</span>{{end}}</td><td>{{duration .ExposedSeconds}}</td></tr>{{end}}
</table>{{end}}
{{if .R.Incidents.Actions}}<h3>What was done</h3><table><tr><th>When</th><th>What</th></tr>
{{range .R.Incidents.Actions}}<tr><td>{{stamp .At}}</td><td>{{.Action}}</td></tr>{{end}}
</table>{{end}}
</section>

<section>
<h2>Compared with the previous period</h2>
{{if .R.Changes.Comparable}}<table><tr><th>Measure</th><th class="num">Previous</th><th class="num">Now</th><th class="num">Change</th></tr>
{{range .R.Changes.Metrics}}<tr><td>{{.Label}}</td><td class="num">{{.Previous}}</td><td class="num">{{.Current}}</td><td class="num">{{if gt .Delta 0}}+{{end}}{{.Delta}}</td></tr>{{end}}
</table>{{else}}<p>{{.R.Changes.Note}}</p>{{end}}
</section>

<section>
<h2>What this report does not show</h2>
<ul>{{range .R.Limits}}<li>{{.}}</li>{{end}}</ul>
</section>

<footer>
{{with .R.Brand.Footer}}<p>{{.}}</p>{{end}}
<p>Generated {{stamp .R.GeneratedAt}}. This page is the rendering inside a signed report; verify the signed report offline before relying on it.</p>
</footer>
</main>
{{if .R.Brand.Custom}}</td></tr></tbody>
<tfoot><tr><td><div class="page-foot"><span class="powered-by-page">Powered by trstctl</span></div></td></tr></tfoot>
</table>
{{end}}</body>
</html>
`))

type customerView struct {
	R    CustomerReport
	Logo template.URL
}

func renderCustomerHTML(r CustomerReport) (string, error) {
	view := customerView{R: r}
	if r.Brand.LogoDataURI != "" && logoDataURI.MatchString(r.Brand.LogoDataURI) {
		// #nosec G203 -- the logo matched logoDataURI: a base64 PNG, JPEG, GIF or WebP data URI, never script-capable SVG or another scheme (CWE-79).
		view.Logo = template.URL(r.Brand.LogoDataURI)
	}
	var out bytes.Buffer
	if err := customerTemplate.Execute(&out, view); err != nil {
		return "", err
	}
	return out.String(), nil
}
