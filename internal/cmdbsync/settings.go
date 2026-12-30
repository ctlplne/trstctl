// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/cmdbexport"
	"trstctl.com/trstctl/internal/crypto"
)

// Who owns a field. trstctl writes and watches its own fields. A customer's
// field and a field of nobody are never written.
const (
	OwnerTrstctl  = "trstctl"
	OwnerCustomer = "customer"
	OwnerNobody   = "nobody"
)

// How a renewal shows in ServiceNow.
const (
	// ModeUpdate keeps one record for a certificate and all its renewals.
	ModeUpdate = "update"
	// ModeLink makes a record for each certificate, relates each new one to the
	// one it replaces and marks the old one retired.
	ModeLink = "link"
)

// Where the writes go.
const (
	APIInstance = "cmdb_instance"
	APITable    = "table"
)

// How the write credential is presented.
const (
	AuthBasic  = "basic"
	AuthAPIKey = "api_key"
	AuthBearer = "bearer"
)

// correlationField is the column that carries trstctl's key for a record.
const correlationField = "correlation_id"

// Field maps one ServiceNow column to a value of a certificate and says who owns it.
type Field struct {
	Column    string `json:"column"`
	Value     string `json:"value,omitempty"`
	Ownership string `json:"ownership"`
}

// Scope says which certificates get a record. An empty scope is every
// certificate that trstctl issued.
type Scope struct {
	IncludeImported bool     `json:"include_imported,omitempty"`
	OwnerIDs        []string `json:"owner_ids,omitempty"`
	IssuerContains  string   `json:"issuer_contains,omitempty"`
	NameSuffixes    []string `json:"name_suffixes,omitempty"`
}

// Settings is what an administrator sets for one instance. It holds no secret.
type Settings struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Auth     string `json:"auth"`
	Username string `json:"username,omitempty"`
	// Class is the CMDB class, which is also the name of its table.
	Class string `json:"class"`
	API   string `json:"api"`
	// Source is a value of the discovery_source choice list of the instance.
	Source string  `json:"source"`
	Mode   string  `json:"mode"`
	Scope  Scope   `json:"scope"`
	Fields []Field `json:"fields"`
	// RelationType is the sys_id of the relationship type that joins a renewed
	// certificate to the one it replaces. Empty leaves them unrelated.
	RelationType        string   `json:"relation_type,omitempty"`
	CAPEM               string   `json:"ca_pem,omitempty"`
	PrivateEgress       []string `json:"private_egress_cidrs,omitempty"`
	CheckMinutes        int      `json:"check_minutes"`
	MaxWritesPerMinutes int      `json:"max_writes_per_minute"`
}

// values are what trstctl can write, in the order a person reads them.
var values = []string{"name", "fingerprint", "fingerprint_algorithm", "serial_number", "subject_common_name",
	"subject_distinguished_name", "issuer_distinguished_name", "valid_from", "valid_to", "signature_algorithm",
	"key_size", "state", "discovery_source", "deployment_location"}

// DefaultFields are the columns of the certificate export, all owned by trstctl.
func DefaultFields() []Field {
	out := make([]Field, 0, len(values))
	for _, v := range values {
		if v == "deployment_location" {
			continue
		}
		out = append(out, Field{Column: v, Value: v, Ownership: OwnerTrstctl})
	}
	return out
}

var (
	tableName  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,79}$`)
	sysIDValue = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// normalize fills the defaults and refuses, in words, what cannot work.
func (s Settings) normalize() (Settings, error) {
	s.Name, s.URL = strings.TrimSpace(s.Name), strings.TrimRight(strings.TrimSpace(s.URL), "/")
	s.Username, s.Source = strings.TrimSpace(s.Username), strings.TrimSpace(s.Source)
	for value, fallback := range map[*string]string{&s.Class: cmdbexport.CertificateClass, &s.API: APIInstance, &s.Mode: ModeUpdate, &s.Auth: AuthBasic} {
		if strings.TrimSpace(*value) == "" {
			*value = fallback
		}
	}
	if s.CheckMinutes == 0 {
		s.CheckMinutes = 60
	}
	if s.MaxWritesPerMinutes == 0 {
		s.MaxWritesPerMinutes = 60
	}
	if len(s.Fields) == 0 {
		s.Fields = DefaultFields()
	}
	u, err := url.Parse(s.URL)
	switch {
	case s.Name == "" || len(s.Name) > 100:
		return s, refuse("Give the instance a name of at most 100 characters.")
	case err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "":
		return s, refuse("Give the https address of the instance without a path, such as https://example.service-now.com.")
	case s.Auth != AuthBasic && s.Auth != AuthAPIKey && s.Auth != AuthBearer:
		return s, refuse("auth is basic, api_key or bearer.")
	case s.Auth == AuthBasic && (s.Username == "" || strings.Contains(s.Username, ":")):
		return s, refuse("Name the integration user. A user name has no colon.")
	case !tableName.MatchString(s.Class):
		return s, refuse("The class is a ServiceNow table name, such as cmdb_ci_certificate.")
	case s.API != APIInstance && s.API != APITable:
		return s, refuse("api is cmdb_instance or table.")
	case s.API == APIInstance && !strings.HasPrefix(s.Class, "cmdb_"):
		return s, refuse("The CMDB Instance API writes CMDB classes only. Use api table for another table.")
	case s.Source == "" || len(s.Source) > 100:
		return s, refuse("Give the discovery source that is registered on the instance for trstctl.")
	case s.Mode != ModeUpdate && s.Mode != ModeLink:
		return s, refuse("mode is update or link.")
	case s.RelationType != "" && (!sysIDValue.MatchString(s.RelationType) || s.Mode != ModeLink || s.API != APIInstance):
		return s, refuse("relation_type is the 32-character sys_id of a relationship type, used with mode link and api cmdb_instance.")
	case s.CheckMinutes < 5 || s.CheckMinutes > 1440:
		return s, refuse("check_minutes is 5 to 1440.")
	case s.MaxWritesPerMinutes < 1 || s.MaxWritesPerMinutes > 600:
		return s, refuse("max_writes_per_minute is 1 to 600.")
	}
	for _, id := range s.Scope.OwnerIDs {
		if _, err := uuid.Parse(id); err != nil {
			return s, refuse("owner_ids holds the IDs of owners.")
		}
	}
	return s, s.checkFields()
}

func (s Settings) checkFields() error {
	seen := map[string]bool{}
	written := 0
	for _, f := range s.Fields {
		switch {
		case !tableName.MatchString(f.Column) || seen[f.Column]:
			return refuse("Each field names one column of the table, once.")
		case f.Column == correlationField || strings.HasPrefix(f.Column, "sys_"):
			return refuse("%s is kept by trstctl or ServiceNow and cannot be mapped.", f.Column)
		case f.Ownership != OwnerTrstctl && f.Ownership != OwnerCustomer && f.Ownership != OwnerNobody:
			return refuse("The owner of %s is trstctl, customer or nobody.", f.Column)
		case f.Ownership == OwnerTrstctl && !slices.Contains(values, f.Value):
			return refuse("trstctl has no value %q for %s. Choose from: %s.", f.Value, f.Column, strings.Join(values, ", "))
		}
		seen[f.Column] = true
		if f.Ownership == OwnerTrstctl {
			written++
		}
	}
	if written == 0 || len(s.Fields) > 60 {
		return refuse("Give trstctl at least one field, and list at most 60.")
	}
	return nil
}

// words says which certificates the scope holds.
func (s Scope) words() string {
	parts := []string{"issued by trstctl"}
	if s.IncludeImported {
		parts[0] = "issued or imported"
	}
	if len(s.OwnerIDs) > 0 {
		parts = append(parts, "of the owners "+strings.Join(s.OwnerIDs, ", "))
	}
	if s.IssuerContains != "" {
		parts = append(parts, "whose issuer contains "+s.IssuerContains)
	}
	if len(s.NameSuffixes) > 0 {
		parts = append(parts, "for names ending in "+strings.Join(s.NameSuffixes, ", "))
	}
	return strings.Join(parts, ", ")
}

// digest names the settings, so that a preview and an approval hold for exactly
// what they showed.
func (s Settings) digest() string {
	encoded, _ := json.Marshal(s)
	return crypto.SHA256Hex(encoded)
}

// owned lists the columns that trstctl writes.
func (s Settings) owned() []string {
	var out []string
	for _, f := range s.Fields {
		if f.Ownership == OwnerTrstctl {
			out = append(out, f.Column)
		}
	}
	return out
}

func (s Settings) fingerprintColumn() string {
	column := ""
	for _, f := range s.Fields {
		if f.Value == "fingerprint" {
			column = f.Column
		}
	}
	return column
}

// Table API reads of a base CMDB table may include other classes.
// Custom tables outside the CMDB need not have a class column.
func (s Settings) recordFields() []string {
	fields := []string{"sys_id", "sys_mod_count", correlationField}
	if strings.HasPrefix(s.Class, "cmdb_") {
		fields = append(fields, "sys_class_name")
	}
	return append(fields, s.owned()...)
}
