// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"errors"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// Separate records let a builder and an independent runtime observer identify
// the same service. Neither can change the approved service or listener list.
type traceSubject struct {
	Version       int    `json:"version"`
	TenantID      string `json:"tenant_id"`
	ApplicationID string `json:"application_id"`
	Service       string `json:"service"`
	Environment   string `json:"environment"`
}

type traceBuild struct {
	traceSubject
	SourceReport string       `json:"source_report"`
	Repository   string       `json:"repository"`
	Commit       string       `json:"commit"`
	ImageDigest  string       `json:"image_digest"`
	BuiltAt      time.Time    `json:"built_at"`
	Inputs       []BuildInput `json:"inputs"`
}

type traceRuntime struct {
	traceSubject
	Instances []RuntimeInstance `json:"instances"`
}

// WithTrace binds the parsed report to the exact files provided for one
// service. With check enabled the saved list must already match. Neither
// mode authenticates the producers or asserts that a function executed.
func (c ApplicationCatalog) WithTrace(source SourceEvidence, build, runtime []byte, check bool) (ApplicationCatalog, error) {
	if err := c.Validate(); err != nil {
		return ApplicationCatalog{}, err
	}
	var b traceBuild
	var r traceRuntime
	if err := decodeReviewDocument(build, &b); err != nil || b.Inputs == nil {
		return ApplicationCatalog{}, errors.New("expected a version 1 build record with inputs and unique lowercase fields")
	}
	if err := decodeReviewDocument(runtime, &r); err != nil || r.Instances == nil {
		return ApplicationCatalog{}, errors.New("expected a version 1 runtime record with instances and unique lowercase fields")
	}
	if b.Version != 1 || r.traceSubject != b.traceSubject || b.TenantID != c.TenantID || b.ApplicationID != c.ApplicationID {
		return ApplicationCatalog{}, errors.New("match the version, tenant, application, service and environment in both records to this catalog")
	}
	if b.SourceReport != source.SourceReport {
		return ApplicationCatalog{}, errors.New("build source_report differs from the exact source report bytes")
	}
	p := &BuildTrace{SourceEvidence: source, BuildRecord: "sha256:" + crypto.SHA256Hex(build), RuntimeRecord: "sha256:" + crypto.SHA256Hex(runtime), Repository: b.Repository, Commit: b.Commit, ImageDigest: b.ImageDigest, BuiltAt: b.BuiltAt, Inputs: b.Inputs, Instances: r.Instances}
	for i, svc := range c.Services {
		if svc.Service != b.Service || svc.Environment != b.Environment {
			continue
		}
		if check {
			// Compare exactly what the catalog encodes. RFC 3339 +00:00
			// encodes as Z, even when the input parsed with a local zone.
			// BuildRecord and RuntimeRecord still pin the original file bytes.
			if digest := traceDigest(p); digest == "" || traceDigest(svc.Trace) != digest {
				return ApplicationCatalog{}, errors.New("the reviewed service does not match the supplied files")
			}
			return c, nil
		}
		if svc.Trace != nil {
			return ApplicationCatalog{}, errors.New("this service already has evidence, use --check or start a new review from the original service list")
		}
		svc.Trace = p
		if err := svc.validateTrace(); err != nil {
			return ApplicationCatalog{}, fmt.Errorf("service evidence: %w", err)
		}
		c.Services = append([]CatalogService(nil), c.Services...)
		c.Services[i] = svc
		return c, nil
	}
	return ApplicationCatalog{}, errors.New("the service and environment are absent from this catalog")
}
