// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// BuildTrace records assertions supplied with an inventory review. The
// build and process records are independent inputs. The service's own TLS
// measurements remain mandatory for each link to an endpoint.
type BuildTrace struct {
	SourceEvidence
	BuildRecord   string            `json:"build_record"`
	RuntimeRecord string            `json:"runtime_record"`
	Repository    string            `json:"repository"`
	Commit        string            `json:"commit"`
	ImageDigest   string            `json:"image_digest"`
	BuiltAt       time.Time         `json:"built_at"`
	Inputs        []BuildInput      `json:"inputs"`
	Instances     []RuntimeInstance `json:"instances"`
}

type SourceEvidence struct {
	SourceReport string           `json:"source_report"`
	Examined     int              `json:"examined"`
	Calls        []SourceCall     `json:"calls"`
	Skipped      []SourceOmission `json:"skipped,omitempty"`
}

type SourceCall struct {
	File      string `json:"file"`
	Digest    string `json:"digest"`
	Line      int    `json:"line"`
	Symbol    string `json:"symbol"`
	Language  string `json:"language"`
	Library   string `json:"library"`
	Algorithm string `json:"algorithm"`
	Generated bool   `json:"generated,omitempty"`
}

type SourceOmission struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// BuildInput with no file is a declared dependency only.
type BuildInput struct {
	File    string `json:"file,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Library string `json:"library"`
	Version string `json:"version,omitempty"`
}

type RuntimeInstance struct {
	IdentityID  string    `json:"identity_id"`
	TargetID    string    `json:"target_id"`
	Revision    string    `json:"revision"`
	Address     string    `json:"address"`
	Process     string    `json:"process"`
	ImageDigest string    `json:"image_digest"`
	ObservedAt  time.Time `json:"observed_at"`
}

type SourceLink struct {
	SourceCall
	Version string `json:"version,omitempty"`
	State   string `json:"state"`
}

type InstanceLink struct {
	IdentityID string           `json:"identity_id"`
	TargetID   string           `json:"target_id"`
	State      string           `json:"state"`
	Instance   *RuntimeInstance `json:"instance,omitempty"`
}

type TraceCoverage struct {
	Examined     int              `json:"examined"`
	State        string           `json:"state"`
	Repository   string           `json:"repository"`
	Commit       string           `json:"commit"`
	ImageDigest  string           `json:"image_digest"`
	Calls        []SourceLink     `json:"calls"`
	DeclaredOnly []BuildInput     `json:"declared_only,omitempty"`
	Skipped      []SourceOmission `json:"skipped,omitempty"`
	Targets      []InstanceLink   `json:"targets"`
	Linked       int              `json:"linked"`
}

func traceDigest(p *BuildTrace) string {
	if p == nil {
		return ""
	}
	data, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return "sha256:" + crypto.SHA256Hex(data)
}

func traceValue(value string) bool {
	return present(value) && len(value) <= 1024 && !strings.ContainsAny(value, "\r\n\t")
}

func traceFile(value string) bool {
	return traceValue(value) && value != "." && fs.ValidPath(value) && !strings.Contains(value, `\`)
}

func traceHash(value string) bool {
	h, ok := strings.CutPrefix(value, "sha256:")
	return ok && sha256Hex.MatchString(h)
}

const MaxTraceEntries = 2048

func (s CatalogService) validateTrace() error {
	p := s.Trace
	if p == nil {
		return nil
	}
	if !traceHash(p.SourceReport) || !traceHash(p.BuildRecord) || !traceHash(p.RuntimeRecord) || !traceHash(p.ImageDigest) || !traceValue(p.Repository) || p.BuiltAt.IsZero() ||
		(len(p.Commit) != 40 && len(p.Commit) != 64) || strings.Trim(p.Commit, "0123456789abcdef") != "" {
		return errors.New("supply SHA-256 digests of the source report, build record, runtime record and image, a repository, full commit and build time")
	}
	if len(p.Inputs)+len(p.Calls)+len(p.Skipped)+len(p.Instances) > MaxTraceEntries {
		return errors.New("too many evidence entries for one service")
	}
	files := map[string]string{}
	for _, c := range p.Calls {
		if !traceFile(c.File) || !traceHash(c.Digest) || c.Line < 1 || !traceValue(c.Symbol) || !traceValue(c.Language) || !traceValue(c.Library) || !traceValue(c.Algorithm) || files[c.File] != "" && files[c.File] != c.Digest {
			return errors.New("each source call requires an unambiguous file digest, location, language, library, API and algorithm")
		}
		files[c.File] = c.Digest
	}
	if p.Examined < len(files) || p.Inputs == nil || p.Instances == nil || p.Calls == nil {
		return errors.New("report the examined file count and supply explicit calls, inputs and instances lists")
	}
	for _, item := range p.Skipped {
		if !traceFile(item.File) || !traceValue(item.Reason) || files[item.File] != "" {
			return errors.New("identify each omitted file exactly once with a reason")
		}
		files[item.File] = "skipped"
	}
	inputs := map[[2]string]bool{}
	for _, item := range p.Inputs {
		k := [2]string{item.File, item.Library}
		if inputs[k] || !traceValue(item.Library) || (item.Version != "" && !traceValue(item.Version)) ||
			(item.File == "" && item.Digest != "") || (item.File != "" && (!traceFile(item.File) || !traceHash(item.Digest))) {
			return errors.New("provide distinct file and library pairs with a digest for each build input")
		}
		inputs[k] = true
	}
	members := map[[2]string]bool{}
	for _, cert := range s.Certificates {
		for _, target := range cert.Targets {
			members[[2]string{cert.IdentityID, target.TargetID}] = true
		}
	}
	for _, r := range p.Instances {
		k := [2]string{r.IdentityID, r.TargetID}
		if !members[k] || !traceValue(r.Revision) || !traceValue(r.Address) || !traceValue(r.Process) || !traceHash(r.ImageDigest) || r.ObservedAt.IsZero() {
			return errors.New("each runtime observation must identify one distinct reviewed listener, process, image and observation time")
		}
		delete(members, k)
	}
	return nil
}

// assessTrace joins build inputs only by path, source bytes and library.
// A package manifest entry alone never establishes a call. Endpoint checks
// come from compareTargets, never from an address in the imported list.
func (s CatalogService) assessTrace(now, scopeTime time.Time, verified map[[2]string]BackendVerification, gap func(string, string, string)) *TraceCoverage {
	p := s.Trace
	result := &TraceCoverage{Examined: p.Examined, Repository: p.Repository, Commit: p.Commit, ImageDigest: p.ImageDigest, State: "linked", Skipped: p.Skipped, Calls: []SourceLink{}, Targets: []InstanceLink{}}
	inputs := map[[2]string]BuildInput{}
	for _, input := range p.Inputs {
		inputs[[2]string{input.File, input.Library}] = input
	}
	used := map[[2]string]bool{}
	if len(p.Calls) == 0 {
		gap("", "", "trace_calls_missing")
	}
	if len(p.Skipped) > 0 {
		gap("", "", "trace_source_skipped")
	}
	reasons := map[string]bool{}
	for _, call := range p.Calls {
		k := [2]string{call.File, call.Library}
		input, ok := inputs[k]
		entry := SourceLink{SourceCall: call, State: "included"}
		switch {
		case !ok:
			entry.State = "trace_input_missing"
		case input.Digest != call.Digest:
			entry.State = "trace_source_changed"
		case input.Version == "":
			entry.State = "trace_library_unknown"
		default:
			entry.Version = input.Version
		}
		if ok {
			used[k] = true
		}
		if entry.State != "included" && !reasons[entry.State] {
			gap("", "", entry.State)
			reasons[entry.State] = true
		}
		result.Calls = append(result.Calls, entry)
	}
	for _, item := range p.Inputs {
		if !used[[2]string{item.File, item.Library}] {
			result.DeclaredOnly = append(result.DeclaredOnly, item)
		}
	}
	runtime := map[[2]string]RuntimeInstance{}
	for _, r := range p.Instances {
		runtime[[2]string{r.IdentityID, r.TargetID}] = r
	}
	for _, cert := range s.Certificates {
		for _, target := range cert.Targets {
			k := [2]string{cert.IdentityID, target.TargetID}
			obs, ok := runtime[k]
			b, seen := verified[k]
			link := InstanceLink{IdentityID: cert.IdentityID, TargetID: target.TargetID, State: "linked"}
			if ok {
				link.Instance = &obs
			}
			switch {
			case !ok:
				link.State = "trace_runtime_missing"
			case !seen:
				link.State = "trace_tls_unconfirmed"
			case obs.Address != b.Address || obs.Revision != target.Revision:
				link.State = "trace_endpoint_changed"
			case obs.ImageDigest != p.ImageDigest:
				link.State = "trace_image_changed"
			case obs.ObservedAt.Before(scopeTime) || obs.ObservedAt.Before(p.BuiltAt) || obs.ObservedAt.After(now) || now.Sub(obs.ObservedAt) >= ApplicationObservationLifetime || b.CheckedAt.Before(obs.ObservedAt):
				link.State = "trace_runtime_stale"
			default:
				result.Linked++
			}
			if link.State != "linked" {
				gap(cert.IdentityID, target.TargetID, link.State)
			}
			result.Targets = append(result.Targets, link)
		}
	}
	return result
}
