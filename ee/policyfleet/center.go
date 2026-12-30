// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/estate"
)

const (
	maxNameRunes   = 100
	maxTextRunes   = 500
	maxStages      = 20
	maxStageSites  = 100
	maxReportItems = 250
)

// text trims a sentence that a person typed and refuses one that is missing or too long.
func text(what, value string, limit int) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || utf8.RuneCountInString(value) > limit {
		return "", refuse("Give %s, at most %d characters.", what, limit)
	}
	return value, nil
}

// DraftRequest makes a release.
type DraftRequest struct {
	Name        string        `json:"name"`
	Description string        `json:"description,omitempty"`
	ChangeSet   api.ChangeSet `json:"change_set"`
}

// Draft records a release that waits for its approval. It is checked as the
// installation checks its own change sets, so a release holds no secret value and
// nothing that its maker may not write.
func (s *Service) Draft(ctx context.Context, tenantID, id, maker string, req DraftRequest) (*Release, error) {
	if err := s.writable(); err != nil {
		return nil, err
	}
	name, err := text("the release a name", req.Name, maxNameRunes)
	if err != nil {
		return nil, err
	}
	if utf8.RuneCountInString(req.Description) > maxTextRunes {
		return nil, refuse("Describe the release in at most %d characters.", maxTextRunes)
	}
	a := s.changes()
	if a == nil {
		return nil, errors.New("policyfleet: the change sets of this installation are not available")
	}
	cs := req.ChangeSet.Normalized()
	cs.Name, cs.Description = name, ""
	if _, err := a.CheckChangeSet(ctx, tenantID, cs); err != nil {
		return nil, err
	}
	release := &Release{ID: id, Name: name, Description: strings.TrimSpace(req.Description), State: ReleaseDraft,
		CreatedBy: maker, CreatedAt: s.now(), Kinds: kindsOf(cs), Digest: api.ChangeSetDigest(cs), ChangeSet: cs}
	err = s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		all, err := loadTx[*Release](ctx, tx, tenantID, kindRelease, "")
		if err != nil {
			return nil, err
		}
		for _, r := range all {
			if r.ID == id {
				release = r
				return nil, nil
			}
			release.Number = max(release.Number, r.Number)
		}
		release.Number++
		return []pending{event(EventReleaseDrafted, release)}, nil
	})
	return release, err
}

// Release returns one release.
func (s *Service) Release(ctx context.Context, tenantID, id string) (*Release, error) {
	return one[*Release](ctx, s, tenantID, kindRelease, id)
}

// Releases lists the releases, newest first.
func (s *Service) Releases(ctx context.Context, tenantID string) ([]*Release, error) {
	return list[*Release](ctx, s, tenantID, kindRelease)
}

// statement says what publishing decides, one sentence each.
func statement(r *Release) []string {
	return []string{
		"Publish release " + strings.TrimSpace(r.Name) + " for other installations to apply.",
		"It holds: " + strings.ReplaceAll(strings.Join(r.Kinds, ", "), "_", " ") + ".",
		"Its digest is " + r.Digest + ".",
	}
}

// Publishable returns a draft that the person may ask to publish.
func (s *Service) Publishable(ctx context.Context, tenantID, id, subject string) (*Release, error) {
	if err := s.writable(); err != nil {
		return nil, err
	}
	r, err := s.Release(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	switch {
	case r.State != ReleaseDraft:
		return nil, refuseAs(http.StatusConflict, "This release is already published. A published release never changes; make a new one.")
	case r.CreatedBy != subject:
		return nil, refuseAs(http.StatusForbidden, "The person who made a release asks to publish it, so that a second person can approve it. Make your own release, or ask them.")
	case api.ChangeSetDigest(r.ChangeSet) != r.Digest:
		return nil, refuseAs(http.StatusConflict, "Somebody named in this release was erased. Make a new release.")
	}
	return r, nil
}

// Publish records the approval. approver is who decided, which is the maker where
// one person is enough.
func (s *Service) Publish(ctx context.Context, tenantID, id, approver string) (*Release, error) {
	var out *Release
	err := s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		r, err := oneTx[*Release](ctx, tx, tenantID, kindRelease, id)
		if err != nil {
			return nil, err
		}
		out = r
		if r.State != ReleaseDraft {
			return nil, nil
		}
		at := s.now()
		r.State, r.ApprovedBy, r.ApprovedAt = ReleasePublished, approver, &at
		return []pending{event(EventReleasePublished, r)}, nil
	})
	return out, err
}

// Sites lists the sites that were not removed, by the order in which they joined.
func (s *Service) Sites(ctx context.Context, tenantID string) ([]*Site, error) {
	all, err := list[*Site](ctx, s, tenantID, kindSite)
	return slices.DeleteFunc(all, func(x *Site) bool { return x.Removed }), err
}

// EnrollRequest takes one installation of the estate register as a site.
type EnrollRequest struct {
	InstallationID string `json:"installation_id"`
	// Center is what this installation is called toward the site.
	Center string `json:"center"`
	// Reader is the account whose access key the site uses, empty for files.
	Reader string `json:"reader,omitempty"`
}

// Enroll adds a site. Nothing reaches the site: its administrators take the card
// and decide what to accept.
func (s *Service) Enroll(ctx context.Context, tenantID, by string, req EnrollRequest) (*Site, error) {
	if err := s.writable(); err != nil {
		return nil, err
	}
	center, err := text("the name of this center", req.Center, maxNameRunes)
	if err != nil {
		return nil, err
	}
	if _, err := s.signerKeys(ctx); err != nil {
		return nil, err
	}
	installation, err := (estate.Register{Store: s.Store}).Installation(ctx, tenantID, req.InstallationID)
	if errors.Is(err, estate.ErrNotFound) {
		return nil, refuseAs(http.StatusNotFound, "Register the installation on the Several installations page first.")
	}
	if err != nil {
		return nil, err
	}
	var out *Site
	err = s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		all, err := loadTx[*Site](ctx, tx, tenantID, kindSite, installation.ID)
		if err != nil {
			return nil, err
		}
		if len(all) > 0 && !all[0].Removed {
			return nil, refuseAs(http.StatusConflict, "%s is already a site.", installation.Name)
		}
		out = &Site{ID: installation.ID, EnrollmentID: uuid.NewString(), Name: installation.Name, CenterName: center,
			Reader: strings.TrimSpace(req.Reader), EnrolledBy: by, EnrolledAt: s.now(), Offer: Ask{Action: ActionNone}}
		if len(all) > 0 {
			out.OfferSequence = all[0].OfferSequence
		}
		return []pending{event(EventSiteEnrolled, out)}, nil
	})
	return out, err
}

// Card is what the administrators of the site need to accept this center.
func (s *Service) Card(ctx context.Context, tenantID, siteID string) (Card, error) {
	site, err := one[*Site](ctx, s, tenantID, kindSite, siteID)
	if err != nil || site.Removed {
		return Card{}, errors.Join(ErrNotFound, err)
	}
	jwks, err := s.signerKeys(ctx)
	if err != nil {
		return Card{}, err
	}
	installation, err := (estate.Register{Store: s.Store}).Installation(ctx, tenantID, siteID)
	if errors.Is(err, estate.ErrNotFound) {
		return Card{}, refuse("The installation was removed from the register. Register it again, then add it here again.")
	}
	if err != nil {
		return Card{}, err
	}
	return Card{Format: cardFormat, EnrollmentID: site.EnrollmentID, Center: site.CenterName,
		SiteFingerprint: installation.KeyFingerprint(), Fingerprint: fingerprint(jwks), PublicJWKS: jwks}, nil
}

// RemoveSite stops offering to a site. It needs no license. What the site
// already applied stays there.
func (s *Service) RemoveSite(ctx context.Context, tenantID, siteID string) (*Site, error) {
	var out *Site
	err := s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		site, err := oneTx[*Site](ctx, tx, tenantID, kindSite, siteID)
		if err != nil {
			return nil, err
		}
		out = site
		if site.Removed {
			return nil, nil
		}
		site.Removed = true
		return []pending{event(EventSiteRemoved, site)}, nil
	})
	return out, err
}

// byEnrollment finds the site that a document names.
func (s *Service) byEnrollment(ctx context.Context, tenantID, enrollment string) (*Site, error) {
	all, err := s.Sites(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, site := range all {
		if site.EnrollmentID == enrollment {
			return site, nil
		}
	}
	return nil, ErrNotFound
}

// Caller is who asks for an offer or brings a report.
type Caller struct {
	Subject string
	// Manages says that the caller administers releases here, and so may carry files.
	Manages bool
}

func (s *Service) mayCarry(site *Site, caller Caller) error {
	if !caller.Manages && (site.Reader == "" || site.Reader != caller.Subject) {
		return refuseAs(http.StatusForbidden, "This access key belongs to another site. Use the key that was made for this one.")
	}
	return nil
}

// Offer signs what is asked of a site now.
func (s *Service) Offer(ctx context.Context, tenantID, enrollment string, caller Caller) (Signed, error) {
	site, err := s.byEnrollment(ctx, tenantID, enrollment)
	if err != nil {
		return Signed{}, err
	}
	if err := s.mayCarry(site, caller); err != nil {
		return Signed{}, err
	}
	if _, err := s.signerKeys(ctx); err != nil {
		return Signed{}, err
	}
	offer := Offer{EnrollmentID: site.EnrollmentID, Sequence: site.OfferSequence, IssuedAt: s.now(),
		Action: site.Offer.Action, RolloutID: site.Offer.RolloutID}
	if id := site.Offer.ReleaseID; id != "" {
		release, err := s.Release(ctx, tenantID, id)
		if err != nil {
			return Signed{}, err
		}
		if api.ChangeSetDigest(release.ChangeSet) != release.Digest {
			return Signed{}, refuseAs(http.StatusConflict, "Somebody named in release %s was erased. Publish a new release.", release.Name)
		}
		offer.Release = release
	}
	return seal(s.Signer, offerFormat, offer)
}

// ReceiveReport takes what a site signed about itself. A failure halts the
// rollout that asked for it.
func (s *Service) ReceiveReport(ctx context.Context, tenantID, enrollment string, caller Caller, in Signed) (*Site, error) {
	site, err := s.byEnrollment(ctx, tenantID, enrollment)
	if err != nil {
		return nil, err
	}
	if err := s.mayCarry(site, caller); err != nil {
		return nil, err
	}
	installation, err := (estate.Register{Store: s.Store}).Installation(ctx, tenantID, site.ID)
	if err != nil {
		return nil, refuseAs(http.StatusForbidden, "%s is no longer in the register, so its reports cannot be checked. Register it again.", site.Name)
	}
	var report Report
	if err := open(installation.PublicJWKS, reportFormat, in, &report, "site"); err != nil {
		return nil, err
	}
	if report.EnrollmentID != site.EnrollmentID {
		return nil, refuseAs(http.StatusForbidden, "This report was made for another site.")
	}
	if len(report.Items) > maxReportItems || len(report.Drift) > maxReportItems || len(report.Exemptions) > maxReportItems {
		return nil, refuse("This report is too large.")
	}
	var out *Site
	err = s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		site, err := oneTx[*Site](ctx, tx, tenantID, kindSite, site.ID)
		if err != nil {
			return nil, err
		}
		out = site
		if site.Report != nil && report.Sequence <= site.Report.Sequence {
			return nil, refuseAs(http.StatusConflict, "This report from %s is not newer than the one already received. Make a new one.", site.Name)
		}
		at := s.now()
		site.Report, site.HeardAt = &report, &at
		made := []pending{event(EventSiteReported, site)}
		more, err := s.afterReport(ctx, tx, tenantID, site)
		return append(made, more...), err
	})
	return out, err
}
