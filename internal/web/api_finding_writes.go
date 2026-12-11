package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"time"

	"scrutineer/internal/db"

	"gorm.io/gorm"
)

// The handlers below let authenticated skills mutate a finding. Direct field
// edits require the scan's finding scope; notes, communications, references,
// labels, and history remain repository-scoped. Browser form edits use
// separate routes.

// scanWriteDeniedFields lists finding fields a scan-token PATCH may not
// write. suggested_fix and its base commit are set only by the host-side
// patch_gate after the applicability check and recorded as an immutable
// RemediationAttempt; a scan that could set them directly would plant its
// own patch for findingPatchDownload and the bundle's patch.diff to export.
// minimized_reproducer is written only by the minimize parser after its checks.
var scanWriteDeniedFields = []struct{ field, owner string }{
	{"suggested_fix", "the host applicability gate owns it"},
	{"suggested_fix_commit", "the host applicability gate owns it"},
	{"minimized_reproducer", "only the minimize skill's parser writes it"},
}

func (s *Server) apiPatchFinding(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	repoID, ok := s.findingRepoID(uint(id))
	if !ok {
		writeAPIError(w, http.StatusNotFound, "finding not found")
		return
	}
	if !s.scanOwnsRepo(r, repoID) {
		writeAPIError(w, http.StatusForbidden, "scan may only edit findings on its own repository")
		return
	}
	body, ok := decodeAPIBody[struct {
		Fields map[string]string `json:"fields"`
		By     string            `json:"by"`
	}](w, r, "body must be JSON with a fields map")
	if !ok {
		return
	}
	if status, changesStatus := body.Fields["status"]; changesStatus {
		switch db.FindingLifecycle(status) {
		case db.FindingRejected, db.FindingDuplicate, db.FindingNotSecurity:
			writeAPIError(w, http.StatusForbidden,
				"scan tokens may not set finding status to rejected, duplicate or not_security")
			return
		}
	}
	for _, denied := range scanWriteDeniedFields {
		if _, has := body.Fields[denied.field]; has {
			writeAPIError(w, http.StatusForbidden,
				"scan tokens may not set "+denied.field+"; "+denied.owner)
			return
		}
	}
	scan := scanFromRequest(r)
	if scan == nil || scan.FindingID == nil || *scan.FindingID != uint(id) {
		writeAPIError(w, http.StatusForbidden,
			"scan may only edit its scoped finding")
		return
	}
	source := sourceFromRequest(r)
	fields := make([]string, 0, len(body.Fields))
	for field := range body.Fields {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	if err := db.FindingWriteTransaction(s.DB.WithContext(r.Context()), uint(id), func(tx *gorm.DB) error {
		for _, field := range fields {
			if err := db.WriteFindingField(tx, uint(id), field, body.Fields[field], source, body.By); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		if errors.Is(err, db.ErrFindingNonViable) {
			writeAPIError(w, http.StatusPreconditionFailed, err.Error())
			return
		}
		writeAPIError(w, findingWriteErrorStatus(err, http.StatusUnprocessableEntity), err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiAddFindingNote(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingScoped(w, r)
	if !ok {
		return
	}
	body, ok := decodeAPIBody[struct {
		Body string `json:"body"`
		By   string `json:"by"`
	}](w, r, "body must be JSON")
	if !ok {
		return
	}
	n, err := db.AddFindingNote(s.DB, id, body.Body, body.By)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, n)
}

func (s *Server) apiListFindingNotes(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingScoped(w, r)
	if !ok {
		return
	}
	var rows []db.FindingNote
	s.DB.Where("finding_id = ?", id).Order("created_at desc").Find(&rows)
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) apiAddFindingCommunication(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingScoped(w, r)
	if !ok {
		return
	}
	body, ok := decodeAPIBody[struct {
		Channel     string    `json:"channel"`
		Direction   string    `json:"direction"`
		Actor       string    `json:"actor"`
		Body        string    `json:"body"`
		OfferedHelp string    `json:"offered_help"`
		At          time.Time `json:"at"`
	}](w, r, "body must be JSON")
	if !ok {
		return
	}
	c, err := db.AddFindingCommunication(s.DB.WithContext(r.Context()), id, body.Channel, body.Direction, body.Actor, body.Body, body.OfferedHelp, body.At, sourceFromRequest(r))
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) apiListFindingCommunications(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingScoped(w, r)
	if !ok {
		return
	}
	var rows []db.FindingCommunication
	s.DB.Where("finding_id = ?", id).Order("at desc").Find(&rows)
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) apiAddFindingReference(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingScoped(w, r)
	if !ok {
		return
	}
	body, ok := decodeAPIBody[struct {
		URL     string `json:"url"`
		Tags    string `json:"tags"`
		Summary string `json:"summary"`
	}](w, r, "body must be JSON")
	if !ok {
		return
	}
	ref, err := db.AddFindingReference(s.DB, id, body.URL, body.Tags, body.Summary)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, ref)
}

func (s *Server) apiListFindingReferences(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingScoped(w, r)
	if !ok {
		return
	}
	var rows []db.FindingReference
	s.DB.Where("finding_id = ?", id).Order("id desc").Find(&rows)
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) apiSetFindingLabels(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingScoped(w, r)
	if !ok {
		return
	}
	body, ok := decodeAPIBody[struct {
		Labels []string `json:"labels"`
	}](w, r, "body must be JSON with a labels array")
	if !ok {
		return
	}
	// {} and {"labels": null} both decode to a nil slice, which
	// SetFindingLabels would apply as an intentional replacement with the
	// empty set: a malformed body would silently wipe analyst-set labels and
	// still answer 204. Clearing stays available to callers that ask for it
	// with a present array — an explicit [], or one whose names are all
	// blank, since SetFindingLabels trims and skips blank names (#710).
	if body.Labels == nil {
		writeAPIError(w, http.StatusBadRequest, "body must be JSON with a labels array")
		return
	}
	if err := db.SetFindingLabels(s.DB.WithContext(r.Context()), id, body.Labels, sourceFromRequest(r), ""); err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiListFindingHistory(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingScoped(w, r)
	if !ok {
		return
	}
	var rows []db.FindingHistory
	s.DB.Where("finding_id = ?", id).Order("created_at desc").Find(&rows)
	writeJSON(w, http.StatusOK, rows)
}

// findingScoped parses the path id, resolves its repository, and enforces
// the scan-owns-repo auth rule. Returns false when the response has
// already been written with the appropriate error.
func (s *Server) findingScoped(w http.ResponseWriter, r *http.Request) (uint, bool) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	repoID, ok := s.findingRepoID(uint(id))
	if !ok {
		writeAPIError(w, http.StatusNotFound, "finding not found")
		return 0, false
	}
	if !s.scanOwnsRepo(r, repoID) {
		writeAPIError(w, http.StatusForbidden, "scan may only act on findings on its own repository")
		return 0, false
	}
	return uint(id), true
}

// sourceFromRequest attributes API PATCH writes: model_suggested when the
// bearer token scan has a skill, analyst otherwise. Browser form edits do
// not come through here: findingFields and findingStatus write SourceAnalyst
// directly, while findingNotes appends analyst notes through AddFindingNote.
func sourceFromRequest(r *http.Request) db.FindingSource {
	sc := scanFromRequest(r)
	if sc != nil && sc.SkillID != nil {
		return db.SourceModel
	}
	return db.SourceAnalyst
}

// apiRecordFindingSubmission records a report a skill filed with an outside
// recipient. Only PVR is filed by a skill; VINCE and Akrites submissions are
// recorded by their own pages.
func (s *Server) apiRecordFindingSubmission(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingScoped(w, r)
	if !ok {
		return
	}
	scan := scanFromRequest(r)
	if scan == nil || scan.FindingID == nil || *scan.FindingID != id {
		writeAPIError(w, http.StatusForbidden, "scan may only record submissions for its scoped finding")
		return
	}
	body, ok := decodeAPIBody[struct {
		Channel    string          `json:"channel"`
		Endpoint   string          `json:"endpoint"`
		ExternalID string          `json:"external_id"`
		URL        string          `json:"url"`
		Summary    string          `json:"summary"`
		Actor      string          `json:"actor"`
		Body       string          `json:"body"`
		Request    json.RawMessage `json:"request"`
		Response   json.RawMessage `json:"response"`
	}](w, r, "body must be JSON")
	if !ok {
		return
	}
	if body.Channel != db.DisclosureChannelPVR {
		writeAPIError(w, http.StatusUnprocessableEntity, "channel must be pvr")
		return
	}
	if body.ExternalID == "" || body.URL == "" || body.Body == "" || len(body.Request) == 0 {
		writeAPIError(w, http.StatusUnprocessableEntity, "external_id, url, body and request are required")
		return
	}
	repoID, _ := s.findingRepoID(id)
	submission := db.DisclosureSubmission{
		FindingID: id, Channel: body.Channel, Endpoint: body.Endpoint, ExternalID: body.ExternalID, URL: body.URL,
		Status: "submitted", Actor: body.Actor, Request: string(body.Request), Response: string(body.Response),
	}
	err := db.RecordDisclosureSubmission(s.DB.WithContext(r.Context()), &submission, db.DisclosureOutreach{
		ReferenceURL: body.URL, ReferenceTags: "ghsa-upstream", ReferenceSummary: body.Summary,
		CommunicationChannel: "ghsa", CommunicationActor: body.Actor, CommunicationBody: body.Body,
		AuditKind: db.AuditEventDisclosurePVRSubmitted, AuditSource: sourceFromRequest(r),
		AuditPayload: map[string]any{db.AuditKeyRepositoryID: repoID, "ghsa_id": body.ExternalID, "url": body.URL},
	})
	if errors.Is(err, db.ErrFindingNonViable) {
		writeAPIError(w, http.StatusPreconditionFailed, err.Error())
		return
	}
	if err != nil {
		writeAPIError(w, findingWriteErrorStatus(err, http.StatusUnprocessableEntity), err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, submission)
}
