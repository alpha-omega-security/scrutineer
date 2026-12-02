package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

func assertPreflightReceiptDeletion(t *testing.T, s *Server, deletedID, keptID uint) {
	t.Helper()
	for id, want := range map[uint]int64{deletedID: 0, keptID: 1} {
		var count int64
		if err := s.DB.Model(&db.ScanPreflightReceipt{}).Where("scan_id = ?", id).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Errorf("scan=%d receipts=%d want=%d", id, count, want)
		}
	}
}

func TestRepoDelete_removesRepoAndAllLinkedData(t *testing.T) {
	for _, foreignKeys := range []bool{true, false} {
		t.Run(fmt.Sprintf("foreign_keys=%t", foreignKeys), func(t *testing.T) {
			testRepoDeleteLinkedData(t, foreignKeys)
		})
	}
}

//nolint:maintidx // exhaustive fixture: seeds linked tables then asserts each is gone; splitting would scatter the coverage.
func testRepoDeleteLinkedData(t *testing.T, foreignKeys bool) {
	t.Helper()
	s, done := newTestServer(t)
	defer done()

	// Pin the connection so each case exercises the requested FK mode.
	// Cleanup must work both with and without database cascades.
	sqldb, _ := s.DB.DB()
	sqldb.SetMaxOpenConns(1)
	if err := s.DB.Exec(fmt.Sprintf("PRAGMA foreign_keys=%t", foreignKeys)).Error; err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	s.Worker = &worker.Worker{DataDir: dataDir}

	repo := db.Repository{URL: "https://github.com/acme/doomed", Name: "doomed"}
	s.DB.Create(&repo)

	// A second repo whose data must survive the delete untouched.
	keep := db.Repository{URL: "https://github.com/acme/keep", Name: "keep"}
	s.DB.Create(&keep)
	keepScan := db.Scan{RepositoryID: keep.ID, Kind: "skill", Status: db.ScanDone, SkillName: deepDiveSkillName}
	s.DB.Create(&keepScan)
	s.DB.Create(&db.Finding{ScanID: keepScan.ID, RepositoryID: keep.ID, Title: "survivor", Severity: "High"})
	keepAudit := db.AdvisoryAudit{RepositoryID: keep.ID, ScanID: keepScan.ID, AdvisoryUUID: "GHSA-keep", Status: "fixed"}
	s.DB.Create(&keepAudit)

	scan := db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanDone, SkillName: deepDiveSkillName}
	s.DB.Create(&scan)
	s.DB.Create(&db.ScanPreflightReceipt{ScanID: scan.ID, ProbeID: "doomed", Report: "{}"})
	s.DB.Create(&db.ScanPreflightReceipt{ScanID: keepScan.ID, ProbeID: "retained", Report: "{}"})
	finding := db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, FindingID: "F1", Title: "doomed finding", Severity: "High"}
	s.DB.Create(&finding)

	// A finding-scoped scan (verify/patch/exposure) carries scans.finding_id,
	// whose FK to findings is ON DELETE NO ACTION — this is what blocks naive
	// "delete findings then scans" ordering in production.
	verifyScan := db.Scan{RepositoryID: repo.ID, FindingID: &finding.ID, Kind: "skill",
		Status: db.ScanPaused, SkillName: "verify"}
	s.DB.Create(&verifyScan)

	// A finding-scoped scan living on a *different* repo but pointing at the
	// doomed finding: it must survive (its repo is untouched) yet have its
	// finding_id link cleared, or the finding delete would 787 again.
	crossRepoScan := db.Scan{RepositoryID: keep.ID, FindingID: &finding.ID, Kind: "skill",
		Status: db.ScanDone, SkillName: "exposure"}
	s.DB.Create(&crossRepoScan)

	s.DB.Create(&db.FindingNote{FindingID: finding.ID, Body: "note"})
	s.DB.Create(&db.FindingCommunication{FindingID: finding.ID, Channel: "email", Direction: "outbound"})
	s.DB.Create(&db.FindingReference{FindingID: finding.ID, URL: "https://x/ref"})
	s.DB.Create(&db.FindingHistory{FindingID: finding.ID, Field: "status", NewValue: "new"})
	s.DB.Create(&db.FindingReview{FindingID: finding.ID, Verdict: "true_positive", Reviewer: "analyst"})

	dependent := db.Dependent{RepositoryID: repo.ID, Name: "downstream", Ecosystem: "npm"}
	s.DB.Create(&dependent)
	s.DB.Create(&db.FindingDependent{FindingID: finding.ID, DependentID: dependent.ID, Status: db.ExposureKnownAffected})

	label := db.FindingLabel{Name: "wontfix"}
	s.DB.Create(&label)
	if err := s.DB.Model(&finding).Association("Labels").Append(&label); err != nil {
		t.Fatal(err)
	}

	s.DB.Create(&db.Subproject{RepositoryID: repo.ID, Path: "cli"})
	s.DB.Create(&db.ComplianceControl{RepositoryID: repo.ID, ScanID: scan.ID, ControlID: "OSPS-AC-01.01", Level: 1, Status: "PASS", Source: "darnit"})
	s.DB.Create(&db.Dependency{RepositoryID: repo.ID, Name: "left-pad", Ecosystem: "npm"})
	s.DB.Create(&db.Package{RepositoryID: repo.ID, Name: "acme-pkg", Ecosystem: "npm"})
	s.DB.Create(&db.Advisory{RepositoryID: repo.ID, Title: "CVE-2026-0001"})
	s.DB.Create(&db.AdvisoryAudit{RepositoryID: repo.ID, ScanID: scan.ID, AdvisoryUUID: "GHSA-doomed", Status: "fixed"})
	seedRepoDeleteAssessments(t, s, repo, finding, scan)

	maintainer := db.Maintainer{Login: "alice", Name: "Alice", Status: db.MaintainerActive}
	s.DB.Create(&maintainer)
	if err := s.DB.Model(&repo).Association("Maintainers").Append(&maintainer); err != nil {
		t.Fatal(err)
	}

	upload := db.SBOMUpload{Name: "bom", Packages: []db.SBOMPackage{
		{Name: "acme-pkg", PURL: "pkg:npm/acme-pkg", SourceRepositoryID: &repo.ID},
	}}
	s.DB.Create(&upload)
	generated := db.SBOMUpload{
		Name: "gen", Origin: db.SBOMOriginGenerated, RepositoryID: &repo.ID, Current: true,
		Packages: []db.SBOMPackage{{Name: "left-pad", PURL: "pkg:npm/left-pad@1.3.0"}},
	}
	s.DB.Create(&generated)

	// On-disk clone cache for the doomed repo.
	cacheDir := worker.RepoCacheRoot(dataDir, repo.URL)
	if err := os.MkdirAll(filepath.Join(cacheDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "src", "file.txt"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Per-scan workspaces and claude session stores left on disk (a scan that
	// crashed before its own cleanup, or a failed scan whose store is kept).
	doomedWS, doomedCfg := mkScanDirs(t, dataDir, scan.ID)
	verifyWS, _ := mkScanDirs(t, dataDir, verifyScan.ID)
	keepWS, _ := mkScanDirs(t, dataDir, keepScan.ID)

	r := httptest.NewRequest("POST", fmt.Sprintf("/repositories/%d/delete", repo.ID), nil)
	asOperator(r)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("status %d, want 303; body=%s", w.Code, w.Body)
	}
	if loc := w.Header().Get("Location"); loc != "/" {
		t.Errorf("redirect Location = %q, want /", loc)
	}

	count := func(model any, where string, args ...any) int64 {
		var n int64
		s.DB.Model(model).Where(where, args...).Count(&n)
		return n
	}

	if n := count(&db.Repository{}, "id = ?", repo.ID); n != 0 {
		t.Errorf("repository row survived (%d)", n)
	}
	assertPreflightReceiptDeletion(t, s, scan.ID, keepScan.ID)
	for name, n := range map[string]int64{
		"scans":          count(&db.Scan{}, "repository_id = ?", repo.ID),
		"findings":       count(&db.Finding{}, "repository_id = ?", repo.ID),
		"subprojects":    count(&db.Subproject{}, "repository_id = ?", repo.ID),
		"compliance":     count(&db.ComplianceControl{}, "repository_id = ?", repo.ID),
		"dependencies":   count(&db.Dependency{}, "repository_id = ?", repo.ID),
		"dependents":     count(&db.Dependent{}, "repository_id = ?", repo.ID),
		"packages":       count(&db.Package{}, "repository_id = ?", repo.ID),
		"advisories":     count(&db.Advisory{}, "repository_id = ?", repo.ID),
		"advisoryaudits": count(&db.AdvisoryAudit{}, "repository_id = ?", repo.ID),
		"notes":          count(&db.FindingNote{}, "finding_id = ?", finding.ID),
		"comms":          count(&db.FindingCommunication{}, "finding_id = ?", finding.ID),
		"refs":           count(&db.FindingReference{}, "finding_id = ?", finding.ID),
		"history":        count(&db.FindingHistory{}, "finding_id = ?", finding.ID),
		"reviews":        count(&db.FindingReview{}, "finding_id = ?", finding.ID),
		"findingdep":     count(&db.FindingDependent{}, "finding_id = ?", finding.ID),
		"alternatives":   count(&db.PackageAlternative{}, "repository_id = ?", repo.ID),
		"expected":       count(&db.ExpectedFinding{}, "repository_id = ?", repo.ID),
		"assessments":    count(&db.CandidateAssessment{}, "repository_id = ?", repo.ID),
		"verifications":  count(&db.FindingVerification{}, "finding_id = ?", finding.ID),
		"attackpaths":    count(&db.FindingAttackPath{}, "finding_id = ?", finding.ID),
		"observations":   count(&db.FindingObservation{}, "finding_id = ?", finding.ID),
		"attempts":       count(&db.RemediationAttempt{}, "finding_id = ?", finding.ID),
		"validations":    count(&db.RemediationValidation{}, "finding_id = ?", finding.ID),
	} {
		if n != 0 {
			t.Errorf("%s rows survived the delete (%d)", name, n)
		}
	}

	// The two join tables have no struct model; check them with raw SQL.
	for _, jt := range []struct {
		table, where string
		id           uint
	}{
		{"finding_labels_join", "finding_id", finding.ID},
		{"repository_maintainers", "repository_id", repo.ID},
	} {
		var n int64
		s.DB.Raw(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE %s = ?", jt.table, jt.where), jt.id).Scan(&n)
		if n != 0 {
			t.Errorf("%s rows survived the delete (%d)", jt.table, n)
		}
	}

	// Shared / independent rows must survive.
	if n := count(&db.Maintainer{}, "id = ?", maintainer.ID); n != 1 {
		t.Errorf("maintainer (shared entity) should survive, got %d", n)
	}
	if n := count(&db.FindingLabel{}, "id = ?", label.ID); n != 1 {
		t.Errorf("label definition (shared entity) should survive, got %d", n)
	}

	// The SBOM upload and its package survive; only the repo cross-ref is nulled.
	if n := count(&db.SBOMUpload{}, "id = ?", upload.ID); n != 1 {
		t.Errorf("sbom upload should survive, got %d", n)
	}
	var pkg db.SBOMPackage
	s.DB.First(&pkg, upload.Packages[0].ID)
	if pkg.SourceRepositoryID != nil {
		t.Errorf("sbom package source_repository_id should be nulled, got %v", *pkg.SourceRepositoryID)
	}
	if n := count(&db.SBOMUpload{}, "id = ?", generated.ID); n != 0 {
		t.Errorf("generated snapshot for deleted repo should be removed, got %d", n)
	}
	if n := count(&db.SBOMPackage{}, "sbom_upload_id = ?", generated.ID); n != 0 {
		t.Errorf("generated snapshot packages should cascade, got %d", n)
	}

	// The unrelated repo is untouched.
	if n := count(&db.Repository{}, "id = ?", keep.ID); n != 1 {
		t.Errorf("unrelated repo was deleted")
	}
	if n := count(&db.Finding{}, "repository_id = ?", keep.ID); n != 1 {
		t.Errorf("unrelated repo's findings were deleted")
	}
	if n := count(&db.AdvisoryAudit{}, "id = ?", keepAudit.ID); n != 1 {
		t.Errorf("unrelated repo's advisory audit was deleted")
	}
	// The cross-repo finding-scoped scan survives, but its dangling link is cleared.
	var survivor db.Scan
	if err := s.DB.First(&survivor, crossRepoScan.ID).Error; err != nil {
		t.Errorf("cross-repo scan should survive: %v", err)
	} else if survivor.FindingID != nil {
		t.Errorf("cross-repo scan finding_id should be nulled, got %v", *survivor.FindingID)
	}

	// On-disk clone cache is gone.
	if _, err := os.Stat(cacheDir); !os.IsNotExist(err) {
		t.Errorf("clone cache dir should be removed, stat err=%v", err)
	}
	// The doomed repo's per-scan workspaces and session stores are gone.
	for _, dir := range []string{doomedWS, doomedCfg, verifyWS} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("scan dir %s should be removed, stat err=%v", dir, err)
		}
	}
	// The unrelated repo's workspace is untouched.
	if _, err := os.Stat(keepWS); err != nil {
		t.Errorf("unrelated repo's scan workspace should survive: %v", err)
	}
}

// mkScanDirs creates the on-disk per-scan workspace and claude session store
// for id under dataDir, mirroring what a real scan leaves behind.
func mkScanDirs(t *testing.T, dataDir string, id uint) (ws, cfg string) {
	t.Helper()
	ws = filepath.Join(dataDir, fmt.Sprintf("scan-%d", id))
	cfg = filepath.Join(dataDir, "harness-state", fmt.Sprintf("scan-%d", id))
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	return ws, cfg
}

// A repo with running and queued scans must warn in the delete confirm that
// those scans keep writing to disk until they finish — the followup to #310:
// deleting under a live scan leaves a worker writing into a removed inode.
func TestRepoDelete_confirmWarnsAboutActiveScans(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	repo := db.Repository{URL: "https://github.com/acme/busy", Name: "busy"}
	s.DB.Create(&repo)
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanRunning, SkillName: deepDiveSkillName})
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanQueued, SkillName: "verify"})

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", fmt.Sprintf("/repositories/%d", repo.ID)))
	if w.Code != 200 {
		t.Fatalf("detail status %d: %s", w.Code, w.Body)
	}
	// Count covers both running and queued, so the warning reports 2.
	if body := w.Body.String(); !strings.Contains(body, "2 scan(s) on busy are still running or queued and will keep writing to disk") {
		t.Errorf("delete confirm should warn about the 2 active scans; body=%s", body)
	}
}

// Terminal and paused scans do not block deletion. Paused scans are explicitly
// included in the confirmation because deleting them discards resumable work.
func TestRepoDelete_confirmNoWarningWhenNoActiveScans(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	repo := db.Repository{URL: "https://github.com/acme/idle", Name: "idle"}
	s.DB.Create(&repo)
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanDone, SkillName: deepDiveSkillName})
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanFailed, SkillName: "verify"})
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanCancelled, SkillName: "exposure"})
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanPaused, SkillName: "patch"})

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", fmt.Sprintf("/repositories/%d", repo.ID)))
	if w.Code != 200 {
		t.Fatalf("detail status %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if strings.Contains(body, "still running or queued and will keep writing to disk") {
		t.Errorf("delete confirm must not warn when every scan is terminal; body=%s", body)
	}
	if !strings.Contains(body, "all its scans and findings, and its cached clone") {
		t.Errorf("base delete confirm copy missing; body=%s", body)
	}
	if !strings.Contains(body, "1 paused scan(s) will also be permanently removed") {
		t.Errorf("delete confirm should describe paused scan removal; body=%s", body)
	}
}

func TestRepoDelete_removesPausedScans(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.Worker.DataDir = t.TempDir()
	repo := db.Repository{URL: "https://github.com/acme/paused", Name: "paused"}
	if err := s.DB.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	scan := db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanPaused, SkillName: deepDiveSkillName}
	if err := s.DB.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	workspace, config := mkScanDirs(t, s.Worker.DataDir, scan.ID)
	r := localReq("POST", fmt.Sprintf("/repositories/%d/delete", repo.ID))
	r.Header.Set("HX-Request", "true")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || w.Header().Get("HX-Redirect") != "/" {
		t.Fatalf("delete response: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if countRows(t, s, &db.Repository{}, "id = ?", repo.ID) != 0 || countRows(t, s, &db.Scan{}, "id = ?", scan.ID) != 0 {
		t.Fatal("repository or paused scan survived deletion")
	}
	for _, path := range []string{workspace, config} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("workspace survived deletion: %s: %v", path, err)
		}
	}
	if err := s.resumeScan(r.Context(), &scan); err == nil {
		t.Fatal("a stale paused scan must not resume after deletion")
	}
}

func TestRepoDelete_showsFailure(t *testing.T) {
	for _, hx := range []bool{false, true} {
		t.Run(fmt.Sprint(hx), func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			repo := db.Repository{URL: "https://github.com/acme/running", Name: "running"}
			if err := s.DB.Create(&repo).Error; err != nil {
				t.Fatal(err)
			}
			if err := s.DB.Create(&db.Scan{RepositoryID: repo.ID, Status: db.ScanRunning}).Error; err != nil {
				t.Fatal(err)
			}
			path := fmt.Sprintf("/repositories/%d", repo.ID)
			r := localReq("POST", path+"/delete")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			if hx {
				r.Header.Set("HX-Request", "true")
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if hx {
				if w.Code != http.StatusNoContent || w.Header().Get("HX-Redirect") != path {
					t.Fatalf("missing htmx redirect: %d %v", w.Code, w.Header())
				}
			} else if w.Code != http.StatusSeeOther || w.Header().Get("Location") != path {
				t.Fatalf("missing redirect: %d %v", w.Code, w.Header())
			}
			get := localReq("GET", path)
			for _, cookie := range w.Result().Cookies() {
				get.AddCookie(cookie)
			}
			page := httptest.NewRecorder()
			s.Handler().ServeHTTP(page, get)
			if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Repository not deleted") || !strings.Contains(page.Body.String(), "1 linked scan(s) remain") {
				t.Fatalf("failure is not visible: %d %s", page.Code, page.Body)
			}
		})
	}
}

func TestRepoDelete_unknownIs404(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	r := httptest.NewRequest("POST", "/repositories/999999/delete", nil)
	asOperator(r)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404 for unknown repo, got %d", w.Code)
	}
}

func TestRepoDiskSize_renderedInListAndSummary(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	// No FetchedAt: disk size must render in the summary regardless of
	// whether upstream metadata has been fetched (it renders unconditionally
	// in the list, so the detail page must match). DiskBytes is the cached
	// column the worker refreshes after each scan (#126); both pages read it.
	repo := db.Repository{URL: "https://github.com/acme/sized", Name: "sized", DiskBytes: 2048}
	s.DB.Create(&repo)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/"))
	if w.Code != 200 {
		t.Fatalf("list status %d: %s", w.Code, w.Body)
	}
	row := requireRepoListRow(t, w.Body.String(), repo.ID)
	if !strings.Contains(row, "2.0 KB") {
		t.Errorf("repo list row missing disk size, row=%s", row)
	}

	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", fmt.Sprintf("/repositories/%d", repo.ID)))
	if w.Code != 200 {
		t.Fatalf("detail status %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, "2.0 KB") {
		t.Errorf("repo detail summary missing disk size")
	}
	if !strings.Contains(body, "On-disk size of the cached clone") {
		t.Errorf("repo detail missing disk-size badge")
	}

	// The Delete action is present and its confirm copy matches what the
	// handler does (CLAUDE.md: confirm text must reflect the handler).
	if !strings.Contains(body, fmt.Sprintf("/repositories/%d/delete", repo.ID)) {
		t.Errorf("repo detail missing delete button")
	}
	if !strings.Contains(body, "all its scans and findings, and its cached clone") {
		t.Errorf("delete confirm copy does not describe what is removed")
	}
}

func TestRepoDiskUsage_localRepoIsZero(t *testing.T) {
	if n := worker.RepoDiskUsage(t.TempDir(), db.Repository{URL: "file:///srv/code/app"}); n != 0 {
		t.Errorf("local repo disk usage = %d, want 0 (no managed clone)", n)
	}
}

func seedRepoDeleteAssessments(t *testing.T, s *Server, repo db.Repository, finding db.Finding, scan db.Scan) {
	t.Helper()
	seedFindingAssessments(t, s, finding, scan)
	for _, row := range []any{
		&db.PackageAlternative{RepositoryID: repo.ID, PURL: "pkg:npm/replacement", Kind: db.PackageAlternativeFork},
		&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/test.php", CWE: "CWE-79"},
		&db.CandidateAssessment{RepositoryID: repo.ID, Fingerprint: "fp", Verdict: "true_positive", ScanID: scan.ID},
	} {
		if err := s.DB.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func seedFindingAssessments(t *testing.T, s *Server, finding db.Finding, scan db.Scan) {
	t.Helper()
	attempt := db.RemediationAttempt{FindingID: finding.ID, PatchScanID: scan.ID, Attempt: 1}
	if err := s.DB.Create(&attempt).Error; err != nil {
		t.Fatal(err)
	}
	for _, row := range []any{
		&db.FindingVerification{FindingID: finding.ID, ScanID: scan.ID, Status: "verified", Report: "{}"},
		&db.FindingAttackPath{FindingID: finding.ID, ScanID: scan.ID, ProductionViability: db.ProductionViabilityViable, Report: "{}"},
		&db.FindingObservation{FindingID: finding.ID, ScanID: scan.ID, RepositoryID: finding.RepositoryID, Severity: "High"},
		&db.RemediationValidation{FindingID: finding.ID, ScanID: scan.ID, RemediationAttemptID: attempt.ID, RootCauseStatus: db.ReattackFailedToBypass, Report: "{}"},
	} {
		if err := s.DB.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
}
