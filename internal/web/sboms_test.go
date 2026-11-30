package web

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/git-pkgs/sbom"

	"scrutineer/internal/db"
)

const cdxFixture = `{
  "bomFormat":"CycloneDX","specVersion":"1.5",
  "metadata":{"component":{"type":"application","name":"demo","version":"1.0.0"}},
  "components":[
    {"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21",
     "licenses":[{"license":{"id":"MIT"}}]},
    {"type":"library","name":"nopurl","version":"1.0.0"}
  ]
}`

func multipartReq(t *testing.T, path, field, filename, content string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile(field, filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	_ = mw.Close()
	r := httptest.NewRequest("POST", path, &buf)
	asOperator(r)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	return r
}

func TestSBOMUpload_parsesAndStores(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, multipartReq(t, "/sboms", "file", "demo.cdx.json", cdxFixture))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if !strings.HasPrefix(w.Header().Get("Location"), "/sboms/") {
		t.Errorf("missing redirect, got %q", w.Header().Get("Location"))
	}

	var up db.SBOMUpload
	if err := s.DB.Preload("Packages").First(&up).Error; err != nil {
		t.Fatalf("upload not created: %v", err)
	}
	if up.Name != "demo" {
		t.Errorf("Name = %q, want demo (from metadata.component)", up.Name)
	}
	if up.Format != "cyclonedx" || up.SpecVersion != "1.5" {
		t.Errorf("format = %s/%s", up.Format, up.SpecVersion)
	}
	if up.PackageCount != 2 || len(up.Packages) != 2 {
		t.Fatalf("packages = %d (%d rows)", up.PackageCount, len(up.Packages))
	}
	if !up.ImportPending {
		t.Error("new upload should wait for import confirmation")
	}
	var repos, scans int64
	s.DB.Model(&db.Repository{}).Count(&repos)
	s.DB.Model(&db.Scan{}).Count(&scans)
	if repos != 0 || scans != 0 {
		t.Errorf("upload created repos=%d scans=%d before confirmation", repos, scans)
	}
	var lodash db.SBOMPackage
	for _, p := range up.Packages {
		if p.Name == "lodash" {
			lodash = p
		}
	}
	if lodash.PURL != "pkg:npm/lodash@4.17.21" {
		t.Errorf("lodash purl = %q", lodash.PURL)
	}
	if lodash.Ecosystem != "npm" {
		t.Errorf("lodash ecosystem = %q", lodash.Ecosystem)
	}
	if lodash.License != "MIT" {
		t.Errorf("lodash license = %q", lodash.License)
	}
}

func TestSBOMUpload_rejectsUnrecognized(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, multipartReq(t, "/sboms", "file", "x.json", `{"foo":1}`))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d, want 422: %s", w.Code, w.Body)
	}
}

func TestSBOMResolveHandler(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.resolveSync = true
	s.resolvePURL = func(_ context.Context, purl string) string {
		if strings.Contains(purl, "lodash") {
			return "https://github.com/lodash/lodash"
		}
		return ""
	}
	triage := db.Skill{Name: defaultSkillName, Body: "b", Active: true}
	s.DB.Create(&triage)

	up := db.SBOMUpload{Name: "demo", Packages: []db.SBOMPackage{
		{Name: "lodash", PURL: "pkg:npm/lodash@4.17.21"},
	}}
	s.DB.Create(&up)

	r := localReq("POST", fmt.Sprintf("/sboms/%d/resolve", up.ID))
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303; body=%s", w.Code, w.Body)
	}
	if loc := w.Header().Get("Location"); loc != fmt.Sprintf("/sboms/%d", up.ID) {
		t.Errorf("Location = %q", loc)
	}

	var pkg db.SBOMPackage
	s.DB.Where("sbom_upload_id = ?", up.ID).First(&pkg)
	if pkg.SourceRepositoryID == nil {
		t.Errorf("package not linked after resolve handler: %+v", pkg)
	}

	r = localReq("POST", "/sboms/999999/resolve")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Errorf("missing upload: status = %d, want 404", w.Code)
	}
}

func TestSBOMResolve_recordsReasonWhenEnrichmentDisabled(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.resolveSync = true
	s.DisableEcosystems()
	looked := false
	s.resolvePURL = func(context.Context, string) string {
		looked = true
		return "https://github.com/lodash/lodash"
	}
	up := db.SBOMUpload{Name: "demo", Packages: []db.SBOMPackage{
		{Name: "lodash", PURL: "pkg:npm/lodash@4.17.21"},
		{Name: "mystery"},
		// Concluded by an earlier run while enrichment was on.
		{Name: "orphan", PURL: "pkg:npm/orphan@1", ResolveError: "no repository_url for purl"},
	}}
	s.DB.Create(&up)

	r := localReq("POST", fmt.Sprintf("/sboms/%d/resolve", up.ID))
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303; body=%s", w.Code, w.Body)
	}

	byName := map[string]db.SBOMPackage{}
	var pkgs []db.SBOMPackage
	s.DB.Where("sbom_upload_id = ?", up.ID).Find(&pkgs)
	for _, p := range pkgs {
		byName[p.Name] = p
	}
	if len(byName) != 3 {
		t.Fatalf("packages = %d, want 3", len(byName))
	}
	if byName["lodash"].SourceRepositoryID != nil {
		t.Errorf("package linked with enrichment disabled: %+v", byName["lodash"])
	}
	if got := byName["lodash"].ResolveError; got != ecosystemsDisabled {
		t.Errorf("resolve_error = %q, want %q", got, ecosystemsDisabled)
	}
	// A package with no PURL was unresolvable regardless of the setting, so
	// blaming enrichment for it would be wrong.
	if got := byName["mystery"].ResolveError; got != noPURLError {
		t.Errorf("no-purl resolve_error = %q, want %q", got, noPURLError)
	}
	// Nor may a re-resolve with the setting flipped destroy the more precise
	// reason an earlier enabled run recorded.
	if got := byName["orphan"].ResolveError; got != "no repository_url for purl" {
		t.Errorf("earlier reason overwritten: resolve_error = %q", got)
	}
	if looked {
		t.Error("resolve still called the PURL lookup with enrichment disabled")
	}
}

func TestSBOMConfirm_resolvesAfterOperatorConfirmation(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.resolveSync = true
	s.resolvePURL = func(_ context.Context, purl string) string {
		switch {
		case strings.Contains(purl, "direct"):
			return "https://github.com/acme/direct"
		case strings.Contains(purl, "transitive"):
			return "https://github.com/acme/transitive"
		default:
			return ""
		}
	}
	s.DB.Create(&db.Skill{Name: defaultSkillName, Body: "b", Active: true})
	up := db.SBOMUpload{Name: "pending", ImportPending: true, Packages: []db.SBOMPackage{
		{Name: "direct", PURL: "pkg:npm/direct@1", Scope: sbom.ScopeDirect},
		{Name: "transitive", PURL: "pkg:npm/transitive@1", Scope: sbom.ScopeTransitive},
	}}
	s.DB.Create(&up)

	req := localReq("POST", fmt.Sprintf("/sboms/%d/resolve", up.ID))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("unconfirmed resolve status = %d, want 409", w.Code)
	}
	var repos, scans int64
	s.DB.Model(&db.Repository{}).Count(&repos)
	s.DB.Model(&db.Scan{}).Count(&scans)
	if repos != 0 || scans != 0 {
		t.Fatalf("unconfirmed resolve created repos=%d scans=%d", repos, scans)
	}

	req = localReq("POST", fmt.Sprintf("/sboms/%d/confirm", up.ID))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("confirm status = %d: %s", w.Code, w.Body)
	}
	var confirmed db.SBOMUpload
	if err := s.DB.Preload("Packages").First(&confirmed, up.ID).Error; err != nil {
		t.Fatal(err)
	}
	if confirmed.ImportPending {
		t.Fatal("confirmation did not clear ImportPending")
	}
	for _, p := range confirmed.Packages {
		if p.SourceRepositoryID == nil {
			t.Fatalf("package %s was not resolved", p.Name)
		}
		var count int64
		s.DB.Model(&db.Scan{}).Where("repository_id = ?", *p.SourceRepositoryID).Count(&count)
		want := int64(0)
		if p.Scope == sbom.ScopeDirect {
			want = 1
		}
		if count != want {
			t.Errorf("%s scans = %d, want %d", p.Name, count, want)
		}
	}

	// A second confirmation must not enqueue another direct-dependency scan.
	req = localReq("POST", fmt.Sprintf("/sboms/%d/confirm", up.ID))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("repeat confirm status = %d", w.Code)
	}
	s.DB.Model(&db.Scan{}).Count(&scans)
	if scans != 1 {
		t.Errorf("repeat confirmation scans = %d, want 1", scans)
	}
}

func TestSBOMShow_pendingImportSummary(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	up := db.SBOMUpload{Name: "pending", PackageCount: 3, ImportPending: true, Packages: []db.SBOMPackage{
		{Name: "direct", Scope: sbom.ScopeDirect},
		{Name: "transitive", Scope: sbom.ScopeTransitive},
		{Name: "unknown"},
	}}
	s.DB.Create(&up)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", fmt.Sprintf("/sboms/%d", up.ID)))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	for _, want := range []string{
		"Import 3 packages", "This SBOM contains 3 packages", "1 direct dependencies are eligible for triage scans",
		"1 transitive dependencies will be linked without scans", "Awaiting import confirmation", "awaiting import",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("pending SBOM page missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "Re-resolve") {
		t.Error("pending SBOM should not render the re-resolve action")
	}
}

func TestSBOMDelete(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	// Pin to one connection with foreign_keys OFF to reproduce production: a
	// pooled in-memory DB applies the pragma to only one connection, so the
	// serving connection usually has FK enforcement disabled and ON DELETE
	// CASCADE silently no-ops. sbomDelete must remove the packages itself.
	sqldb, _ := s.DB.DB()
	sqldb.SetMaxOpenConns(1)
	if err := s.DB.Exec("PRAGMA foreign_keys=OFF").Error; err != nil {
		t.Fatal(err)
	}

	up := db.SBOMUpload{Name: "doomed", Packages: []db.SBOMPackage{
		{Name: "lodash", PURL: "pkg:npm/lodash@4.17.21"},
	}}
	s.DB.Create(&up)

	r := localReq("POST", fmt.Sprintf("/sboms/%d/delete", up.ID))
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303; body=%s", w.Code, w.Body)
	}
	if loc := w.Header().Get("Location"); loc != "/sboms" {
		t.Errorf("Location = %q, want /sboms", loc)
	}

	var n int64
	s.DB.Model(&db.SBOMUpload{}).Where("id = ?", up.ID).Count(&n)
	if n != 0 {
		t.Errorf("upload count = %d, want 0", n)
	}

	// The upload's packages must go too. Deleting the upload alone relies on
	// ON DELETE CASCADE, which sqlite enforces only when foreign_keys is on
	// for the serving connection, so sbomDelete removes them explicitly.
	var pkgs int64
	s.DB.Model(&db.SBOMPackage{}).Where("sbom_upload_id = ?", up.ID).Count(&pkgs)
	if pkgs != 0 {
		t.Errorf("orphaned package count = %d, want 0", pkgs)
	}
}

func TestSBOMList_paginates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	for i := range perPage + 5 {
		s.DB.Create(&db.SBOMUpload{Name: fmt.Sprintf("sbom%d", i), Format: "cyclonedx"})
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/sboms"))
	body := w.Body.String()
	if n := strings.Count(body, `<tr id="sbom-`); n != perPage {
		t.Errorf("page 1 rendered %d rows, want %d", n, perPage)
	}
	if !strings.Contains(body, "of 2") {
		t.Errorf("page 1 missing pagination 'of 2'")
	}

	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/sboms?page=2"))
	body = w.Body.String()
	if n := strings.Count(body, `<tr id="sbom-`); n != 5 {
		t.Errorf("page 2 rendered %d rows, want 5", n)
	}
}

func TestSBOMResolve_linksRepoAndEnqueuesTriage(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	// Stub the ecosyste.ms lookup so lodash resolves to a fake repo URL.
	s.resolvePURL = func(_ context.Context, purl string) string {
		if strings.Contains(purl, "lodash") {
			return "https://github.com/lodash/lodash"
		}
		if strings.Contains(purl, "flat") {
			return "https://github.com/lodash/flat"
		}
		if strings.Contains(purl, "transitive") {
			return "https://github.com/lodash/transitive"
		}
		return ""
	}
	triage := db.Skill{Name: defaultSkillName, Body: "b", Active: true}
	s.DB.Create(&triage)

	up := db.SBOMUpload{Name: "demo", Packages: []db.SBOMPackage{
		{Name: "lodash", PURL: "pkg:npm/lodash@4.17.21", Scope: sbom.ScopeDirect},
		{Name: "flat", PURL: "pkg:npm/flat@1.0.0"},
		{Name: "transitive", PURL: "pkg:npm/transitive@1.0.0", Scope: sbom.ScopeTransitive},
		{Name: "nopurl"},
		{Name: "noresolve", PURL: "pkg:npm/ghost@1.0.0"},
	}}
	s.DB.Create(&up)

	s.resolveSBOMPackages(up.ID)

	var pkgs []db.SBOMPackage
	s.DB.Where("sbom_upload_id = ?", up.ID).Order("id").Find(&pkgs)

	if pkgs[0].SourceRepositoryID == nil {
		t.Fatalf("lodash not linked: %+v", pkgs[0])
	}
	var repo db.Repository
	s.DB.First(&repo, *pkgs[0].SourceRepositoryID)
	if repo.URL != "https://github.com/lodash/lodash" {
		t.Errorf("repo url = %q", repo.URL)
	}
	var scans int64
	s.DB.Model(&db.Scan{}).Where("repository_id = ?", repo.ID).Count(&scans)
	if scans != 1 {
		t.Errorf("triage scan not enqueued for direct dependency, scans = %d", scans)
	}

	if pkgs[1].SourceRepositoryID == nil {
		t.Fatalf("flat-scope package not linked: %+v", pkgs[1])
	}
	s.DB.Model(&db.Scan{}).Where("repository_id = ?", *pkgs[1].SourceRepositoryID).Count(&scans)
	if scans != 1 {
		t.Errorf("triage scan not enqueued for flat-scope dependency, scans = %d", scans)
	}

	if pkgs[2].SourceRepositoryID == nil {
		t.Fatalf("transitive not linked: %+v", pkgs[2])
	}
	s.DB.Model(&db.Scan{}).Where("repository_id = ?", *pkgs[2].SourceRepositoryID).Count(&scans)
	if scans != 0 {
		t.Errorf("triage scan enqueued for transitive dependency, scans = %d", scans)
	}

	if pkgs[3].ResolveError != "no purl" {
		t.Errorf("nopurl error = %q", pkgs[3].ResolveError)
	}
	if pkgs[4].ResolveError != "no repository_url for purl" {
		t.Errorf("noresolve error = %q", pkgs[4].ResolveError)
	}
}

func TestSBOMShow_aggregatesFindings(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	repo := db.Repository{URL: "https://example.com/r", Name: "r"}
	s.DB.Create(&repo)
	scan := db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanDone}
	s.DB.Create(&scan)
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, Title: "rce-in-r", Severity: "High", Status: db.FindingTriaged})
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, Title: "fixed-noise", Severity: "Low", Status: db.FindingFixed})
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, Title: "published-noise", Severity: "Low", Status: db.FindingPublished})
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, Title: "rejected-noise", Severity: "Low", Status: db.FindingRejected})
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, Title: "duplicate-noise", Severity: "Low", Status: db.FindingDuplicate})

	other := db.Repository{URL: "https://example.com/other", Name: "other"}
	s.DB.Create(&other)
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: other.ID, Title: "unrelated", Severity: "High"})

	up := db.SBOMUpload{Name: "demo", PackageCount: 1, Packages: []db.SBOMPackage{
		{Name: "r-pkg", PURL: "pkg:npm/r", SourceRepositoryID: &repo.ID},
	}}
	s.DB.Create(&up)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", fmt.Sprintf("/sboms/%d", up.ID)))
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, "rce-in-r") {
		t.Errorf("finding from linked repo not shown")
	}
	for _, hidden := range []string{"fixed-noise", "published-noise", "rejected-noise", "duplicate-noise"} {
		if strings.Contains(body, hidden) {
			t.Errorf("closed finding %q should be hidden", hidden)
		}
	}
	if strings.Contains(body, "unrelated") {
		t.Errorf("finding from unlinked repo should not be shown")
	}
	if !strings.Contains(body, "triaged") {
		t.Errorf("finding status badge not rendered")
	}
}

func TestSBOMShow_findingsSort(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	repo := db.Repository{URL: "https://example.com/sort", Name: "sort"}
	s.DB.Create(&repo)
	scan := db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanDone}
	s.DB.Create(&scan)
	// Created in id order: critical first (older), low second (newer).
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, Title: "old-critical", Severity: "Critical"})
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, Title: "new-low", Severity: "Low"})

	up := db.SBOMUpload{Name: "demo", PackageCount: 1, Packages: []db.SBOMPackage{
		{Name: "p", SourceRepositoryID: &repo.ID},
	}}
	s.DB.Create(&up)

	get := func(q string) string {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, localReq("GET", fmt.Sprintf("/sboms/%d%s", up.ID, q)))
		if w.Code != 200 {
			t.Fatalf("status %d: %s", w.Code, w.Body)
		}
		return w.Body.String()
	}

	// Default (newest): newer Low before older Critical.
	body := get("")
	if strings.Index(body, "new-low") > strings.Index(body, "old-critical") {
		t.Errorf("default sort should be newest-first")
	}
	// sort=severity: Critical before Low.
	body = get("?sort=severity")
	if strings.Index(body, "old-critical") > strings.Index(body, "new-low") {
		t.Errorf("severity sort should put Critical before Low")
	}
}

func TestSBOMShow_listsAdvisories(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	repo := db.Repository{URL: "https://example.com/adv", Name: "adv"}
	s.DB.Create(&repo)
	s.DB.Create(&db.Advisory{RepositoryID: repo.ID, Title: "CVE-2026-9999 prototype pollution",
		Severity: "High", CVSSScore: 7.5, URL: "https://osv.dev/CVE-2026-9999"})
	s.DB.Create(&db.Advisory{RepositoryID: repo.ID, Title: "withdrawn-one", WithdrawnAt: new(time.Now())})

	up := db.SBOMUpload{Name: "demo", PackageCount: 1, Packages: []db.SBOMPackage{
		{Name: "adv-pkg", PURL: "pkg:npm/adv", SourceRepositoryID: &repo.ID},
	}}
	s.DB.Create(&up)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", fmt.Sprintf("/sboms/%d", up.ID)))
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, "CVE-2026-9999 prototype pollution") {
		t.Errorf("advisory not listed")
	}
	if strings.Contains(body, "withdrawn-one") {
		t.Errorf("withdrawn advisory should be hidden")
	}
}

func TestSBOMList_renders(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	s.DB.Create(&db.SBOMUpload{Name: "first.cdx", Format: "cyclonedx", PackageCount: 5})

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/sboms"))
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "first.cdx") {
		t.Errorf("upload not listed")
	}
}

func TestSBOMList_excludesGeneratedSnapshots(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	repo := db.Repository{URL: "https://example.com/r", Name: "r"}
	s.DB.Create(&repo)
	s.DB.Create(&db.SBOMUpload{Name: "user.cdx", Format: "cyclonedx", Origin: db.SBOMOriginUploaded})
	s.DB.Create(&db.SBOMUpload{
		Name: "generated-snapshot", Format: "cyclonedx",
		Origin: db.SBOMOriginGenerated, RepositoryID: &repo.ID, Current: true,
	})

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/sboms"))
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, "user.cdx") {
		t.Errorf("uploaded SBOM not listed")
	}
	if strings.Contains(body, "generated-snapshot") {
		t.Errorf("generated snapshot listed on /sboms")
	}
	if n := strings.Count(body, `<tr id="sbom-`); n != 1 {
		t.Errorf("rows = %d, want 1", n)
	}
}

func TestSBOMShow_scopeFilter(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	repoA := db.Repository{URL: "https://example.com/direct-repo", Name: "direct-repo"}
	s.DB.Create(&repoA)
	repoB := db.Repository{URL: "https://example.com/trans-repo", Name: "trans-repo"}
	s.DB.Create(&repoB)
	scan := db.Scan{RepositoryID: repoA.ID, Kind: "skill", Status: db.ScanDone}
	s.DB.Create(&scan)
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: repoA.ID, Title: "direct-dep-finding", Severity: "High"})
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: repoB.ID, Title: "trans-dep-finding", Severity: "High"})

	up := db.SBOMUpload{Name: "demo", PackageCount: 2, Packages: []db.SBOMPackage{
		{Name: "pkg-direct", Scope: sbom.ScopeDirect, SourceRepositoryID: &repoA.ID},
		{Name: "pkg-trans", Scope: sbom.ScopeTransitive, SourceRepositoryID: &repoB.ID},
	}}
	s.DB.Create(&up)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", fmt.Sprintf("/sboms/%d?scope=direct", up.ID)))
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, "pkg-direct") || strings.Contains(body, "pkg-trans") {
		t.Errorf("scope filter not applied to packages table")
	}
	if !strings.Contains(body, "direct-dep-finding") {
		t.Errorf("findings from direct-dep repo missing")
	}
	if strings.Contains(body, "trans-dep-finding") {
		t.Errorf("scope filter should also scope findings")
	}
}

func TestPURLType(t *testing.T) {
	tests := []struct{ in, want string }{
		{"pkg:npm/lodash@4.17.21", "npm"},
		{"pkg:golang/github.com/gorilla/mux@v1.8.0", "golang"},
		{"pkg:gem/rails", "gem"},
		{"", ""},
		{"not-a-purl", ""},
	}
	for _, tt := range tests {
		if got := purlType(tt.in); got != tt.want {
			t.Errorf("purlType(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSBOMResolve_marksOriginByUploadKind(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.resolvePURL = func(_ context.Context, purl string) string {
		return "https://github.com/acme/" + strings.TrimPrefix(strings.SplitN(purl, "@", 2)[0], "pkg:npm/")
	}
	s.DB.Create(&db.Skill{Name: defaultSkillName, Body: "b", Active: true})

	generated := db.SBOMUpload{Name: "g", Origin: db.SBOMOriginGenerated, Packages: []db.SBOMPackage{
		{Name: "gen", PURL: "pkg:npm/gen@1.0.0", Scope: sbom.ScopeDirect},
	}}
	uploaded := db.SBOMUpload{Name: "u", Origin: db.SBOMOriginUploaded, Packages: []db.SBOMPackage{
		{Name: "direct", PURL: "pkg:npm/direct@1.0.0", Scope: sbom.ScopeDirect},
		{Name: "trans", PURL: "pkg:npm/trans@1.0.0", Scope: sbom.ScopeTransitive},
	}}
	s.DB.Create(&generated)
	s.DB.Create(&uploaded)
	s.resolveSBOMPackages(generated.ID)
	s.resolveSBOMPackages(uploaded.ID)

	want := map[string]string{
		"gen":    db.RepositoryOriginDependency,
		"direct": db.RepositoryOriginUser,
		"trans":  db.RepositoryOriginDependency,
	}
	for name, origin := range want {
		var repo db.Repository
		if err := s.DB.Where("name = ?", name).First(&repo).Error; err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if repo.Origin != origin {
			t.Errorf("%s origin = %q, want %q", name, repo.Origin, origin)
		}
	}
}
