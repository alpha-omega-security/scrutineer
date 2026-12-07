package web

import (
	"fmt"
	"strings"
	"testing"

	"scrutineer/internal/db"
)

func TestFindingLifecycleGuide(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	body := pageBody(t, s, "/findings/lifecycle")
	if !strings.Contains(body, "<title>How findings move") {
		t.Errorf("missing page title in %s", body[:min(len(body), 600)])
	}
	for _, status := range db.FindingLifecycles {
		if !strings.Contains(body, string(status)) {
			t.Errorf("lifecycle page does not mention %q", status)
		}
	}
	if !strings.Contains(body, "uses model tokens") {
		t.Error("lifecycle page does not render the model job marker")
	}
}

func TestFindingShowStillResolvesBesideLifecycleRoute(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	repo := db.Repository{URL: "https://github.com/foo/lifecycle", Name: "lifecycle"}
	s.DB.Create(&repo)
	scan := db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanDone, SkillName: deepDiveSkillName}
	s.DB.Create(&scan)
	f := db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, Title: "Lifecycle link", Severity: "High", Status: db.FindingNew}
	s.DB.Create(&f)

	body := pageBody(t, s, fmt.Sprintf("/findings/%d", f.ID))
	if !strings.Contains(body, `href="/findings/lifecycle"`) {
		t.Error("finding page does not link to the lifecycle page")
	}
}
