package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"scrutineer/internal/db"
)

func refreshPath(id uint) string {
	return "/repositories/" + strconv.FormatUint(uint64(id), 10) + "/ecosystems/refresh"
}

func TestRepoEcosystemsRefresh_remoteRepoCallsPrefetch(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://github.com/acme/widget", Name: "widget"}
	s.DB.Create(&repo)
	var got []uint
	s.prefetchEcosystems = func(id uint) { got = append(got, id) }

	w := postForm(t, s, refreshPath(repo.ID), url.Values{})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if loc := w.Header().Get("Location"); loc != "/repositories/"+strconv.Itoa(int(repo.ID)) {
		t.Errorf("redirect to %q", loc)
	}
	if len(got) != 1 || got[0] != repo.ID {
		t.Errorf("prefetch calls = %v, want one for repo %d", got, repo.ID)
	}
}

func TestRepoEcosystemsRefresh_enrichmentOffRefused(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://github.com/acme/widget", Name: "widget"}
	s.DB.Create(&repo)
	called := false
	s.prefetchEcosystems = func(uint) { called = true }
	s.ecosystemsEnrichment = false

	w := postForm(t, s, refreshPath(repo.ID), url.Values{})
	if w.Code != http.StatusConflict {
		t.Fatalf("status %d, want %d", w.Code, http.StatusConflict)
	}
	if called {
		t.Error("prefetch ran with enrichment off")
	}
}

func TestRepoEcosystemsRefresh_localRepoRefused(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: LocalScheme + t.TempDir(), Name: "local"}
	s.DB.Create(&repo)
	called := false
	s.prefetchEcosystems = func(uint) { called = true }

	w := postForm(t, s, refreshPath(repo.ID), url.Values{})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d, want %d", w.Code, http.StatusUnprocessableEntity)
	}
	if called {
		t.Error("prefetch ran for a local repo")
	}
}

func TestRepoEcosystemsRefresh_unknownRepo404(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.prefetchEcosystems = func(uint) { t.Error("prefetch ran for an unknown repo") }
	if w := postForm(t, s, refreshPath(9999), url.Values{}); w.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", w.Code)
	}
}

func TestRepoShow_refreshButtonFollowsEnrichment(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://github.com/acme/widget", Name: "widget"}
	s.DB.Create(&repo)
	s.prefetchEcosystems = func(uint) {}
	page := "/repositories/" + strconv.Itoa(int(repo.ID))

	if body := getPage(t, s, page).Body.String(); !strings.Contains(body, refreshPath(repo.ID)) {
		t.Error("refresh action missing with enrichment on")
	}
	s.DisableEcosystems()
	if body := getPage(t, s, page).Body.String(); strings.Contains(body, refreshPath(repo.ID)) {
		t.Error("refresh action shown with enrichment off")
	}
}
