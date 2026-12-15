package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"scrutineer/internal/db"
)

type benchmarkRunFixture struct {
	repoA, repoB, plain db.Repository
	skill, inactive     db.Skill
}

func seedBenchmarkRun(t *testing.T, s *Server) benchmarkRunFixture {
	t.Helper()
	var fx benchmarkRunFixture
	fx.repoA = db.Repository{URL: "https://example.com/run-a", Name: "run-a"}
	fx.repoB = db.Repository{URL: "https://example.com/run-b", Name: "run-b"}
	fx.plain = db.Repository{URL: "https://example.com/run-plain", Name: "run-plain"}
	for _, r := range []*db.Repository{&fx.repoA, &fx.repoB, &fx.plain} {
		if err := s.DB.Create(r).Error; err != nil {
			t.Fatal(err)
		}
	}
	s.DB.Create(&db.ExpectedFinding{RepositoryID: fx.repoA.ID, File: "a.go", CWE: "CWE-79"})
	s.DB.Create(&db.ExpectedFinding{RepositoryID: fx.repoB.ID, File: "b.go", CWE: "CWE-89"})
	fx.skill = db.Skill{Name: "bench-run-skill", OutputFile: "report.json", Version: 1, Active: true}
	fx.inactive = db.Skill{Name: "bench-run-retired", OutputFile: "report.json", Version: 1}
	s.DB.Create(&fx.skill)
	s.DB.Create(&fx.inactive)
	s.DB.Model(&fx.inactive).Update("active", false)
	return fx
}

func benchmarkRunForm(fx benchmarkRunFixture) url.Values {
	id := func(n uint) string { return fmt.Sprint(n) }
	return url.Values{
		"repo":                   {id(fx.repoA.ID), id(fx.repoB.ID)},
		"ref_" + id(fx.repoA.ID): {"0123456789abcdef0123456789abcdef01234567"},
		"skill":                  {id(fx.skill.ID)},
		"model":                  {Models[0].ID, Models[1].ID, ""},
		"effort":                 {"max", "low", "high"},
		"runs":                   {"2"},
	}
}

func benchmarkRunScans(t *testing.T, s *Server) []db.Scan {
	t.Helper()
	var scans []db.Scan
	if err := s.DB.Order("id").Find(&scans).Error; err != nil {
		t.Fatal(err)
	}
	return scans
}

func TestBenchmarkRunQueuesEveryCandidateOnEveryInput(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	fx := seedBenchmarkRun(t, s)

	w := postForm(t, s, "/benchmark/runs", benchmarkRunForm(fx))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}
	if f := flashFrom(t, w); f.Category != successKey || f.Title != "Queued 8 benchmark scans" {
		t.Fatalf("flash = %+v", f)
	}
	scans := benchmarkRunScans(t, s)
	got := map[string]int{}
	for _, sc := range scans {
		if sc.SkillName != fx.skill.Name || sc.Status != db.ScanQueued {
			t.Fatalf("scan = %+v", sc)
		}
		got[fmt.Sprintf("%d %s %s %s", sc.RepositoryID, sc.Ref, sc.Model, sc.Effort)]++
	}
	ref := "0123456789abcdef0123456789abcdef01234567"
	want := map[string]int{
		fmt.Sprintf("%d %s %s max", fx.repoA.ID, ref, Models[0].ID): 2,
		fmt.Sprintf("%d %s %s low", fx.repoA.ID, ref, Models[1].ID): 2,
		fmt.Sprintf("%d  %s max", fx.repoB.ID, Models[0].ID):        2,
		fmt.Sprintf("%d  %s low", fx.repoB.ID, Models[1].ID):        2,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("scans = %v, want %v", got, want)
	}
}

func TestBenchmarkRunRefusesBeforeQueueingAnything(t *testing.T) {
	for name, tc := range map[string]struct {
		backend string
		prepare func(*Server, benchmarkRunFixture)
		edit    func(url.Values, benchmarkRunFixture)
		want    string
	}{
		"repository opted out": {prepare: func(s *Server, fx benchmarkRunFixture) {
			s.DB.Model(&fx.repoB).Update("federation_opt_out_at", time.Now())
		}, want: "run-b: repository maintainer opted out"},
		"remote-only skill on a local repository": {prepare: func(s *Server, fx benchmarkRunFixture) {
			s.DB.Model(&fx.repoB).Update("url", "file:///tmp/run-b")
			s.DB.Model(&fx.skill).Update("requires_remote", true)
		}, want: "run-b: skill requires a remote repository"},
		"repository without expected findings": {edit: func(f url.Values, fx benchmarkRunFixture) {
			f.Add("repo", fmt.Sprint(fx.plain.ID))
		}, want: "has no expected findings"},
		"no repository": {edit: func(f url.Values, _ benchmarkRunFixture) { f.Del("repo") }, want: "select at least one repository"},
		"inactive skill": {edit: func(f url.Values, fx benchmarkRunFixture) {
			f.Add("skill", fmt.Sprint(fx.inactive.ID))
		}, want: "is not an active skill"},
		"no skill":      {edit: func(f url.Values, _ benchmarkRunFixture) { f.Del("skill") }, want: "select at least one skill"},
		"unknown model": {edit: func(f url.Values, _ benchmarkRunFixture) { f["model"][2] = "not-a-model" }, want: `model "not-a-model" is not offered by the claude backend`},
		"no candidate":  {edit: func(f url.Values, _ benchmarkRunFixture) { f["model"] = []string{"", "", ""} }, want: "add at least one candidate"},
		"duplicate candidate": {edit: func(f url.Values, _ benchmarkRunFixture) {
			f["model"][1], f["effort"][1] = Models[0].ID, "max"
		}, want: "is listed twice"},
		"effort the backend lowers": {backend: "copilot", want: `effort "max" is not supported by the copilot backend`},
		"unknown effort":            {edit: func(f url.Values, _ benchmarkRunFixture) { f["effort"][1] = "huge" }, want: `effort "huge" is not supported by the claude backend`},
		"zero runs":                 {edit: func(f url.Values, _ benchmarkRunFixture) { f.Set("runs", "0") }, want: "runs must be a whole number from 1 to 500"},
		"too many scans":            {edit: func(f url.Values, _ benchmarkRunFixture) { f.Set("runs", "126") }, want: "would queue 504 scans"},
		"invalid ref": {edit: func(f url.Values, fx benchmarkRunFixture) {
			f.Set(fmt.Sprintf("ref_%d", fx.repoB.ID), "--upload-pack=x")
		}, want: "run-b"},
	} {
		t.Run(name, func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			if tc.backend != "" {
				s.Backend = tc.backend
			}
			fx := seedBenchmarkRun(t, s)
			if tc.prepare != nil {
				tc.prepare(s, fx)
			}
			form := benchmarkRunForm(fx)
			if tc.edit != nil {
				tc.edit(form, fx)
			}

			w := postForm(t, s, "/benchmark/runs", form)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
			}
			if f := flashFrom(t, w); f.Category != errorKey || !strings.Contains(f.Description, tc.want) {
				t.Fatalf("flash = %+v, want %q", f, tc.want)
			}
			if scans := benchmarkRunScans(t, s); len(scans) != 0 {
				t.Fatalf("queued %d scans after a refusal", len(scans))
			}
		})
	}
}

func TestBenchmarkPageOffersOnlyEffortsTheBackendAccepts(t *testing.T) {
	for backend, tc := range map[string]struct {
		wantMax  bool
		selected string
	}{"claude": {true, "max"}, "copilot": {false, "xhigh"}} {
		t.Run(backend, func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			s.Backend = backend
			s.SetDefaultEffort("max")
			fx := seedBenchmarkRun(t, s)

			w := getPage(t, s, "/benchmark").Body.String()
			if !strings.Contains(w, `action="/benchmark/runs"`) || !strings.Contains(w, fx.skill.Name) || strings.Contains(w, fx.inactive.Name) {
				t.Fatalf("launch form missing or lists the inactive skill: %s", w)
			}
			if got := strings.Contains(w, `<option value="max"`); got != tc.wantMax {
				t.Fatalf("max effort offered = %v, want %v", got, tc.wantMax)
			}
			if !strings.Contains(w, `<option value="`+tc.selected+`" selected>`) {
				t.Fatalf("default effort %q not preselected", tc.selected)
			}
		})
	}
}

func TestBenchmarkRunReportsHowManyScansQueuedBeforeAnEnqueueFails(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	fx := seedBenchmarkRun(t, s)
	created := 0
	const name = "test:fail-third-benchmark-scan"
	if err := s.DB.Callback().Create().Before("gorm:create").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Name == "Scan" {
			if created++; created == 3 {
				_ = tx.AddError(errors.New("disk full"))
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DB.Callback().Create().Remove(name) })

	w := postForm(t, s, "/benchmark/runs", benchmarkRunForm(fx))
	f := flashFrom(t, w)
	if f.Category != errorKey || f.Title != "Benchmark stopped after 2 queued scans" || !strings.Contains(f.Description, "disk full") {
		t.Fatalf("flash = %+v", f)
	}
	if scans := benchmarkRunScans(t, s); len(scans) != 2 {
		t.Fatalf("queued %d scans, want 2", len(scans))
	}
}
