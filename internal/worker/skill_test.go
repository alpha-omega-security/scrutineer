package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"scrutineer/internal/coverage"
	"scrutineer/internal/db"
	"scrutineer/internal/db/dbtest"
	"scrutineer/internal/queue"
	"scrutineer/internal/repoconfig"
)

func TestStageThreatModel(t *testing.T) {
	dir := t.TempDir()
	if err := stageThreatModel(dir, "", ""); err != nil {
		t.Fatalf("empty: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "threat_model.json")); err == nil {
		t.Error("empty model should not write threat_model.json")
	}

	model := `{"spec_version":1}`
	if err := stageThreatModel(dir, "packages/core", model); err != nil {
		t.Fatalf("subpath: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "threat_model.json")); err == nil {
		t.Error("subpath-scoped scan should not receive the root override")
	}

	if err := stageThreatModel(dir, "", model); err != nil {
		t.Fatalf("non-empty: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "threat_model.json"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != model {
		t.Errorf("contents = %q, want %q", got, model)
	}
}

func TestApplySkillResultPersistsProviderImageProvenance(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/provider", Name: "provider"}
	if err := gdb.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	scan := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanRunning}
	if err := gdb.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	w := Worker{DB: gdb}
	w.applySkillResult(&scan, SkillResult{
		Backend:           "opencode",
		BackendVersion:    "1.2.3",
		Provider:          "kiro",
		RunnerImage:       "registry.example/kiro:1",
		RunnerImageDigest: "sha256:abc",
	})
	var got db.Scan
	if err := gdb.First(&got, scan.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Provider != "kiro" || got.RunnerImage != "registry.example/kiro:1" || got.RunnerImageDigest != "sha256:abc" || got.BackendVersion != "1.2.3" {
		t.Errorf("persisted provider provenance = %+v", got)
	}
}

// A container run replaces the stored version even when it could not read
// one, and a run without a runner image leaves it alone.
func TestApplySkillResultBackendVersionFollowsContainerRun(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/resumed", Name: "resumed"}
	if err := gdb.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	for image, want := range map[string]string{"": "1.0.0", "runner:1": ""} {
		scan := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanRunning, RunnerImage: "runner:1", BackendVersion: "1.0.0"}
		if err := gdb.Create(&scan).Error; err != nil {
			t.Fatal(err)
		}
		(&Worker{DB: gdb}).applySkillResult(&scan, SkillResult{RunnerImage: image})
		var got db.Scan
		if err := gdb.First(&got, scan.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got.BackendVersion != want {
			t.Errorf("after a run with runner image %q: backend_version = %q, want %q", image, got.BackendVersion, want)
		}
	}
}

const maintainersReport = `{"maintainers":[
  {"login":"alice","name":"Alice","email":"alice@example.com","role":"lead","status":"active","evidence":"80% of past-year commits"},
  {"login":"bob","role":"contributor","status":"inactive","evidence":"last commit 2022"}
],"disclosure_channel":"SECURITY.md","notes":""}`

type embeddedNativeCaptureRunner struct {
	components []byte
}

func (r *embeddedNativeCaptureRunner) RunSkill(_ context.Context, sj SkillJob, _ func(Event)) (SkillResult, error) {
	var err error
	r.components, err = os.ReadFile(filepath.Join(sj.WorkRoot, embeddedNativeComponentsFile))
	return SkillResult{Commit: "abc", Report: `{"ok":true}`}, err
}

func (*embeddedNativeCaptureRunner) SkillDir(workRoot, name string) string {
	return ClaudeHarness{}.SkillDir(workRoot, name)
}

func TestDoSkill_findingsKind(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/x", Name: "x"}
	gdb.Create(&repo)
	skill := db.Skill{
		Name:        "spec-deep",
		Description: "Deep audit",
		Body:        "## Instructions\n\nDo the thing.",
		OutputFile:  "report.json",
		OutputKind:  "findings",
		Version:     1,
		Active:      true,
		Source:      "ui",
	}
	gdb.Create(&skill)

	scan := db.Scan{
		RepositoryID: repo.ID,
		Kind:         JobSkill,
		Status:       db.ScanQueued,
		Model:        "fake",
		SkillID:      &skill.ID,
	}
	gdb.Create(&scan)

	report := `{"repository":"https://example.com/x","commit":"abc","spec_version":10,
	  "model":"t","date":"2026-01-01","languages":["Go"],"boundaries":[{"actor":"u","trusted":"no","controls":"c","source":"derived"}],
	  "inventory":[],"ruled_out":[],
	  "findings":[{"id":"F1","sinks":["S1"],"title":"t","severity":"High","cwe":"CWE-1","location":"x:1",
	    "trace":"t","boundary":"b","validation":"v","rating":"High"}]}`

	w := &Worker{
		DB:             gdb,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir:        t.TempDir(),
		Runner:         fakeRunner{skillRes: SkillResult{Commit: "abc", Report: report}},
		PrepareRepoSrc: stubPrepareRepoSrc,
	}

	body, _ := json.Marshal(queue.Payload{ScanID: scan.ID})
	if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
		t.Fatal(err)
	}

	var got db.Scan
	gdb.First(&got, scan.ID)
	if got.Status != db.ScanDone {
		t.Errorf("status = %s: %s", got.Status, got.Error)
	}
	if got.SkillName != "spec-deep" || got.SkillVersion != 1 {
		t.Errorf("skill denorm fields: %q v=%d", got.SkillName, got.SkillVersion)
	}
	if got.FindingsCount != 1 {
		t.Errorf("findings count: %d", got.FindingsCount)
	}
	if !strings.Contains(got.Prompt, "spec-deep") || !strings.Contains(got.Prompt, "report.json") {
		t.Errorf("prompt missing skill name or output file: %q", got.Prompt)
	}
	if !strings.Contains(got.Prompt, "--- SKILL.md ---") || !strings.Contains(got.Prompt, "Do the thing.") {
		t.Errorf("prompt missing rendered SKILL.md body: %q", got.Prompt)
	}
}

func TestDoSkill_passesSubmoduleOptionFromSkill(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/native", Name: "native"}
	if err := gdb.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	skill := db.Skill{
		Name: "embedded-native", Description: "Map embedded native code", Body: "Run brief.",
		OutputFile: "report.json", OutputKind: "freeform", RecurseSubmodules: true,
		Version: 1, Active: true, Source: "test",
	}
	if err := gdb.Create(&skill).Error; err != nil {
		t.Fatal(err)
	}
	scan := db.Scan{
		RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanQueued,
		Model: "fake", SkillID: &skill.ID,
	}
	if err := gdb.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}

	var recurseSubmodules bool
	w := &Worker{
		DB:      gdb,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir: t.TempDir(),
		Runner: fakeRunner{skillRes: SkillResult{
			Commit: "abc",
			Report: `{"languages":[{"name":"Rust"},{"name":"C"}]}`,
		}},
		PrepareRepoSrcWithOptions: func(
			_ context.Context,
			_, _, workRoot string,
			options RepoSrcOptions,
			_ func(Event),
		) (string, error) {
			recurseSubmodules = options.RecurseSubmodules
			return "abc", os.MkdirAll(filepath.Join(workRoot, "src"), 0o755)
		},
	}

	body, err := json.Marshal(queue.Payload{ScanID: scan.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	if !recurseSubmodules {
		t.Error("doSkill did not request recursive submodule preparation")
	}
	var got db.Scan
	if err := gdb.First(&got, scan.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != db.ScanDone || !strings.Contains(got.Report, `"name":"Rust"`) {
		t.Errorf("scan = status %s report %q", got.Status, got.Report)
	}
}

func TestDoSkill_passesFullHistoryOptionFromSkill(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/hist", Name: "hist"}
	if err := gdb.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	skill := db.Skill{
		Name: "history", Description: "Mine history", Body: "Run.",
		OutputFile: "report.json", OutputKind: "freeform", FullHistory: true,
		Version: 1, Active: true, Source: "test",
	}
	if err := gdb.Create(&skill).Error; err != nil {
		t.Fatal(err)
	}
	scan := db.Scan{
		RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanQueued,
		Model: "fake", SkillID: &skill.ID,
	}
	if err := gdb.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}

	var got RepoSrcOptions
	w := &Worker{
		DB:      gdb,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir: t.TempDir(),
		Runner: fakeRunner{skillRes: SkillResult{
			Commit: "abc",
			Report: `{"partial":true,"gaps":["shallow clone: only 1 commit available in history"],"findings":[]}`,
		}},
		PrepareRepoSrcWithOptions: func(
			_ context.Context,
			_, _, workRoot string,
			options RepoSrcOptions,
			_ func(Event),
		) (string, error) {
			got = options
			return "abc", os.MkdirAll(filepath.Join(workRoot, "src"), 0o755)
		},
	}
	body, err := json.Marshal(queue.Payload{ScanID: scan.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	if !got.FullHistory || got.RecurseSubmodules {
		t.Errorf("options = %+v, want FullHistory only", got)
	}
	var stored db.Scan
	if err := gdb.First(&stored, scan.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Status != db.ScanDone || stored.Completeness != coverage.CompletenessPartial {
		t.Errorf("status %s completeness %q, want done/partial", stored.Status, stored.Completeness)
	}
	if !strings.Contains(stored.Coverage, "only 1 commit available") {
		t.Errorf("coverage = %q, want the history gap as reason", stored.Coverage)
	}
}

// The global clone setting applies to skill workspaces even when a skill does
// not request full history itself. A skill can still opt in on its own.
func TestDoSkill_globalCloneMode(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		globalFull, skillFull bool
		wantFull              bool
	}{
		{name: "default shallow"},
		{name: "global full", globalFull: true, wantFull: true},
		{name: "skill full", skillFull: true, wantFull: true},
		{name: "both full", globalFull: true, skillFull: true, wantFull: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gdb := dbtest.Open(t)
			repo := db.Repository{URL: "https://example.com/hist", Name: "hist"}
			if err := gdb.Create(&repo).Error; err != nil {
				t.Fatal(err)
			}
			skill := db.Skill{
				Name: "history", Body: "Run.", OutputFile: "report.json",
				OutputKind: "freeform", FullHistory: tc.skillFull,
				Version: 1, Active: true, Source: "test",
			}
			if err := gdb.Create(&skill).Error; err != nil {
				t.Fatal(err)
			}
			scan := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanQueued,
				Model: "fake", SkillID: &skill.ID}
			if err := gdb.Create(&scan).Error; err != nil {
				t.Fatal(err)
			}
			var got RepoSrcOptions
			w := &Worker{
				DB: gdb, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
				DataDir: t.TempDir(), FullClone: tc.globalFull,
				Runner: fakeRunner{skillRes: SkillResult{Commit: "abc", Report: `{"ok":true}`}},
				PrepareRepoSrcWithOptions: func(_ context.Context, _, _, workRoot string,
					options RepoSrcOptions, _ func(Event)) (string, error) {
					got = options
					return "abc", os.MkdirAll(filepath.Join(workRoot, "src"), 0o755)
				},
			}
			body, err := json.Marshal(queue.Payload{ScanID: scan.ID})
			if err != nil {
				t.Fatal(err)
			}
			if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
				t.Fatal(err)
			}
			if got.FullHistory != tc.wantFull || got.RecurseSubmodules {
				t.Errorf("options = %+v, want FullHistory=%v without submodules", got, tc.wantFull)
			}
		})
	}
}

func TestDoSkillStagesEmbeddedNativeComponentIdentity(t *testing.T) {
	url := newEmbeddedNativeOrigin(t)
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: url, Name: "native"}
	if err := gdb.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	skill := db.Skill{
		Name: "embedded-native", Description: "Map embedded native code", Body: "Run brief.",
		OutputFile: "report.json", OutputKind: "freeform", RecurseSubmodules: true,
		Version: 1, Active: true, Source: "test",
	}
	if err := gdb.Create(&skill).Error; err != nil {
		t.Fatal(err)
	}
	scan := db.Scan{
		RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanQueued,
		Model: "fake", SkillID: &skill.ID,
	}
	if err := gdb.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}

	runner := &embeddedNativeCaptureRunner{}
	w := &Worker{
		DB: gdb, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir: shortTempDir(t), Runner: runner,
	}
	body, err := json.Marshal(queue.Payload{ScanID: scan.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
		t.Fatal(err)
	}

	var components []embeddedNativeComponent
	if err := json.Unmarshal(runner.components, &components); err != nil {
		t.Fatalf("decode components: %v\n%s", err, runner.components)
	}
	if len(components) != 1 {
		t.Fatalf("components = %+v, want one", components)
	}
	component := components[0]
	if component.Path != "vendor/native" || component.URL != "https://github.com/example/native.git" ||
		component.PURL == "" || component.Commit == "" || !component.Initialized || component.Status != "initialized" {
		t.Errorf("component = %+v", component)
	}
}

func TestDoSkill_maintainersKind(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/x", Name: "x"}
	gdb.Create(&repo)
	skill := db.Skill{
		Name:        "maintainers",
		Description: "Identify maintainers",
		Body:        "Fetch ecosyste.ms and classify.",
		OutputFile:  "report.json",
		OutputKind:  "maintainers",
		Version:     1,
		Active:      true,
		Source:      "ui",
	}
	gdb.Create(&skill)

	scan := db.Scan{
		RepositoryID: repo.ID,
		Kind:         JobSkill,
		Status:       db.ScanQueued,
		Model:        "fake",
		SkillID:      &skill.ID,
	}
	gdb.Create(&scan)

	w := &Worker{
		DB:             gdb,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir:        t.TempDir(),
		Runner:         fakeRunner{skillRes: SkillResult{Commit: "abc", Report: maintainersReport}},
		PrepareRepoSrc: stubPrepareRepoSrc,
	}

	body, _ := json.Marshal(queue.Payload{ScanID: scan.ID})
	if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
		t.Fatal(err)
	}

	var alice db.Maintainer
	if err := gdb.Where("login = ?", "alice").First(&alice).Error; err != nil {
		t.Fatalf("alice not upserted: %v", err)
	}
	if alice.Status != db.MaintainerActive || alice.Email != "alice@example.com" {
		t.Errorf("alice row: %+v", alice)
	}
	var bob db.Maintainer
	if err := gdb.Where("login = ?", "bob").First(&bob).Error; err != nil {
		t.Fatalf("bob not upserted: %v", err)
	}
	if bob.Status != db.MaintainerInactive {
		t.Errorf("bob status: %s", bob.Status)
	}

	var fresh db.Repository
	gdb.Preload("Maintainers").First(&fresh, repo.ID)
	if len(fresh.Maintainers) != 2 {
		t.Errorf("repo linked to %d maintainers, want 2", len(fresh.Maintainers))
	}
}

func TestDoSkill_cloneErrorFlagsRepo(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/gone", Name: "gone"}
	gdb.Create(&repo)
	skill := db.Skill{
		Name: "metadata", Description: "d", Body: "b",
		OutputFile: "report.json", OutputKind: "freeform",
		Version: 1, Active: true, Source: "ui",
	}
	gdb.Create(&skill)
	scan := db.Scan{
		RepositoryID: repo.ID, Kind: JobSkill,
		Status: db.ScanQueued, Model: "fake", SkillID: &skill.ID,
	}
	gdb.Create(&scan)

	cloneErr := &RepoUnreachableError{
		URL: repo.URL,
		Err: fmt.Errorf("fatal: repository 'https://example.com/gone' not found"),
	}
	w := &Worker{
		DB:      gdb,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir: t.TempDir(),
		Runner:  fakeRunner{},
		PrepareRepoSrc: func(context.Context, string, string, string, func(Event)) (string, error) {
			return "", cloneErr
		},
	}

	body, _ := json.Marshal(queue.Payload{ScanID: scan.ID})
	if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
		t.Fatal(err)
	}

	var got db.Scan
	gdb.First(&got, scan.ID)
	if got.Status != db.ScanDone {
		t.Errorf("status = %s, want done (err=%q)", got.Status, got.Error)
	}
	if !strings.Contains(got.Report, "repository unreachable") {
		t.Errorf("report should mention unreachable: %q", got.Report)
	}

	var fresh db.Repository
	gdb.First(&fresh, repo.ID)
	if fresh.CloneError == "" {
		t.Error("repo CloneError should be set after clone failure")
	}
}

func TestDoSkill_missingRefFailsScanWithoutFlaggingRepo(t *testing.T) {
	gdb := dbtest.Open(t)
	origin := t.TempDir()
	url := newRefOrigin(t, origin)
	testGit(t, origin, "init", "--quiet", "-b", "main")
	testGit(t, origin, "commit", "--quiet", "--allow-empty", "-m", "init")
	repo := db.Repository{URL: url, Name: "ref-origin"}
	gdb.Create(&repo)
	skill := db.Skill{
		Name: "metadata", Description: "d", Body: "b",
		OutputFile: "report.json", OutputKind: "freeform",
		Version: 1, Active: true, Source: "ui",
	}
	gdb.Create(&skill)
	scan := db.Scan{
		RepositoryID: repo.ID, Kind: JobSkill, Ref: "ffb6ecf7cc328b85d40f18dfd2faa641245a38bf",
		Status: db.ScanQueued, Model: "fake", SkillID: &skill.ID,
	}
	gdb.Create(&scan)

	w := &Worker{
		DB:      gdb,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir: t.TempDir(),
		Runner:  fakeRunner{},
	}

	body, _ := json.Marshal(queue.Payload{ScanID: scan.ID})
	_ = w.wrap(w.doSkill)(context.Background(), body)

	var got db.Scan
	gdb.First(&got, scan.ID)
	if got.Status != db.ScanFailed {
		t.Errorf("status = %s, want failed", got.Status)
	}
	if !strings.Contains(got.Error, "ref "+scan.Ref+" not found") {
		t.Errorf("error should name the missing ref: %q", got.Error)
	}

	var fresh db.Repository
	if err := gdb.First(&fresh, repo.ID).Error; err != nil {
		t.Fatal(err)
	}
	if fresh.CloneError != "" {
		t.Errorf("CloneError = %q, want empty for a missing ref", fresh.CloneError)
	}
}

func TestDoSkill_successClearsCloneError(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{
		URL: "https://example.com/back", Name: "back",
		CloneError: "previously unreachable",
	}
	gdb.Create(&repo)
	skill := db.Skill{
		Name: "metadata", Description: "d", Body: "b",
		OutputFile: "report.json", OutputKind: "freeform",
		Version: 1, Active: true, Source: "ui",
	}
	gdb.Create(&skill)
	scan := db.Scan{
		RepositoryID: repo.ID, Kind: JobSkill,
		Status: db.ScanQueued, Model: "fake", SkillID: &skill.ID,
	}
	gdb.Create(&scan)

	w := &Worker{
		DB:             gdb,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir:        t.TempDir(),
		Runner:         fakeRunner{skillRes: SkillResult{Commit: "abc", Report: "{}"}},
		PrepareRepoSrc: stubPrepareRepoSrc,
	}

	body, _ := json.Marshal(queue.Payload{ScanID: scan.ID})
	if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
		t.Fatal(err)
	}

	var fresh db.Repository
	gdb.First(&fresh, repo.ID)
	if fresh.CloneError != "" {
		t.Errorf("CloneError should be cleared after success, got %q", fresh.CloneError)
	}
}

func TestStageContext_writesRepoFacts(t *testing.T) {
	dir := t.TempDir()
	repo := &db.Repository{
		URL:           "https://example.com/x",
		HTMLURL:       "https://example.com/x",
		Name:          "x",
		FullName:      "example/x",
		DefaultBranch: "main",
	}
	scan := &db.Scan{ID: 7, RepositoryID: 3, APIToken: "tok"}
	document, err := buildSkillContext("http://127.0.0.1:8080/api", "", "", scan, repo, nil, nil, nil, scanLimits(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSkillContext(dir, "", document); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "context.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got skillContext
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Repository.URL != repo.URL || got.Repository.DefaultBranch != "main" {
		t.Errorf("context: %+v", got)
	}
	if got.Scrutineer.Token != "tok" || got.Scrutineer.APIBase == "" {
		t.Errorf("scrutineer block: %+v", got.Scrutineer)
	}
}

func TestStageContext_includesRepositoryScanConfig(t *testing.T) {
	dir := t.TempDir()
	repo := &db.Repository{
		URL:  "https://example.com/config",
		Name: "config",
		ScanConfig: `focus_areas:
  - name: parser
    paths: [src/parse/**]
    surface: accepts arbitrary bytes
known_bugs: [GHSA-xxxx-yyyy]
attack_surface: stdin is attacker controlled
skip: [tests/**]`,
	}
	scan := &db.Scan{ID: 7, RepositoryID: 3, APIToken: "tok"}
	document, err := buildSkillContext("http://127.0.0.1:8080/api", "", "", scan, repo, nil, nil, nil, scanLimits(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSkillContext(dir, "", document); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "context.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got skillContext
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Scrutineer.ScanConfig == nil || got.Scrutineer.ScanConfig.FocusAreas[0].Name != "parser" {
		t.Fatalf("scan_config = %+v", got.Scrutineer.ScanConfig)
	}
	if got.Scrutineer.ScanConfig.Skip[0] != "tests/**" || got.Scrutineer.ScanConfig.KnownBugs[0] != "GHSA-xxxx-yyyy" {
		t.Fatalf("scan_config = %+v", got.Scrutineer.ScanConfig)
	}
}

func TestStageContext_includesReconFocusAreas(t *testing.T) {
	dir := t.TempDir()
	repo := &db.Repository{URL: "https://example.com/recon", Name: "recon"}
	scan := &db.Scan{ID: 7, RepositoryID: 3, APIToken: "tok"}
	recon := &skillContextRecon{
		FocusAreas: []repoconfig.FocusArea{{
			Name: "XML parser", Paths: []string{"lib/xml*.c"}, Surface: "XML documents from callers",
		}},
		Notes: []string{"Examples excluded."},
	}
	document, err := buildSkillContext("http://127.0.0.1:8080/api", "", "", scan, repo, recon, nil, nil, scanLimits(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSkillContext(dir, "", document); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "context.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got skillContext
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Scrutineer.Recon == nil || got.Scrutineer.Recon.FocusAreas[0].Name != "XML parser" {
		t.Fatalf("recon = %+v", got.Scrutineer.Recon)
	}
}

func TestStageContext_includesFocusArea(t *testing.T) {
	dir := t.TempDir()
	repo := &db.Repository{URL: "https://example.com/focus", Name: "focus"}
	raw, err := repoconfig.EncodeFocusAreaJSON(repoconfig.FocusArea{
		Name: "XML parser", Paths: []string{"lib/xml*.c"}, Surface: "untrusted XML",
	})
	if err != nil {
		t.Fatal(err)
	}
	scan := &db.Scan{ID: 7, RepositoryID: 3, APIToken: "tok", FocusArea: raw}
	document, err := buildSkillContext("http://127.0.0.1:8080/api", "", "", scan, repo, nil, nil, nil, scanLimits(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSkillContext(dir, "", document); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "context.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got skillContext
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Scrutineer.FocusArea == nil || got.Scrutineer.FocusArea.Name != "XML parser" {
		t.Fatalf("focus_area = %+v", got.Scrutineer.FocusArea)
	}
}

type reconContextFixture struct {
	worker      *Worker
	repository  db.Repository
	reconSkill  db.Skill
	threatModel db.Skill
}

func newReconContextFixture(t *testing.T) reconContextFixture {
	t.Helper()
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/recon", Name: "recon"}
	if err := gdb.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile("../../skills/recon/schema.json")
	if err != nil {
		t.Fatal(err)
	}
	reconSkill := db.Skill{Name: "recon", SchemaJSON: string(schema)}
	if err := gdb.Create(&reconSkill).Error; err != nil {
		t.Fatal(err)
	}
	return reconContextFixture{
		worker:      &Worker{DB: gdb, Log: slog.New(slog.NewTextHandler(io.Discard, nil))},
		repository:  repo,
		reconSkill:  reconSkill,
		threatModel: db.Skill{Name: threatModelSkillName},
	}
}

func (f reconContextFixture) seedReconScan(t *testing.T, scan db.Scan) db.Scan {
	t.Helper()
	scan.RepositoryID = f.repository.ID
	scan.SkillID = &f.reconSkill.ID
	scan.SkillName = reconSkillName
	scan.Status = db.ScanDone
	if err := f.worker.DB.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	return scan
}

func (f reconContextFixture) context(t *testing.T, scan db.Scan) *skillContextRecon {
	t.Helper()
	scan.RepositoryID = f.repository.ID
	ctx, err := f.worker.reconContext(&scan, &f.threatModel)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func requireReconArea(t *testing.T, ctx *skillContextRecon, name string) {
	t.Helper()
	if ctx == nil || len(ctx.FocusAreas) != 1 || ctx.FocusAreas[0].Name != name {
		t.Fatalf("recon context = %+v, want %q", ctx, name)
	}
}

func TestReconContextPrefersGroupAndFallsBack(t *testing.T) {
	f := newReconContextFixture(t)
	f.seedReconScan(t, db.Scan{ScanGroup: "batch-a", Report: `{"focus_areas":[{"name":"XML parser","paths":["  lib\\xml*.c  "],"surface":"XML documents from callers"}],"notes":["Examples excluded."]}`})
	f.seedReconScan(t, db.Scan{Report: `{"focus_areas":[{"name":"CLI parser","paths":["cmd/**/*.go"],"surface":"Command-line input from operators"}],"notes":[]}`})
	// This newer report is the repo-wide fallback but must not replace a
	// same-group result.
	f.seedReconScan(t, db.Scan{ScanGroup: "other", Report: `{"focus_areas":[{"name":"fallback parser","paths":["fallback/**"],"surface":"latest compatible recon report"}],"notes":[]}`})

	grouped := f.context(t, db.Scan{ScanGroup: "batch-a"})
	requireReconArea(t, grouped, "XML parser")
	if got, want := grouped.FocusAreas[0].Paths, []string{"lib/xml*.c"}; !slices.Equal(got, want) {
		t.Errorf("paths = %q, want %q", got, want)
	}
	requireReconArea(t, f.context(t, db.Scan{}), "fallback parser")
	requireReconArea(t, f.context(t, db.Scan{ScanGroup: "batch-b"}), "fallback parser")
}

func TestReconContextFallbackMatchesRefAndSubPath(t *testing.T) {
	f := newReconContextFixture(t)
	f.seedReconScan(t, db.Scan{Ref: "topic", Report: `{"focus_areas":[{"name":"topic parser","paths":["topic/**"],"surface":"topic branch input"}],"notes":[]}`})
	f.seedReconScan(t, db.Scan{SubPath: "cmd", Report: `{"focus_areas":[{"name":"CLI parser","paths":["cmd/**/*.go"],"surface":"command-line input"}],"notes":[]}`})

	requireReconArea(t, f.context(t, db.Scan{Ref: "topic"}), "topic parser")
	requireReconArea(t, f.context(t, db.Scan{SubPath: "cmd"}), "CLI parser")
}

func TestReconContextRejectsInvalidReports(t *testing.T) {
	f := newReconContextFixture(t)
	recon := f.seedReconScan(t, db.Scan{ScanGroup: "batch-a", Report: `{"focus_areas":[{"name":"XML parser","paths":["lib/xml*.c"],"surface":"XML documents from callers"}],"notes":[]}`})
	if err := f.worker.DB.Model(&recon).Update("report", `{"focus_areas":[{"name":"bad","paths":["../private/**"],"surface":"bad"}],"notes":[]}`).Error; err != nil {
		t.Fatal(err)
	}
	if ctx := f.context(t, db.Scan{ScanGroup: "batch-a"}); ctx != nil {
		t.Fatalf("invalid recon context = %+v", ctx)
	}
	if err := f.worker.DB.Model(&recon).Update("report", `{"focus_areas":[]}`).Error; err != nil {
		t.Fatal(err)
	}
	if ctx := f.context(t, db.Scan{ScanGroup: "batch-a"}); ctx != nil {
		t.Fatalf("schema-invalid recon context = %+v", ctx)
	}
}

func TestStageImportPayload(t *testing.T) {
	dir := t.TempDir()
	if err := stageImportPayload(dir, []byte("scanner output")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "import", "report"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "scanner output" {
		t.Errorf("payload = %q", string(b))
	}
}

func TestStageImportPayload_emptyStagesNothing(t *testing.T) {
	dir := t.TempDir()
	if err := stageImportPayload(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "import")); !os.IsNotExist(err) {
		t.Errorf("import dir should not exist, stat err = %v", err)
	}
}

func TestStageSkill_writesMarkdownAndSchema(t *testing.T) {
	work := t.TempDir()
	dir := filepath.Join(work, ".claude", "skills", "s")
	skill := &db.Skill{
		Name:        "s",
		Description: "d",
		Body:        "body",
		SchemaJSON:  `{"x":1}`,
		Source:      "ui",
	}
	if err := stageSkill(skill, work, dir); err != nil {
		t.Fatal(err)
	}
	md, err := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "name: s") || !strings.Contains(string(md), "description: d") {
		t.Errorf("missing frontmatter: %q", string(md))
	}
	if !strings.Contains(string(md), "body") {
		t.Errorf("missing body: %q", string(md))
	}
	sch, err := os.ReadFile(filepath.Join(dir, "schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(sch) != `{"x":1}` {
		t.Errorf("schema in skill dir: %q", string(sch))
	}
	rootSch, err := os.ReadFile(filepath.Join(work, "schema.json"))
	if err != nil {
		t.Fatalf("schema.json not staged at work root: %v", err)
	}
	if string(rootSch) != `{"x":1}` {
		t.Errorf("schema at work root: %q", string(rootSch))
	}
}

func TestStageSkill_mirrorsScriptsToWorkRoot(t *testing.T) {
	// On-disk skill with a scripts/ dir: stageSkill should copy it to the
	// workspace root so `bash scripts/...` resolves from cwd, not from
	// .claude/skills/{name}/scripts/.
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "scripts", "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "scripts", "helper.py"), []byte("print('x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "SKILL.md"), []byte("# placeholder\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	skill := &db.Skill{Name: "s", Description: "d", Body: "body", SourcePath: src, Source: "disk"}
	if err := stageSkill(skill, work, filepath.Join(work, ".claude", "skills", "s")); err != nil {
		t.Fatal(err)
	}

	for _, rel := range []string{"scripts/run.sh", "scripts/helper.py"} {
		if _, err := os.Stat(filepath.Join(work, rel)); err != nil {
			t.Errorf("expected %s at work root: %v", rel, err)
		}
	}
	// File mode of executable scripts should be preserved so `bash` /
	// direct invocation works.
	info, err := os.Stat(filepath.Join(work, "scripts", "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o100 == 0 {
		t.Errorf("run.sh executable bit lost: %v", info.Mode())
	}
}

func TestStageSkill_remirrorClearsStaleScripts(t *testing.T) {
	// A retry restages into the same workspace. After the skill's scripts/
	// changed on disk, the mirror must not leave a removed script behind,
	// and a dangling symlink in scripts/ must not abort staging.
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "SKILL.md"), []byte("# placeholder\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "scripts", "old.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	skill := &db.Skill{Name: "s", Description: "d", Body: "body", SourcePath: src, Source: "disk"}
	if err := stageSkill(skill, work, filepath.Join(work, ".claude", "skills", "s")); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(src, "scripts", "old.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "scripts", "new.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("does-not-exist", filepath.Join(src, "scripts", "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := stageSkill(skill, work, filepath.Join(work, ".claude", "skills", "s")); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(work, "scripts", "old.sh")); !os.IsNotExist(err) {
		t.Errorf("stale old.sh survived remirror, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(work, "scripts", "new.sh")); err != nil {
		t.Errorf("new.sh not mirrored: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(work, "scripts", "dangling")); err != nil {
		t.Errorf("dangling symlink should be recreated, not dropped or fatal: %v", err)
	}
	// copyAux stages the same scripts/ into .claude/skills/{name}/ before
	// mirrorScripts runs; it must also recreate the dangling link rather
	// than choke on it.
	if _, err := os.Lstat(filepath.Join(work, ".claude", "skills", "s", "scripts", "dangling")); err != nil {
		t.Errorf("copyAux dropped dangling symlink under .claude/skills: %v", err)
	}
}

func TestStageSkill_noScriptsDirIsNoop(t *testing.T) {
	// A skill without scripts/ on disk must not error out and must not
	// leave a stray empty scripts/ at work root.
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "SKILL.md"), []byte("# placeholder\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	skill := &db.Skill{Name: "s", Description: "d", Body: "body", SourcePath: src, Source: "disk"}
	if err := stageSkill(skill, work, filepath.Join(work, ".claude", "skills", "s")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(work, "scripts")); !os.IsNotExist(err) {
		t.Errorf("expected no scripts/ dir at work root, got err=%v", err)
	}
}

func TestStageContext_writesToWorkRootAndSkillDir(t *testing.T) {
	// writeSkillContext owns context.json, so it writes both copies itself: the
	// workspace root and the skill directory, where ./context.json must also
	// resolve. Byte-identical, so the two can never disagree (#499).
	work := t.TempDir()
	skillDir := filepath.Join(work, ".claude", "skills", "s")
	repo := &db.Repository{URL: "https://example.com/r", Name: "r"}
	scan := &db.Scan{ID: 7, RepositoryID: 1, APIToken: "t"}
	document, err := buildSkillContext("http://127.0.0.1:8080/api", "", "", scan, repo, nil, nil, nil, scanLimits(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSkillContext(work, skillDir, document); err != nil {
		t.Fatal(err)
	}
	atRoot, err := os.ReadFile(filepath.Join(work, "context.json"))
	if err != nil {
		t.Fatalf("context.json missing from workRoot: %v", err)
	}
	atSkill, err := os.ReadFile(filepath.Join(skillDir, "context.json"))
	if err != nil {
		t.Fatalf("context.json missing from skill dir: %v", err)
	}
	if !bytes.Equal(atRoot, atSkill) {
		t.Errorf("copies differ:\nworkRoot: %s\nskillDir: %s", atRoot, atSkill)
	}
	var got skillContext
	if err := json.Unmarshal(atSkill, &got); err != nil {
		t.Fatalf("skill dir copy is not valid context.json: %v", err)
	}
	if got.Scrutineer.ScanID != 7 {
		t.Errorf("scan_id = %d, want 7", got.Scrutineer.ScanID)
	}
}

func TestStageContext_emptySkillDirWritesWorkRootOnly(t *testing.T) {
	// Callers that stage no skill (diff rescan, evals) pass an empty skillDir
	// and must keep the previous single-file behaviour.
	work := t.TempDir()
	repo := &db.Repository{URL: "https://example.com/r", Name: "r"}
	scan := &db.Scan{ID: 1, RepositoryID: 1, APIToken: "t"}
	document, err := buildSkillContext("http://127.0.0.1:8080/api", "", "", scan, repo, nil, nil, nil, scanLimits(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSkillContext(work, "", document); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(work, "context.json")); err != nil {
		t.Fatalf("context.json missing from workRoot: %v", err)
	}
	entries, err := os.ReadDir(work)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("empty skillDir should write one file, got %d entries", len(entries))
	}
}

func TestStageWorkspace_skillStagingDoesNotEatContextJSON(t *testing.T) {
	// The ordering hazard #499 is about, pinned from the outside. stageSkill
	// clears skillDir before writing, so staging the skill AFTER the context
	// deletes the skill-dir copy and ./context.json stops resolving -- with no
	// error anywhere. Assert through the wrapper so a future reorder fails here
	// instead of silently in production.
	work := t.TempDir()
	skillDir := filepath.Join(work, ".claude", "skills", "s")
	skill := &db.Skill{Name: "s", Description: "d", Body: "body", Source: "ui"}
	scan := &db.Scan{
		ID:           3,
		RepositoryID: 1,
		APIToken:     "t",
		Repository:   db.Repository{URL: "https://example.com/r", Name: "r"},
	}
	if err := StageWorkspace(work, skillDir, "http://127.0.0.1:8080/api", "", "", scan, skill); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(skillDir, "context.json")); err != nil {
		t.Fatalf("./context.json does not resolve from the skill dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(skillDir, "SKILL.md")); err != nil {
		t.Fatalf("SKILL.md missing, skill bundle was not staged: %v", err)
	}
	if _, err := os.Stat(filepath.Join(work, "context.json")); err != nil {
		t.Fatalf("context.json missing from workRoot: %v", err)
	}
}

func TestStageContext_includesRef(t *testing.T) {
	dir := t.TempDir()
	repo := &db.Repository{URL: "https://example.com/x", Name: "x"}
	scan := &db.Scan{ID: 1, RepositoryID: 1, APIToken: "t", Ref: "2.4.x"}
	document, err := buildSkillContext("http://127.0.0.1:8080/api", "", "", scan, repo, nil, nil, nil, scanLimits(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSkillContext(dir, "", document); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "context.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got skillContext
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Scrutineer.ScanRef != "2.4.x" {
		t.Errorf("scan_ref = %q, want %q", got.Scrutineer.ScanRef, "2.4.x")
	}
}

func TestStageContext_omitsRefWhenEmpty(t *testing.T) {
	dir := t.TempDir()
	repo := &db.Repository{URL: "https://example.com/x", Name: "x"}
	scan := &db.Scan{ID: 1, RepositoryID: 1, APIToken: "t"}
	document, err := buildSkillContext("http://127.0.0.1:8080/api", "", "", scan, repo, nil, nil, nil, scanLimits(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSkillContext(dir, "", document); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "context.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "scan_ref") {
		t.Errorf("scan_ref should be omitted when empty, got: %s", b)
	}
	if strings.Contains(string(b), "fork_org") {
		t.Errorf("fork_org should be omitted when empty, got: %s", b)
	}
}

func TestStageContext_includesWorkerSettings(t *testing.T) {
	for _, tc := range []struct {
		name, forkOrg, metadataDir string
	}{
		{"fork organization", "fork-central", ""},
		{"metadata directory", "", ".ossprey/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			repo := &db.Repository{URL: "https://github.com/o/r", Name: "r"}
			scan := &db.Scan{ID: 1, RepositoryID: 1, APIToken: "t"}
			document, err := buildSkillContext("http://127.0.0.1:8080/api", tc.forkOrg, tc.metadataDir, scan, repo, nil, nil, nil, scanLimits(t.Context()))
			if err != nil {
				t.Fatal(err)
			}
			if err := writeSkillContext(dir, "", document); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join(dir, "context.json"))
			if err != nil {
				t.Fatal(err)
			}
			var got skillContext
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			if got.Scrutineer.ForkOrg != tc.forkOrg {
				t.Errorf("fork_org = %q, want %q", got.Scrutineer.ForkOrg, tc.forkOrg)
			}
			if got.Scrutineer.MetadataDir != tc.metadataDir {
				t.Errorf("metadata_dir = %q, want %q", got.Scrutineer.MetadataDir, tc.metadataDir)
			}
		})
	}
}

func TestWorker_metadataDir_defaultsWhenUnset(t *testing.T) {
	w := &Worker{}
	if got := w.metadataDir(); got != DefaultMetadataDir {
		t.Errorf("default = %q, want %q", got, DefaultMetadataDir)
	}
	w.MetadataDir = ".custom/"
	if got := w.metadataDir(); got != ".custom/" {
		t.Errorf("override = %q, want .custom/", got)
	}
}

func TestApplyPathFilters_builtinSkipList(t *testing.T) {
	work := t.TempDir()
	src := filepath.Join(work, "src")
	writeFiles(t, src, map[string]string{
		"main.go":                   "package main",
		"node_modules/foo/index.js": "x",
		"package-lock.json":         "{}",
		"dist/bundle.js":            "x",
		"src/app.go":                "x",
		"app.min.js":                "x",
	})
	var events []string
	emit := func(e Event) { events = append(events, e.Text) }

	if err := applyPathFilters(work, &db.Skill{}, emit); err != nil {
		t.Fatalf("applyPathFilters: %v", err)
	}
	assertExists(t, src, "main.go", "src/app.go")
	assertGone(t, src, "node_modules/foo/index.js", "package-lock.json", "dist/bundle.js", "app.min.js")
	if !hasMatchingEvent(events, "excluded by path filters") {
		t.Errorf("expected scan-log event, got %v", events)
	}
}

func TestApplyPathFilters_pathsOverrideSkipList(t *testing.T) {
	work := t.TempDir()
	src := filepath.Join(work, "src")
	writeFiles(t, src, map[string]string{
		"src/main.go":               "x",
		"lib/util.go":               "x",
		"docs/readme.md":            "x",
		"node_modules/foo/index.js": "x",
	})
	skill := &db.Skill{Paths: "node_modules/**\nsrc/**"}
	if err := applyPathFilters(work, skill, func(Event) {}); err != nil {
		t.Fatalf("applyPathFilters: %v", err)
	}
	assertExists(t, src, "src/main.go", "node_modules/foo/index.js")
	assertGone(t, src, "lib/util.go", "docs/readme.md")
}

func TestApplyPathFilters_ignorePathsCumulative(t *testing.T) {
	work := t.TempDir()
	src := filepath.Join(work, "src")
	writeFiles(t, src, map[string]string{
		"src/foo.go":      "x",
		"src/foo_test.go": "x",
		"src/bar.go":      "x",
	})
	skill := &db.Skill{IgnorePaths: "**/*_test.go"}
	if err := applyPathFilters(work, skill, func(Event) {}); err != nil {
		t.Fatalf("applyPathFilters: %v", err)
	}
	assertExists(t, src, "src/foo.go", "src/bar.go")
	assertGone(t, src, "src/foo_test.go")
}

func TestApplyRepositoryPathFilters_layersRepositorySkip(t *testing.T) {
	work := t.TempDir()
	src := filepath.Join(work, "src")
	writeFiles(t, src, map[string]string{
		"src/main.go":    "x",
		"tests/main.go":  "x",
		"docs/readme.md": "x",
	})
	skill := &db.Skill{Paths: "src/**\ntests/**\ndocs/**"}
	if err := applyRepositoryPathFilters(work, skill, "skip: [tests/**]", func(Event) {}); err != nil {
		t.Fatalf("applyRepositoryPathFilters: %v", err)
	}
	assertExists(t, src, "src/main.go", "docs/readme.md")
	assertGone(t, src, "tests/main.go")
}

func TestPrepareSkillSourceKeepsFullTreeForFocusArea(t *testing.T) {
	work := t.TempDir()
	src := filepath.Join(work, "src")
	writeFiles(t, src, map[string]string{
		"Cargo.toml":        "[package]",
		"build.rs":          "fn main() {}",
		"src/lib.rs":        "mod parser;",
		"src/parser/mod.rs": "x",
		"src/cli/main.rs":   "x",
		"Cargo.lock":        "x",
		".git/HEAD":         "ref: refs/heads/main",
	})
	raw, err := repoconfig.EncodeFocusAreaJSON(repoconfig.FocusArea{Name: "parser", Paths: []string{"src/parser/**"}, Surface: "untrusted input"})
	if err != nil {
		t.Fatal(err)
	}
	scan := &db.Scan{FocusArea: raw}
	if _, err := (&Worker{}).prepareSkillSource(context.Background(), work, scan, &db.Skill{Name: "security-deep-dive"}, func(Event) {}); err != nil {
		t.Fatal(err)
	}
	// The manifest, build script and crate root outside the area stay so the
	// code still builds; the area narrows the audit through context.json.
	assertExists(t, src, "Cargo.toml", "build.rs", "src/lib.rs", "src/parser/mod.rs", "src/cli/main.rs", ".git/HEAD")
	// Builtin skips still apply to focus-area scans.
	assertGone(t, src, "Cargo.lock")
}

func TestApplyPathFilters_gitPreserved(t *testing.T) {
	work := t.TempDir()
	src := filepath.Join(work, "src")
	writeFiles(t, src, map[string]string{
		".git/HEAD":         "ref: refs/heads/main",
		".git/objects/info": "x",
		"main.go":           "x",
	})
	skill := &db.Skill{Paths: "src/**"} // would otherwise wipe everything
	if err := applyPathFilters(work, skill, func(Event) {}); err != nil {
		t.Fatalf("applyPathFilters: %v", err)
	}
	assertExists(t, src, ".git/HEAD", ".git/objects/info")
	assertGone(t, src, "main.go")
}

func TestApplyPathFilters_skipsExcludedSubtree(t *testing.T) {
	work := t.TempDir()
	src := filepath.Join(work, "src")
	writeFiles(t, src, map[string]string{
		"main.go":                        "x",
		"node_modules/a/b/c/d/deep.js":   "x",
		"node_modules/.bin/cli":          "x",
		"pkg/node_modules/inner/leaf.js": "x",
		"dist/bundle.js":                 "x",
	})
	var events []string
	emit := func(e Event) { events = append(events, e.Text) }

	if err := applyPathFilters(work, &db.Skill{}, emit); err != nil {
		t.Fatalf("applyPathFilters: %v", err)
	}

	assertExists(t, src, "main.go")
	assertGone(t, src,
		"node_modules",
		"node_modules/a/b/c/d/deep.js",
		"pkg/node_modules",
		"pkg/node_modules/inner/leaf.js",
		"dist",
		"dist/bundle.js",
	)
	if _, err := os.Stat(filepath.Join(src, "pkg")); err != nil {
		t.Errorf("pkg/ (parent of an excluded subtree) should survive: %v", err)
	}
	if !hasMatchingEvent(events, "4 file(s) excluded by path filters") {
		t.Errorf("expected count of 4 file(s) in event, got %v", events)
	}
}

func TestApplyPathFilters_noopWhenNoSrcDir(t *testing.T) {
	work := t.TempDir()
	if err := applyPathFilters(work, &db.Skill{}, func(Event) {}); err != nil {
		t.Errorf("missing src/ should not be an error, got %v", err)
	}
}

func TestApplyPathFilters_noEventWhenNothingExcluded(t *testing.T) {
	work := t.TempDir()
	src := filepath.Join(work, "src")
	writeFiles(t, src, map[string]string{"main.go": "x"})
	var emitted int
	if err := applyPathFilters(work, &db.Skill{}, func(Event) { emitted++ }); err != nil {
		t.Fatal(err)
	}
	if emitted != 0 {
		t.Errorf("emitted %d event(s), want 0 when nothing is excluded", emitted)
	}
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func assertExists(t *testing.T, root string, rels ...string) {
	t.Helper()
	for _, rel := range rels {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("expected %s to survive: %v", rel, err)
		}
	}
}

func assertGone(t *testing.T, root string, rels ...string) {
	t.Helper()
	for _, rel := range rels {
		if _, err := os.Stat(filepath.Join(root, rel)); err == nil {
			t.Errorf("expected %s to be filtered out", rel)
		}
	}
}

func hasMatchingEvent(events []string, substr string) bool {
	for _, e := range events {
		if strings.Contains(e, substr) {
			return true
		}
	}
	return false
}

// workspaceInspectingRunner records what the workspace looked like when the
// agent was invoked; wrap() removes it once the scan finishes, so the test
// cannot look afterwards.
type workspaceInspectingRunner struct {
	fakeRunner
	scratchPresent bool
	contextIsFile  bool
}

func (r *workspaceInspectingRunner) RunSkill(ctx context.Context, sj SkillJob, emit func(Event)) (SkillResult, error) {
	_, err := os.Lstat(filepath.Join(sj.WorkRoot, "scratch.txt"))
	r.scratchPresent = err == nil
	info, err := os.Lstat(filepath.Join(sj.WorkRoot, "context.json"))
	r.contextIsFile = err == nil && info.Mode().IsRegular()
	return r.fakeRunner.RunSkill(ctx, sj, emit)
}

func TestDoSkill_resetsReusedWorkspace(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/x", Name: "x"}
	gdb.Create(&repo)
	skill := db.Skill{
		Name:       "spec-deep",
		Body:       "Do the thing.",
		OutputFile: "report.json",
		OutputKind: "findings",
		Version:    1,
		Active:     true,
		Source:     "ui",
	}
	gdb.Create(&skill)
	scan := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanQueued, Model: "fake", SkillID: &skill.ID}
	gdb.Create(&scan)

	dataDir := t.TempDir()
	runner := &workspaceInspectingRunner{fakeRunner: fakeRunner{skillRes: SkillResult{Commit: "abc", Report: `{"findings":[]}`}}}
	w := &Worker{
		DB:             gdb,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir:        dataDir,
		Runner:         runner,
		PrepareRepoSrc: stubPrepareRepoSrc,
	}
	// A paused scan comes back through doSkill with the workspace its agent
	// already shaped: context.json, which carries the scan's API token,
	// replaced by a link to a host path, plus a scratch file of its own.
	workRoot := w.workRoot(scan.ID)
	if err := os.MkdirAll(workRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dataDir, "host-file")
	if err := os.Symlink("../host-file", filepath.Join(workRoot, "context.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workRoot, "scratch.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(queue.Payload{ScanID: scan.ID})
	if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	var got db.Scan
	gdb.First(&got, scan.ID)
	if got.Status != db.ScanDone {
		t.Fatalf("status = %s: %s", got.Status, got.Error)
	}
	if _, err := os.Lstat(victim); !os.IsNotExist(err) {
		t.Errorf("context.json followed the planted link onto the host: lstat err = %v", err)
	}
	if !runner.contextIsFile {
		t.Error("context.json was not staged as a regular file")
	}
	if runner.scratchPresent {
		t.Error("the previous invocation's scratch file survived into the new run")
	}
}
