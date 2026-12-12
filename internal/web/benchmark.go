package web

import (
	"cmp"
	"encoding/csv"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"gorm.io/gorm"

	"scrutineer/internal/db"
)

type benchmarkRow struct {
	Repo                 db.Repository
	Scan                 *db.Scan
	Expected             int
	Matched              int
	Findings             int
	TruePositiveFindings int
	Recall               float64
	Precision            float64
	F1                   float64
	Skill                string
	Model                string
	HarnessSHA           string
	SkillSchemaVersion   int
}

type benchmarkTotals struct {
	Expected             int
	Matched              int
	Findings             int
	TruePositiveFindings int
	Recall               float64
	Precision            float64
	F1                   float64
}

func (s *Server) benchmark(w http.ResponseWriter, r *http.Request) {
	skill, model, harness := benchmarkFilterParams(r)
	configs, truncated, err := loadBenchmarkConfigs(s.DB, skill, model, harness)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows, totals := loadBenchmarkRows(s.DB, skill, model, harness)
	var skills []db.Skill
	if err := s.DB.Select("id, name").Where("active = ?", true).Order("name").Find(&skills).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, r, "benchmark.html", map[string]any{
		"Skills":         skills,
		"Models":         Models,
		"Efforts":        s.benchmarkEfforts(),
		"DefaultModel":   s.DefaultModel(),
		"DefaultEffort":  s.benchmarkDefaultEffort(),
		"Backend":        s.Backend,
		"CandidateSlots": make([]struct{}, benchmarkCandidateSlots),
		"Rows":           rows,
		"Totals":         totals,
		"Configs":        configs,
		"Differ":         benchmarkInputsDiffer(configs),
		"RunnersDiffer":  slices.ContainsFunc(configs, func(r benchmarkConfigRow) bool { return r.RunnersDiffer }),
		"ScanCap":        benchmarkConfigScanCap,
		"Truncated":      truncated,
		"Skill":          skill,
		"Model":          model,
		"Harness":        harness,
	})
}

// benchmarkConfigScanCap keeps the findings `IN` list of the comparison under
// SQLite's historical 999-variable limit.
const benchmarkConfigScanCap = 500

type benchmarkConfig struct {
	Skill     string
	Backend   string
	Model     string
	Effort    string
	SkillsSHA string
}

// benchmarkConfigRow adds up every completed or failed benchmark scan run
// under one configuration. Recall is computed over the done runs only, and
// failed runs are counted beside it.
type benchmarkConfigRow struct {
	benchmarkConfig
	Scans     []db.Scan
	Repos     int
	Failed    int
	Expected  int
	Matched   int
	Missed    int
	Unmatched int
	Recall    float64
	Cost      Measure
	Tokens    Measure
	Seconds   Measure
	// Inputs are the distinct repository commits the done runs analysed,
	// sorted, each with its count of done runs. InputsDiffer marks a row
	// whose inputs are not the ones most rows share, so its recall is not
	// measured on the same runs.
	Inputs       []benchmarkInput
	InputsDiffer bool
	// Runners are the distinct runner image and backend version pairs the runs
	// recorded, sorted, each with its count of runs. A run that recorded
	// neither is left out. RunnersDiffer marks a row with more than one.
	Runners       []benchmarkRunner
	RunnersDiffer bool
}

type benchmarkRunner struct {
	Version string
	Digest  string
	Runs    int
}

// DigestHex drops the digest's algorithm prefix so a shortened digest still
// shows content.
func (r benchmarkRunner) DigestHex() string {
	return strings.TrimPrefix(r.Digest, "sha256:")
}

// benchmarkInput keys on RepoID because repository names are not unique;
// Repo is only displayed.
type benchmarkInput struct {
	RepoID uint
	Repo   string
	Commit string
	Runs   int
}

// loadBenchmarkConfigs reports truncated when more scans match than
// benchmarkConfigScanCap, so the older configurations are scored on part of
// their runs or left out.
func loadBenchmarkConfigs(gdb *gorm.DB, skill, model, harness string) ([]benchmarkConfigRow, bool, error) {
	var expected []db.ExpectedFinding
	if err := gdb.Order("file, cwe").Find(&expected).Error; err != nil {
		return nil, false, err
	}
	expectedByRepo := map[uint][]db.ExpectedFinding{}
	for _, e := range expected {
		expectedByRepo[e.RepositoryID] = append(expectedByRepo[e.RepositoryID], e)
	}
	if len(expectedByRepo) == 0 {
		return nil, false, nil
	}

	q := db.ProductionScans(gdb).
		Select([]string{"id", scanAuditRepositoryID, "status", "commit", "skill_name", "backend", modelColumn, "effort", "skills_repo_sha", "backend_version", "runner_image_digest", "cost_usd", "input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "started_at", "finished_at"}).
		Where("repository_id IN (?) AND status IN ?", gdb.Model(&db.ExpectedFinding{}).Select("repository_id"), []db.ScanStatus{db.ScanDone, db.ScanFailed}).
		Where("COALESCE(sub_path, '') = '' AND COALESCE(focus_area, '') = '' AND COALESCE(exploration_mode, '') = '' AND COALESCE(rescan_mode, '') IN ?", []string{"", db.ScanRescanModeFull})
	q = benchmarkScanFilters(q, skill, model, harness)
	var scans []db.Scan
	if err := q.Order("id desc").Limit(benchmarkConfigScanCap + 1).Find(&scans).Error; err != nil {
		return nil, false, err
	}
	if len(scans) == 0 {
		return nil, false, nil
	}
	truncated := len(scans) > benchmarkConfigScanCap
	if truncated {
		scans = scans[:benchmarkConfigScanCap]
	}

	ids := make([]uint, len(scans))
	for i, sc := range scans {
		ids[i] = sc.ID
	}
	findingsByScan, err := scanFindings(gdb, ids)
	if err != nil {
		return nil, false, err
	}

	var repoRows []db.Repository
	if err := gdb.Select("id, name").Where("id IN (?)", gdb.Model(&db.ExpectedFinding{}).Select("repository_id")).Find(&repoRows).Error; err != nil {
		return nil, false, err
	}
	repoNames := make(map[uint]string, len(repoRows))
	for _, r := range repoRows {
		repoNames[r.ID] = r.Name
	}

	byConfig := map[benchmarkConfig]*benchmarkConfigRow{}
	repos := map[benchmarkConfig]map[uint]bool{}
	inputs := map[benchmarkConfig]map[benchmarkInput]int{}
	runners := map[benchmarkConfig]map[benchmarkRunner]int{}
	for _, sc := range scans {
		key := benchmarkConfig{Skill: sc.SkillName, Backend: sc.Backend, Model: sc.Model, Effort: sc.Effort, SkillsSHA: sc.SkillsRepoSHA}
		row := byConfig[key]
		if row == nil {
			row = &benchmarkConfigRow{benchmarkConfig: key}
			byConfig[key] = row
			repos[key] = map[uint]bool{}
			inputs[key] = map[benchmarkInput]int{}
			runners[key] = map[benchmarkRunner]int{}
		}
		row.Scans = append(row.Scans, sc)
		repos[key][sc.RepositoryID] = true
		if sc.RunnerImageDigest != "" || sc.BackendVersion != "" {
			runners[key][benchmarkRunner{Digest: sc.RunnerImageDigest, Version: sc.BackendVersion}]++
		}
		if sc.Status == db.ScanFailed {
			row.Failed++
			continue
		}
		inputs[key][benchmarkInput{RepoID: sc.RepositoryID, Repo: repoNames[sc.RepositoryID], Commit: sc.Commit}]++
		m := matchExpected(expectedByRepo[sc.RepositoryID], findingsByScan[sc.ID])
		row.Expected += len(m.Expected)
		row.Matched += m.MatchedTotal
		row.Unmatched += m.FindingTotal - m.TruePositiveFindings
	}

	out := make([]benchmarkConfigRow, 0, len(byConfig))
	for key, row := range byConfig {
		row.Repos = len(repos[key])
		row.Missed = row.Expected - row.Matched
		row.Recall = ratio(row.Matched, row.Expected)
		row.Cost, row.Tokens, _, row.Seconds = spendMeasures(row.Scans)
		for in, runs := range inputs[key] {
			in.Runs = runs
			row.Inputs = append(row.Inputs, in)
		}
		slices.SortFunc(row.Inputs, func(a, b benchmarkInput) int {
			return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.RepoID, b.RepoID), cmp.Compare(a.Commit, b.Commit))
		})
		row.Runners = benchmarkRunners(runners[key])
		row.RunnersDiffer = len(row.Runners) > 1
		out = append(out, *row)
	}
	slices.SortFunc(out, func(a, b benchmarkConfigRow) int {
		return cmp.Or(cmp.Compare(a.Skill, b.Skill), cmp.Compare(a.Backend, b.Backend), cmp.Compare(a.Model, b.Model), cmp.Compare(a.Effort, b.Effort), cmp.Compare(a.SkillsSHA, b.SkillsSHA))
	})
	flagDifferingInputs(out)
	return out, truncated, nil
}

// benchmarkRunners lists the runs per runner digest and version. A run without
// a version joins its digest's entry when the digest has exactly one known
// version. Profile images built on one digest can report different versions, so
// with two or more the run stays apart as an unknown version.
func benchmarkRunners(counts map[benchmarkRunner]int) []benchmarkRunner {
	known := map[string][]string{}
	for r := range counts {
		if r.Version != "" {
			known[r.Digest] = append(known[r.Digest], r.Version)
		}
	}
	merged := map[benchmarkRunner]int{}
	for r, runs := range counts {
		if r.Version == "" && len(known[r.Digest]) == 1 {
			r.Version = known[r.Digest][0]
		}
		merged[r] += runs
	}
	out := make([]benchmarkRunner, 0, len(merged))
	for r, runs := range merged {
		r.Runs = runs
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b benchmarkRunner) int {
		return cmp.Or(cmp.Compare(a.Version, b.Version), cmp.Compare(a.Digest, b.Digest))
	})
	return out
}

// flagDifferingInputs marks every row whose inputs differ from the set most
// rows share, the first such set in row order winning a tie. Rows without a
// done run analysed nothing and are left out.
func flagDifferingInputs(rows []benchmarkConfigRow) {
	counts := map[string]int{}
	reference, best := "", 0
	for _, row := range rows {
		if len(row.Inputs) == 0 {
			continue
		}
		sig := fmt.Sprint(row.Inputs)
		counts[sig]++
		if counts[sig] > best {
			reference, best = sig, counts[sig]
		}
	}
	for i := range rows {
		rows[i].InputsDiffer = len(rows[i].Inputs) > 0 && fmt.Sprint(rows[i].Inputs) != reference
	}
}

// benchmarkInputsDiffer reports whether any row was measured on other commits,
// or other run counts per commit, than most rows.
func benchmarkInputsDiffer(rows []benchmarkConfigRow) bool {
	return slices.ContainsFunc(rows, func(r benchmarkConfigRow) bool { return r.InputsDiffer })
}

const modelColumn = "model"

var benchmarkConfigCSVHeader = []string{
	"skill", "backend", modelColumn, "effort", "skills_sha", "runs", "failed", "repositories",
	"expected", "matched", "missed", "unmatched", "recall", "cost_usd", "total_tokens", "duration_seconds", "commits", "inputs_differ", "runners", "runners_differ", "truncated", "scan_ids",
}

// benchmarkComparisonCSV writes an unavailable measure, and the recall of a
// configuration without a done run, as an empty cell, so a spreadsheet reads
// it as missing rather than zero.
func (s *Server) benchmarkComparisonCSV(w http.ResponseWriter, r *http.Request) {
	skill, model, harness := benchmarkFilterParams(r)
	rows, truncated, err := loadBenchmarkConfigs(s.DB, skill, model, harness)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="benchmark-comparison.csv"`)
	cw := csv.NewWriter(w)
	defer cw.Flush()
	measure := func(m Measure, format string) string {
		if !m.OK {
			return ""
		}
		return fmt.Sprintf(format, m.Value)
	}
	_ = cw.Write(benchmarkConfigCSVHeader)
	for _, row := range rows {
		ids := make([]string, len(row.Scans))
		for i, sc := range row.Scans {
			ids[i] = strconv.FormatUint(uint64(sc.ID), 10)
		}
		commits := make([]string, len(row.Inputs))
		for i, in := range row.Inputs {
			commits[i] = in.Repo + "@" + in.Commit + ":" + strconv.Itoa(in.Runs)
		}
		runners := make([]string, len(row.Runners))
		for i, r := range row.Runners {
			runners[i] = r.Version + "@" + r.Digest + ":" + strconv.Itoa(r.Runs)
		}
		recall := ""
		if row.Expected > 0 {
			recall = strconv.FormatFloat(row.Recall, 'f', 4, 64)
		}
		_ = cw.Write([]string{
			csvGuardCell(row.Skill), csvGuardCell(row.Backend), csvGuardCell(row.Model), csvGuardCell(row.Effort), csvGuardCell(row.SkillsSHA),
			strconv.Itoa(len(row.Scans)), strconv.Itoa(row.Failed), strconv.Itoa(row.Repos),
			strconv.Itoa(row.Expected), strconv.Itoa(row.Matched), strconv.Itoa(row.Missed), strconv.Itoa(row.Unmatched),
			recall,
			measure(row.Cost, "%.4f"), measure(row.Tokens, "%.0f"), measure(row.Seconds, "%.0f"),
			csvGuardCell(strings.Join(commits, " ")), strconv.FormatBool(row.InputsDiffer),
			csvGuardCell(strings.Join(runners, " ")), strconv.FormatBool(row.RunnersDiffer), strconv.FormatBool(truncated),
			strings.Join(ids, " "),
		})
	}
}

func loadBenchmarkRows(gdb *gorm.DB, skill, model, harness string) ([]benchmarkRow, benchmarkTotals) {
	var repos []db.Repository
	gdb.Joins("JOIN expected_findings ef ON ef.repository_id = repositories.id").
		Group("repositories.id").
		Order("repositories.name").
		Find(&repos)

	rows := make([]benchmarkRow, 0, len(repos))
	var totals benchmarkTotals
	for _, repo := range repos {
		var expected []db.ExpectedFinding
		gdb.Where("repository_id = ?", repo.ID).Order("file, cwe").Find(&expected)
		row := benchmarkRow{Repo: repo, Expected: len(expected)}
		scan := latestBenchmarkScan(gdb, repo.ID, skill, model, harness)
		if scan != nil {
			matches := expectedMatchesForRows(gdb, scan.ID, expected)
			row.Scan = scan
			row.Matched = matches.MatchedTotal
			row.Findings = matches.FindingTotal
			row.TruePositiveFindings = matches.TruePositiveFindings
			row.Skill = scan.SkillName
			row.Model = scan.Model
			row.HarnessSHA = scan.SkillsRepoSHA
			row.SkillSchemaVersion = scan.SkillSchemaVersion
			row.Recall = ratio(row.Matched, row.Expected)
			row.Precision = ratio(row.TruePositiveFindings, row.Findings)
			row.F1 = f1(row.Recall, row.Precision)
		}
		totals.Expected += row.Expected
		totals.Matched += row.Matched
		totals.Findings += row.Findings
		totals.TruePositiveFindings += row.TruePositiveFindings
		rows = append(rows, row)
	}
	totals.Recall = ratio(totals.Matched, totals.Expected)
	totals.Precision = ratio(totals.TruePositiveFindings, totals.Findings)
	totals.F1 = f1(totals.Recall, totals.Precision)
	return rows, totals
}

func latestBenchmarkScan(gdb *gorm.DB, repoID uint, skill, model, harness string) *db.Scan {
	q := benchmarkScanFilters(db.ProductionScans(gdb).Where("repository_id = ? AND status = ?", repoID, db.ScanDone), skill, model, harness)
	var scan db.Scan
	if err := q.Order("id desc").First(&scan).Error; err != nil {
		return nil
	}
	return &scan
}

func benchmarkFilterParams(r *http.Request) (skill, model, harness string) {
	q := r.URL.Query()
	return strings.TrimSpace(q.Get("skill")), strings.TrimSpace(q.Get("model")), strings.TrimSpace(q.Get("harness"))
}

func benchmarkScanFilters(q *gorm.DB, skill, model, harness string) *gorm.DB {
	if skill != "" {
		q = q.Where("skill_name = ?", skill)
	} else {
		q = q.Where("skill_name IN ?", []string{deepDiveSkillName, vulnScanSkillName})
	}
	if model != "" {
		q = q.Where("model = ?", model)
	}
	if harness != "" {
		q = q.Where("skills_repo_sha = ?", harness)
	}
	return q
}

func ratio(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d)
}

func f1(recall, precision float64) float64 {
	if recall == 0 || precision == 0 {
		return 0
	}
	const harmonicMeanScale = 2
	return harmonicMeanScale * recall * precision / (recall + precision)
}
