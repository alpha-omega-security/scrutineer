package mcp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"scrutineer/internal/db"
)

const (
	defaultScanLimit = 20
	maxScanLimit     = 100
	// MaxRepositories caps how many repositories one bridge can be scoped to,
	// which also bounds how many API calls one tool call makes.
	MaxRepositories = 50
)

var (
	errNotInScope   = errors.New("repository not in scope")
	errScanNotFound = errors.New("scan not found")
	errInvalidArgs  = errors.New("invalid arguments")
)

// toolMessage turns a tool failure into the text the client sees. Only the
// fixed errors above and the API errors in client.go pass through, so no
// response body or other free text can reach a tool result by accident.
func toolMessage(err error) string {
	var status apiStatusError
	switch {
	case errors.Is(err, errNotInScope), errors.Is(err, errScanNotFound), errors.Is(err, errInvalidArgs),
		errors.Is(err, errUnreachable), errors.Is(err, errBadResponse), errors.As(err, &status):
		return err.Error()
	default:
		return "internal error"
	}
}

// scope is the set of repositories the operator allowed at startup. URLs are
// turned into IDs on first use, so the bridge can start before the server.
// They must already be in the form Scrutineer stores, and are matched
// exactly: on some forges paths that differ only in case are different
// repositories.
type scope struct {
	mu      sync.Mutex
	ids     map[uint]bool
	pending []string // URLs not yet matched to a repository
}

func newScope(ids []uint, urls []string) *scope {
	s := &scope{ids: map[uint]bool{}}
	for _, id := range ids {
		s.ids[id] = true
	}
	s.pending = append(s.pending, urls...)
	return s
}

// resolve returns the in-scope repository IDs in ascending order. A URL that
// matches no repository yet stays pending and is tried again next call. If
// the lookup itself fails the call fails too, rather than answering for only
// part of the scope.
func (s *scope) resolve(ctx context.Context, c *client) ([]uint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) > 0 {
		type repoRow struct {
			ID  uint   `json:"id"`
			URL string `json:"url"`
		}
		err := eachLine(ctx, c, "/api/v1/repositories", nil, func(r repoRow) bool {
			if i := slices.Index(s.pending, r.URL); i >= 0 {
				s.ids[r.ID] = true
				s.pending = slices.Delete(s.pending, i, i+1)
			}
			return len(s.pending) > 0
		})
		if err != nil {
			return nil, err
		}
	}
	ids := make([]uint, 0, len(s.ids))
	for id := range s.ids {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

// pick narrows the scope to one repository when the caller asked for one.
func (s *scope) pick(ctx context.Context, c *client, want *uint) ([]uint, error) {
	ids, err := s.resolve(ctx, c)
	if err != nil {
		return nil, err
	}
	if want == nil {
		return ids, nil
	}
	if !slices.Contains(ids, *want) {
		return nil, errNotInScope
	}
	return []uint{*want}, nil
}

// scanRow is the part of a /api/v1/scans line the tools read. Prompt, report,
// log and error are never decoded.
type scanRow struct {
	ID               uint       `json:"id"`
	RepositoryID     uint       `json:"repository_id"`
	Kind             string     `json:"kind"`
	Status           string     `json:"status"`
	Model            string     `json:"model"`
	SkillName        string     `json:"skill_name"`
	Commit           string     `json:"commit"`
	CreatedAt        time.Time  `json:"created_at"`
	StartedAt        *time.Time `json:"started_at"`
	FinishedAt       *time.Time `json:"finished_at"`
	CostUSD          float64    `json:"cost_usd"`
	Turns            int        `json:"turns"`
	InputTokens      int64      `json:"input_tokens"`
	OutputTokens     int64      `json:"output_tokens"`
	CacheReadTokens  int64      `json:"cache_read_tokens"`
	CacheWriteTokens int64      `json:"cache_write_tokens"`
	CandidateOf      *uint      `json:"candidate_of_scan_id"`
}

// findingRow is the part of a /api/v1/findings line list_findings reads: no
// title, description, location or other text.
type findingRow struct {
	ID       uint   `json:"id"`
	Status   string `json:"status"`
	Severity string `json:"severity"`
}

var scanStatuses = []db.ScanStatus{
	db.ScanQueued, db.ScanRunning, db.ScanPaused, db.ScanDone,
	db.ScanFailed, db.ScanSkipped, db.ScanCancelled,
}

var (
	// Skill, kind and model names are short identifiers. Anything else is
	// dropped rather than passed on, since an imported scan can carry text the
	// operator never wrote.
	identPattern  = regexp.MustCompile(`^[A-Za-z0-9._:/@+\[\]-]{1,128}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
)

func ident(s string) string {
	if identPattern.MatchString(s) {
		return s
	}
	return ""
}

func commit(s string) string {
	if commitPattern.MatchString(s) {
		return s
	}
	return ""
}

func scanStatus(s string) string {
	if slices.Contains(scanStatuses, db.ScanStatus(s)) {
		return s
	}
	return "other"
}

type tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	call        func(context.Context, *bridge, json.RawMessage) (any, error)
}

var repositoryIDSchema = map[string]any{
	"type":        "integer",
	"minimum":     1,
	"description": "Only this repository. Defaults to every repository the bridge was started with.",
}

func tools() []tool {
	statuses := make([]string, len(scanStatuses))
	for i, s := range scanStatuses {
		statuses[i] = string(s)
	}
	return []tool{
		{
			Name:        "list_scans",
			Description: "Recent scans, newest first: ID, repository, skill, status, commit, model and when it was created and finished.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repository_id": repositoryIDSchema,
					"status":        map[string]any{"type": "string", "enum": statuses},
					"limit": map[string]any{
						"type": "integer", "minimum": 1, "maximum": maxScanLimit, "default": defaultScanLimit,
					},
				},
				"additionalProperties": false,
			},
			call: listScans,
		},
		{
			Name:        "get_scan_usage",
			Description: "Elapsed time, turns, token counts and cost for one scan.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"scan_id": map[string]any{"type": "integer", "minimum": 1},
				},
				"required":             []string{"scan_id"},
				"additionalProperties": false,
			},
			call: getScanUsage,
		},
		{
			Name:        "list_findings",
			Description: "Finding counts by status and severity for each repository, closed statuses included, split into findings (what the Findings tab draws from) and scanner_findings (semgrep, zizmor and other tool skills), with a link to the repository's page on the local dashboard. Counts only: no titles or details.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repository_id": repositoryIDSchema,
				},
				"additionalProperties": false,
			},
			call: listFindings,
		},
	}
}

// decodeArgs rejects unknown fields so a typo is an error, not a silently
// ignored filter.
func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errInvalidArgs
	}
	return nil
}

type scanSummary struct {
	ID           uint       `json:"id"`
	RepositoryID uint       `json:"repository_id"`
	Skill        string     `json:"skill,omitempty"`
	Kind         string     `json:"kind,omitempty"`
	Status       string     `json:"status"`
	Commit       string     `json:"commit,omitempty"`
	Model        string     `json:"model,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	// CandidateOf marks a candidate experiment: a trial run of a changed
	// skill or model against the scan it names, not a production result.
	CandidateOf *uint `json:"candidate_of_scan_id,omitempty"`
}

func listScans(ctx context.Context, b *bridge, raw json.RawMessage) (any, error) {
	var args struct {
		RepositoryID *uint  `json:"repository_id"`
		Status       string `json:"status"`
		Limit        *int   `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	limit := defaultScanLimit
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > maxScanLimit {
			return nil, errInvalidArgs
		}
		limit = *args.Limit
	}
	if args.Status != "" && !slices.Contains(scanStatuses, db.ScanStatus(args.Status)) {
		return nil, errInvalidArgs
	}
	repos, err := b.scope.pick(ctx, b.client, args.RepositoryID)
	if err != nil {
		return nil, err
	}
	var rows []scanSummary
	for _, id := range repos {
		q := url.Values{"repository_id": {strconv.FormatUint(uint64(id), 10)}}
		if args.Status != "" {
			q.Set("status", args.Status)
		}
		n := 0
		err := eachLine(ctx, b.client, "/api/v1/scans", q, func(r scanRow) bool {
			rows = append(rows, scanSummary{
				ID: r.ID, RepositoryID: id, Skill: ident(r.SkillName), Kind: ident(r.Kind),
				Status: scanStatus(r.Status), Commit: commit(r.Commit), Model: ident(r.Model),
				CreatedAt: r.CreatedAt, FinishedAt: r.FinishedAt, CandidateOf: r.CandidateOf,
			})
			n++
			return n < limit
		})
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(rows, func(a, b scanSummary) int { return cmp.Compare(b.ID, a.ID) })
	if len(rows) > limit {
		rows = rows[:limit]
	}
	if rows == nil {
		rows = []scanSummary{}
	}
	return map[string]any{"scans": rows}, nil
}

type scanUsage struct {
	ID               uint       `json:"id"`
	RepositoryID     uint       `json:"repository_id"`
	Status           string     `json:"status"`
	StartedAt        *time.Time `json:"started_at,omitempty"`
	FinishedAt       *time.Time `json:"finished_at,omitempty"`
	ElapsedSeconds   *int64     `json:"elapsed_seconds,omitempty"`
	Turns            int        `json:"turns"`
	InputTokens      int64      `json:"input_tokens"`
	OutputTokens     int64      `json:"output_tokens"`
	CacheReadTokens  int64      `json:"cache_read_tokens"`
	CacheWriteTokens int64      `json:"cache_write_tokens"`
	CostUSD          float64    `json:"cost_usd,omitempty"`
	CandidateOf      *uint      `json:"candidate_of_scan_id,omitempty"`
}

// getScanUsage only ever looks inside the in-scope repositories' scan lists,
// so a scan in another repository and a scan that does not exist take the
// same path and get the same error.
func getScanUsage(ctx context.Context, b *bridge, raw json.RawMessage) (any, error) {
	var args struct {
		ScanID uint `json:"scan_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.ScanID == 0 {
		return nil, errInvalidArgs
	}
	repos, err := b.scope.resolve(ctx, b.client)
	if err != nil {
		return nil, err
	}
	for _, id := range repos {
		var found *scanRow
		q := url.Values{"repository_id": {strconv.FormatUint(uint64(id), 10)}}
		// The export is ordered by ID, newest first, so once the IDs drop
		// below the one asked for it is not in this repository.
		err := eachLine(ctx, b.client, "/api/v1/scans", q, func(r scanRow) bool {
			if r.ID == args.ScanID {
				found = &r
			}
			return r.ID > args.ScanID
		})
		if err != nil {
			return nil, err
		}
		if found != nil {
			return usageOf(*found, id, time.Now()), nil
		}
	}
	return nil, errScanNotFound
}

func usageOf(r scanRow, repoID uint, now time.Time) scanUsage {
	u := scanUsage{
		ID: r.ID, RepositoryID: repoID, Status: scanStatus(r.Status),
		StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, Turns: r.Turns,
		InputTokens: r.InputTokens, OutputTokens: r.OutputTokens,
		CacheReadTokens: r.CacheReadTokens, CacheWriteTokens: r.CacheWriteTokens,
		CostUSD: r.CostUSD, CandidateOf: r.CandidateOf,
	}
	if r.StartedAt != nil {
		end := r.FinishedAt
		if end == nil && r.Status == string(db.ScanRunning) {
			end = &now
		}
		if end != nil {
			secs := int64(end.Sub(*r.StartedAt).Seconds())
			u.ElapsedSeconds = &secs
		}
	}
	return u
}

type counts struct {
	Total      int            `json:"total"`
	ByStatus   map[string]int `json:"by_status"`
	BySeverity map[string]int `json:"by_severity"`
}

func newCounts() counts {
	return counts{ByStatus: map[string]int{}, BySeverity: map[string]int{}}
}

func (c *counts) add(r findingRow) {
	c.Total++
	c.ByStatus[findingStatus(r.Status)]++
	c.BySeverity[severity(r.Severity)]++
}

type findingCounts struct {
	RepositoryID uint `json:"repository_id"`
	// Findings is what the repository's Findings tab draws from: deep dives,
	// vulnerability scans, investigations and imports.
	Findings counts `json:"findings"`
	// ScannerFindings is everything else, which the dashboard files under
	// its Scanners tab: semgrep, zizmor and the other tool skills.
	ScannerFindings counts `json:"scanner_findings"`
	Dashboard       string `json:"dashboard"`
}

// listFindings counts findings into fixed buckets. Status and severity are
// only used as map keys when they are known values, since a finding's
// severity comes from a model's output and could be any text. Closed
// statuses are counted too: by_status says what is still open.
func listFindings(ctx context.Context, b *bridge, raw json.RawMessage) (any, error) {
	var args struct {
		RepositoryID *uint `json:"repository_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	repos, err := b.scope.pick(ctx, b.client, args.RepositoryID)
	if err != nil {
		return nil, err
	}
	out := make([]findingCounts, 0, len(repos))
	for _, id := range repos {
		c, err := countRepoFindings(ctx, b.client, id)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return map[string]any{"repositories": out}, nil
}

// countRepoFindings asks the server which findings belong to the Findings tab
// (scope=findings) rather than copying its rule, then counts every finding
// into one bucket or the other.
//
// The tab's IDs are read before and after the full list. A finding's bucket
// follows from its scan and never changes, so a finding added between the
// reads (an import, a scan finishing) is in the second set and lands in the
// right bucket instead of being counted as a scanner finding.
func countRepoFindings(ctx context.Context, c *client, repoID uint) (findingCounts, error) {
	idStr := strconv.FormatUint(uint64(repoID), 10)
	fc := findingCounts{
		RepositoryID: repoID, Findings: newCounts(), ScannerFindings: newCounts(),
		Dashboard: c.base + "/repositories/" + idStr,
	}
	tab := map[uint]bool{}
	readTab := func() error {
		q := url.Values{"repository_id": {idStr}, "scope": {"findings"}}
		return eachLine(ctx, c, "/api/v1/findings", q, func(r findingRow) bool {
			tab[r.ID] = true
			return true
		})
	}
	if err := readTab(); err != nil {
		return findingCounts{}, err
	}
	var all []findingRow
	q := url.Values{"repository_id": {idStr}}
	if err := eachLine(ctx, c, "/api/v1/findings", q, func(r findingRow) bool {
		all = append(all, r)
		return true
	}); err != nil {
		return findingCounts{}, err
	}
	if err := readTab(); err != nil {
		return findingCounts{}, err
	}
	for _, r := range all {
		if tab[r.ID] {
			fc.Findings.add(r)
		} else {
			fc.ScannerFindings.add(r)
		}
	}
	return fc, nil
}

func findingStatus(s string) string {
	if slices.Contains(db.FindingLifecycles, db.FindingLifecycle(s)) {
		return s
	}
	return "other"
}

func severity(s string) string {
	if slices.Contains(db.SeverityLevels, s) {
		return s
	}
	return "unrated"
}
