package worker

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"scrutineer/internal/db"
	"scrutineer/internal/ossscanner"
)

const (
	reportStyleSkillName = "report-style"
	reportStyleFile      = "report_style.md"
	// reportStyleLookback bounds how many recent report-style runs are read for
	// a usable style, so one failed or empty run does not hide an older one.
	reportStyleLookback = 5
)

// reportStyleSkills are the skills a derived report style shapes.
var reportStyleSkills = map[string]bool{"disclose": true, "public-issue": true}

// attachReportStyle stages the latest derived report style as
// ./report_style.md. A maintainer's report_guidelines.md takes precedence
// whenever the project has one, even if staging its copy failed.
func (w *Worker) attachReportStyle(workRoot, skillDir string, scan *db.Scan, skill *db.Skill, document *skillContext, emit func(Event)) {
	if !reportStyleSkills[skill.Name] {
		return
	}
	if o := document.Scrutineer.OSSScanner; o != nil && o.ReportGuidelines != nil {
		return
	}
	style, scanID, ok := w.latestReportStyle(scan.RepositoryID)
	if !ok {
		return
	}
	if err := replaceWorkspaceFile(workRoot, reportStyleFile, []byte(style)); err != nil {
		w.reportStyleWarn(emit, "could not stage the derived report style", err)
		return
	}
	document.Scrutineer.ReportStyleFile = reportStyleFile
	document.Scrutineer.ReportStyleScanID = scanID
	if err := writeSkillContext(workRoot, skillDir, *document); err != nil {
		w.reportStyleWarn(emit, "could not record the derived report style in context.json", err)
		return
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("report-style: staged the style derived by scan %d", scanID)})
}

// latestReportStyle returns the style from the newest finished report-style
// run that produced one, capped like maintainer report guidelines. Disabling
// the skill also stops earlier runs' styles from being staged.
func (w *Worker) latestReportStyle(repoID uint) (string, uint, bool) {
	var active int64
	if err := w.DB.Model(&db.Skill{}).
		Where("name = ? AND active = ?", reportStyleSkillName, true).
		Count(&active).Error; err != nil || active == 0 {
		return "", 0, false
	}
	var scans []db.Scan
	if err := w.DB.Select("id, report").
		Where("repository_id = ? AND skill_name = ? AND status = ?", repoID, reportStyleSkillName, db.ScanDone).
		Order("id desc").Limit(reportStyleLookback).Find(&scans).Error; err != nil {
		return "", 0, false
	}
	for _, s := range scans {
		var report struct {
			Style string `json:"style"`
		}
		if json.Unmarshal([]byte(s.Report), &report) != nil {
			continue
		}
		style := strings.TrimSpace(report.Style)
		if style == "" {
			continue
		}
		if len(style) > ossscanner.MaxGuidelinesBytes {
			style = strings.ToValidUTF8(style[:ossscanner.MaxGuidelinesBytes], "")
		}
		return style, s.ID, true
	}
	return "", 0, false
}

// parseReportStyleOutput fails a run that could not reach GitHub. Triage only
// enqueues report-style again after the repository's HEAD moves past its last
// done scan, so a rate limit recorded as done would hold until the next commit.
// A failed scan is enqueued by the next triage, unless an earlier run already
// finished done at the same HEAD, whose result then stands.
func parseReportStyleOutput(report string) error {
	var result struct {
		Error     string `json:"error"`
		Transient bool   `json:"transient"`
	}
	if json.Unmarshal([]byte(report), &result) != nil || !result.Transient {
		return nil
	}
	return fmt.Errorf("report-style: GitHub was rate limited or unreachable: %s", result.Error)
}

func (w *Worker) reportStyleWarn(emit func(Event), what string, err error) {
	emit(Event{Kind: KindText, Text: fmt.Sprintf("report-style: %s (%v); continuing without it", what, err)})
	if w.Log != nil {
		w.Log.Warn("report-style", slog.String("what", what), slog.Any("err", err))
	}
}
