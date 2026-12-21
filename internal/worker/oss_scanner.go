package worker

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"scrutineer/internal/db"
	"scrutineer/internal/ossscanner"
)

const (
	ossScannerDir = "oss_scanner"
	// ossScannerRefresh bounds how often the registry clone is fetched, since
	// every verify scan consults it.
	ossScannerRefresh = time.Hour
	// ossScannerCacheDir keeps the registry clone apart from the default-branch
	// clone a repository scan of the same URL fetches and resets to its own ref.
	ossScannerCacheDir = "oss-scanner-registry"
)

// ossScannerFile is one maintainer file a skill receives from the enrolment.
type ossScannerFile struct {
	label  string
	name   string
	limit  int64
	source func(*ossscanner.Enrollment) *ossscanner.Source
	record func(*skillContextOSSScanner, string)
}

var (
	ossScannerThreatModel = ossScannerFile{
		label: "threat model", name: "threat_model.md", limit: ossscanner.MaxFileBytes,
		source: func(e *ossscanner.Enrollment) *ossscanner.Source { return e.ThreatModel },
		record: func(o *skillContextOSSScanner, rel string) { o.ThreatModelFile = rel },
	}
	ossScannerDockerfile = ossScannerFile{
		label: "Dockerfile", name: "Dockerfile", limit: ossscanner.MaxFileBytes,
		source: func(e *ossscanner.Enrollment) *ossscanner.Source { return e.Dockerfile },
		record: func(o *skillContextOSSScanner, rel string) { o.DockerfileFile = rel },
	}
	ossScannerReportGuidelines = ossScannerFile{
		label: "report guidelines", name: "report_guidelines.md", limit: ossscanner.MaxGuidelinesBytes,
		source: func(e *ossscanner.Enrollment) *ossscanner.Source { return e.ReportGuidelines },
		record: func(o *skillContextOSSScanner, rel string) { o.ReportGuidelinesFile = rel },
	}
	ossScannerPatchGuidelines = ossScannerFile{
		label: "patch guidelines", name: "patch_guidelines.md", limit: ossscanner.MaxGuidelinesBytes,
		source: func(e *ossscanner.Enrollment) *ossscanner.Source { return e.PatchGuidelines },
		record: func(o *skillContextOSSScanner, rel string) { o.PatchGuidelinesFile = rel },
	}
)

// ossScannerSkillFiles lists the maintainer files each skill is given. Skills
// not listed never consult the registry.
var ossScannerSkillFiles = map[string][]ossScannerFile{
	threatModelSkillName: {ossScannerThreatModel, ossScannerDockerfile},
	verifySkillName:      {ossScannerThreatModel, ossScannerDockerfile},
	patchSkillName:       {ossScannerPatchGuidelines},
	"disclose":           {ossScannerReportGuidelines},
	"public-issue":       {ossScannerReportGuidelines},
}

// ossScannerRegistryRoot returns the registry checkout, or "" when the lookup
// is disabled. The cache clone is read in place, so the caller must keep it
// locked until it has finished reading and then call release.
func (w *Worker) ossScannerRegistryRoot(ctx context.Context, emit func(Event)) (root string, release func(), err error) {
	release = func() {}
	url := w.OSSScannerRegistry
	if url == "" {
		return "", release, nil
	}
	if w.PrepareOSSScannerRegistry != nil {
		root, err = w.PrepareOSSScannerRegistry(ctx, url, emit)
		return root, release, err
	}
	mu := w.cacheMutex(url)
	mu.Lock()
	defer func() {
		if err != nil {
			mu.Unlock()
		}
	}()
	cacheRoot := filepath.Join(RepoCacheRoot(w.DataDir, url), ossScannerCacheDir)
	src := filepath.Join(cacheRoot, "src")
	if fetched, ok := w.ossScannerFetched.Load(url); ok && time.Since(fetched.(time.Time)) < ossScannerRefresh {
		if _, statErr := os.Stat(filepath.Join(src, ".git")); statErr == nil {
			return src, mu.Unlock, nil
		}
	}
	if err = os.MkdirAll(cacheRoot, dirPerm); err != nil {
		return "", release, err
	}
	dir, err := ensureCloneWithOptions(ctx, db.Repository{URL: url}, cacheRoot, false, "", submoduleOptions{}, emit)
	if err != nil {
		return "", release, err
	}
	w.ossScannerFetched.Store(url, time.Now())
	return dir, mu.Unlock, nil
}

// attachOSSScanner stages the OSS Scanner files and records them in the
// context document, rewriting context.json when anything was found. It returns
// the tag of the image built from the staged Dockerfile, or "" when none was.
func (w *Worker) attachOSSScanner(
	ctx context.Context, workRoot, skillDir string, scan *db.Scan, skill *db.Skill, document *skillContext, emit func(Event),
) string {
	staged := w.stageOSSScanner(ctx, workRoot, scan, skill, emit)
	if staged == nil {
		return ""
	}
	document.Scrutineer.OSSScanner = staged
	if err := writeSkillContext(workRoot, skillDir, *document); err != nil {
		w.ossScannerWarn(emit, "could not record enrolment in context.json", err)
	}
	// Runs after stageOSSScanner has released the registry lock, which every
	// other remote scan that stages maintainer files waits on.
	if skill.Name == verifySkillName && staged.DockerfileFile != "" {
		return w.buildOSSScannerDockerfile(ctx, workRoot, staged.DockerfileFile, scan, skill, emit)
	}
	return ""
}

func (w *Worker) ossScannerWarn(emit func(Event), what string, err error) {
	emit(Event{Kind: KindText, Text: fmt.Sprintf("oss-scanner: %s (%v); continuing without it", what, err)})
	if w.Log != nil {
		w.Log.Warn("oss-scanner", slog.String("what", what), slog.Any("err", err))
	}
}

// stageOSSScanner looks the scanned repository up in the OSS Scanner registry
// and copies the maintainer files the skill uses, per ossScannerSkillFiles,
// into workRoot/oss_scanner/. It never fails the scan and returns nil when
// none of those files exists. An empty OSSScannerRegistry disables it
// entirely, including the repository's own .oss-scanner/ files.
func (w *Worker) stageOSSScanner(
	ctx context.Context, workRoot string, scan *db.Scan, skill *db.Skill, emit func(Event),
) *skillContextOSSScanner {
	if w.OSSScannerRegistry == "" {
		return nil
	}
	files := ossScannerSkillFiles[skill.Name]
	if len(files) == 0 {
		return nil
	}
	registryRoot := ""
	if !scan.Repository.IsLocal() {
		root, release, err := w.ossScannerRegistryRoot(ctx, emit)
		defer release()
		if err != nil {
			w.ossScannerWarn(emit, "registry unavailable", err)
		} else {
			registryRoot = root
		}
	}
	srcRoot := filepath.Join(workRoot, "src")
	enrollment, err := ossscanner.Resolve(registryRoot, srcRoot, scan.Repository.URL)
	if err != nil {
		w.ossScannerWarn(emit, "lookup failed", err)
		return nil
	}
	if enrollment == nil || !slices.ContainsFunc(files, func(f ossScannerFile) bool { return f.source(enrollment) != nil }) {
		return nil
	}
	out := &skillContextOSSScanner{Enrollment: *enrollment}
	if enrollment.Registry {
		out.RegistryURL = w.OSSScannerRegistry
	}
	for _, f := range files {
		f.record(out, w.copyOSSScannerFile(workRoot, registryRoot, srcRoot, f, enrollment, emit))
	}
	emit(Event{Kind: KindText, Text: ossScannerSummary(enrollment, files)})
	return out
}

const (
	// ossScannerBuildShare is the divisor of the remaining scan time a build
	// may use. The rest is left to verify itself.
	ossScannerBuildShare = 2
	// ossScannerBuildMinimum is the shortest build worth starting. With less,
	// verify reads the Dockerfile as guidance straight away.
	ossScannerBuildMinimum = 5 * time.Minute
)

// buildOSSScannerDockerfile builds the staged Dockerfile against the checkout
// when oss_scanner_build is on and returns the built image's tag. It never
// fails the scan: on any error it returns "" and verify reads the Dockerfile as
// guidance, as it does without the build.
func (w *Worker) buildOSSScannerDockerfile(
	ctx context.Context, workRoot, rel string, scan *db.Scan, skill *db.Skill, emit func(Event),
) string {
	if w.DockerfileBuilder == nil {
		return ""
	}
	ctx, cancel, ok := ossScannerBuildBudget(ctx)
	if !ok {
		emit(Event{Kind: KindText, Text: "oss-scanner: too little scan time left to build the Dockerfile; verify reads it as guidance"})
		return ""
	}
	defer cancel()
	req, err := ossScannerBuildRequest(workRoot, rel, scan, skill, w.scanScopeHard(scan, skill.OutputKind))
	if err != nil {
		w.ossScannerWarn(emit, "could not read the staged Dockerfile for the build", err)
		return ""
	}
	tag, err := w.DockerfileBuilder.Build(ctx, req, emit)
	if err != nil {
		w.ossScannerWarn(emit, "Dockerfile build failed, verify reads it as guidance", err)
		return ""
	}
	return tag
}

// ossScannerProfile is the SkillResult profile of a verify scan that ran in
// the maintainer's image, in place of a runner profile.
const ossScannerProfile = "oss-scanner"

// maintainerScanImage layers the agent onto the maintainer image built from
// tag and returns the image verify's scan container should run, or "" when
// verify keeps the runner image and reads the Dockerfile as guidance. The
// reason for any fallback goes to the scan log. An empty tag means no image
// was built, which the build step already reported. The release function
// keeps the image from being pruned until the scan is done with it. It is
// never nil.
func (w *Worker) maintainerScanImage(ctx context.Context, repositoryID uint, sj SkillJob, tag string, emit func(Event)) (string, func()) {
	noop := func() {}
	if tag == "" {
		return "", noop
	}
	fallback := func(reason string) (string, func()) {
		emit(Event{Kind: KindText, Text: "oss-scanner: verify runs in the runner image: " + reason})
		return "", noop
	}
	if s, ok := w.Runner.(HostSplitRunner); ok && s.runsOnHost(sj.Name) {
		// host_skills runs verify on the host, not in any container, so the
		// usual fallback line would overstate its isolation.
		emit(Event{Kind: KindText, Text: "oss-scanner: verify runs on the host (host_skills), so the maintainer image is not used and the Dockerfile is read as guidance"})
		return "", noop
	}
	d, ok := containerRunnerForSkill(w.Runner, sj.Name)
	if !ok || w.DockerfileBuilder == nil {
		emit(Event{Kind: KindText, Text: "oss-scanner: verify does not run in a container, so the maintainer image is not used and the Dockerfile is read as guidance"})
		return "", noop
	}
	if reason := maintainerImageUnsuitable(d, sj); reason != "" {
		return fallback(reason)
	}
	image, release, err := w.DockerfileBuilder.AgentImage(ctx, repositoryID, tag, d.harness(), emit)
	if err != nil {
		return fallback(err.Error())
	}
	emit(Event{Kind: KindText, Text: "oss-scanner: verify runs in " + image})
	return image, release
}

// recordBuiltImage tells the agent it runs in the image built from the
// Dockerfile, by rewriting context.json with built_image and the image's
// WORKDIR. It does nothing when image is "" (the scan stays on the runner
// image) or no OSS Scanner block was staged.
func (w *Worker) recordBuiltImage(ctx context.Context, workRoot, skillDir string, document *skillContext, image string, emit func(Event)) {
	if image == "" || document.Scrutineer.OSSScanner == nil {
		return
	}
	o := document.Scrutineer.OSSScanner
	o.BuiltImage = true
	// A WORKDIR that cannot be read is left out. The flag alone still helps.
	if dir, err := w.DockerfileBuilder.imageWorkdir(ctx, image); err == nil {
		o.ImageWorkdir = dir
	}
	if err := writeSkillContext(workRoot, skillDir, *document); err != nil {
		w.ossScannerWarn(emit, "could not record the built image in context.json", err)
	}
}

// maintainerImageUnsuitable returns why the scan cannot use the maintainer
// image, or "" when it can. The layer carries the agent binary only, so a scan
// that pins a profile or needs more than that stays on the runner image.
func maintainerImageUnsuitable(d ContainerRunner, sj SkillJob) string {
	if sj.Profile != "" {
		return "the scan pins a runner profile"
	}
	if sj.RequiresProfile != "" || len(sj.RequiresCommands) > 0 || len(sj.RequiresFeatures) > 0 {
		return "the skill requires a profile or tools the maintainer image is not known to carry"
	}
	provider, err := d.resolveOpencodeProvider(sj.Model)
	if err != nil {
		return "the OpenCode provider could not be resolved: " + err.Error()
	}
	if provider.RunnerImage != d.image() || len(provider.RequiredBinaries) > 0 {
		return "the OpenCode provider needs its own runner image or tools the agent layer does not carry"
	}
	return ""
}

// containerRunnerForSkill returns the container runner that would run the
// skill, looking through a HostSplitRunner unless the skill runs on the host.
func containerRunnerForSkill(r SkillRunner, skill string) (ContainerRunner, bool) {
	if s, ok := r.(HostSplitRunner); ok {
		if s.runsOnHost(skill) {
			return ContainerRunner{}, false
		}
		r = s.Container
	}
	d, ok := r.(ContainerRunner)
	return d, ok
}

// ossScannerBuildBudget caps the build at a share of the scan's remaining
// time, so a long build cannot leave verify too little to finish. ok is false
// when that share is below ossScannerBuildMinimum.
func ossScannerBuildBudget(ctx context.Context) (context.Context, context.CancelFunc, bool) {
	deadline, has := ctx.Deadline()
	if !has {
		return ctx, func() {}, true
	}
	budget := time.Until(deadline) / ossScannerBuildShare
	if budget < ossScannerBuildMinimum {
		return ctx, func() {}, false
	}
	bounded, cancel := context.WithTimeout(ctx, budget)
	return bounded, cancel, true
}

// ossScannerBuildRequest describes the build of the staged Dockerfile. A local
// repository's working tree can change under the same commit, so it is built
// on every scan.
func ossScannerBuildRequest(workRoot, rel string, scan *db.Scan, skill *db.Skill, hardScope bool) (DockerfileBuildRequest, error) {
	staged := filepath.Join(workRoot, filepath.FromSlash(rel))
	dockerfile, err := os.ReadFile(staged)
	if err != nil {
		return DockerfileBuildRequest{}, err
	}
	return DockerfileBuildRequest{
		RepositoryID:  scan.RepositoryID,
		Commit:        scan.Commit,
		ContextDir:    filepath.Join(workRoot, "src"),
		DockerfileDir: filepath.Dir(staged),
		Dockerfile:    dockerfile,
		Scope:         ossScannerBuildScope(scan, skill, hardScope),
		Rebuild:       scan.Repository.IsLocal(),
	}, nil
}

// ossScannerBuildScope names everything pruned from the checkout before the
// build, so a changed skip config, skill filter or hard sub_path does not
// reuse an image built from other files.
func ossScannerBuildScope(scan *db.Scan, skill *db.Skill, hardScope bool) string {
	subPath := ""
	if hardScope {
		subPath = scan.SubPath
	}
	return strings.Join([]string{
		"sub_path=" + subPath,
		"scan_config=" + scan.Repository.ScanConfig,
		"paths=" + skill.Paths,
		"ignore_paths=" + skill.IgnorePaths,
	}, "\n")
}

// copyOSSScannerFile returns the workspace-relative path of the staged copy,
// or "" when the enrolment has no such file or the copy failed.
func (w *Worker) copyOSSScannerFile(
	workRoot, registryRoot, srcRoot string, f ossScannerFile, e *ossscanner.Enrollment, emit func(Event),
) string {
	src := f.source(e)
	if src == nil {
		return ""
	}
	data, err := ossscanner.ReadSource(registryRoot, srcRoot, src, f.limit)
	if err != nil {
		w.ossScannerWarn(emit, "skipping "+src.Path, err)
		return ""
	}
	rel := path.Join(ossScannerDir, f.name)
	if err := replaceWorkspaceFile(workRoot, filepath.FromSlash(rel), data); err != nil {
		w.ossScannerWarn(emit, "could not stage "+src.Path, err)
		return ""
	}
	return rel
}

func ossScannerSummary(e *ossscanner.Enrollment, files []ossScannerFile) string {
	if !e.Registry {
		return "oss-scanner: .oss-scanner files found in repository"
	}
	msg := fmt.Sprintf("oss-scanner: enrolled as %s (registry)", e.Project)
	for _, f := range files {
		if src := f.source(e); src != nil {
			msg += fmt.Sprintf("; %s from %s %s", f.label, src.Origin, src.Path)
		}
	}
	return msg
}
