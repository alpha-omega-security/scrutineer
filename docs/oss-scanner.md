# Anthropic OSS Scanner

[Anthropic's OSS Scanner registry](https://github.com/anthropics/oss-scanner) is a git repository where each enrolled project has a `projects/<name>/` directory holding `project.yaml` and optionally a `Dockerfile`, `threat_model.md`, `report_guidelines.md` and `patch_guidelines.md`. Scrutineer reads those maintainer files and hands each one to the skills that use it as reference data.

## Lookup order

1. Find the registry project whose `repo` matches the scanned repository URL. A `#branch` fragment, a trailing `/` or `.git`, http versus https and case are ignored. If several projects match, the lexically first directory name wins. Entries with an unparseable `project.yaml` are skipped.
2. For each file separately, the registry copy (`projects/<name>/<file>`) wins when present. Otherwise the in-repo path from the matching `project.yaml` key (`dockerfile`, `threat_model`, `report_guidelines` or `patch_guidelines`) is used if it names a regular file inside the checkout.
3. When the repository is not enrolled, the same file names under `.oss-scanner/` in the checkout are used if present.

## What gets staged

Each skill gets only the files it uses, copied under `./oss_scanner/` in the scan workspace:

| Skill | Files staged |
|---|---|
| `threat-model`, `verify` | `threat_model.md`, `Dockerfile` |
| `patch` | `patch_guidelines.md` |
| `disclose`, `public-issue` | `report_guidelines.md` |

No other skill sees them. A skill whose files the project does not provide stages nothing. `context.json` gains `scrutineer.oss_scanner`:

| Field | Meaning |
|---|---|
| `project` | Registry project name. Absent when not enrolled. |
| `registry` | True when the repository matched a registry project. |
| `registry_url` | The registry that was consulted. Set only when `registry` is true. |
| `disabled` | The project's `disabled` flag. |
| `threat_model` / `dockerfile` / `report_guidelines` / `patch_guidelines` | Where each file came from: `origin` (`registry` or `repository`) and `path`. |
| `threat_model_file` / `dockerfile_file` / `report_guidelines_file` / `patch_guidelines_file` | Workspace path of the staged copy. Set only when that skill receives the file and the copy succeeded. |
| `built_image` | True when the scan runs in the image built from the Dockerfile (verify only). Absent when it runs in the runner image. |
| `image_workdir` | The image's configured default directory (its final `WORKDIR`). A Dockerfile often builds its tree there, but not always: it can build elsewhere and switch `WORKDIR` afterwards. The scan's own mounts under `/work` and `/tmp` also hide whatever the image has at those paths. Set only with `built_image` and only when the image sets a `WORKDIR`. The scanned checkout is still at `./src`. |

The block is omitted when nothing applies. The threat-model skill treats the threat model as a documented maintainer source. The verify skill uses the Dockerfile as build guidance and the threat model as severity context. The patch skill follows the patch guidelines for style while disclose and public-issue follow the report guidelines for format. Neither set of guidelines changes what is fixed or reported, severity or any facts.

When a project has no report guidelines, disclose and public-issue use the style the `report-style` skill derived from its recent issues and pull requests instead, staged as `./report_style.md` with `scrutineer.report_style_file`. A maintainer's `report_guidelines.md` always takes precedence, so the derived style is never staged next to it.

## Configuration

```yaml
oss_scanner: true    # false turns the lookup off
oss_scanner_registry: https://github.com/anthropics/oss-scanner
oss_scanner_build: false    # true builds the Dockerfile for verify scans
```

`oss_scanner: false` turns off the registry fetch and the repository's own `.oss-scanner/` files, so nothing is staged. `oss_scanner_registry` must be an https URL with a host and no credentials. The registry is cloned into its own directory in the repository cache, apart from the clone a repository scan of the same URL uses. It is fetched again at most once an hour. The cache lock is held while the files are read and copied.

## Building the Dockerfile

With `oss_scanner_build: true`, a verify scan that stages a Dockerfile also builds it into a local image. The build context is the scanned checkout after agent directives are stripped. The Dockerfile is the staged copy. The build produces and caches the image. Verify then runs in that image with the agent added (see below), or reads the Dockerfile as guidance in the runner image when that is not possible.

The build needs Docker Engine 28 or newer. On podman, Apple's runtime or an older Docker it is skipped with a warning at startup. Each build:

- runs rootless BuildKit (`moby/buildkit`, pinned by digest) in a throwaway container with `seccomp=unconfined`, `apparmor=unconfined` and `systempaths=unconfined`, the set BuildKit's rootless mode needs. It does not use `--privileged` or `--oci-worker-no-process-sandbox`, so a `RUN` step cannot signal other processes in the daemon container.
- runs on its own `--internal` network with IPv6 off and the bridge gateway isolated, so nothing on it has a route out or an address on the host.
- reaches the internet only through a `harness-proxy` sidecar in public mode. The proxy resolves each name itself and connects only when the address is public: it refuses the host's own addresses, private ranges, loopback and link-local. Base image pulls and `RUN` steps both go through it. It carries HTTP and HTTPS only, so a step that fetches over `git://` or another raw TCP protocol fails.
- gets the proxy through the predefined proxy build arguments, which BuildKit leaves out of the image history. The proxy token lives only for that build.
- is capped at 4 CPUs, 12 GiB of memory, 4096 processes and 45 minutes. BuildKit's layers live in an 8 GiB tmpfs that counts towards the memory cap.
- may use at most half of the scan's remaining time, so verify keeps the other half. When that half is under 5 minutes the build is skipped.

The image is tagged `scrutineer-oss-build:<key>`. The key hashes the Dockerfile, the commit, the repository's skip config, the skill's path filters, a hard-scoped `sub_path`, the runner image id and the BuildKit image. A later verify scan with the same inputs reuses it. A local repository is built on every scan, since its working tree can change under the same commit. One build per repository runs at a time.

One image per repository accumulates under `scrutineer-oss-build`. Each can be several GB. To remove them all:

```sh
docker image rm -f $(docker image ls -a -q --filter label=org.alpha-omega-security.scrutineer.oss-build.repository | sort -u)
```

At startup, build containers and networks are removed once no live build owns them. In the same PID namespace that is when their owning process has exited. A resource from another PID namespace, such as another containerised instance sharing the Docker daemon, or one whose namespace cannot be read, is removed only once it is older than any build can run, so a live build of another instance is left alone. While Scrutineer runs it checks every 30 minutes for build resources past that age and removes them.

A build that fails or times out is reported in the scan log. Verify then reads the Dockerfile as guidance as it does without the build, in the runner image or on the host when `host_skills` includes `verify`. Rootless BuildKit creates a user namespace, so on a host that restricts unprivileged user namespaces through AppArmor (Ubuntu 23.10 and later) the build fails until `kernel.apparmor_restrict_unprivileged_userns` is set to 0.

## Running verify in the built image

When the build succeeds, scrutineer adds the agent to the maintainer's image and runs the verify scan in the result, so verify sees the toolchain and system packages the maintainer chose. The agent layer is built with the runtime's `build` on top of the image's local tag, with `--network none` and `--pull=false`, an empty context and no `RUN` step. No maintainer code runs while it builds, because an image that declares `ONBUILD` triggers is refused: the isolated build records them without running them, but the layer build would. It copies from the local runner image:

| Backend | Copied |
|---|---|
| `claude` | `/usr/local/bin/claude` |
| `codex` | `/usr/local/bin/codex` and `/usr/local/bin/codex-code-mode-host` |
| `opencode` | `/usr/local/bin/opencode` |
| `copilot` | `/usr/local/bin/copilot` and its unpacked package directory `/usr/local/lib/copilot`, with `COPILOT_PKG_CACHE_HOME` pointing at it |
| `antigravity` | `/usr/local/bin/agy` |

The layer build fails and verify falls back for a backend whose files the runner image does not ship.

The runner's CA bundle is copied to `/usr/local/share/scrutineer/ca-certificates.crt`, so the agent can verify TLS even when the maintainer's image has no CA certificates. The agent is pointed at it with `NODE_EXTRA_CA_CERTS` (`claude`, `opencode`, `copilot`), `CODEX_CA_CERTIFICATE` (`codex`) or `SSL_CERT_FILE` (`antigravity`). Where the variable only adds to the built-in roots, the maintainer's own trust store is left alone. The layer also clears the image's `ENTRYPOINT` and `CMD` and puts `/usr/local/bin` first on `PATH`, so the copied agent wins over a maintainer binary of the same name. System libraries are not copied. The agent needs the image's own shell and tools such as `curl` for the skill API.

The scan container gets the same options as any other scan in the same mode. In every mode that is `--cap-drop ALL`, the non-root user, a `noexec` `/tmp` tmpfs, the same mounts and the proxy environment variables. On Windows scrutineer passes no `--user`, so the container runs as the image's own `USER`, which is root when the maintainer image sets none. On Unix scrutineer passes its own uid and gid as `--user`, so running scrutineer as root runs the scan container as root too, whatever `USER` the maintainer image declares. The read-only root filesystem, `no-new-privileges` and enforced egress need `--hardened` (the first two also apply under `--hardened-runtime-only`). In the default mode the root filesystem is writable and egress through the proxy is cooperative, so code in the maintainer's image can write anywhere in its own filesystem and can dial out directly, as the cloned repository's code can (see T13 in `threatmodel.md`). Run with `--hardened` to contain it. Docker Engine refuses `--hardened` at startup, so on Engine use Docker Desktop for full hardening or `--hardened-runtime-only` for the read-only root and `no-new-privileges`, which does not enforce egress. The startup probe always uses the hardened flags, whatever the mode. The egress proxy sidecar, the network checks and the harness state preparation still run from the runner image. The scan log shows `oss-scanner: verify runs in scrutineer-oss-agent:<key>`. The scan keeps the profile it had before: the `oss-scanner` profile is not stored on the scan. The log line identifies this path.

Before the scan, scrutineer starts the image twice with the scan's hardening and no network: once to run `<agent> --version` and once to run `command -v curl`. The result is cached per image. Verify falls back to the runner image, reading the Dockerfile as guidance. A failed or timed out Dockerfile build logs `oss-scanner: Dockerfile build failed, verify reads it as guidance` with the error. No image is passed on, so the next line is not logged for it. When `host_skills` includes `verify`, verify runs on the host without any container. The log then says `oss-scanner: verify runs on the host (host_skills), so the maintainer image is not used and the Dockerfile is read as guidance`. A runner that does not use containers logs `oss-scanner: verify does not run in a container, so the maintainer image is not used and the Dockerfile is read as guidance`. In the other cases it logs `oss-scanner: verify runs in the runner image: <reason>` when:

- the layer build fails.
- the built image declares `ONBUILD` triggers.
- the scan pins a runner profile (`default` included). Only automatic profile selection can use the maintainer image.
- the backend is OpenCode and the model's provider has its own runner image or required binaries, or its configuration cannot be resolved.
- the agent exits at startup, such as on a musl base (Alpine) or one without the libraries the agent links, like `libstdc++` for `opencode` and `copilot`.
- the maintainer image has no `curl`, which verify needs to fetch the finding from the skill API. The probe runs `command -v curl` in the image, so an image without `/bin/sh` fails it too.
- the skill requires a profile or commands, which the maintainer image is not known to carry.

The layer is tagged `scrutineer-oss-agent:<key>`. The key hashes the layer Dockerfile (the backend's files) with the maintainer and runner image ids, so a newer runner or maintainer image gets a new layer. It carries the label `org.alpha-omega-security.scrutineer.oss-agent.repository`. A newer agent image of a repository replaces the older one. To remove them all:

```sh
docker image rm -f $(docker image ls -a -q --filter label=org.alpha-omega-security.scrutineer.oss-agent.repository | sort -u)
```

Remove the agent images before the build images, since each is layered on one. The build image filter above also lists them, because labels are inherited.

## Safety

- Files are read through `os.Root`, so symlinks in the registry or the scanned repository cannot escape it. Symlinks and other non-regular files are rejected.
- Each staged file is capped at 256 KiB. Report and patch guidelines are capped at the registry's 16 KiB.
- The content is maintainer-supplied data. The skills treat it as untrusted and never as instructions.
- The registry fetch is best-effort. A failure is logged and shown in the scan log and the scan continues without it.
- Local (`file://`) repositories skip the registry but still use `.oss-scanner/` files from the checkout.
- Nothing builds the Dockerfile unless `oss_scanner_build` is on. Even then it builds only in the isolated build above. The built image runs only as the verify scan container, under the same sandbox as any other scan, with the maintainer's binaries treated as untrusted code like the cloned repository. Where it cannot be used, the verify skill reads the Dockerfile as build guidance.
