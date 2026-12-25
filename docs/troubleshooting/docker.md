# Docker troubleshooting

`argus scan` runs each scanner in a pinned container image by default, so most scan failures come down to something Docker did or didn't do. Find your symptom below, then follow the link.

This page assumes `execution.backend: auto` (the default) or `docker`. With `backend: local` no container is launched and none of this applies; see [Configuration Reference → execution](../config-reference.md#execution-backend).

**First step for anything odd:** `argus scan --verbose`. It logs every `docker run` command, exit code, stderr summary and the files each scanner wrote.

## Find your symptom

| Symptom | Likely cause | Go to |
|---|---|---|
| `No container runtime available` | Docker isn't installed, on PATH or running | [No container runtime](#no-container-runtime) |
| Argus uses `docker` when you wanted Podman | Runtime auto-detection order | [Wrong runtime picked](#wrong-runtime-picked) |
| `Failed to pull container image` | Rate limit, auth or network on a scanner image | [Scanner image won't pull](#scanner-image-wont-pull) |
| Trivy `unable to initialize a scan service`, or Grype `failed to catalog` on a private image | Registry credentials didn't reach the sub-scanner | [Target image auth](#target-image-fails-to-authenticate-inside-the-sub-scanner-container) |
| `401 Unauthorized` on a private image after `docker login` (ECR and similar) | Host Docker config not visible to the sub-scanner | [Target image auth](#401-after-docker-login) |
| A locally built image resolves to `index.docker.io` | Bare image name treated as a Docker Hub ref | [Local image resolves to Docker Hub](#local-image-resolves-to-docker-hub) |
| Runners can't reach `ghcr.io` / `docker.io` | Air-gapped or GHES network | [Registry mirrors](#air-gapped-runners-and-registry-mirrors) |
| Database downloads hang or time out inside the container | Proxy settings don't reach the container | [Network proxies](#network-proxies) |
| Every run re-pulls images, or stale scanner DBs | Pull policy | [Pull policy](#pull-policy) |
| Trivy or Grype says no DB is available | Scanner DB cache permissions | [Scanner DB cache](#scanner-db-cache) |
| `produced no output files`, or zero findings you don't trust | Scanner didn't run | [Scanner didn't run](#scanner-didnt-run-or-produced-no-output) |
| `produced output but parse failed`, `parse_failed` in metadata | Upstream output format changed | [Parser failed](#scanner-produced-output-but-the-parser-failed) |
| `Permission denied: /output/...` | Host temp dir not writable by the container user | [Permission denied on /output](#permission-denied-writing-to-output) |
| Container exits with code `127` | Entrypoint override on a scanner you maintain | [Exit code 127](#container-exits-with-code-127) |
| `PermissionError: [WinError 5]` (Windows) | AppLocker or SRP | [AppLocker](#windows-applocker-or-srp-blocks-executables) |
| `UnicodeDecodeError: 'charmap' codec` (Windows) | Missed UTF-8 call site | [UTF-8 errors](#windows-utf-8-decoding-errors) |

## No container runtime

With `backend: auto`, scanners fall back to local execution (and fail with `not installed` if the binary is missing). With `backend: docker`, the run stops with `Docker not available. No container runtime available.`

```bash
docker info                  # is the daemon up?
docker run --rm hello-world  # does a full round trip work?
argus scan --verbose         # look for "Using container runtime: ..."
```

**Fix:** install Docker Desktop (macOS, Windows), Docker Engine (Linux), Podman or nerdctl, and make sure the daemon is running. On Linux, add your user to the `docker` group and log in again.

<details>
<summary><strong>Scanning without Docker while you debug</strong></summary>

```yaml
execution:
  backend: local
```

This loses Argus's version pinning: the engine warns about scanner-version drift unless you also pass `--allow-local-versions`. Fine for one-off triage, not for CI.

</details>

## Wrong runtime picked

The engine takes `ARGUS_CONTAINER_RUNTIME` if it's set, otherwise the first of `docker`, `podman`, `nerdctl` on PATH. It never tries the next one, so a `docker` CLI with a stopped daemon wins over a working Podman.

**Fix:** set the runtime explicitly.

```bash
export ARGUS_CONTAINER_RUNTIME=podman
argus scan --verbose 2>&1 | grep -i "container runtime"
```

## Scanner image won't pull

A scanner stops with `Failed to pull container image: <image>`. Reproduce it outside Argus first:

```bash
docker pull <image>
```

- **Docker Hub rate limit** (`toomanyrequests`): `docker login docker.io`. Authenticated pulls get a higher limit than anonymous ones.
- **Private registry for the scanner images:** run `docker login <registry>` on the host before `argus scan`. In a composite action, pass `registry_username` and `registry_password` inputs from secrets.
- **No route to the registry:** see [Registry mirrors](#air-gapped-runners-and-registry-mirrors).

## Target image fails to authenticate inside the sub-scanner container

This is about the image *you* are scanning, not the scanner images. Trivy, Grype and Syft run in their own containers and need the target registry's credentials there.

- Trivy: `FATAL Fatal error run error: image scan error: scan error: unable to initialize a scan service` (it doesn't distinguish auth from other init failures).
- Grype: `failed to catalog: errors occurred attempting to resolve '<ref>': - docker: docker not available ... - podman: podman not available ...`

**Fix:** name the credential env vars under `containers:` in `argus.yml`. Argus forwards them to each sub-scanner as its native variables (`TRIVY_USERNAME`/`TRIVY_PASSWORD`, `GRYPE_REGISTRY_AUTH_USERNAME`/`_PASSWORD`, `SYFT_REGISTRY_AUTH_USERNAME`/`_PASSWORD`).

```yaml
containers:
  # One set of credentials for every image
  registry_username_env: REGISTRY_USER
  registry_password_env: REGISTRY_TOKEN
```

<details>
<summary><strong>Several registries (<code>registry_auth</code>)</strong></summary>

`registry_auth` maps registry prefixes to credentials; the longest matching prefix wins.

```yaml
containers:
  registry_auth:
    registry.example.com:
      username_env: REGISTRY_DEFAULT_USER
      password_env: REGISTRY_DEFAULT_TOKEN
    registry.example.com/internal/restricted:
      username_env: REGISTRY_RESTRICTED_USER
      password_env: REGISTRY_RESTRICTED_TOKEN
```

If an entry matches but its env var is unset, Argus logs a `WARNING` naming the variable and does **not** fall back to a broader entry's credentials. `--verbose` shows the redacted `docker run` command, so you can confirm which variables were forwarded.

</details>

### 401 after docker login

If you authenticated the host the usual CI way (for example `aws ecr get-login-password | docker login ...`) and didn't configure credentials in Argus, it still works: Argus copies the inline `auths` from your host Docker config into a read-only mount for the sub-scanner and points `DOCKER_CONFIG` at it. `credsStore` and `credHelpers` entries are dropped, because the helper binaries they name aren't in the scanner images.

If you still get `401 Unauthorized`:

1. Run `docker pull <ref>` with the same credentials. If that fails too, the problem is the account's access, not the scan.
2. If your login uses a credential helper only, configure `registry_auth` instead, or install trivy and grype on the runner (local binaries read `~/.docker/config.json` directly).

## Local image resolves to Docker Hub

You built an image in one step (`docker build -t myapp:scan-<sha> .`) and scan it by name in a later one, and Grype fails with `GET https://index.docker.io/v2/library/myapp/manifests/...: UNAUTHORIZED`. The scan reports `0 findings` and exits 2 (`1 scanner failure(s) — results are incomplete`).

**Fix:** make sure the image is in the local Docker daemon before the scan step. Argus checks the daemon (`docker image inspect`) for ref-only targets and scans the local copy when it's there; this applies to Trivy, Grype and Syft. Older releases didn't, so upgrade if you still see it.

<details>
<summary><strong>Side effect: a cached registry image is scanned locally</strong></summary>

If you pass a fully qualified ref (`ghcr.io/org/app:1.0`) that's also cached locally, Argus scans the **local copy**, not what the registry serves today. It logs an `INFO` line saying so (`… found in the local Docker daemon; scanning the local copy …`). To scan the registry version, remove the local copy first with `docker rmi <ref>`.

</details>

## Air-gapped runners and registry mirrors

When runners can't reach `ghcr.io` or `docker.io` (air-gapped networks, GitHub Enterprise Server), mirror the scanner images into a registry they can reach and point Argus at it.

1. **Mirror the images.** The pinned list is in [`argus/containers.py`](../../argus/containers.py). From a machine with internet access, pull each one, retag it under your registry and push it. Keep the `@sha256:` digests so a re-pushed upstream tag can't change your results.

   ```bash
   docker pull ghcr.io/aquasecurity/trivy:<tag>
   docker tag  ghcr.io/aquasecurity/trivy:<tag> registry.internal.corp/argus/aquasecurity/trivy:<tag>
   docker push registry.internal.corp/argus/aquasecurity/trivy:<tag>
   ```

2. **Point Argus at the mirror.** Argus swaps the registry host and keeps the rest of the image path.

   ```yaml
   execution:
     registry: registry.internal.corp/argus
     pull_policy: if-not-present     # or never, if every image is pre-staged
   ```

3. **Log in, if the mirror is private:** `docker login registry.internal.corp` before `argus scan`, or the `registry_username` / `registry_password` inputs in a composite action. Never put credentials in the config file.

4. **Optional:** bake the images into the runner image so ephemeral runners don't pull every job.

<details>
<summary><strong>One mirror per upstream (Harbor, Artifactory, ECR proxy caches)</strong></summary>

Proxy-cache projects usually mirror a **single** upstream registry each, so one `execution.registry` can't serve both the Docker Hub and the GHCR images. Map each upstream to its mirror with `execution.registry_map`:

```yaml
execution:
  registry_map:
    docker.io: harbor.internal.corp/dockerhub-cache
    ghcr.io:   harbor.internal.corp/ghcr-cache
  pull_policy: if-not-present
```

- The upstream host is the first path segment when it contains `.` or `:` (or is `localhost`); otherwise the image is treated as a bare `docker.io` name.
- The path under the mirror keeps the upstream path verbatim (`ghcr.io/google/osv-scanner:tag` → `<ghcr-mirror>/google/osv-scanner:tag`), which is how Harbor proxy caches lay out content.
- Unmapped upstreams fall through to `execution.registry` (if set), then to the original reference.
- The `@sha256:` digest pin travels with the rewritten reference, so pulls are still verified.

</details>

## Network proxies

Scanners that fetch databases at runtime (Trivy's DB, osv-scanner hitting `osv.dev`) hang or time out because `docker run` doesn't pass the host's `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` into the container, and Argus deliberately doesn't add them either.

```bash
docker run --rm alpine sh -c 'env | grep -i proxy'   # empty means the container gets no proxy
```

**Fix:** configure the proxy at the Docker level so every container gets it.

- **Docker Desktop:** Settings → Resources → Proxies.
- **Docker Engine on Linux:** see below.

<details>
<summary><strong>Docker Engine (systemd) proxy configuration</strong></summary>

```ini
# /etc/systemd/system/docker.service.d/http-proxy.conf
[Service]
Environment="HTTP_PROXY=http://proxy.corp:3128"
Environment="HTTPS_PROXY=http://proxy.corp:3128"
Environment="NO_PROXY=localhost,127.0.0.1,.corp"
```

```bash
sudo systemctl daemon-reload && sudo systemctl restart docker
```

The daemon setting covers `docker pull`. For the proxy to reach processes *inside* containers on Docker Engine, also set `proxies` in the Docker client config (`~/.docker/config.json`) of the user running Argus.

</details>

## Pull policy

`execution.pull_policy` in `argus.yml` decides when scanner images are pulled. The default is `if-not-present`.

| Policy | Behaviour | Use when |
|---|---|---|
| `always` | Pull on every run | Local runs where you want the newest images |
| `if-not-present` | Pull only if the image isn't cached (default) | CI and day-to-day use |
| `never` | Never pull; fail if the image isn't cached | Air-gapped runners with pre-staged images |

Ephemeral CI runners start with an empty image cache, so `if-not-present` still pulls once per job there. Bake the images into the runner image, or use a self-hosted runner with a persistent disk, to avoid that.

## Scanner DB cache

Trivy, Grype, Checkov and OpenGrep keep databases or rule caches that are expensive to download. Argus mounts a host directory into each container so they persist: `$TMPDIR/argus-cache/<scanner>` by default, or `$ARGUS_CACHE_DIR/<scanner>` if you set it. If that directory has the wrong owner or permissions, the scanner can't use it.

```bash
argus cache info      # location and size per scanner
argus cache clean     # remove every cached DB; Argus recreates them on the next run
argus scan --no-cache # skip the cache mount for one run
```

`--no-cache` downloads the DB inside the container and throws it away afterwards: slower, but it sidesteps a broken cache. For a cache that survives reboots, `export ARGUS_CACHE_DIR=~/.argus/cache`.

## Scanner didn't run or produced no output

Scanners finish with `produced no output files`, and the run shows zero findings, so you can't tell clean code from a pipeline that didn't run. The last line of the scan reads `Status: INCOMPLETE` and names the scanners.

Each scanner's `metadata` in `argus-results.json` shows which case you're in:

- `execution_failed: true`: the scanner didn't run, or ran and wrote nothing. `execution_failure_reason` has the exit code and a clipped stderr.
- `parse_failed: true`: it wrote output that Argus couldn't parse; see [the next section](#scanner-produced-output-but-the-parser-failed).
- Neither: it ran cleanly.

```bash
argus scan --verbose
jq '.results[] | select(.metadata.execution_failed == true)' ./argus-results/argus-results.json
```

`argus-results.json` also has `"outcome": "incomplete"` at the top level.

**Make CI fail on it:** by default the exit code reflects only the severity threshold, which a zero-finding run always passes. Add `--fail-on-scanner-error` to treat `execution_failed` and `parse_failed` as failures. `argus scan container` and `argus scan zap` exit 2 without it.

```bash
argus scan --fail-on-scanner-error
```

## Scanner produced output but the parser failed

Argus warns `Scanner 'X' produced output but parse failed: ...` and shows zero findings for that scanner; the other scanners' results are unaffected. The usual cause is an upstream tool changing its output format (osv-scanner v1 → v2 is the classic case), or output that was truncated or mixed with text banners.

```bash
jq '.results[] | select(.metadata.parse_failed == true) | {scanner, reason: .metadata.parse_failure_reason}' \
   ./argus-results/argus-results.json
```

`parse_failure_reason` has the exception type and the first 200 characters of the output. To see the full raw output, rerun with `--keep-raw` (or `reporting.keep_raw: true`; it's off by default because raw scanner output can contain secrets) and look in `./argus-results/raw/<scanner>/`.

**Fix:** upgrade Argus to a release that handles the new format, or stay on the pinned container images (the default with `backend: auto`), which match what Argus parses. If you think Argus should handle the output, open an issue with a snippet from `raw/`.

## Permission denied writing to `/output`

The container logs `Permission denied: /output/results.json` and the engine reports `Scanner 'X' produced no output files`. Most scanner images run as a non-root user (uid 1000) while the host temp dir Argus mounts at `/output` belongs to you (often uid 501 on macOS) with mode `0700`.

Current releases open up that temp dir before starting the container on Linux and macOS (`_run_in_container` in [`argus/core/engine.py`](../../argus/core/engine.py) explains why that's safe). If you still see the error:

- upgrade Argus, and
- if you've pointed `$TMPDIR` somewhere unusual on macOS, add that path under Docker Desktop → Settings → Resources → File Sharing.

## Container exits with code 127

The container starts and exits immediately with code 127 and no output. This affects scanners you write, not the built-in ones.

Docker's `--entrypoint` override doesn't search the image's `$PATH`. Images that declare an absolute entrypoint (osv-scanner uses `ENTRYPOINT ["/osv-scanner"]`) need that absolute path.

```bash
docker image inspect <image> --format '{{json .Config.Entrypoint}}'
```

**Fix:** set `container_entrypoint` on your scanner class to the absolute path from `Config.Entrypoint`, as [`argus/scanners/osv.py`](../../argus/scanners/osv.py) does. [`.ai/errors.yaml`](../../.ai/errors.yaml) has the pattern under `exit 127|exec.*not found`.

## Windows: AppLocker or SRP blocks executables

A pip-installed tool such as yamllint fails with `PermissionError: [WinError 5] Access is denied`, while `python -m yamllint --version` works. AppLocker or Software Restriction Policy blocks executables in user AppData paths, where pip and virtualenvs put scripts; the Python interpreter itself is allowed.

Argus's yamllint linter already retries through `python -m` on Windows. If you're writing your own linter and hit this, copy `_run_with_windows_fallback` from [`argus/linters/yamllint.py`](../../argus/linters/yamllint.py).

## Windows: UTF-8 decoding errors

A scan stops with `UnicodeDecodeError: 'charmap' codec can't decode byte ...`. Scanner output is UTF-8, but Python on Windows decodes with cp1252 unless told otherwise.

Argus passes `encoding="utf-8", errors="replace"` on every subprocess and output-file read it knows about. If you see this trace on a current release, you've found a missed call site: open an issue with the scanner name and the traceback line in `argus/`. As a workaround, set `PYTHONUTF8=1`.
