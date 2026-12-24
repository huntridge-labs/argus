<div align=center>

# Configuration Reference

Every key in `argus.yml`, the Argus configuration file.

</div>

## At a glance

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/huntridge-labs/argus/1.17.2/argus-config.schema.json
version: "1.0"

scanners:              # which scanners run, and their settings
  gitleaks:
  bandit:
    path: src
reporting:             # output formats, failure threshold, output directory
  formats: [terminal, sarif]
  severity_threshold: high
execution:             # containers or local tools, registry mirrors, pulls
  backend: auto
containers:            # images for `argus scan container`
  images:
    - image: nginx:1.25
view:                  # how `argus view` links CVEs and opens files
  cve_source: github
```

| Block | What it controls | Most-used keys |
|---|---|---|
| [`scanners`](#scanners) | Which scanners run and how each is tuned | `enabled`, `path`, `severity_threshold`, `config_file`, `skip_check` |
| [`reporting`](#reporting) | Report formats, the failure threshold, where results go | `formats`, `severity_threshold`, `output_dir` |
| [`execution`](#execution) | Containers vs local tools, image registry and pulls | `backend`, `pull_policy`, `registry`, `registry_map` |
| [`containers`](#containers) | Images for `argus scan container` and their credentials | `images`, `discover`, `scanners`, `registry_auth` |
| [`view`](#view) | How `argus view` links CVEs and opens files | `cve_source`, `open_location`, `editor` |
| [`dast`](#dast) | Nothing; accepted for older configs | |
| [`version`](#version) | Config schema version | `"1.0"` |

**Finding the file.** Argus looks in the current directory for `argus.yml`, `argus.yaml`, `.argus.yml`, then `.argus.yaml`, or takes `--config path/to/argus.yml`. With no file, it uses the defaults.

**Editor support.** The `yaml-language-server` line at the top gives autocompletion and inline validation from the [JSON Schema](../argus-config.schema.json).

**Validation.** `argus validate` checks the file, and every scan checks it before starting. Errors (wrong types, invalid values) stop the run; unknown keys are warnings. See [Validation](#validation). The key tables on this page are generated from the same declarations, so they list exactly the keys `argus validate` accepts.

---

## `scanners`

A mapping of scanner names to settings. The scanner names and what each does are in the [Scanner Reference](scanners.md#scanners-at-a-glance). A scanner listed with no settings (`gitleaks:`) runs with its defaults.

### Common properties

Every scanner accepts these:

<!-- BEGIN GENERATED: config table scanners-common (python -m scripts.ci.check_config_docs --fix) -->
| Property | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Set `false` to skip the scanner. |
| `path` | string | `"."` | Path to scan, relative to the repository root. `argus scan --path` overrides it for every scanner. Finding locations are always relative to the repository root (e.g. `infra/main.tf:4`). |
| `severity_threshold` | [severity](#severity-levels) |  | Replaces `reporting.severity_threshold` for this scanner's findings; `none` means this scanner never fails the run. Unset uses the global threshold. See [Failure Control](failure-control.md). |
| `config_file` | string |  | The tool's own config file, relative to the repo root. Passed with the tool's config flag, so it works in Docker too. When unset, Argus looks for the tool's usual file at the scan root (see below). |
| `exclude` | string |  | Comma-separated patterns for paths to skip. A pattern with no slash (`build`, `*.min.js`) matches a whole file or folder name at any depth, so `build` skips `build/` and `src/build/` but not `builder.py`; write `*build*` to match part of a name. A pattern with a slash (`src/vendor`, `**/tests/**`) matches whole folders in a row at any depth, and a leading `/` anchors it to the repository root. Everything under a matched folder is skipped, and `!pattern` brings a path back. Counts of what was skipped, by pattern, are in `metadata.excluded` of `argus-results.json`. |
| `skip_check` | string \| list[string] |  | Rule IDs to drop. Passed to the tool when it has a skip flag (`checkov --skip-check`, `bandit --skip`); filtered after the scan otherwise. `trivy-iac` accepts both `AWS-0017` and `AVD-AWS-0017`. |
<!-- END GENERATED: config table scanners-common -->

<details>
<summary><strong>Config files found automatically when <code>config_file</code> is unset</strong></summary>

| Scanner | Files looked for at the scan root |
|---|---|
| `bandit` | `pyproject.toml` (with `[tool.bandit]`), `.bandit`, `bandit.yaml` |
| `trivy`, `trivy-iac` | `trivy.yaml` |
| `checkov` | `.checkov.yaml` |
| `osv` | `osv-scanner.toml` |
| `opengrep` | `semgrep.yml`, `.semgrep.yml` |
| `grype` | `.grype.yaml` |
| `lint-yaml` | `.yamllint` |

</details>

```yaml
scanners:
  bandit:
    path: "src"
    severity_threshold: high
    config_file: "pyproject.toml"
    exclude: "tests,docs"
    skip_check: "B311,B404"
```

### Scanner-specific properties

Keys a scanner doesn't read get a validation warning and are passed through as extra config. Each scanner's own keys:

<!-- BEGIN GENERATED: config table scanners-specific (python -m scripts.ci.check_config_docs --fix) -->
<details>
<summary><strong><code>bandit</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `check` | string \| list[string] |  | Run only these bandit test IDs. |

</details>

<details>
<summary><strong><code>checkov</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `framework` | string |  | Framework filter (e.g. `terraform`, `kubernetes`). |
| `check` | string \| list[string] |  | Run only these check IDs. |

</details>

<details>
<summary><strong><code>container</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `image_ref` | string |  | Image to scan (e.g. `myapp:latest`). For several images, use the [`containers`](#containers) block. |
| `scanners` | string \| list[string] |  | Comma-separated sub-scanners: `trivy`, `grype`, `syft`, `exposure`, `services`. See [Sub-scanner selection](#sub-scanner-selection). |
| `expose_ignore_ports` | list[string] |  | Ports to suppress entirely (ports the team has accepted). |
| `services_ignore` | list[string] |  | Services to suppress entirely (e.g. `cron`, `rsyslog`). Case-insensitive. |
| `expose_warn_ports` | list[string] |  | Replaces the built-in port watchlist for the `exposure` sub-scanner. `[]` demotes every declared port to INFO. Entries are `"PORT/PROTO"`; a bare `"PORT"` means tcp. |
| `services_warn` | list[string] |  | Replaces the built-in service watchlist for the `services` sub-scanner. `[]` demotes every service to INFO. Case-insensitive. |
| `vex` | string \| list[string] |  | OpenVEX document(s); `not_affected` / `fixed` findings are filtered at the source (`--vex`). Missing files are logged and skipped. |
| `platform` | string |  | Image platform to scan, as os/arch[/variant]. |
| `registry_username`, `registry_username_env` | string |  | Registry login for the image. Prefer `registry_username_env`, the **name** of an environment variable; see [Credential fields](#credential-fields). |
| `registry_password`, `registry_password_env` | string |  | Registry password or token. Prefer `registry_password_env`, the **name** of an environment variable; see [Credential fields](#credential-fields). |

</details>

<details>
<summary><strong><code>grype</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `vex` | string \| list[string] |  | OpenVEX document(s) — path or list — to drop not_affected / fixed findings via grype --vex. |

</details>

<details>
<summary><strong><code>guarddog</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `rules` | list[string] |  | Run only these GuardDog rules. |
| `exclude_rules` | list[string] |  | GuardDog rule names to skip. |

</details>

<details>
<summary><strong><code>lint-dockerfile</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `ignore_rules` | list[string] |  | hadolint rule IDs to ignore. |

</details>

<details>
<summary><strong><code>lint-python</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `max_line_length` | integer |  | Max line length. |
| `ignore` | string \| list[string] |  | flake8 codes to ignore. |

</details>

<details>
<summary><strong><code>lint-shell</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `shell` | string |  | Shell dialect. |
| `severity` | string |  | One of `error`, `warning`, `info`, `style`. Minimum severity. |
| `exclude_codes` | list[string] |  | ShellCheck codes to ignore. |

</details>

<details>
<summary><strong><code>lint-terraform</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `run_tflint` | boolean | `true` | Run tflint. |
| `tflint_config` | string |  | tflint config. |

</details>

<details>
<summary><strong><code>mumps</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `extensions` | list[string] | `[".m"]` | Extensions treated as MUMPS source. |
| `profile` | string |  | One of the built-in rule profiles. |
| `rules` | mapping |  | Keyed by rule ID (for example M202): enabled, severity and rule-specific keys. |
| `interprocedural` | mapping |  | Interprocedural analysis. |
| `taint_sources` | mapping |  | Taint sources. |
| `sanitizers` | list[string] |  | Sanitizers. |
| `known_external_vars` | list[string] |  | Known external variables. |
| `flag_generic_indirection` | boolean | `false` | Flag generic indirection. |
| `scratch_globals` | list[string] | `["^TMP", "^UTILITY"]` | Scratch globals. |
| `max_line_length` | integer | `245` | Max line length. |
| `extra_args` | list[string] |  | Passed to the nested scan on the container backend. |

</details>

<details>
<summary><strong><code>opengrep</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `config` | string |  | Semgrep-compatible rules (path or registry). |

</details>

<details>
<summary><strong><code>osv</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `lockfile` | string |  | Scan a specific lockfile. |
| `recursive` | boolean |  | Recurse into subdirectories for lockfiles. |

</details>

<details>
<summary><strong><code>promptfoo</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `openai_api_key`, `openai_api_key_env` | string |  | OpenAI API key. Prefer `openai_api_key_env`, the **name** of an environment variable; see [Credential fields](#credential-fields). |
| `anthropic_api_key`, `anthropic_api_key_env` | string |  | Anthropic API key. Prefer `anthropic_api_key_env`, the **name** of an environment variable; see [Credential fields](#credential-fields). |
| `api_keys` | mapping |  | Map of provider environment variable to the host variable that holds it. |
| `cmd_options` | list[string] |  | Passed verbatim to promptfoo. |

</details>

<details>
<summary><strong><code>supply-chain</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `zizmor_config` | string |  | zizmor config file with rule suppressions. |
| `run_actionlint` | boolean | `true` | Also run actionlint. Local backend only. |
| `persona` | string |  | zizmor audit persona. |
| `github_token`, `github_token_env` | string |  | Token for zizmor's online audits. Local backend only; defaults to `$GITHUB_TOKEN`. Prefer `github_token_env`, the **name** of an environment variable; see [Credential fields](#credential-fields). |

</details>

<details>
<summary><strong><code>trivy</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `vex` | string \| list[string] |  | OpenVEX document(s) — path or list — to drop not_affected / fixed findings via trivy --vex. |
| `ignore_file` | string |  | Trivy ignore file (`--ignorefile`). Defaults to `.trivyignore`, `.trivyignore.yaml` or `.trivyignore.yml` at the scan root. |

</details>

<details>
<summary><strong><code>trivy-iac</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `ignore_file` | string |  | Trivy ignore file (`--ignorefile`). Defaults to `.trivyignore`, `.trivyignore.yaml` or `.trivyignore.yml` at the scan root. |

</details>

<details>
<summary><strong><code>zap</code></strong></summary>

| Property | Type | Default | Description |
|---|---|---|---|
| `target_url` | string |  | URL of the running app to scan. |
| `scan_type` | string | `"baseline"` | One of `baseline`, `full`, `api`. Set to `api` automatically when `api_spec` is given. |
| `api_spec` | string |  | OpenAPI / Swagger spec URL or path; switches to `zap-api-scan.py`. |
| `rules_file` | string |  | ZAP `.tsv` ignore-rules file, mounted at `/zap/wrk/rules.tsv`. |
| `max_duration_minutes` | integer |  | Hard cap on scan time (`-T <minutes>`). |
| `cmd_options` | list[string] |  | Extra ZAP CLI flags, appended after the built-in ones. |
| `spider` | boolean | `false` | Crawl the target first. Local backend only. |
| `auth` | mapping |  | Web-app login. See [Web-app authentication](#web-app-authentication-zap). |
| `registry_username`, `registry_username_env` | string |  | Passed to the ZAP container as `ZAP_REGISTRY_USERNAME`. Nothing in the scan uses it yet. Prefer `registry_username_env`, the **name** of an environment variable; see [Credential fields](#credential-fields). |
| `registry_password`, `registry_password_env` | string |  | Passed to the ZAP container as `ZAP_REGISTRY_PASSWORD`. Nothing in the scan uses it yet. Prefer `registry_password_env`, the **name** of an environment variable; see [Credential fields](#credential-fields). |
| `healthcheck_url` | string |  | Accepted but has no effect. |
| `app_image_ref` | string |  | Accepted but has no effect. |
| `app_ports` | string |  | Accepted but has no effect. |

</details>
<!-- END GENERATED: config table scanners-specific -->

What the `container` watchlists contain, with example output: [Scanner Reference → Exposed ports](scanners.md#exposed-ports) and [Services](scanners.md#services). ZAP usage, including the GitHub Action: [ZAP scanner](scanners/zap.md).

### Credential fields

Every credential field has two YAML forms. Use the `_env` form: `argus.yml` holds only the **name** of an environment variable, and Argus reads its value at scan time.

```yaml
registry_password_env: REGISTRY_TOKEN   # preferred: no secret in the repo
registry_password: "literal-value"      # accepted, but argus validate warns on known secret prefixes
```

The `_env` form wins when both are set. For one credential per run, you can also pipe it on stdin, which overrides both:

```bash
echo "$REGISTRY_TOKEN" | argus scan --registry-password-stdin --config argus.yml
```

<details>
<summary><strong>Stdin flags and validation rules</strong></summary>

| Flag | Slot it fills |
|---|---|
| `--registry-password-stdin` | Registry password for any scanner that needs registry auth (`container`, `zap` with `app_image_ref`). |
| `--zap-auth-password-stdin` | ZAP web-app login password (`scanners.zap.auth.password`). |

Like `docker login --password-stdin`, the value is read once and held in a process-local slot. It never enters the per-scanner config, so it can't leak into `argus-audit.json` or `argus.log`. Only one stdin flag per run (stdin is one stream); use `_env` for the rest. Argus errors out if stdin is a TTY or if two stdin flags are set.

- An `_env` value must be a valid shell variable name (`[A-Za-z_][A-Za-z0-9_]*`); anything else is a config error.
- A literal that matches a known vendor secret prefix (`gh*`, `AKIA`, `AIza`, `glpat-`, ...) is a warning suggesting `_env`.
- Setting both the literal and `_env` is a warning; `_env` wins.
- An `_env` name that isn't set in the environment skips that credential with a WARNING; the scan still runs.

</details>

### Web-app authentication (`zap`)

ZAP logs in using a ZAP context file you provide (login URL, form selectors, logged-in regex, session handling; the ZAP GUI can record one). Argus mounts it and exports `ZAP_AUTH_USERNAME` / `ZAP_AUTH_PASSWORD`, which the context file references as `{%username%}` / `{%password%}`.

```yaml
scanners:
  zap:
    target_url: "https://app.example.com"
    auth:
      context_file: ".zap/context.xml"  # mounted at /zap/wrk/context.xml
      username_env: ZAP_APP_USER
      password_env: ZAP_APP_PASSWORD
```

---

## `reporting`

<!-- BEGIN GENERATED: config table reporting (python -m scripts.ci.check_config_docs --fix) -->
| Property | Type | Default | Description |
|---|---|---|---|
| `formats` | list[string] | `["terminal"]` | Reports to write: any registered reporter, the same choices as `argus scan --format` in the [CLI Reference](cli-reference.md). |
| `severity_threshold` | [severity](#severity-levels) |  | Findings at or above this level make the exit code non-zero. Unset means never. A scanner's own `severity_threshold` replaces it for that scanner. |
| `output_dir` | string | `"./argus-results"` | Where report files go. |
| `keep_raw` | boolean | `false` | Keep each scanner's raw output under `<output_dir>/raw/<scanner>/`. Off by default because raw output from tools like `gitleaks` contains the matched secrets; `argus-results.json` is always written and redacted. `--keep-raw` / `--no-keep-raw` override it. |
| `attest` | boolean | `false` | Sign a scan attestation with cosign (keyless; needs cosign on PATH and ambient OIDC). See [Security → Signing the attestation](security.md#signing-the-attestation-cosign-opt-in). |
<!-- END GENERATED: config table reporting -->

```yaml
reporting:
  formats: [terminal, sarif, json]
  severity_threshold: high
  output_dir: "./argus-results"
```

### Output directory layout

<details>
<summary><strong>What Argus writes to <code>output_dir</code></strong></summary>

The aggregate files at the root never move between versions, so the viewers, CI SARIF upload and the GitHub / GitLab reporters keep working:

```
argus-results/
├── argus-results.json          # full aggregate (all scanners), canonical
├── argus-summary.md            # executive markdown
├── argus-results.sarif         # when sarif is requested
├── argus-results.openvex.json  # when openvex is requested
├── argus-audit.json · argus.log
```

Next to them, Argus writes one folder per audience:

```
├── security/        argus-results.json, argus-summary.md, argus-results.sarif
├── lint/            argus-results.json, argus-summary.md
└── supply-chain/    argus-results.json, argus-summary.md, argus-results.openvex.json
```

A finding's scope follows its scanner: linters go to `lint`; SCA, container and supply-chain scanners to `supply-chain`; everything else (SAST, secrets, IaC, DAST, malware) to `security`. A folder exists only if its scope has findings, and per-scope SARIF / OpenVEX only when those formats are requested. `--keep-raw` adds `raw/<scanner>/`.

</details>

---

## `execution`

<!-- BEGIN GENERATED: config table execution (python -m scripts.ci.check_config_docs --fix) -->
| Property | Type | Default | Description |
|---|---|---|---|
| `backend` | string | `"auto"` | One of `auto`, `local`, `docker`. See [Execution backend](#execution-backend). |
| `registry` | string |  | Pull every scanner image from this registry instead (e.g. `registry.internal.corp/argus`); the rest of the image path is kept. |
| `registry_map` | mapping |  | One mirror per upstream host (`docker.io`, `ghcr.io`, ...), for Harbor / Artifactory / ECR proxy caches. Wins over `registry`; unmapped hosts fall through to `registry`, then the original. See [Registry mirrors](troubleshooting/docker.md#air-gapped-runners-and-registry-mirrors). |
| `pull_policy` | string | `"if-not-present"` | One of `always`, `if-not-present`, `never`. See [Pull policy](troubleshooting/docker.md#pull-policy). |
| `prewarm_images` | boolean | `true` | Pull images in the background at startup so scanners don't wait on the registry. Turn off on metered connections. |
| `prewarm_workers` | integer | `4` | Parallel pulls for pre-warming. Lower it for strict registry rate limits. |
| `verify_image_signatures` | boolean | `true` | Verify the cosign signatures of the images Argus publishes when they're pulled. Set `false` only where Sigstore is unreachable; see [Security → Opting out](security.md#opting-out-air-gapped-environments). |
<!-- END GENERATED: config table execution -->

### Execution backend

| Mode | Behaviour |
|------|-----------|
| `auto` | Containers when the scanner has an image, local tools otherwise. Reproducible by default. |
| `local` | Locally installed tools only. Faster, but tool versions are yours to manage. |
| `docker` | Containers only. Fails if no container runtime is available or a scanner has no image. |

Container problems: [Docker troubleshooting](troubleshooting/docker.md).

---

## `view`

How `argus view` links CVEs and opens files.

<!-- BEGIN GENERATED: config table view (python -m scripts.ci.check_config_docs --fix) -->
| Property | Type | Default | Description |
|---|---|---|---|
| `cve_source` | string | `"nvd"` | One of `nvd`, `cve_org`, `github`, `mitre`. Where `argus view` links a CVE ID. |
| `open_location` | string | `"ask"` | One of `ask`, `local`, `remote`. Whether `argus view` opens a finding's file locally, on the remote, or asks. |
| `editor` | string |  | Command `argus view` uses to open a finding's file. Unset tries `$VISUAL`, `$EDITOR`, then VS Code. |
<!-- END GENERATED: config table view -->

---

## `containers`

The images `argus scan container` scans, and how it reaches them. More worked examples are in [Container Scanning](container-scanning.md).

<!-- BEGIN GENERATED: config table containers (python -m scripts.ci.check_config_docs --fix) -->
| Property | Type | Default | Description |
|---|---|---|---|
| `images` | list of mappings |  | Images to scan. See [Image object](#image-object). |
| `discover` | boolean | `false` | Find Dockerfiles, build them and scan the results. |
| `search_paths` | list[string] | `["."]` | Where `discover` looks for Dockerfiles. |
| `scanners` | string \| list[string] | `"trivy,grype,exposure,services"` | Sub-scanners, as a list or a comma-separated string: `trivy`, `grype`, `syft`, `exposure`, `services`. Unknown or empty is an error; see [Sub-scanner selection](#sub-scanner-selection). |
| `sbom` | boolean | `true` | Generate an SBOM for each image. |
| `cleanup` | boolean | `true` | Remove built images after the scan. |
| `platform` | string |  | Platform to scan, e.g. `linux/arm64`. Unset means resolve it from the registry. See [Scanning a foreign architecture](#scanning-a-foreign-architecture). |
| `vex` | string \| list[string] |  | OpenVEX document(s) passed to Trivy and Grype. Same as `--vex`. |
| `trivy_ignore_file` | string |  | Trivy ignore file (`--ignorefile`), with rules scopable to one file. See [Ignoring findings](#ignoring-findings-in-image-scans). |
| `grype_config_file` | string |  | Grype config (`-c`), with ignore rules scopable to one file. See [Ignoring findings](#ignoring-findings-in-image-scans). |
| `registry_auth` | mapping |  | Credentials per registry or path prefix. See [Per-registry credentials](#per-registry-credentials). |
| `registry_username`, `registry_username_env` | string |  | Default registry credentials, used for any image no `registry_auth` entry matches. Prefer `registry_username_env`, the **name** of an environment variable; see [Credential fields](#credential-fields). |
| `registry_password`, `registry_password_env` | string |  | Default registry credentials, used for any image no `registry_auth` entry matches. Prefer `registry_password_env`, the **name** of an environment variable; see [Credential fields](#credential-fields). |
| `expose_warn_ports` | list[string] |  | Replaces the built-in port watchlist for the `exposure` sub-scanner. `[]` demotes every declared port to INFO. Entries are `"PORT/PROTO"`; a bare `"PORT"` means tcp. |
| `expose_ignore_ports` | list[string] |  | Ports to suppress entirely (ports the team has accepted). |
| `services_warn` | list[string] |  | Replaces the built-in service watchlist for the `services` sub-scanner. `[]` demotes every service to INFO. Case-insensitive. |
| `services_ignore` | list[string] |  | Services to suppress entirely (e.g. `cron`, `rsyslog`). Case-insensitive. |
| `output_dir` | string | `"./argus-results"` | Where container scan results go. |
| `keep_raw` | boolean |  | Older spelling of reporting.keep_raw. |
| `backend` | string |  | Recorded in the scan manifest only. |
<!-- END GENERATED: config table containers -->

Argus passes registry credentials to Trivy, Grype and Syft as their own env vars (`TRIVY_USERNAME`, `GRYPE_REGISTRY_AUTH_USERNAME`, `SYFT_REGISTRY_AUTH_USERNAME` and the matching passwords), on both the local-binary and container paths. It also reads the credential fields from `scanners.container.*`; `containers.*` wins when both are set.

```yaml
containers:
  registry_username_env: REGISTRY_USER
  registry_password_env: REGISTRY_TOKEN
  images:
    - image: "registry.example.com/myorg/app@sha256:f1e2d3c4..."
    - dockerfile: "docker/Dockerfile"
      name: "local-app"
```

### Image object

Each entry either pulls an image or builds one, never both:

<!-- BEGIN GENERATED: config table image-object (python -m scripts.ci.check_config_docs --fix) -->
| Property | Type | Description |
|---|---|---|
| `image` | string | Image reference to pull and scan (e.g. `nginx:1.25`, `ghcr.io/org/app@sha256:...`). |
| `dockerfile` | string | Dockerfile to build locally, then scan. Mutually exclusive with `image`. The build isn't pushed anywhere. |
| `context` | string | Build context for `dockerfile`. |
| `name` | string | Name for the built image in reports. Build entries only. |
| `cleanup` | boolean | Remove this image after the scan. Unset uses the engine default; `false` keeps, for example, a large base image cached between runs. |
<!-- END GENERATED: config table image-object -->

### Sub-scanner selection

`scanners` names the sub-scanners to run. An unknown name stops the scan before it starts, with exit code 2:

```console
$ argus scan container --image alpine:3.18 --scanners tryvi
Error: Unknown container sub-scanner in --scanners: tryvi. Valid names: trivy, grype, syft, exposure, services
```

**Exit codes:** `0` means every requested sub-scanner ran and nothing reached the severity threshold, `1` means findings at or above the threshold, and `2` means the scan couldn't be completed. **"Nothing could be scanned" never exits 0.**

<details>
<summary><strong>Why an unknown name is fatal, and when a skipped sub-scanner isn't</strong></summary>

Both dispatch paths pick sub-scanners by name, so an unknown name used to match nothing, run nothing and exit `0`: a passing security gate over an image nobody examined. An empty selection is rejected for the same reason.

Exit `2` covers an unknown sub-scanner name, no targets, a registry authentication failure, and any requested sub-scanner that couldn't run: an unpullable image, a tool with neither a local binary nor a container runtime, a timeout, or unparsable output.

"Requested" means you named it, in `containers.scanners` or `--scanners`. Only one case is forgiving, and it needs both halves: you didn't name the sub-scanner, **and** what stopped it was a missing precondition rather than a failure.

| You wrote | What happened to `exposure` | Reported as | Exit code |
|-----------|-----------------------------|-------------|-----------|
| nothing (default selection) | no container runtime, so nothing to inspect | **degraded** | unchanged (`0` if nothing else failed) |
| nothing (default selection) | had a runtime, couldn't pull the image | **scan failure** | `2` |
| `--scanners exposure` | either | **scan failure** | `2` |

A default sub-scanner whose precondition is missing makes the scan thinner, not wrong: Trivy and Grype installed as local binaries scan a registry fine from a daemonless runner, which is ordinary hardened CI. Failing it would leave no way out short of editing `containers.scanners`.

That doesn't apply to the second row. There the sub-scanner had everything it needed, tried, and never opened the image, so exiting `0` would be the same silent pass whether or not you'd named it.

Degraded sub-scanners are always reported: a `Degraded scans:` line in the terminal summary, a `degraded` key in the result metadata in `argus-results.json`, and a `::notice::` annotation on GitHub Actions. To make them fatal, name them.

</details>

### Ignoring findings in image scans

An OpenVEX statement covers a component (such as `pkg:golang/stdlib@1.24.11`) everywhere in the image. When your evidence covers one binary only, use the tools' own ignore files, which can scope a rule to a path. Ignored findings are still reported, just not counted.

```yaml
containers:
  trivy_ignore_file: .vex/app.trivyignore.yaml
  grype_config_file: .vex/app.grype.yaml
  images:
    - image: ghcr.io/myorg/app:1.4.0
```

<details>
<summary><strong>File formats, IDs and where ignored findings show up</strong></summary>

```yaml
# .vex/app.trivyignore.yaml (trivy --ignorefile). Paths have NO leading slash.
vulnerabilities:
  - id: CVE-2025-68121
    paths: ["usr/local/bin/gitleaks"]
    statement: Why this does not apply.
```

```yaml
# .vex/app.grype.yaml (grype -c). Locations HAVE a leading slash.
ignore:
  - vulnerability: GO-2026-4337
    reason: Why this does not apply.
    package:
      name: stdlib
      location: /usr/local/bin/gitleaks
```

Check which ID each tool reports before writing a rule. For Go modules Trivy uses the CVE ID, while Grype uses the `GO-` or `GHSA-` ID and lists the CVE only as related, so a Grype rule on the CVE ID doesn't match. Both files are mounted into the tool containers, so they work with or without local `trivy` / `grype` binaries. A configured file that doesn't exist is logged and skipped, which leaves its findings visible.

Argus runs Trivy with `--show-suppressed` and reads Grype's `ignoredMatches`, then lists each ignored finding with its reason and source file:

- the container markdown report and PR comment get an **Ignored (N findings, not counted)** table per image;
- `argus-results.json` has them under each image's `metadata.ignored_findings`;
- `container-scan.json` has an `ignored` count per image.

They never count toward severity totals, `--severity-threshold` or the exit code. Findings dropped by a VEX document show up the same way. `argus scan container` warns about any rule that matched nothing: either the finding is fixed and the rule should go, or the ID or path is wrong.

</details>

### Scanning a foreign architecture

Scanners read image layers without running them, so an `arm64`-only image scans fine from an `amd64` runner. Usually nothing needs configuring: if a pull fails, Argus reads the image's platforms from the registry and retries, preferring the host's architecture.

Set `platform` (or `--platform`, which wins) when the host can't read the manifest, typically a private registry without credentials, or nerdctl:

```yaml
containers:
  platform: linux/arm64
  images:
    - image: registry.example.com/team/app:1.4.0
```

<details>
<summary><strong>Runtime support and edge cases</strong></summary>

| Runtime | Manifest read | Automatic retry |
|---------|---------------|-----------------|
| Docker | `manifest inspect --verbose` | Yes |
| Podman | `manifest inspect` (OCI index) | Multi-arch images only; set `platform` for a single-arch one |
| nerdctl | not supported | No; set `platform` |

The Podman caveat comes from the payload. On a manifest list, `podman manifest inspect` returns an OCI index whose entries carry a `platform` block. On a single-arch image it returns that image's own manifest, which names no architecture; that lives in the config blob, a second registry fetch Argus doesn't make on the pull-failure path. So `arm64v8/alpine:3.18` under Podman on an amd64 host needs `platform` set. Docker's `--verbose` form reports a platform for both shapes.

The value must be `os/arch` or `os/arch/variant` (e.g. `linux/arm64`, `linux/arm/v7`); anything else fails validation. An empty value means unset, so `platform: ""` is a valid placeholder.

It's passed to Trivy, Grype and Syft as `--platform` on both container paths, and to the `exposure` and `services` sub-scanners as the pull platform. No QEMU or `binfmt` emulation is involved. An explicit value also bypasses a locally cached copy built for a different architecture and pulls the requested one. If that pull can't succeed (the image was built locally or `docker load`ed and never pushed), the cached copy is used after all, with a warning naming the architecture you got.

</details>

### Per-registry credentials

`registry_auth` maps registry hosts or path prefixes to credentials. The **longest matching prefix wins**, matched on whole path components (`.../internal/restricted` matches `.../restricted/repo`, not `.../restrictedX/repo`). Entries use `username` / `username_env` / `password` / `password_env`. Images no entry matches use the top-level `registry_username_env` / `registry_password_env`.

```yaml
containers:
  registry_auth:
    "registry.example.com":                      # default for this registry
      username_env: REGISTRY_DEFAULT_USER
      password_env: REGISTRY_DEFAULT_TOKEN
    "registry.example.com/internal/restricted":  # wins for repos under this path
      username_env: REGISTRY_RESTRICTED_USER
      password_env: REGISTRY_RESTRICTED_TOKEN
    "ghcr.io/myorg":
      username_env: GHCR_USER
      password_env: GHCR_TOKEN
  images:
    - image: registry.example.com/public/app@sha256:...              # REGISTRY_DEFAULT_*
    - image: registry.example.com/internal/restricted/app@sha256:... # REGISTRY_RESTRICTED_*
    - image: ghcr.io/myorg/worker@sha256:...                         # GHCR_*
```

**No silent fallback.** If the most specific matching entry's credentials don't resolve (its env var is unset), Argus logs a WARNING naming the variable and tries anonymously. It never falls back to a broader entry, the same rule Kubernetes `imagePullSecrets` follows: widening access against a repo you marked as needing different credentials is a privilege-misuse risk.

---

## `dast`

Accepted for older configs but has no effect: nothing reads it, and `argus validate` warns. To scan a web app, use `argus scan zap --target <url>` or `--image <ref>`, or the [`scanners.zap`](#scanner-specific-properties) keys. See the [ZAP scanner](scanners/zap.md) page.

---

## `version`

Optional. The only supported value is `"1.0"`, which is also the default.

## Severity levels

`severity_threshold` (global or per scanner) sets the lowest severity that fails the run. The per-scanner value wins. See [Failure Control](failure-control.md).

| Level | Fails on |
|-------|----------|
| `critical` | Critical |
| `high` | High and above |
| `medium` | Medium and above |
| `low` | Low and above |
| `none` | Never (default) |

## Validation

`argus validate` and every scan check the config first.

- **Errors stop the run:** invalid severity, backend, pull policy or report format; wrong types (`enabled: "yes"`, a string where a list belongs); malformed entries such as an image with both `image` and `dockerfile`.
- **Warnings don't:** unknown top-level, block or scanner keys (scanner keys are checked per scanner and still passed through), keys that are accepted but have no effect, literal secrets in credential fields, a missing editor schema line.

`argus validate` and the editor schema ([`argus-config.schema.json`](../argus-config.schema.json)) take their keys from the same declarations in `argus/core/config_options.py`, so they accept the same keys.

## Related guides

- [CLI Reference](cli-reference.md): command-line flags
- [Scanner Reference](scanners.md): what each scanner does and its own settings
- [Failure Control](failure-control.md): how thresholds decide the exit code
- [Container Scanning](container-scanning.md): config-driven container scanning
- [Docker troubleshooting](troubleshooting/docker.md): when a container-backed scan misbehaves
